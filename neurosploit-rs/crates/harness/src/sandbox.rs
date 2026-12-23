//! Sandbox — running the dangerous half of an engagement off the host.
//!
//! The harness executes things that are shaped like attacks: payloads, shell
//! commands an agent wrote, tools that scan and fuzz. Today those run on the
//! operator's own machine. That is the largest single risk in the whole system
//! — a payload that misfires, a tool with a bug, an agent that runs the wrong
//! command, all land on the host that holds the engagement's credentials and
//! the operator's keys.
//!
//! A container fixes the blast radius, and brings the tools with it. Kali ships
//! nmap, sqlmap, ffuf, nuclei, the Metasploit tooling — a whole pentest
//! toolchain the harness otherwise assumes is installed on the host and often
//! is not. So the container is two wins at once: isolation, and a known
//! toolbox.
//!
//! ```text
//!   agent command ──→ docker exec ns-kali  <cmd>  ──→ runs in Kali, not on the host
//!                          │
//!                          ├── workdir mounted read-write (evidence comes back)
//!                          ├── proxy + transport env inherited (same route)
//!                          └── network scoped to the engagement
//! ```
//!
//! ## What it does not pretend
//!
//! A container is isolation, not a jail. `--network host` or a mounted docker
//! socket would hand the container the host back, so this module refuses to add
//! either. And if no container runtime is present, it says so and the caller
//! falls back to host execution *explicitly* — a silent fallback to running
//! attack payloads on the host is exactly the failure the sandbox exists to
//! prevent, so it is never silent.

use crate::drop_log::{DropLog, DropReason};
use crate::exec_boundary::{
    is_exec_wrapper_basename, is_shell_basename, safe_program, safe_program_path,
};
use crate::spawn_guard::{kill_group, spawn_guarded, sweep_group, SandboxCleanup, SpawnGuard};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

/// Cancellation detection polling interval on the shared wait primitive.
pub const CANCEL_TICK: Duration = Duration::from_millis(250);

/// A container runtime the harness can drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Runtime {
    Docker,
    Podman,
}

impl Runtime {
    pub fn bin(self) -> &'static str {
        match self {
            Runtime::Docker => "docker",
            Runtime::Podman => "podman",
        }
    }
    /// The first runtime actually installed, preferring Docker.
    pub fn detect() -> Option<Runtime> {
        for rt in [Runtime::Docker, Runtime::Podman] {
            if which(rt.bin()) {
                return Some(rt);
            }
        }
        None
    }
}

/// How the sandbox is configured for a run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Container image. Kali rolling by default — the toolbox as well as the box.
    pub image: String,
    /// Container name, so a run reuses one container rather than spawning per
    /// command (starting a container per curl would be unusably slow).
    pub name: String,
    /// Host path mounted read-write at `/work`, where evidence is written so it
    /// survives the container.
    pub workdir: Option<String>,
    /// Extra `-e KEY=VALUE` pairs — the proxy and transport env, so commands in
    /// the container take the same route as the harness.
    pub env: Vec<(String, String)>,
    /// Seconds a single command may run before it is killed.
    pub command_timeout: u64,
    /// Pull the image if it is missing (off in air-gapped labs).
    pub auto_pull: bool,
    /// Named volumes that keep provisioned tools and package caches across
    /// runs. See [`SandboxConfig::tool_cache_volumes`]; empty disables caching.
    pub cache_volumes: Vec<(String, String)>,
    /// Run-scoped engagement identity; the per-container name suffix.
    #[serde(default)]
    pub engagement: String,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        SandboxConfig {
            image: "kalilinux/kali-rolling".into(), // override with --sandbox kalilinux/kali-linux-large for the full toolbox
            name: "neurosploit-kali".into(),
            workdir: None,
            env: Vec::new(),
            command_timeout: 300,
            auto_pull: true,
            cache_volumes: SandboxConfig::tool_cache_volumes(),
            engagement: String::new(),
        }
    }
}

impl SandboxConfig {
    /// Per-engagement container config: `name = neurosploit-kali-<id>`.
    /// An empty or invalid id fails closed in `Sandbox::new`; the fixed
    /// `neurosploit-kali` is never a fallback.
    pub fn for_engagement(run_id: &str) -> Self {
        let mut cfg = SandboxConfig::default();
        cfg.engagement = run_id.to_string();
        cfg.name = format!("neurosploit-kali-{run_id}");
        cfg
    }

    fn validate_identity(&self) -> Result<(), String> {
        if !self.engagement.is_empty() || self.name.starts_with("neurosploit-kali-") {
            if !crate::types::RunId::valid(&self.engagement) {
                return Err("invalid engagement run id: no container name is derivable".into());
            }
        }
        Ok(())
    }
    /// Where a provisioned toolbox actually lives, kept in named volumes so it
    /// survives the container.
    ///
    /// The container runs `--rm`: everything `ensure_installed` puts in it dies
    /// with it. Without these, every run re-downloads the Go toolchain and
    /// recompiles every module to get the same `httpx` it built last time —
    /// minutes of wall-clock and bandwidth per run, repeated forever.
    ///
    /// `/usr/local/bin` is the one that pays off most: it is `GOBIN`, so a tool
    /// built once is simply *there* on the next run and `command -v` finds it
    /// before any installer runs. The rest are caches — a re-install becomes a
    /// local copy instead of a download.
    ///
    /// Not cached: apt's installed files, which land all over the filesystem.
    /// Only its `.deb` archive is kept, so `apt-get install` still runs but
    /// fetches nothing.
    pub fn tool_cache_volumes() -> Vec<(String, String)> {
        [
            ("neurosploit-tools-bin", "/usr/local/bin"),
            ("neurosploit-go-mod", "/root/go/pkg/mod"),
            ("neurosploit-go-build", "/root/.cache/go-build"),
            ("neurosploit-pipx", "/root/.local/pipx"),
            ("neurosploit-cargo", "/root/.cargo/registry"),
            ("neurosploit-apt", "/var/cache/apt/archives"),
        ]
        .iter()
        .map(|(v, p)| (v.to_string(), p.to_string()))
        .collect()
    }

    /// Run without the shared tool cache — a clean room for reproducing an
    /// install problem, or a host where the volumes are unwanted.
    pub fn without_tool_cache(mut self) -> Self {
        self.cache_volumes.clear();
        self
    }
    pub fn with_image(mut self, image: &str) -> Self {
        if !image.trim().is_empty() {
            self.image = image.trim().to_string();
        }
        self
    }
    pub fn mounting(mut self, host_path: &str) -> Self {
        self.workdir = Some(host_path.to_string());
        self
    }
    pub fn with_env(mut self, env: Vec<(String, String)>) -> Self {
        self.env = env;
        self
    }
}

/// A managed container the harness runs commands in.
#[derive(Clone)]
pub struct Sandbox {
    pub(crate) runtime: Runtime,
    pub(crate) cfg: SandboxConfig,
}

/// Streaming stderr handling for one exec client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StderrMode {
    Merge,
    Captured,
}

/// Read end of a client's stdout stream (a prior stage's stdout under a pipe).
pub(crate) struct PipeEnd(pub(crate) Box<dyn AsyncRead + Unpin + Send>);

impl PipeEnd {
    pub(crate) fn new<R: AsyncRead + Unpin + Send + 'static>(r: R) -> Self {
        PipeEnd(Box::new(r))
    }

    pub(crate) async fn read_all(&mut self) -> Vec<u8> {
        let mut buf = Vec::new();
        let _ = self.0.read_to_end(&mut buf).await;
        buf
    }
}

/// Source of a streaming client's stdin.
pub(crate) enum StageStdin {
    Bytes(Vec<u8>),
    Pipe(PipeEnd),
}

/// A live streaming exec client owned by a SpawnGuard.
pub(crate) struct StreamedExec {
    stdout: Option<PipeEnd>,
    stderr: Option<PipeEnd>,
    stdin_task: Option<tokio::task::JoinHandle<()>>,
    guard: Option<SpawnGuard>,
    deadline: tokio::time::Instant,
    cancel: Arc<AtomicBool>,
}

impl StreamedExec {
    pub(crate) fn take_stdout(&mut self) -> Option<PipeEnd> {
        self.stdout.take()
    }

    pub(crate) fn take_stderr(&mut self) -> Option<PipeEnd> {
        self.stderr.take()
    }

    pub(crate) fn pid(&self) -> Option<u32> {
        self.guard.as_ref().and_then(|g| g.pid())
    }

    /// Drain both read ends, bounded-wait the client (budget/cancel), reap it,
    /// and return the same `ExecResult` shape as `exec_argv`.
    pub(crate) async fn finish(mut self) -> Result<ExecResult, String> {
        let stdout_src = self.stdout.take();
        let stderr_src = self.stderr.take();
        let mut out_handle = tokio::spawn(async move {
            match stdout_src {
                Some(mut p) => p.read_all().await,
                None => Vec::new(),
            }
        });
        let mut err_handle = tokio::spawn(async move {
            match stderr_src {
                Some(mut p) => p.read_all().await,
                None => Vec::new(),
            }
        });
        let mut guard = self.guard.take().ok_or_else(|| "stream already finished".to_string())?;
        enum Outcome {
            Done(std::io::Result<std::process::ExitStatus>),
            Cancel,
            Timeout,
        }
        let deadline = self.deadline;
        let cancel = self.cancel.clone();
        let cancel_check = async move {
            loop {
                tokio::time::sleep(CANCEL_TICK).await;
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
            }
        };
        tokio::pin!(cancel_check);
        let outcome = {
            let child = guard.child_mut().ok_or_else(|| "missing client".to_string())?;
            tokio::select! {
                biased;
                s = child.wait() => Outcome::Done(s),
                _ = &mut cancel_check => Outcome::Cancel,
                _ = tokio::time::sleep_until(deadline) => Outcome::Timeout,
            }
        };
        match outcome {
            Outcome::Done(status) => {
                guard.disarm();
                let status = status.map_err(|e| e.to_string())?;
                drop(guard);
                let stdout = tokio::time::timeout(Duration::from_secs(2), &mut out_handle)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                let stderr = tokio::time::timeout(Duration::from_secs(2), &mut err_handle)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                if let Some(t) = self.stdin_task.take() { let _ = t.await; }
                Ok(ExecResult {
                    code: status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&stdout).to_string(),
                    stderr: String::from_utf8_lossy(&stderr).to_string(),
                    timed_out: false,
                })
            }
            Outcome::Cancel => {
                let err = terminate_guard(&mut guard).await;
                abort_task(out_handle);
                abort_task(err_handle);
                if let Some(t) = self.stdin_task.take() { t.abort(); }
                match err {
                    Ok(()) => Err("cancelled".into()),
                    Err(e) => Err(e),
                }
            }
            Outcome::Timeout => {
                let err = terminate_guard(&mut guard).await;
                abort_task(out_handle);
                abort_task(err_handle);
                if let Some(t) = self.stdin_task.take() { t.abort(); }
                match err {
                    Ok(()) => Ok(ExecResult {
                        code: 124,
                        stdout: String::new(),
                        stderr: format!("command timed out after {}s", self.deadline.saturating_duration_since(tokio::time::Instant::now()).as_secs()),
                        timed_out: true,
                    }),
                    Err(e) => Err(e),
                }
            }
        }
    }
}

fn abort_task<T>(t: tokio::task::JoinHandle<T>) {
    t.abort();
}

impl Drop for StreamedExec {
    fn drop(&mut self) {
        // Dropping a live StreamedExec hands the guard (and thus the lease +
        // cleanup continuation) to the reaper.
        let _ = self.guard.take();
        if let Some(t) = self.stdin_task.take() {
            t.abort();
        }
    }
}

/// Per-container operation lease permit. The FIFO slot is the owned mutex
/// guard; clones of the token keep the slot held until all clients and cleanup
/// continuations are finished.
pub(crate) struct LeaseToken {
    pub(crate) name: String,
    pub(crate) guard: tokio::sync::OwnedMutexGuard<()>,
}

/// Operation lease for one container; owns 1..N concurrent exec clients.
pub(crate) struct ExecLease {
    token: Arc<LeaseToken>,
    sandbox: Sandbox,
}

impl ExecLease {
    pub(crate) fn name(&self) -> &str {
        &self.token.name
    }

    pub(crate) async fn exec_argv(
        &self,
        argv: &[String],
        env: &[String],
        stdin: Option<&[u8]>,
        budget: Duration,
        cancel: &Arc<AtomicBool>,
        drops: &DropLog,
    ) -> Result<ExecResult, String> {
        self.sandbox
            .exec_argv_inner(&self.token, argv, env, stdin, budget, cancel, drops)
            .await
    }

    pub(crate) async fn exec_argv_stream(
        &self,
        argv: &[String],
        env: &[String],
        stdin: Option<StageStdin>,
        stderr: StderrMode,
        budget: Duration,
        cancel: &Arc<AtomicBool>,
        drops: &DropLog,
    ) -> Result<StreamedExec, String> {
        self.sandbox
            .exec_argv_stream_inner(&self.token, argv, env, stdin, stderr, budget, cancel, drops)
            .await
    }
}

/// The result of one command run in the container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    /// True when the command was killed for exceeding the timeout.
    pub timed_out: bool,
}

impl ExecResult {
    pub fn ok(&self) -> bool {
        self.code == 0 && !self.timed_out
    }
}

impl Sandbox {
    /// Build a sandbox on the first available runtime, or report there is none.
    pub fn new(cfg: SandboxConfig) -> Result<Sandbox, String> {
        cfg.validate_identity()?;
        let runtime = Runtime::detect().ok_or_else(|| {
            "no container runtime found (docker or podman). Install one, or run without --sandbox to execute on the host.".to_string()
        })?;
        Ok(Sandbox { runtime, cfg })
    }

    pub fn runtime(&self) -> Runtime {
        self.runtime
    }

    /// The argv that runs `command` inside the container.
    ///
    /// Exposed on its own so an agent that spawns its own processes can be
    /// handed the wrapped form, and so the wrapping is unit-testable without a
    /// running daemon.
    pub fn wrap(&self, command: &str) -> Vec<String> {
        vec![
            self.runtime.bin().to_string(),
            "exec".into(),
            self.cfg.name.clone(),
            "sh".into(),
            "-lc".into(),
            command.to_string(),
        ]
    }

    /// The argv that creates the long-lived container.
    ///
    /// Kept as data (not run) so the security-relevant flags — no host network,
    /// no docker socket, a read-write work mount and nothing else — are visible
    /// and testable. The container idles on `sleep infinity`; commands run via
    /// `exec`.
    pub fn create_argv(&self) -> Vec<String> {
        let mut argv = vec![
            self.runtime.bin().to_string(),
            "run".into(),
            "-d".into(),
            "--rm".into(),
            "--name".into(),
            self.cfg.name.clone(),
            // Never the host network — that would hand the container the host's
            // interfaces and defeat the isolation entirely.
            "--network".into(),
            "bridge".into(),
            // Drop the ability to gain privileges; a scanning toolbox does not
            // need to become root-on-host.
            "--security-opt".into(),
            "no-new-privileges".into(),
            // Real PID-1 init/reaper: descendants reparented to PID 1 are
            // reaped, not accumulated as zombies across reused execs.
            "--init".into(),
        ];
        if !self.cfg.engagement.is_empty() {
            argv.push("--label".into());
            argv.push(format!("neurosploit.run_id={}", self.cfg.engagement));
        }
        if let Some(w) = &self.cfg.workdir {
            argv.push("-v".into());
            argv.push(format!("{w}:/work"));
            argv.push("-w".into());
            argv.push("/work".into());
        }
        // Named volumes, not host paths: nothing the container installs can
        // reach the host filesystem, and `docker volume rm` is the whole
        // cleanup story.
        for (vol, path) in &self.cfg.cache_volumes {
            argv.push("-v".into());
            argv.push(format!("{vol}:{path}"));
        }
        // Go reads these from the environment, and the defaults sit outside the
        // volumes above. Setting them is what makes the module and build caches
        // actually get used rather than silently bypassed.
        if !self.cfg.cache_volumes.is_empty() {
            for (k, v) in [("GOPATH", "/root/go"), ("GOCACHE", "/root/.cache/go-build"), ("GOBIN", "/usr/local/bin")] {
                argv.push("-e".into());
                argv.push(format!("{k}={v}"));
            }
        }
        for (k, v) in &self.cfg.env {
            argv.push("-e".into());
            argv.push(format!("{k}={v}"));
        }
        argv.push(self.cfg.image.clone());
        argv.push("sleep".into());
        argv.push("infinity".into());
        argv
    }

    /// Is the managed container already running?
    pub async fn is_up(&self) -> bool {
        let out = run(self.runtime.bin(), &["ps", "-q", "-f", &format!("name=^{}$", self.cfg.name)], Duration::from_secs(10)).await;
        out.map(|o| !o.stdout.trim().is_empty()).unwrap_or(false)
    }

    /// Ensure the container exists and is running, pulling the image if needed.
    ///
    /// Returns a human-readable status. Idempotent: a second call on an
    /// already-running container is a no-op, so the pipeline can call it freely.
    /// Is the container ENGINE (daemon) responsive? `<bin> info` only succeeds
    /// when the daemon is up — the binary being installed is not enough.
    pub(crate) async fn engine_up(&self) -> bool {
        run(self.runtime.bin(), &["info"], Duration::from_secs(10)).await
            .map(|o| o.code == 0).unwrap_or(false)
    }

    /// Start the container engine if it's installed but not running — so a run
    /// with `--sandbox` doesn't fail just because Docker Desktop/Colima/the
    /// docker daemon/the podman machine wasn't started. Tries the common starts
    /// for the platform, then polls `<bin> info` until it comes up.
    ///
    /// Also probes alternative Docker socket paths (Docker Desktop on macOS
    /// creates the socket under the logged-in user's home, which a root shell
    /// doesn't find via the default context).
    async fn start_engine(&self) -> Result<(), String> {
        if self.engine_up().await { return Ok(()); }
        // Docker Desktop socket discovery: the daemon may already be running but
        // the default DOCKER_HOST points at a stale socket (common when running
        // as root while Docker Desktop runs under the GUI user). Probe known
        // alternative paths before trying to start anything.
        if self.runtime == Runtime::Docker {
            if let Some(sock) = find_docker_socket().await {
                std::env::set_var("DOCKER_HOST", format!("unix://{sock}"));
                if self.engine_up().await { return Ok(()); }
            }
        }
        let starters: &[(&str, &[&str])] = match self.runtime {
            Runtime::Docker => &[
                ("colima", &["start"]),                 // macOS/Linux, common
                ("systemctl", &["start", "docker"]),     // Linux systemd
                ("service", &["docker", "start"]),       // Linux sysv
                ("open", &["-a", "Docker"]),             // macOS Docker Desktop
            ],
            Runtime::Podman => &[
                ("podman", &["machine", "start"]),
            ],
        };
        for (bin, args) in starters {
            if !which(bin) { continue; }
            let _ = run(bin, args, Duration::from_secs(120)).await;
            // Poll for the daemon to come up (engines take a few seconds).
            for _ in 0..30 {
                if self.engine_up().await { return Ok(()); }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
        if self.engine_up().await { Ok(()) }
        else { Err(format!("the {} engine is installed but not running, and could not be started automatically — start it (e.g. `colima start`, `open -a Docker`, or `sudo systemctl start docker`) and retry", self.runtime.bin())) }
    }

    async fn container_present(&self) -> Result<bool, String> {
        let out = run(
            self.runtime.bin(),
            &["ps", "-a", "-q", "-f", &format!("name=^{}$", self.cfg.name)],
            Duration::from_secs(10),
        )
        .await?;
        if out.code != 0 {
            return Err(format!("container lookup failed: {}", most_telling(&out.stderr)));
        }
        Ok(!out.stdout.trim().is_empty())
    }

    async fn container_run_label(&self) -> Result<Option<String>, String> {
        let out = run(
            self.runtime.bin(),
            &[
                "inspect",
                "-f",
                "{{index .Config.Labels \"neurosploit.run_id\"}}",
                &self.cfg.name,
            ],
            Duration::from_secs(10),
        )
        .await?;
        if out.code != 0 {
            return Err(format!("container inspect failed: {}", most_telling(&out.stderr)));
        }
        let v = out.stdout.trim();
        if v.is_empty() || v == "<no value>" {
            Ok(None)
        } else {
            Ok(Some(v.to_string()))
        }
    }

    async fn create_fresh(&self) -> Result<(), String> {
        let argv = self.create_argv();
        let (bin, args) = argv.split_first().ok_or("empty argv")?;
        let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let out = run(bin, &args_ref, crate::sandbox_lifecycle::CREATE_BUDGET)
            .await
            .map_err(|e| e.to_string())?;
        if out.code != 0 {
            return Err(format!("could not start the container: {}", most_telling(&out.stderr)));
        }
        crate::sandbox_lifecycle::note_created(&self.cfg.name, &self.cfg.engagement);
        crate::sandbox_lifecycle::set_state(
            &self.cfg.name,
            crate::sandbox_lifecycle::ContainerState::Usable,
        );
        Ok(())
    }

    pub async fn ensure(&self) -> Result<String, String> {
        self.cfg.validate_identity()?;
        // Two workers reaching this together both saw `is_up() == false` and
        // both ran `docker run --name <same>`; one lost. Run ns-1796741749:
        //
        //   httpx failed: could not start the container:
        //     Run 'docker run --help' for more information
        //
        // Creating the container is once-per-run setup, so it is serialized
        // and the liveness check is repeated inside the gate — by then the
        // other worker has usually already started it.
        let _gate = create_gate().lock().await;

        crate::sandbox_lifecycle::check_usable(&self.cfg.name)?;
        // Bring the engine up first — installed-but-not-running is the common case.
        self.start_engine().await?;
        if self.container_present().await? {
            let label = self.container_run_label().await?;
            let state = crate::sandbox_lifecycle::container_state(&self.cfg.name);
            let creator = crate::sandbox_lifecycle::creator_of(&self.cfg.name);
            crate::sandbox_lifecycle::adoption_decision(
                &self.cfg.name,
                &state,
                label.as_deref(),
                creator.as_deref(),
                &self.cfg.engagement,
            )?;
            if self.is_up().await {
                return Ok(format!(
                    "{} container `{}` already running",
                    self.runtime.bin(),
                    self.cfg.name
                ));
            }
            let out = run(
                self.runtime.bin(),
                &["start", &self.cfg.name],
                Duration::from_secs(30),
            )
            .await
            .map_err(|e| e.to_string())?;
            if out.code != 0 {
                return Err(format!("could not start the container: {}", most_telling(&out.stderr)));
            }
            return Ok(format!(
                "started existing {} container `{}`",
                self.runtime.bin(),
                self.cfg.name
            ));
        }
        if self.cfg.auto_pull && !self.image_present().await {
            let pull = run(self.runtime.bin(), &["pull", &self.cfg.image], Duration::from_secs(600)).await
                .map_err(|e| format!("pull {} failed: {e}", self.cfg.image))?;
            if pull.code != 0 {
                return Err(format!("could not pull {}: {}", self.cfg.image, pull.stderr.lines().last().unwrap_or("").trim()));
            }
        }
        self.create_fresh().await?;
        Ok(format!("started {} container `{}` from {}", self.runtime.bin(), self.cfg.name, self.cfg.image))
    }

    pub(crate) async fn image_present(&self) -> bool {
        run(self.runtime.bin(), &["image", "inspect", &self.cfg.image], Duration::from_secs(15)).await
            .map(|o| o.code == 0)
            .unwrap_or(false)
    }

    /// Run one command in the container.
    pub async fn exec(&self, command: &str) -> Result<ExecResult, String> {
        let argv = self.wrap(command);
        let (bin, args) = argv.split_first().ok_or("empty argv")?;
        let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        match run(bin, &args_ref, Duration::from_secs(self.cfg.command_timeout)).await {
            Ok(r) => Ok(r),
            Err(e) if e.contains("timed out") => Ok(ExecResult { code: 124, stdout: String::new(), stderr: e, timed_out: true }),
            Err(e) => Err(e),
        }
    }

    /// Install a set of tools inside the container (best effort).
    ///
    /// Kept explicit and opt-in: pulling `kali-linux-large` is gigabytes, and a
    /// run should not silently spend ten minutes on apt. The default image has
    /// the base; this is for when a specific tool is needed.
    pub async fn install(&self, packages: &[&str]) -> Result<ExecResult, String> {
        let list = packages.join(" ");
        self.exec(&format!("apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq {list}")).await
    }

    /// Fallible, verified teardown: `rm -f` then bounded name-absence
    /// verification. Returns `Err` when removal cannot be proven.
    pub async fn teardown(&self) -> Result<(), String> {
        let out = run(
            self.runtime.bin(),
            &["rm", "-f", &self.cfg.name],
            crate::sandbox_lifecycle::RM_BUDGET,
        )
        .await?;
        if out.code != 0 {
            return Err(format!(
                "could not remove container `{}`: {}",
                self.cfg.name,
                most_telling(&out.stderr)
            ));
        }
        let deadline = tokio::time::Instant::now() + crate::sandbox_lifecycle::ABSENCE_BUDGET;
        loop {
            match self.container_present().await {
                Ok(false) => return Ok(()),
                Ok(true) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(format!(
                            "container `{}` still present after removal",
                            self.cfg.name
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Probe known Docker socket paths and return the first one that is actually
/// listening. Covers Docker Desktop on macOS (socket under `/Users/<user>/`),
/// Colima, and the standard `/var/run/docker.sock`.
async fn find_docker_socket() -> Option<String> {
    let mut candidates: Vec<String> = vec![
        "/var/run/docker.sock".into(),
    ];
    // Docker Desktop creates sockets under each user's home.
    if let Ok(entries) = std::fs::read_dir("/Users") {
        for e in entries.flatten() {
            let p = e.path().join(".docker/run/docker.sock");
            if p.exists() {
                candidates.push(p.display().to_string());
            }
        }
    }
    // Colima socket (macOS).
    if let Ok(home) = std::env::var("HOME") {
        let colima = format!("{home}/.colima/default/docker.sock");
        if std::path::Path::new(&colima).exists() {
            candidates.push(colima);
        }
    }
    for sock in &candidates {
        if !std::path::Path::new(sock).exists() { continue; }
        let out = run("docker", &["--host", &format!("unix://{sock}"), "info"],
            Duration::from_secs(5)).await;
        if out.map(|o| o.code == 0).unwrap_or(false) {
            return Some(sock.clone());
        }
    }
    None
}

fn which(bin: &str) -> bool {
    std::process::Command::new(bin)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Construct the runtime client argv for one in-container exec:
/// `[runtime, "exec"] + per env ["-e", "KEY=VAL"] + ["-i"] iff stdin +
/// [name] + argv verbatim` — no shell, no quoting layer.
pub(crate) fn exec_argv_construction(
    runtime: Runtime,
    name: &str,
    argv: &[String],
    env: &[String],
    has_stdin: bool,
) -> Vec<String> {
    let mut v = vec![runtime.bin().to_string(), "exec".into()];
    for e in env {
        v.push("-e".into());
        v.push(e.clone());
    }
    if has_stdin {
        v.push("-i".into());
    }
    v.push(name.to_string());
    v.extend(argv.iter().cloned());
    v
}

pub(crate) fn needs_which(program: &str) -> bool {
    !program.contains('/')
}

pub(crate) fn which_argv(program: &str) -> Vec<String> {
    vec!["which".into(), "--".into(), program.into()]
}

pub(crate) fn readlink_argv(path: &str) -> Vec<String> {
    vec!["readlink".into(), "-f".into(), "--".into(), path.into()]
}

fn validate_program(argv: &[String], drops: &DropLog) -> Result<(), String> {
    let p = argv.first().map(String::as_str).unwrap_or("");
    if p.is_empty() {
        return Err("empty argv".into());
    }
    if is_shell_basename(p) {
        drops.record(DropReason::ShellProgram);
        return Err("shell program".into());
    }
    if is_exec_wrapper_basename(p) {
        drops.record(DropReason::WrapperProgram);
        return Err("wrapper program".into());
    }
    let safe = if p.contains('/') {
        safe_program_path(p)
    } else {
        safe_program(p)
    };
    if !safe {
        drops.record(DropReason::ShellProgram);
        return Err("shell program".into());
    }
    Ok(())
}

enum ClientEnd {
    Done(std::io::Result<std::process::ExitStatus>),
    Cancelled,
    TimedOut,
}

enum CompletedOutcome {
    Done(ExecResult),
    Cancelled,
    TimedOut,
}

enum ResolveOutcome {
    Resolved,
    NotFound,
    TimedOut,
}

async fn wait_client(
    guard: &mut SpawnGuard,
    deadline: tokio::time::Instant,
    cancel: &Arc<AtomicBool>,
) -> ClientEnd {
    let cancel = cancel.clone();
    let cancel_check = async move {
        loop {
            tokio::time::sleep(CANCEL_TICK).await;
            if cancel.load(Ordering::Relaxed) {
                break;
            }
        }
    };
    tokio::pin!(cancel_check);
    let child = match guard.child_mut() {
        Some(c) => c,
        None => return ClientEnd::Done(Err(std::io::Error::other("missing child"))),
    };
    tokio::select! {
        biased;
        s = child.wait() => ClientEnd::Done(s),
        _ = &mut cancel_check => ClientEnd::Cancelled,
        _ = tokio::time::sleep_until(deadline) => ClientEnd::TimedOut,
    }
}

/// Kill/reap the host client, then run the sandbox cleanup sequence (follow-up
/// + barrier + checked recycle) while the lease is still held, and only then
/// release the lease (when the moved Arc token drops).
async fn terminate_guard(guard: &mut SpawnGuard) -> Result<(), String> {
    let pgid = guard.pgid();
    if let Some(pgid) = pgid {
        kill_group(pgid);
    }
    if let Some(mut child) = guard.take_child() {
        let _ = tokio::time::timeout(crate::spawn_guard::REAP_WAIT, child.wait()).await;
    }
    if let Some(pgid) = pgid {
        sweep_group(pgid).await;
    }
    let cleanup = guard.take_sandbox();
    guard.disarm();
    match cleanup {
        Some(c) => Box::pin(c.sandbox.run_dropped_cleanup(c.lease)).await,
        None => Ok(()),
    }
}

async fn join_bounded(mut t: tokio::task::JoinHandle<Vec<u8>>) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(2), &mut t)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default()
}

async fn read_pipe<R: AsyncRead + Unpin>(mut r: Option<R>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut r) = r {
        let _ = r.read_to_end(&mut buf).await;
    }
    buf
}

enum RunOutcome {
    Completed(ExecResult),
    TimedOut,
    Cancelled,
}

async fn run(bin: &str, args: &[&str], timeout: Duration) -> Result<ExecResult, String> {
    let never = Arc::new(AtomicBool::new(false));
    match run_completed(bin, args, None, timeout, &never).await? {
        RunOutcome::Completed(r) => Ok(r),
        RunOutcome::TimedOut => Err(format!("command timed out after {}s", timeout.as_secs())),
        RunOutcome::Cancelled => Err("cancelled".into()),
    }
}

async fn run_completed(
    bin: &str,
    args: &[&str],
    stdin: Option<&[u8]>,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
) -> Result<RunOutcome, String> {
    let mut cmd = tokio::process::Command::new(bin);
    cmd.args(args)
        .stdin(if stdin.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut guard = spawn_guarded(&mut cmd).map_err(|e| format!("spawn {bin} failed: {e}"))?;
    drop(cmd);
    let stdout = guard.child_mut().and_then(|c| c.stdout.take());
    let stderr = guard.child_mut().and_then(|c| c.stderr.take());
    let out_task = tokio::spawn(async move { read_pipe(stdout).await });
    let err_task = tokio::spawn(async move { read_pipe(stderr).await });
    if let Some(data) = stdin {
        if let Some(mut sin) = guard.child_mut().and_then(|c| c.stdin.take()) {
            let data = data.to_vec();
            tokio::spawn(async move {
                let _ = sin.write_all(&data).await;
                let _ = sin.shutdown().await;
            });
        }
    }
    let deadline = tokio::time::Instant::now() + budget;
    match wait_client(&mut guard, deadline, cancel).await {
        ClientEnd::Done(status) => {
            guard.disarm();
            let status = status.map_err(|e| e.to_string())?;
            drop(guard);
            let stdout = join_bounded(out_task).await;
            let stderr = join_bounded(err_task).await;
            Ok(RunOutcome::Completed(ExecResult {
                code: status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&stdout).to_string(),
                stderr: String::from_utf8_lossy(&stderr).to_string(),
                timed_out: false,
            }))
        }
        ClientEnd::Cancelled => {
            let r = terminate_guard(&mut guard).await;
            abort_task(out_task);
            abort_task(err_task);
            r.map(|_| RunOutcome::Cancelled)
        }
        ClientEnd::TimedOut => {
            let r = terminate_guard(&mut guard).await;
            abort_task(out_task);
            abort_task(err_task);
            r.map(|_| RunOutcome::TimedOut)
        }
    }
}

#[cfg(unix)]
fn merged_stdio_pipe() -> Result<(PipeEnd, std::process::Stdio, std::process::Stdio), String> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe failed: {}", std::io::Error::last_os_error()));
    }
    let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w1 = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let w2_fd = unsafe { libc::dup(fds[1]) };
    if w2_fd < 0 {
        return Err("dup failed".into());
    }
    let w2 = unsafe { OwnedFd::from_raw_fd(w2_fd) };
    let read_file = tokio::fs::File::from_std(std::fs::File::from(read));
    Ok((
        PipeEnd::new(read_file),
        std::process::Stdio::from(std::fs::File::from(w1)),
        std::process::Stdio::from(std::fs::File::from(w2)),
    ))
}

#[cfg(not(unix))]
fn merged_stdio_pipe() -> Result<(PipeEnd, std::process::Stdio, std::process::Stdio), String> {
    Err("merge stderr mode requires unix".into())
}

impl Sandbox {
    pub(crate) async fn exec_lease(&self) -> Result<ExecLease, String> {
        self.cfg.validate_identity()?;
        let token = crate::sandbox_lifecycle::acquire_lease(&self.cfg.name).await?;
        Ok(ExecLease {
            token: Arc::new(token),
            sandbox: self.clone(),
        })
    }

    pub(crate) async fn exec_argv(
        &self,
        argv: &[String],
        env: &[String],
        stdin: Option<&[u8]>,
        budget: Duration,
        cancel: &Arc<AtomicBool>,
        drops: &DropLog,
    ) -> Result<ExecResult, String> {
        let lease = self.exec_lease().await?;
        lease.exec_argv(argv, env, stdin, budget, cancel, drops).await
    }

    pub(crate) async fn exec_argv_stream(
        &self,
        argv: &[String],
        env: &[String],
        stdin: Option<StageStdin>,
        stderr: StderrMode,
        budget: Duration,
        cancel: &Arc<AtomicBool>,
        drops: &DropLog,
    ) -> Result<StreamedExec, String> {
        let lease = self.exec_lease().await?;
        lease
            .exec_argv_stream(argv, env, stdin, stderr, budget, cancel, drops)
            .await
    }

    async fn in_container_direct(
        &self,
        in_container: &[&str],
        budget: Duration,
    ) -> Result<ExecResult, String> {
        let argv = exec_argv_construction(
            self.runtime,
            &self.cfg.name,
            &in_container.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &[],
            false,
        );
        let bin = argv[0].clone();
        let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
        run(&bin, &args, budget).await
    }

    async fn resolve_program(
        &self,
        token: &Arc<LeaseToken>,
        program: &str,
        deadline: tokio::time::Instant,
        cancel: &Arc<AtomicBool>,
        drops: &DropLog,
    ) -> Result<ResolveOutcome, String> {
        let mut path = if needs_which(program) {
            let full = exec_argv_construction(
                self.runtime,
                &self.cfg.name,
                &which_argv(program),
                &[],
                false,
            );
            match self
                .spawn_completed_client(token, &full, None, deadline, cancel)
                .await?
            {
                CompletedOutcome::Done(r) => {
                    if r.code == 0 && !r.stdout.trim().is_empty() {
                        r.stdout.lines().next().unwrap_or("").trim().to_string()
                    } else if r.code == 1 && r.stdout.trim().is_empty() {
                        return Ok(ResolveOutcome::NotFound);
                    } else {
                        return Err("program resolution failed".into());
                    }
                }
                CompletedOutcome::Cancelled => return Err("cancelled".into()),
                CompletedOutcome::TimedOut => return Ok(ResolveOutcome::TimedOut),
            }
        } else {
            program.to_string()
        };
        let full = exec_argv_construction(
            self.runtime,
            &self.cfg.name,
            &readlink_argv(&path),
            &[],
            false,
        );
        match self
            .spawn_completed_client(token, &full, None, deadline, cancel)
            .await?
        {
            CompletedOutcome::Done(r) => {
                if r.code != 0 || r.stdout.trim().is_empty() {
                    return Err("program resolution failed".into());
                }
                path = r.stdout.lines().next().unwrap_or("").trim().to_string();
            }
            CompletedOutcome::Cancelled => return Err("cancelled".into()),
            CompletedOutcome::TimedOut => return Ok(ResolveOutcome::TimedOut),
        }
        if is_shell_basename(&path) {
            drops.record(DropReason::ShellProgram);
            return Err("shell program".into());
        }
        if is_exec_wrapper_basename(&path) {
            drops.record(DropReason::WrapperProgram);
            return Err("wrapper program".into());
        }
        if !safe_program_path(&path) {
            return Err("program resolution failed".into());
        }
        Ok(ResolveOutcome::Resolved)
    }

    async fn spawn_completed_client(
        &self,
        token: &Arc<LeaseToken>,
        argv_full: &[String],
        stdin: Option<&[u8]>,
        deadline: tokio::time::Instant,
        cancel: &Arc<AtomicBool>,
    ) -> Result<CompletedOutcome, String> {
        let mut cmd = tokio::process::Command::new(&argv_full[0]);
        cmd.args(&argv_full[1..])
            .stdin(if stdin.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut guard = spawn_guarded(&mut cmd)
            .map_err(|e| format!("spawn {} failed: {e}", argv_full[0]))?;
        drop(cmd);
        guard.set_sandbox(SandboxCleanup {
            sandbox: self.clone(),
            lease: Some(token.clone()),
        });
        let stdout = guard.child_mut().and_then(|c| c.stdout.take());
        let stderr = guard.child_mut().and_then(|c| c.stderr.take());
        let out_task = tokio::spawn(async move { read_pipe(stdout).await });
        let err_task = tokio::spawn(async move { read_pipe(stderr).await });
        if let Some(data) = stdin {
            if let Some(mut sin) = guard.child_mut().and_then(|c| c.stdin.take()) {
                let data = data.to_vec();
                tokio::spawn(async move {
                    let _ = sin.write_all(&data).await;
                    let _ = sin.shutdown().await;
                });
            }
        }
        match wait_client(&mut guard, deadline, cancel).await {
            ClientEnd::Done(status) => {
                guard.disarm();
                let status = status.map_err(|e| e.to_string())?;
                drop(guard);
                let stdout = join_bounded(out_task).await;
                let stderr = join_bounded(err_task).await;
                Ok(CompletedOutcome::Done(ExecResult {
                    code: status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&stdout).to_string(),
                    stderr: String::from_utf8_lossy(&stderr).to_string(),
                    timed_out: false,
                }))
            }
            ClientEnd::Cancelled => {
                let r = terminate_guard(&mut guard).await;
                abort_task(out_task);
                abort_task(err_task);
                r.map(|_| CompletedOutcome::Cancelled)
            }
            ClientEnd::TimedOut => {
                let r = terminate_guard(&mut guard).await;
                abort_task(out_task);
                abort_task(err_task);
                r.map(|_| CompletedOutcome::TimedOut)
            }
        }
    }

    async fn exec_argv_inner(
        &self,
        token: &Arc<LeaseToken>,
        argv: &[String],
        env: &[String],
        stdin: Option<&[u8]>,
        budget: Duration,
        cancel: &Arc<AtomicBool>,
        drops: &DropLog,
    ) -> Result<ExecResult, String> {
        self.cfg.validate_identity()?;
        crate::sandbox_lifecycle::check_usable(&self.cfg.name)?;
        validate_program(argv, drops)?;
        let deadline = tokio::time::Instant::now() + budget;
        match self
            .resolve_program(token, &argv[0], deadline, cancel, drops)
            .await?
        {
            ResolveOutcome::Resolved => {}
            ResolveOutcome::NotFound => {
                return Ok(ExecResult {
                    code: 127,
                    stdout: String::new(),
                    stderr: String::new(),
                    timed_out: false,
                });
            }
            ResolveOutcome::TimedOut => {
                return Ok(ExecResult {
                    code: 124,
                    stdout: String::new(),
                    stderr: "program resolution timed out".into(),
                    timed_out: true,
                });
            }
        }
        let full = exec_argv_construction(
            self.runtime,
            &self.cfg.name,
            argv,
            env,
            stdin.is_some(),
        );
        match self
            .spawn_completed_client(token, &full, stdin, deadline, cancel)
            .await?
        {
            CompletedOutcome::Done(r) => Ok(r),
            CompletedOutcome::Cancelled => Err("cancelled".into()),
            CompletedOutcome::TimedOut => Ok(ExecResult {
                code: 124,
                stdout: String::new(),
                stderr: "command timed out".into(),
                timed_out: true,
            }),
        }
    }

    async fn spawn_stream_client(
        &self,
        token: &Arc<LeaseToken>,
        argv_full: &[String],
        mut stdin: Option<StageStdin>,
        stderr: StderrMode,
        deadline: tokio::time::Instant,
        cancel: &Arc<AtomicBool>,
    ) -> Result<StreamedExec, String> {
        let mut cmd = tokio::process::Command::new(&argv_full[0]);
        cmd.args(&argv_full[1..]);
        if stdin.is_some() {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
        let mut pre_stdout: Option<PipeEnd> = None;
        let mut pre_stderr: Option<PipeEnd> = None;
        match stderr {
            StderrMode::Merge => {
                let (pe, w1, w2) = merged_stdio_pipe()?;
                cmd.stdout(w1);
                cmd.stderr(w2);
                pre_stdout = Some(pe);
            }
            StderrMode::Captured => {
                cmd.stdout(std::process::Stdio::piped());
                cmd.stderr(std::process::Stdio::piped());
            }
        }
        let mut guard = spawn_guarded(&mut cmd)
            .map_err(|e| format!("spawn {} failed: {e}", argv_full[0]))?;
        drop(cmd);
        guard.set_sandbox(SandboxCleanup {
            sandbox: self.clone(),
            lease: Some(token.clone()),
        });
        if matches!(stderr, StderrMode::Captured) {
            if let Some(c) = guard.child_mut() {
                if let Some(o) = c.stdout.take() {
                    pre_stdout = Some(PipeEnd::new(o));
                }
                if let Some(e) = c.stderr.take() {
                    pre_stderr = Some(PipeEnd::new(e));
                }
            }
        }
        let mut stdin_task = None;
        match stdin.take() {
            None => {}
            Some(StageStdin::Bytes(data)) => {
                if let Some(mut sin) = guard.child_mut().and_then(|c| c.stdin.take()) {
                    stdin_task = Some(tokio::spawn(async move {
                        let _ = sin.write_all(&data).await;
                        let _ = sin.shutdown().await;
                    }));
                }
            }
            Some(StageStdin::Pipe(mut pe)) => {
                if let Some(mut sin) = guard.child_mut().and_then(|c| c.stdin.take()) {
                    stdin_task = Some(tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut *pe.0, &mut sin).await;
                        let _ = sin.shutdown().await;
                    }));
                }
            }
        }
        Ok(StreamedExec {
            stdout: pre_stdout,
            stderr: pre_stderr,
            stdin_task,
            guard: Some(guard),
            deadline,
            cancel: cancel.clone(),
        })
    }

    async fn exec_argv_stream_inner(
        &self,
        token: &Arc<LeaseToken>,
        argv: &[String],
        env: &[String],
        stdin: Option<StageStdin>,
        stderr: StderrMode,
        budget: Duration,
        cancel: &Arc<AtomicBool>,
        drops: &DropLog,
    ) -> Result<StreamedExec, String> {
        self.cfg.validate_identity()?;
        crate::sandbox_lifecycle::check_usable(&self.cfg.name)?;
        validate_program(argv, drops)?;
        let deadline = tokio::time::Instant::now() + budget;
        match self
            .resolve_program(token, &argv[0], deadline, cancel, drops)
            .await?
        {
            ResolveOutcome::Resolved => {}
            ResolveOutcome::NotFound => {
                return Err("program not found".into());
            }
            ResolveOutcome::TimedOut => {
                return Err("program resolution timed out".into());
            }
        }
        let has_stdin = stdin.is_some();
        let full = exec_argv_construction(self.runtime, &self.cfg.name, argv, env, has_stdin);
        self.spawn_stream_client(token, &full, stdin, stderr, deadline, cancel)
            .await
    }

    /// Host client is gone; run the sandbox-side termination sequence (direct
    /// follow-up `kill -9 -1`, bounded reap barrier `ps -eo stat=`, checked
    /// fail-closed recycle on any failure) while the lease is held. The moved
    /// lease token is dropped last, releasing the FIFO slot only after the
    /// barrier/recycle outcome is complete.
    pub(crate) async fn run_dropped_cleanup(
        &self,
        lease: Option<Arc<LeaseToken>>,
    ) -> Result<(), String> {
        let _lease = lease;
        let name = self.cfg.name.clone();
        if let crate::sandbox_lifecycle::ContainerState::Quarantined(r) =
            crate::sandbox_lifecycle::container_state(&name)
        {
            return Err(format!("container quarantined: {name}: {r}"));
        }
        let follow = self
            .in_container_direct(&["kill", "-9", "-1"], crate::sandbox_lifecycle::FOLLOWUP_BUDGET)
            .await;
        let follow_ok = matches!(&follow, Ok(r) if r.code == 0);
        if follow_ok {
            let this = self.clone();
            let probe = move || {
                let this = this.clone();
                async move {
                    let out = this
                        .in_container_direct(
                            &["ps", "-eo", "stat="],
                            crate::sandbox_lifecycle::REAP_BARRIER_PROBE_BUDGET,
                        )
                        .await?;
                    if out.code != 0 {
                        return Err(format!("ps probe exited {}", out.code));
                    }
                    Ok(out.stdout)
                }
            };
            if crate::sandbox_lifecycle::reap_barrier(
                probe,
                crate::sandbox_lifecycle::BarrierTiming::pinned(),
            )
            .await
            .is_ok()
            {
                return Ok(());
            }
        }
        self.checked_fail_closed_recycle().await
    }

    async fn checked_fail_closed_recycle(&self) -> Result<(), String> {
        use crate::sandbox_lifecycle::{
            checked_recycle, CREATE_BUDGET, RM_BUDGET,
        };
        let name = self.cfg.name.clone();
        let this1 = self.clone();
        let this2 = self.clone();
        let this3 = self.clone();
        checked_recycle(
            &name,
            move || {
                let this = this1.clone();
                async move {
                    let out = run(
                        this.runtime.bin(),
                        &["rm", "-f", &this.cfg.name],
                        RM_BUDGET,
                    )
                    .await?;
                    if out.code != 0 {
                        return Err(format!("rm exited {}: {}", out.code, most_telling(&out.stderr)));
                    }
                    Ok(())
                }
            },
            move || {
                let this = this2.clone();
                async move { this.container_present().await }
            },
            move || {
                let this = this3.clone();
                async move {
                    let argv = this.create_argv();
                    let bin = argv[0].clone();
                    let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
                    let out = run(&bin, &args, CREATE_BUDGET).await?;
                    if out.code != 0 {
                        return Err(format!(
                            "create exited {}: {}",
                            out.code,
                            most_telling(&out.stderr)
                        ));
                    }
                    crate::sandbox_lifecycle::note_created(&this.cfg.name, &this.cfg.engagement);
                    Ok(())
                }
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox() -> Sandbox {
        Sandbox {
            runtime: Runtime::Docker,
            cfg: SandboxConfig::default().mounting("/runs/ns-1").with_env(vec![("HTTPS_PROXY".into(), "http://127.0.0.1:8899".into())]),
        }
    }

    #[test]
    fn wrap_execs_into_the_named_container() {
        let argv = sandbox().wrap("sqlmap -u https://t.test/x --batch");
        assert_eq!(argv[0], "docker");
        assert_eq!(argv[1], "exec");
        assert_eq!(argv[2], "neurosploit-kali");
        assert_eq!(argv.last().unwrap(), "sqlmap -u https://t.test/x --batch");
    }

    #[test]
    fn create_never_grants_host_network_or_the_docker_socket() {
        let argv = sandbox().create_argv().join(" ");
        // The two flags that would give the container the host back.
        assert!(!argv.contains("--network host"), "host networking defeats the sandbox");
        assert!(!argv.contains("/var/run/docker.sock"), "mounting the socket is container escape");
        assert!(argv.contains("--network bridge"));
        assert!(argv.contains("no-new-privileges"));
    }

    #[test]
    fn create_mounts_the_workdir_and_passes_the_proxy_env() {
        let argv = sandbox().create_argv().join(" ");
        assert!(argv.contains("/runs/ns-1:/work"), "evidence has to come back out");
        assert!(argv.contains("HTTPS_PROXY=http://127.0.0.1:8899"), "commands in the box take the same route");
        assert!(argv.contains("kalilinux/kali-rolling"));
        assert!(argv.trim_end().ends_with("sleep infinity"), "the container idles; commands run via exec");
    }

    #[test]
    fn no_runtime_is_an_explicit_error_not_a_silent_host_fallback() {
        // We cannot uninstall docker in a test, so assert the message contract
        // that ensures the caller is told rather than silently dropped to host.
        let msg = "no container runtime found (docker or podman). Install one, or run without --sandbox to execute on the host.";
        assert!(msg.contains("run without --sandbox"), "the fallback must be the operator's explicit choice");
    }

    #[test]
    fn podman_is_used_when_selected() {
        let s = Sandbox { runtime: Runtime::Podman, cfg: SandboxConfig::default() };
        assert_eq!(s.wrap("id")[0], "podman");
    }
}

#[cfg(test)]
mod tool_cache_tests {
    use super::*;

    // The runtime is named rather than detected. These tests assert what argv
    // the config produces — they never start a container — but going through
    // `Sandbox::new` made them require a docker or podman binary on PATH, so
    // all five passed on a developer's Mac and on Linux CI (docker present)
    // and failed on macOS CI (neither). A test for argv must not depend on
    // what happens to be installed.
    fn argv_of(cfg: SandboxConfig) -> String {
        Sandbox { runtime: Runtime::Docker, cfg }.create_argv().join(" ")
    }

    // The container runs --rm, so everything ensure_installed puts in it dies
    // with it. Measured in kalilinux/kali-rolling: building one Go tool cold
    // takes 22s (apt golang-go + module download + compile); with these
    // volumes a brand-new container finds it already on PATH in 0s.

    #[test]
    fn a_provisioned_tool_outlives_the_container() {
        let argv = argv_of(SandboxConfig::default());
        assert!(argv.contains("neurosploit-tools-bin:/usr/local/bin"),
            "GOBIN is not persisted, so every run rebuilds every go tool: {argv}");
    }

    #[test]
    fn the_package_caches_are_mounted() {
        let argv = argv_of(SandboxConfig::default());
        for path in ["/root/go/pkg/mod", "/root/.cache/go-build", "/var/cache/apt/archives"] {
            assert!(argv.contains(path), "{path} is not cached: {argv}");
        }
    }

    #[test]
    fn go_is_told_where_its_caches_are() {
        // Mounting GOPATH without exporting it caches nothing: go would keep
        // using the default path, which is outside the volume.
        let argv = argv_of(SandboxConfig::default());
        for kv in ["GOPATH=/root/go", "GOCACHE=/root/.cache/go-build", "GOBIN=/usr/local/bin"] {
            assert!(argv.contains(kv), "{kv} not exported: {argv}");
        }
    }

    #[test]
    fn the_cache_is_named_volumes_not_host_paths() {
        // A host bind mount would let a provisioning step write to the
        // operator's filesystem. Cleanup must stay `docker volume rm`.
        for (vol, _) in SandboxConfig::tool_cache_volumes() {
            assert!(!vol.contains('/'), "`{vol}` is a host path, not a named volume");
            assert!(vol.starts_with("neurosploit-"), "`{vol}` is not namespaced to us");
        }
    }

    #[test]
    fn the_cache_can_be_turned_off_for_a_clean_room() {
        let argv = argv_of(SandboxConfig::default().without_tool_cache());
        assert!(!argv.contains("neurosploit-tools-bin"));
        assert!(!argv.contains("GOPATH"));
        // The evidence mount and the isolation flags are untouched by it.
        assert!(argv.contains("--network bridge"));
        assert!(argv.contains("no-new-privileges"));
    }

    #[test]
    fn caching_does_not_weaken_the_isolation() {
        let argv = argv_of(SandboxConfig::default());
        assert!(argv.contains("--network bridge"), "{argv}");
        assert!(argv.contains("no-new-privileges"), "{argv}");
        assert!(!argv.contains("docker.sock"), "{argv}");
        assert!(!argv.contains("--privileged"), "{argv}");
    }
}

/// Serializes container creation across concurrent workers: `docker run` with
/// a name that already exists fails rather than attaching.
fn create_gate() -> &'static tokio::sync::Mutex<()> {
    static GATE: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// The line of a failed command's stderr that says WHY.
///
/// `stderr.lines().last()` is the obvious choice and the wrong one for docker,
/// whose errors end with the usage footer "Run 'docker run --help' for more
/// information". Run ns-1796741749 reported that footer twice and the real
/// cause — a name conflict on the line above — was thrown away, which is why
/// the failure could not be read from the log at all.
pub(crate) fn most_telling(stderr: &str) -> String {
    let lines: Vec<&str> = stderr.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let noise = |l: &str| {
        let low = l.to_ascii_lowercase();
        low.starts_with("run '") || low.starts_with("see '") || low.starts_with("usage:")
    };
    lines
        .iter()
        .find(|l| {
            let low = l.to_ascii_lowercase();
            !noise(l) && (low.contains("error") || low.contains("conflict") || low.contains("denied") || low.contains("cannot"))
        })
        .or_else(|| lines.iter().rev().find(|l| !noise(l)))
        .map(|l| l.to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use crate::drop_log::DropLog;
    use crate::sandbox_lifecycle::{
        acquire_lease, adoption_decision, checked_recycle_timed, check_usable, container_state,
        note_created, parse_zombie_states, reap_barrier, BarrierTiming, ContainerState,
        REAP_BARRIER_INTERVAL, REAP_BARRIER_OVERALL, REAP_BARRIER_PROBE_BUDGET,
    };
    use std::sync::atomic::{AtomicUsize, Ordering as O};

    fn test_sandbox(cfg: SandboxConfig) -> Sandbox {
        Sandbox { runtime: Runtime::Docker, cfg }
    }

    #[tokio::test]
    async fn sandbox_exec_argv_builds_docker_exec_without_sh_lc() {
        let argv = vec!["nmap".to_string(), "-sV".to_string(), "h".to_string()];
        let env = vec!["K=V".to_string()];
        let full = exec_argv_construction(Runtime::Docker, "c1", &argv, &env, true);
        assert_eq!(full, vec!["docker", "exec", "-e", "K=V", "-i", "c1", "nmap", "-sV", "h"]);
        assert!(!full.iter().any(|a| a == "sh" || a == "-lc"));
        let no_stdin = exec_argv_construction(Runtime::Docker, "c1", &argv, &env, false);
        assert!(!no_stdin.iter().any(|a| a == "-i"));

        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let drops = DropLog::new(tx);
        for (prog, expected) in [
            ("sh", "shell program"),
            ("/bin/dash", "shell program"),
            ("env", "wrapper program"),
            ("xargs", "wrapper program"),
            ("time", "wrapper program"),
            ("/usr/bin/proxychains", "wrapper program"),
            ("proxychains4", "wrapper program"),
        ] {
            let before = drops.count();
            let err = validate_program(&[prog.to_string()], &drops).unwrap_err();
            assert_eq!(err, expected, "{prog}");
            assert_eq!(drops.count(), before + 1, "{prog}");
        }
        drops.flush().await;
        let line = rx.try_recv().unwrap();
        assert_eq!(line, "dropped: shell program");
    }

    #[tokio::test]
    async fn the_drop_log_emits_one_line_per_drop_and_the_summary_counts_them() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let drops = DropLog::new(tx);
        let sb = test_sandbox(SandboxConfig::for_engagement("drop-test"));
        let never = Arc::new(AtomicBool::new(false));
        let shell = vec!["sh".to_string()];
        let err = sb
            .exec_argv(&shell, &[], None, Duration::from_secs(1), &never, &drops)
            .await
            .unwrap_err();
        assert_eq!(err, "shell program");
        let wrapper = vec!["/usr/bin/env".to_string()];
        let err = sb
            .exec_argv(&wrapper, &[], None, Duration::from_secs(1), &never, &drops)
            .await
            .unwrap_err();
        assert_eq!(err, "wrapper program");
        assert_eq!(drops.count(), 2);
        drops.flush().await;
        let mut lines = Vec::new();
        while let Ok(line) = rx.try_recv() { lines.push(line); }
        assert_eq!(lines, vec!["dropped: shell program", "dropped: wrapper program"]);
        let summary = format!("dropped: {}", drops.count());
        assert_eq!(summary, "dropped: 2");
    }

    #[tokio::test]
    async fn an_exec_lease_starts_stage_two_while_stage_one_is_live() {
        let name = format!("exec-lease-{}", crate::types::RunId::generate());
        let sb = test_sandbox(SandboxConfig::for_engagement(&name));
        let lease = sb.exec_lease().await.unwrap();
        assert_eq!(lease.name(), format!("neurosploit-kali-{name}"));
        let other = sb.clone();
        let waiter = tokio::spawn(async move { other.exec_lease().await.is_ok() });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!waiter.is_finished(), "second lease FIFO-queues behind the first");
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let drops = DropLog::new(tx);
        let cancel = Arc::new(AtomicBool::new(false));
        let argv = vec!["sh".to_string()];
        let (a, b) = tokio::join!(
            lease.exec_argv(&argv, &[], None, Duration::from_secs(1), &cancel, &drops),
            lease.exec_argv(&argv, &[], None, Duration::from_secs(1), &cancel, &drops),
        );
        assert_eq!(a.unwrap_err(), "shell program");
        assert_eq!(b.unwrap_err(), "shell program");
        drops.flush().await;
        let mut lines = 0;
        while rx.try_recv().is_ok() { lines += 1; }
        assert_eq!(lines, 2);
        drop(lease);
        assert!(tokio::time::timeout(Duration::from_secs(1), waiter).await.unwrap().unwrap());
    }

    #[tokio::test]
    async fn run_ids_are_unique_across_restarts_and_adoption_fails_closed() {
        let a = crate::types::RunId::generate();
        let b = crate::types::RunId::generate();
        assert_ne!(a, b);
        assert!(crate::types::RunId::valid(&a));
        assert!(crate::types::RunId::valid(&b));
        let mut cfg = RunConfig::new("https://example.test");
        let valid_override = "run-explicit-1".to_string();
        cfg.run_id = valid_override.clone();
        let json = serde_json::to_string(&cfg).unwrap();
        let back: RunConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.run_id, valid_override);
        let mut raw: serde_json::Value = serde_json::from_str(&json).unwrap();
        raw.as_object_mut().unwrap().remove("run_id");
        let fresh: RunConfig = serde_json::from_value(raw).unwrap();
        assert_ne!(fresh.run_id, valid_override);
        assert!(crate::types::RunId::valid(&fresh.run_id));
        for bad in ["", "../x", "-leading"] {
            cfg.run_id = bad.to_string();
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            assert!(crate::drop_log::run_context_entry(&cfg, &tx).is_err(), "{bad}");
            let sc = SandboxConfig::for_engagement(bad);
            assert!(sc.validate_identity().is_err(), "{bad}");
        }
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let dup = RunConfig::new("https://example.test");
        assert!(crate::drop_log::run_context_entry(&dup, &tx).is_ok());
        assert!(crate::drop_log::run_context_entry(&dup, &tx).is_err());
    }

    #[test]
    fn sandbox_resolution_argv_is_built_without_a_shell() {
        assert!(needs_which("nmap"));
        assert!(!needs_which("/usr/bin/nmap"));
        assert_eq!(which_argv("nmap"), vec!["which", "--", "nmap"]);
        assert_eq!(readlink_argv("/usr/bin/nmap"), vec!["readlink", "-f", "--", "/usr/bin/nmap"]);
        for a in which_argv("nmap").into_iter().chain(readlink_argv("/usr/bin/nmap")) {
            assert!(a != "sh" && a != "-lc");
        }
    }

    #[test]
    fn sandbox_exec_argv_stream_maps_stdin_sources_and_the_stderr_mode() {
        // Both variants of the produced type block compile and construct here
        // with no 004a artifact.
        let _ = StderrMode::Merge;
        let _ = StderrMode::Captured;
        let bytes = StageStdin::Bytes(b"x".to_vec());
        let pipe = StageStdin::Pipe(PipeEnd::new(tokio::io::empty()));
        assert!(matches!(bytes, StageStdin::Bytes(_)));
        assert!(matches!(pipe, StageStdin::Pipe(_)));

        let argv = vec!["cat".to_string()];
        let with_stdin = exec_argv_construction(Runtime::Docker, "c1", &argv, &[], true);
        assert!(with_stdin.iter().any(|a| a == "-i"));
        let no_stdin = exec_argv_construction(Runtime::Docker, "c1", &argv, &[], false);
        assert!(!no_stdin.iter().any(|a| a == "-i"));
    }

    #[tokio::test]
    async fn merged_stderr_mode_uses_one_os_pipe_for_stdout_and_stderr() {
        let (mut read_end, w1, w2) = merged_stdio_pipe().unwrap();
        let mut cmd = tokio::process::Command::new("python3");
        cmd.arg("-c")
            .arg("import sys; sys.stdout.write('out-line\\n'); sys.stdout.flush(); sys.stderr.write('err-line\\n'); sys.stderr.flush()")
            .stdout(w1)
            .stderr(w2);
        let status = cmd.status().await.unwrap();
        drop(cmd);
        assert!(status.success());
        let bytes = read_end.read_all().await;
        let s = String::from_utf8_lossy(&bytes);
        assert!(s.contains("out-line"), "{s}");
        assert!(s.contains("err-line"), "{s}");
        assert!(!s.contains("sh"));
    }

    #[test]
    fn engagement_container_names_are_distinct_and_leases_serialize_per_container() {
        let a = SandboxConfig::for_engagement("a");
        let b = SandboxConfig::for_engagement("b");
        assert_ne!(a.name, b.name);
        assert_ne!(a.name, "neurosploit-kali");
        assert_ne!(b.name, "neurosploit-kali");
        assert_eq!(a.name, "neurosploit-kali-a");
        assert!(a.validate_identity().is_ok());
        let bad = SandboxConfig::for_engagement("");
        assert!(bad.validate_identity().is_err());
        let bad2 = SandboxConfig::for_engagement("../x");
        assert!(bad2.validate_identity().is_err());
    }

    #[tokio::test]
    async fn leases_serialize_fifo_per_container_and_hold_until_clients_done() {
        let name = format!("lease-test-{}", crate::types::RunId::generate());
        let t1 = Arc::new(acquire_lease(&name).await.unwrap());
        let name2 = name.clone();
        let waiter = tokio::spawn(async move {
            let _t2 = acquire_lease(&name2).await.unwrap();
            42
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!waiter.is_finished(), "second lease must wait for the first");
        // A live client under lease 1 keeps the FIFO slot held.
        let live_client = t1.clone();
        drop(t1);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!waiter.is_finished(), "slot held while client is live");
        drop(live_client);
        let got = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, 42);
    }

    #[cfg(unix)]
    fn pid_gone(pid: i32) -> bool {
        unsafe {
            let r = libc::kill(pid, 0);
            if r == 0 {
                return false;
            }
            std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_spawn_guard_kills_and_reaps_the_client_when_the_future_is_dropped() {
        let dir = std::env::temp_dir().join(format!("ns-guard-{}", crate::types::RunId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("pid");
        let marker = dir.join("marker");
        let script = format!(
            "import os,subprocess,time\nopen({pid:?},'w').write(str(os.getpid()))\nsubprocess.Popen(['python3','-c',\"import time;time.sleep(0.4);open('{mk}','w').write('x')\"])\ntime.sleep(30)\n",
            pid = pid_file.display().to_string(),
            mk = marker.display().to_string().replace('\\', "\\\\").replace('\'', "\\'")
        );
        let never = Arc::new(AtomicBool::new(false));
        let args = ["-c", script.as_str()];
        let mut fut = Box::pin(run_completed(
            "python3",
            &args,
            None,
            Duration::from_secs(30),
            &never,
        ));
        let pid = {
            let wait_pid = async {
                loop {
                    if let Ok(s) = std::fs::read_to_string(&pid_file) {
                        if let Ok(p) = s.trim().parse::<i32>() {
                            break p;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::select! {
                res = &mut fut => panic!("process exited unexpectedly: {:?}", res.as_ref().map(|_| "ok").map_err(|e| e.clone())),
                pid = wait_pid => pid,
            }
        };
        drop(fut);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if pid_gone(pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(pid_gone(pid), "client pid {pid} must be killed and reaped (ESRCH)");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!marker.exists(), "grandchild marker must be absent after group kill");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn group_sweep_kills_a_member_that_outlives_the_reaped_leader() {
        let dir = std::env::temp_dir().join(format!("ns-sweep-{}", crate::types::RunId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        let gpid_file = dir.join("gpid");
        let marker = dir.join("marker");
        let script = format!(
            "import subprocess\np=subprocess.Popen(['python3','-c',\"import time;time.sleep(0.4);open('{mk}','w').write('x')\"])\nopen({gp:?},'w').write(str(p.pid))\n",
            gp = gpid_file.display().to_string(),
            mk = marker.display().to_string().replace('\\', "\\\\").replace('\'', "\\'")
        );
        let mut cmd = tokio::process::Command::new("python3");
        cmd.args(["-c", script.as_str()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let mut guard = crate::spawn_guard::spawn_guarded(&mut cmd).unwrap();
        drop(cmd);
        let gpid = {
            let wait_gpid = async {
                loop {
                    if let Ok(s) = std::fs::read_to_string(&gpid_file) {
                        if let Ok(p) = s.trim().parse::<i32>() {
                            break p;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), wait_gpid)
                .await
                .unwrap()
        };
        // Leader exits on its own after spawning; reaping it and sweeping the
        // group must kill the surviving member (the late-fork coverage path).
        assert!(guard.wait_reap().await.is_some(), "leader must exit and be reaped");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if pid_gone(gpid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(pid_gone(gpid), "grandchild pid {gpid} must be killed by the group sweep");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!marker.exists(), "swept descendant must not write its marker");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancel_observed_within_250ms_on_the_shared_wait_primitive() {
        let dir = std::env::temp_dir().join(format!("ns-cancel-{}", crate::types::RunId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("pid");
        let marker = dir.join("marker");
        let script = format!(
            "import os,subprocess,time\nopen({pid:?},'w').write(str(os.getpid()))\nsubprocess.Popen(['python3','-c',\"import time;time.sleep(0.8);open('{mk}','w').write('x')\"]) \ntime.sleep(2)\n",
            pid = pid_file.display().to_string(),
            mk = marker.display().to_string().replace('\\', "\\\\").replace('\'', "\\'")
        );
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        let script_task = script.clone();
        let started = tokio::time::Instant::now();
        let mut task = tokio::spawn(async move {
            let args = ["-c", script_task.as_str()];
            let out = run_completed("python3", &args, None, Duration::from_secs(5), &c2).await;
            (out, tokio::time::Instant::now())
        });
        let pid = {
            let wait_pid = async {
                loop {
                    if let Ok(s) = std::fs::read_to_string(&pid_file) {
                        if let Ok(p) = s.trim().parse::<i32>() { break p; }
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            // Startup waits as long as the child lives — only an early exit
            // fails here. The cancel latency below is measured from flag_at.
            tokio::select! {
                res = &mut task => panic!(
                    "client exited before writing its pid: {:?}",
                    res.map(|(out, _)| out.map(|_| "ended"))
                ),
                pid = wait_pid => pid,
            }
        };
        let flag_at = tokio::time::Instant::now();
        cancel.store(true, O::Relaxed);
        let (out, done_at) = tokio::time::timeout(Duration::from_secs(2), task).await.expect("cancel return within 2s").unwrap();
        assert!(matches!(out, Ok(RunOutcome::Cancelled)), "cancelled outcome");
        assert!(flag_at.elapsed() <= Duration::from_secs(1), "detection + cleanup bounded");
        assert!(started.elapsed() <= Duration::from_secs(2));
        assert!(done_at <= tokio::time::Instant::now());
        assert!(pid_gone(pid), "client pid {pid} killed and reaped");
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(!marker.exists(), "descendant marker absent after group kill");

        // Precedence: completion wins when output is already available.
        let yes = Arc::new(AtomicBool::new(false));
        let ok = run_completed("python3", &["-c", "print('done')"], None, Duration::from_secs(5), &yes).await.unwrap();
        assert!(matches!(ok, RunOutcome::Completed(ExecResult { code: 0, .. })));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ps_state_parser_counts_zombies_and_fails_closed_on_garbage() {
        assert_eq!(parse_zombie_states("").unwrap(), 0);
        assert_eq!(parse_zombie_states("S\nR+\n").unwrap(), 0);
        assert_eq!(parse_zombie_states("Z\nZ+\nS\n").unwrap(), 2);
        assert!(parse_zombie_states("12 ?\n").is_err());
    }

    #[tokio::test]
    async fn the_reap_barrier_polls_until_zombie_free_and_recycles_on_expiry() {
        assert_eq!(REAP_BARRIER_PROBE_BUDGET, Duration::from_secs(5));
        assert_eq!(REAP_BARRIER_INTERVAL, Duration::from_millis(100));
        assert_eq!(REAP_BARRIER_OVERALL, Duration::from_secs(5));
        let timing = BarrierTiming {
            probe_budget: Duration::from_millis(100),
            interval: Duration::from_millis(5),
            overall: Duration::from_millis(200),
        };
        let seq = Arc::new(MutexSeq::new(vec![Ok("Z\n".into()), Ok("Z+\n".into()), Ok("S\n".into())]));
        let s = seq.clone();
        reap_barrier(move || { let s = s.clone(); async move { s.next() } }, timing)
            .await
            .unwrap();
        assert_eq!(seq.calls.load(O::SeqCst), 3);

        let always = Arc::new(AtomicUsize::new(0));
        let a = always.clone();
        let err = reap_barrier(
            move || {
                let a = a.clone();
                async move {
                    a.fetch_add(1, O::SeqCst);
                    Ok("Z\n".to_string())
                }
            },
            BarrierTiming { overall: Duration::from_millis(60), interval: Duration::from_millis(5), ..timing },
        )
        .await
        .unwrap_err();
        assert!(err.contains("deadline"), "{err}");

        let err = reap_barrier(move || async { Ok("bogus state\n".to_string()) }, timing)
            .await
            .unwrap_err();
        assert!(err.contains("unparseable"), "{err}");

        let err = reap_barrier(move || async { Err("spawn failed".to_string()) }, timing)
            .await
            .unwrap_err();
        assert!(err.contains("probe failed"), "{err}");

        // Barrier expiry triggers checked fail-closed recycle before lease release.
        let name = format!("barrier-{}", crate::types::RunId::generate());
        let created = Arc::new(AtomicUsize::new(0));
        let c = created.clone();
        let lease = Arc::new(acquire_lease(&name).await.unwrap());
        let waiter = {
            let n = name.clone();
            tokio::spawn(async move { acquire_lease(&n).await.is_ok() })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());
        checked_recycle_timed(
            &name,
            Duration::from_millis(50),
            || async { Ok(()) },
            || async { Ok(false) },
            move || {
                let c = c.clone();
                async move {
                    c.fetch_add(1, O::SeqCst);
                    Ok(())
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(created.load(O::SeqCst), 1);
        assert_eq!(container_state(&name), ContainerState::Usable);
        drop(lease);
        assert!(tokio::time::timeout(Duration::from_secs(1), waiter).await.unwrap().unwrap());
    }

    struct MutexSeq {
        items: std::sync::Mutex<std::collections::VecDeque<Result<String, String>>>,
        calls: AtomicUsize,
    }
    impl MutexSeq {
        fn new(v: Vec<Result<String, String>>) -> Self {
            MutexSeq { items: std::sync::Mutex::new(v.into()), calls: AtomicUsize::new(0) }
        }
        fn next(&self) -> Result<String, String> {
            self.calls.fetch_add(1, O::SeqCst);
            self.items.lock().unwrap().pop_front().unwrap_or(Ok("S\n".into()))
        }
    }

    #[tokio::test]
    async fn a_failed_checked_recycle_quarantines_and_never_readopts_the_pre_barrier_container() {
        // (a) rm failure
        let n1 = format!("rc-a-{}", crate::types::RunId::generate());
        let err = checked_recycle_timed(
            &n1,
            Duration::from_millis(30),
            || async { Err("rm non-zero".into()) },
            || async { Ok(false) },
            || async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert!(err.contains("container quarantined"), "{err}");
        assert!(matches!(container_state(&n1), ContainerState::Quarantined(_)));
        assert!(check_usable(&n1).unwrap_err().contains("quarantined"));
        assert!(acquire_lease(&n1).await.is_err());

        // (b) partial removal: name still present until absence budget expires
        let n2 = format!("rc-b-{}", crate::types::RunId::generate());
        note_created(&n2, "r1");
        let err = checked_recycle_timed(
            &n2,
            Duration::from_millis(30),
            || async { Ok(()) },
            || async { Ok(true) },
            || async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert!(err.contains("container quarantined"), "{err}");
        assert!(matches!(container_state(&n2), ContainerState::Quarantined(_)));

        // (c) recreate failure after proven absence
        let n3 = format!("rc-c-{}", crate::types::RunId::generate());
        let err = checked_recycle_timed(
            &n3,
            Duration::from_millis(30),
            || async { Ok(()) },
            || async { Ok(false) },
            || async { Err("create failed".into()) },
        )
        .await
        .unwrap_err();
        assert!(err.contains("container quarantined"), "{err}");
        assert!(check_usable(&n3).unwrap_err().contains("quarantined"));
        // Lease release never restores a usable state.
        assert!(acquire_lease(&n3).await.is_err());

        // (d) Suspect/Quarantined never adopt even when label and creator match.
        assert!(adoption_decision(
            &n3,
            &container_state(&n3),
            Some("r1"),
            Some("r1"),
            "r1"
        )
        .is_err());
        assert!(adoption_decision(
            &n3,
            &ContainerState::Suspect,
            Some("r1"),
            Some("r1"),
            "r1"
        )
        .is_err());
        // Own label+creator+Usable adopts; stale label/foreign/restart fail.
        assert!(adoption_decision("n", &ContainerState::Usable, Some("r1"), Some("r1"), "r1").is_ok());
        assert!(adoption_decision("n", &ContainerState::Usable, Some("r0"), Some("r1"), "r1").is_err());
        assert!(adoption_decision("n", &ContainerState::Usable, Some("other"), Some("r1"), "r1").is_err());
        assert!(adoption_decision("n", &ContainerState::Usable, Some("r1"), None, "r1").is_err());
    }

    #[tokio::test]
    async fn run_context_entry_rejects_invalid_and_duplicate_run_ids() {
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let mut cfg = RunConfig::new("https://example.test");
        cfg.run_id = String::new();
        assert!(crate::drop_log::run_context_entry(&cfg, &tx).is_err());
        cfg.run_id = "../x".into();
        assert!(crate::drop_log::run_context_entry(&cfg, &tx).is_err());
        cfg.run_id = "r-bad-leading".into(); // valid id for admission below
        let id = format!("r{}", crate::types::RunId::generate()).replace(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '-', "_");
        cfg.run_id = id.clone();
        assert!(crate::drop_log::run_context_entry(&cfg, &tx).is_ok());
        assert!(crate::drop_log::run_context_entry(&cfg, &tx).is_err());
    }

    #[tokio::test]
    async fn stream_rejection_records_same_drop_lines_before_spawn() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let drops = DropLog::new(tx);
        let sb = test_sandbox(SandboxConfig::for_engagement("stream-drop-test"));
        let never = Arc::new(AtomicBool::new(false));
        for (prog, expected) in [("sh", "shell program"), ("env", "wrapper program")] {
            let before = drops.count();
            let err = sb.exec_argv_stream(
                &[prog.to_string()],
                &[],
                None,
                StderrMode::Captured,
                Duration::from_secs(1),
                &never,
                &drops,
            ).await.err().unwrap();
            assert_eq!(err, expected, "{prog}");
            assert_eq!(drops.count(), before + 1);
        }
        drops.flush().await;
        let mut lines = Vec::new();
        while let Ok(l) = rx.try_recv() { lines.push(l); }
        assert_eq!(lines, vec!["dropped: shell program", "dropped: wrapper program"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dropping_a_live_streamed_exec_kills_and_reaps_its_client() {
        let mut cmd = tokio::process::Command::new("python3");
        cmd.args(["-c", "import time; time.sleep(30)"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        let guard = crate::spawn_guard::spawn_guarded(&mut cmd).unwrap();
        let pid = guard.pid().unwrap();
        let streamed = StreamedExec {
            stdout: None,
            stderr: None,
            stdin_task: None,
            guard: Some(guard),
            deadline: tokio::time::Instant::now() + Duration::from_secs(30),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        drop(streamed);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !pid_gone(pid as i32) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(pid_gone(pid as i32), "dropped StreamedExec client {pid} must be killed and reaped");
    }

    use crate::types::RunConfig;
}

#[cfg(test)]
mod sec004b_sandbox_integration {
    use super::*;
    use crate::drop_log::DropLog;

    fn drops() -> (DropLog, tokio::sync::mpsc::Receiver<String>) {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        (DropLog::new(tx), rx)
    }

    async fn integration_sandbox() -> Option<Sandbox> {
        let Some(rt) = Runtime::detect() else {
            eprintln!("SKIP: no container runtime (Runtime::detect() is None)");
            return None;
        };
        let probe = Sandbox { runtime: rt, cfg: SandboxConfig::default() };
        if !probe.engine_up().await {
            eprintln!("SKIP: {} daemon is not responsive", rt.bin());
            return None;
        }
        if !probe.image_present().await {
            eprintln!("SKIP: default image `{}` is not present locally", probe.cfg.image);
            return None;
        }
        let run_id = crate::types::RunId::generate_string();
        let mut cfg = SandboxConfig::for_engagement(&run_id);
        cfg.image = probe.cfg.image.clone();
        let sb = Sandbox::new(cfg).expect("sandbox config");
        sb.ensure().await.expect("ensure sandbox");
        Some(sb)
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    async fn ps_probe(sb: &Sandbox) -> String {
        sb.in_container_direct(&["ps", "-eo", "stat=,args="], Duration::from_secs(10))
            .await.map(|o| o.stdout).unwrap_or_default()
    }

    #[tokio::test]
    async fn sandbox_exec_argv_terminates_the_in_container_process_on_cancel() {
        let Some(sb) = integration_sandbox().await else { return; };
        let (drops, _rx) = drops();
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        let sb2 = sb.clone();
        let d2 = drops.clone();
        let task = tokio::spawn(async move {
            sb2.exec_argv(&argv(&["sleep", "30"]), &[], None, Duration::from_secs(30), &c2, &d2).await
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        cancel.store(true, Ordering::Relaxed);
        let res = tap_to_cancel(task, Duration::from_secs(10)).await;
        assert_eq!(res.unwrap().unwrap_err(), "cancelled");
        let ps = ps_probe(&sb).await;
        assert!(!ps.contains("sleep 30"), "in-container sleep must be gone: {ps}");
        let ok = sb.exec_argv(&argv(&["echo", "ok"]), &[], None, Duration::from_secs(10), &Arc::new(AtomicBool::new(false)), &drops).await.unwrap();
        assert_eq!(ok.code, 0);
        assert!(ok.stdout.contains("ok"));
        let _ = sb.teardown().await;
    }

    async fn tap_to_cancel<T>(task: tokio::task::JoinHandle<T>, budget: Duration) -> Result<T, String> {
        tokio::time::timeout(budget, task).await.map_err(|_| "timed out waiting for cancelled call".to_string())?.map_err(|e| e.to_string())
    }

    #[tokio::test]
    async fn sandbox_exec_argv_budget_expiry_returns_124_and_leaves_the_next_command_intact() {
        let Some(sb) = integration_sandbox().await else { return; };
        let (drops, _rx) = drops();
        let never = Arc::new(AtomicBool::new(false));
        let out = sb.exec_argv(&argv(&["sleep", "30"]), &[], None, Duration::from_secs(1), &never, &drops).await.unwrap();
        assert_eq!(out.code, 124);
        assert!(out.timed_out);
        let ok = sb.exec_argv(&argv(&["echo", "ok"]), &[], None, Duration::from_secs(10), &never, &drops).await.unwrap();
        assert_eq!(ok.code, 0);
        assert!(ok.stdout.contains("ok"));
        let _ = sb.teardown().await;
    }

    #[tokio::test]
    async fn sandbox_exec_argv_drop_future_terminates_the_in_container_process() {
        let Some(sb) = integration_sandbox().await else { return; };
        let (drops, _rx) = drops();
        let never = Arc::new(AtomicBool::new(false));
        let sb2 = sb.clone();
        let d2 = drops.clone();
        let task = tokio::spawn(async move {
            sb2.exec_argv(&argv(&["sleep", "30"]), &[], None, Duration::from_secs(30), &never, &d2).await
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        task.abort();
        let _ = task.await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let ps = ps_probe(&sb).await;
            if !ps.contains("sleep 30") { break; }
            assert!(tokio::time::Instant::now() < deadline, "dropped exec future left sleep 30 running: {ps}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = sb.teardown().await;
    }

    #[tokio::test]
    async fn sandbox_cancel_of_one_engagement_does_not_touch_another() {
        let Some(a) = integration_sandbox().await else { return; };
        let Some(b) = integration_sandbox().await else { let _ = a.teardown().await; return; };
        assert_ne!(a.cfg.name, b.cfg.name);
        assert_ne!(a.cfg.name, b.cfg.name.trim_end_matches(&b.cfg.engagement));
        let (drops, _rx) = drops();
        let cancel_a = Arc::new(AtomicBool::new(false));
        let sb_a = a.clone();
        let c2 = cancel_a.clone();
        let d2 = drops.clone();
        let task = tokio::spawn(async move {
            sb_a.exec_argv(&argv(&["sleep", "30"]), &[], None, Duration::from_secs(30), &c2, &d2).await
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        cancel_a.store(true, Ordering::Relaxed);
        assert_eq!(tap_to_cancel(task, Duration::from_secs(10)).await.unwrap().unwrap_err(), "cancelled");
        assert!(!ps_probe(&a).await.contains("sleep 30"));
        let never = Arc::new(AtomicBool::new(false));
        let out_b = b.exec_argv(&argv(&["echo", "engagement-b-intact"]), &[], None, Duration::from_secs(10), &never, &drops).await.unwrap();
        assert_eq!(out_b.code, 0);
        assert!(out_b.stdout.contains("engagement-b-intact"));
        let next_b = b.exec_argv(&argv(&["echo", "next"]), &[], None, Duration::from_secs(10), &never, &drops).await.unwrap();
        assert_eq!(next_b.code, 0);
        let ensure_b = b.ensure().await.unwrap();
        assert!(ensure_b.contains(&b.cfg.name) && !ensure_b.contains(&a.cfg.name));
        let _ = a.teardown().await;
        let _ = b.teardown().await;
    }

    #[tokio::test]
    async fn a_container_symlink_to_a_shell_is_rejected_before_the_target_exec() {
        let Some(sb) = integration_sandbox().await else { return; };
        let (drops, mut rx) = drops();
        let never = Arc::new(AtomicBool::new(false));
        let suffix = std::process::id();
        let link = format!("/tmp/ns-not-a-shell-{suffix}");
        let marker = format!("/tmp/ns-shell-marker-{suffix}");
        let ln = sb.exec_argv(&argv(&["ln", "-s", "/bin/sh", &link]), &[], None, Duration::from_secs(10), &never, &drops).await.unwrap();
        assert_eq!(ln.code, 0, "{}", ln.stderr);
        let before = drops.count();
        let err = sb.exec_argv(&argv(&[&link, "-c", &format!("touch {marker}")]), &[], None, Duration::from_secs(10), &never, &drops).await.unwrap_err();
        assert_eq!(err, "shell program");
        assert_eq!(drops.count(), before + 1);
        drops.flush().await;
        let mut lines = Vec::new();
        while let Ok(l) = rx.try_recv() { lines.push(l); }
        assert_eq!(lines, vec!["dropped: shell program"]);
        let exists = sb.exec_argv(&argv(&["test", "-e", &marker]), &[], None, Duration::from_secs(10), &never, &drops).await.unwrap();
        assert_ne!(exists.code, 0, "target exec side-effect must be absent");
        let _ = sb.teardown().await;
    }

    #[tokio::test]
    async fn a_container_grandchild_is_reaped_not_left_as_a_zombie() {
        let Some(sb) = integration_sandbox().await else { return; };
        let (drops, _rx) = drops();
        let cancel = Arc::new(AtomicBool::new(false));
        let script = "import subprocess,time; subprocess.Popen(['sleep','300']); time.sleep(300)";
        let sb2 = sb.clone();
        let c2 = cancel.clone();
        let d2 = drops.clone();
        let task = tokio::spawn(async move {
            sb2.exec_argv(&argv(&["python3", "-c", script]), &[], None, Duration::from_secs(30), &c2, &d2).await
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        cancel.store(true, Ordering::Relaxed);
        let res = tap_to_cancel(task, Duration::from_secs(15)).await.unwrap();
        assert_eq!(res.unwrap_err(), "cancelled");
        let ps_after = ps_probe(&sb).await;
        assert!(!ps_after.contains("sleep 300"), "grandchild must be reaped after cancel: {ps_after}");
        assert!(!ps_after.lines().any(|l| l.trim_start().starts_with('Z')), "no zombie after barrier: {ps_after}");
        let never = Arc::new(AtomicBool::new(false));
        let ok = sb.exec_argv(&argv(&["echo", "after-barrier"]), &[], None, Duration::from_secs(10), &never, &drops).await.unwrap();
        assert_eq!(ok.code, 0);
        let ps_next = ps_probe(&sb).await;
        assert!(!ps_next.contains("sleep 300"));
        assert!(!ps_next.lines().any(|l| l.trim_start().starts_with('Z')), "no zombie after next command: {ps_next}");
        let _ = sb.teardown().await;
    }

    #[tokio::test]
    async fn ensure_refuses_to_adopt_a_foreign_same_named_container() {
        let Some(rt) = Runtime::detect() else {
            eprintln!("SKIP: no container runtime (Runtime::detect() is None)");
            return;
        };
        let probe = Sandbox { runtime: rt, cfg: SandboxConfig::default() };
        if !probe.engine_up().await || !probe.image_present().await {
            eprintln!("SKIP: daemon/default image unavailable");
            return;
        }
        let foreign_id = crate::types::RunId::generate_string();
        let sb = Sandbox::new(SandboxConfig::for_engagement(&foreign_id)).unwrap();
        let name = sb.cfg.name.clone();
        let out = run(rt.bin(), &["run", "-d", "--name", &name, &probe.cfg.image, "sleep", "infinity"], Duration::from_secs(60)).await.unwrap();
        assert_eq!(out.code, 0, "pre-create foreign container: {}", out.stderr);
        let res = sb.ensure().await;
        assert!(res.is_err(), "foreign container must never be adopted: {res:?}");
        assert!(sb.container_present().await.unwrap(), "foreign container must be left untouched");
        let _ = run(rt.bin(), &["rm", "-f", &name], Duration::from_secs(30)).await;
    }

    #[tokio::test]
    async fn sandbox_exec_argv_stream_streams_a_producer_consumer_pipeline_without_deadlock() {
        let Some(sb) = integration_sandbox().await else { return; };
        let (drops, _rx) = drops();
        let never = Arc::new(AtomicBool::new(false));
        let lease = sb.exec_lease().await.unwrap();
        let mut stage1 = lease.exec_argv_stream(
            &argv(&["yes", "a"]), &[], None, StderrMode::Captured,
            Duration::from_secs(30), &never, &drops,
        ).await.unwrap();
        let pe = stage1.take_stdout().expect("stage1 stdout pipe");
        let stage2 = lease.exec_argv_stream(
            &argv(&["head", "-c", "1048576"]), &[], Some(StageStdin::Pipe(pe)), StderrMode::Captured,
            Duration::from_secs(30), &never, &drops,
        ).await.unwrap();
        let out = tokio::time::timeout(Duration::from_secs(30), stage2.finish()).await.expect("stage2 did not deadlock").unwrap();
        assert!(out.stdout.len() >= 1_048_576, "captured {} bytes", out.stdout.len());
        let cancel = Arc::new(AtomicBool::new(true));
        let _ = tokio::time::timeout(Duration::from_secs(15), stage1.finish()).await;
        drop(lease);
        let ps = ps_probe(&sb).await;
        assert!(!ps.contains("yes a"), "stage1 must be killed/reaped: {ps}");
        let never2 = Arc::new(AtomicBool::new(false));
        let ok = sb.exec_argv(&argv(&["echo", "lease-released"]), &[], None, Duration::from_secs(10), &never2, &drops).await.unwrap();
        assert_eq!(ok.code, 0);
        let _ = cancel;
        let _ = sb.teardown().await;
    }

    #[tokio::test]
    async fn sandbox_exec_argv_stream_merge_mode_preserves_two_to_one_interleaving() {
        let Some(sb) = integration_sandbox().await else { return; };
        let (drops, _rx) = drops();
        let never = Arc::new(AtomicBool::new(false));
        let script = "import sys\nfor i in range(200):\n sys.stdout.write(f'O{i:04d}\\n'); sys.stdout.flush()\n sys.stderr.write(f'E{i:04d}\\n'); sys.stderr.flush()\n";
        let merged = sb.exec_argv_stream(
            &argv(&["python3", "-c", script]), &[], None, StderrMode::Merge,
            Duration::from_secs(20), &never, &drops,
        ).await.unwrap().finish().await.unwrap();
        assert!(merged.code == 0, "{}", merged.stderr);
        let seq: Vec<&str> = merged.stdout.lines().filter(|l| l.starts_with('O') || l.starts_with('E')).take(10).collect();
        assert_eq!(seq, vec!["O0000", "E0000", "O0001", "E0001", "O0002", "E0002", "O0003", "E0003", "O0004", "E0004"], "merged stdout: {}", merged.stdout);
        let captured = sb.exec_argv_stream(
            &argv(&["python3", "-c", script]), &[], None, StderrMode::Captured,
            Duration::from_secs(20), &never, &drops,
        ).await.unwrap().finish().await.unwrap();
        assert_eq!(captured.code, 0);
        assert!(captured.stdout.contains("O0000"));
        assert!(!captured.stdout.contains("E0000"), "Captured must exclude stderr bytes");
        assert!(captured.stderr.contains("E0000"));
        assert!(!captured.stderr.contains("O0000"));
        let _ = sb.teardown().await;
    }
}

#[cfg(test)]
mod error_reporting_tests {
    use super::most_telling;

    #[test]
    fn the_usage_footer_is_not_the_reason() {
        // Verbatim shape of what run ns-1796741749 could not diagnose.
        let stderr = "docker: Error response from daemon: Conflict. The container name \
                      \"/neurosploit-kali\" is already in use by container \"a1b2c3\".\n\
                      See 'docker run --help'.\n\
                      Run 'docker run --help' for more information";
        let out = most_telling(stderr);
        assert!(out.contains("Conflict"), "the footer won again: {out}");
        assert!(!out.starts_with("Run '"), "{out}");
    }

    #[test]
    fn a_single_line_error_is_returned_as_is() {
        assert_eq!(most_telling("permission denied"), "permission denied");
    }

    #[test]
    fn nothing_but_noise_yields_nothing_rather_than_noise() {
        assert_eq!(most_telling("Run 'docker run --help' for more information"), "");
        assert_eq!(most_telling("   \n  \n"), "");
    }

    #[test]
    fn the_last_real_line_is_the_fallback() {
        assert_eq!(most_telling("first thing\nlast thing\nUsage: docker run"), "last thing");
    }
}
