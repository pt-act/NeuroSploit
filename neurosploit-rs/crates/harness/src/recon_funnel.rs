//! Argv-only recon execution funnel (host and sandbox).
//!
//! Every recon command is built as a program plus argv elements and spawned
//! without a shell. The host path resolves the program through PATH (or
//! canonicalizes a path form), rechecks shell and wrapper basenames on the
//! resolved target, then spawns under a process-group SpawnGuard. The sandbox
//! path hands the argv verbatim to SEC-004b's streaming exec client under one
//! pipeline-scoped ExecLease per call.

use crate::drop_log::{DropLog, DropReason};
use crate::exec_boundary::{
    is_exec_wrapper_basename, is_shell_basename, safe_program, safe_program_path,
};
use crate::sandbox::{
    ExecLease, ExecResult, PipeEnd, Sandbox, SandboxConfig, StageStdin, StderrMode, StreamedExec,
    CANCEL_TICK,
};
use crate::spawn_guard::{kill_group, spawn_guarded, sweep_group, SpawnGuard};
use crate::types::RunConfig;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub output: String,
    pub code: i32,
}

fn file_name_of(program: &str) -> String {
    Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_string()
}

fn constraint_allows(cfg: &RunConfig, program: &str, args: &[String]) -> bool {
    let name = file_name_of(program);
    let phrase = if args.is_empty() {
        name.clone()
    } else {
        format!("{} {}", name, args.join(" "))
    };
    if let Some(c) = crate::pipeline::operator_constraints(cfg).check_command(&phrase) {
        eprintln!("[constraint] skipped `{name}`: {}", c.text);
        return false;
    }
    true
}

fn validate_program_shape(program: &str, drops: &DropLog) -> Result<(), ()> {
    if is_shell_basename(program) {
        drops.record(DropReason::ShellProgram);
        return Err(());
    }
    if is_exec_wrapper_basename(program) {
        drops.record(DropReason::WrapperProgram);
        return Err(());
    }
    let shape_ok = if program.contains('/') {
        safe_program_path(program)
    } else {
        safe_program(program)
    };
    if !shape_ok {
        drops.record(DropReason::ShellProgram);
        return Err(());
    }
    Ok(())
}

struct ValidStage {
    program: String,
    args: Vec<String>,
}

fn prepare_sandbox_stage(
    cfg: &RunConfig,
    program: &str,
    args: &[String],
    drops: &DropLog,
) -> Option<ValidStage> {
    if !constraint_allows(cfg, program, args) {
        return None;
    }
    validate_program_shape(program, drops).ok()?;
    Some(ValidStage {
        program: program.to_string(),
        args: args.to_vec(),
    })
}

fn is_executable_file(p: &Path) -> bool {
    let Ok(md) = std::fs::metadata(p) else {
        return false;
    };
    if !md.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        md.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_host_program(program: &str, path_override: Option<&str>) -> Option<PathBuf> {
    let raw = if program.contains('/') {
        PathBuf::from(program)
    } else {
        let path_val = match path_override {
            Some(p) => p.to_string(),
            None => std::env::var("PATH").unwrap_or_default(),
        };
        let mut found = None;
        for dir in std::env::split_paths(&path_val) {
            let candidate = dir.join(program);
            if is_executable_file(&candidate) {
                found = Some(candidate);
                break;
            }
        }
        found?
    };
    std::fs::canonicalize(raw).ok()
}

fn recheck_canonical(canon: &Path, drops: &DropLog) -> bool {
    let s = canon.to_string_lossy();
    if is_shell_basename(&s) {
        drops.record(DropReason::ShellProgram);
        return false;
    }
    if is_exec_wrapper_basename(&s) {
        drops.record(DropReason::WrapperProgram);
        return false;
    }
    true
}

fn prepare_host_stage(
    cfg: &RunConfig,
    program: &str,
    args: &[String],
    path_override: Option<&str>,
    drops: &DropLog,
) -> Option<ValidStage> {
    if !constraint_allows(cfg, program, args) {
        return None;
    }
    validate_program_shape(program, drops).ok()?;
    let canon = resolve_host_program(program, path_override)?;
    if !recheck_canonical(&canon, drops) {
        return None;
    }
    Some(ValidStage {
        program: program.to_string(),
        args: args.to_vec(),
    })
}

pub(crate) trait FunnelStream: Send {
    fn take_stdout(&mut self) -> Option<PipeEnd>;
    fn take_stderr(&mut self) -> Option<PipeEnd>;
    fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = Result<ExecResult, String>> + Send>>;
}

pub(crate) trait FunnelLease: Send + Sync {
    fn exec_stream<'a>(
        &'a self,
        argv: &'a [String],
        stdin: Option<StageStdin>,
        stderr: StderrMode,
        budget: Duration,
        cancel: &'a Arc<AtomicBool>,
        drops: &'a DropLog,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn FunnelStream>, String>> + Send + 'a>>;
}

pub(crate) trait FunnelBackend: Send + Sync {
    fn acquire<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn FunnelLease>, String>> + Send + 'a>>;
}

struct LeaseStream(StreamedExec);

impl FunnelStream for LeaseStream {
    fn take_stdout(&mut self) -> Option<PipeEnd> {
        self.0.take_stdout()
    }

    fn take_stderr(&mut self) -> Option<PipeEnd> {
        self.0.take_stderr()
    }

    fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = Result<ExecResult, String>> + Send>> {
        let inner = self.0;
        Box::pin(inner.finish())
    }
}

struct LeaseAdapter {
    lease: ExecLease,
}

impl FunnelLease for LeaseAdapter {
    fn exec_stream<'a>(
        &'a self,
        argv: &'a [String],
        stdin: Option<StageStdin>,
        stderr: StderrMode,
        budget: Duration,
        cancel: &'a Arc<AtomicBool>,
        drops: &'a DropLog,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn FunnelStream>, String>> + Send + 'a>> {
        Box::pin(async move {
            let stream = self
                .lease
                .exec_argv_stream(argv, &[], stdin, stderr, budget, cancel, drops)
                .await?;
            Ok(Box::new(LeaseStream(stream)) as Box<dyn FunnelStream>)
        })
    }
}

pub(crate) struct SandboxBackend {
    pub(crate) sb: Sandbox,
}

impl FunnelBackend for SandboxBackend {
    fn acquire<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn FunnelLease>, String>> + Send + 'a>> {
        Box::pin(async move {
            let lease = self.sb.exec_lease().await?;
            Ok(Box::new(LeaseAdapter { lease }) as Box<dyn FunnelLease>)
        })
    }
}

fn sandbox_backend_for(cfg: &RunConfig) -> Option<SandboxBackend> {
    let image = cfg.sandbox.as_deref()?;
    let mut sc = SandboxConfig::for_engagement(&cfg.run_id);
    if !image.trim().is_empty() {
        sc = sc.with_image(image);
    }
    let sb = Sandbox::new(sc).ok()?;
    Some(SandboxBackend { sb })
}

#[cfg(unix)]
fn merged_stdio_pipe() -> Result<(PipeEnd, Stdio, Stdio), String> {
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
        Stdio::from(std::fs::File::from(w1)),
        Stdio::from(std::fs::File::from(w2)),
    ))
}

#[cfg(not(unix))]
fn merged_stdio_pipe() -> Result<(PipeEnd, Stdio, Stdio), String> {
    Err("merge stderr mode requires unix".into())
}

#[cfg(unix)]
fn raw_pipe_ends() -> Result<(Stdio, Stdio), String> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe failed: {}", std::io::Error::last_os_error()));
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((
        Stdio::from(std::fs::File::from(r)),
        Stdio::from(std::fs::File::from(w)),
    ))
}

#[cfg(not(unix))]
fn raw_pipe_ends() -> Result<(Stdio, Stdio), String> {
    Err("stage pipes require unix".into())
}

async fn read_pipe_opt<R: tokio::io::AsyncRead + Unpin>(r: Option<R>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut r) = r {
        let _ = r.read_to_end(&mut buf).await;
    }
    buf
}

async fn join_bytes_bounded(mut h: tokio::task::JoinHandle<Vec<u8>>) -> Vec<u8> {
    match tokio::time::timeout(Duration::from_secs(1), &mut h).await {
        Ok(r) => r.unwrap_or_default(),
        Err(_) => {
            h.abort();
            Vec::new()
        }
    }
}

async fn wait_for_exit(
    guard: &mut SpawnGuard,
    deadline: tokio::time::Instant,
    cancel: &Arc<AtomicBool>,
) -> WaitEnd {
    let cancel_check = async {
        loop {
            tokio::time::sleep(CANCEL_TICK).await;
            if cancel.load(Ordering::Relaxed) {
                break;
            }
        }
    };
    tokio::pin!(cancel_check);
    let Some(child) = guard.child_mut() else {
        return WaitEnd::Lost;
    };
    tokio::select! {
        biased;
        s = child.wait() => WaitEnd::Done(s),
        _ = &mut cancel_check => WaitEnd::Cancel,
        _ = tokio::time::sleep_until(deadline) => WaitEnd::Timeout,
    }
}

enum WaitEnd {
    Done(std::io::Result<std::process::ExitStatus>),
    Cancel,
    Timeout,
    Lost,
}

async fn terminate_host_guard(
    guard: &mut SpawnGuard,
    capture: Option<tokio::task::JoinHandle<Vec<u8>>>,
    discard: Vec<tokio::task::JoinHandle<Vec<u8>>>,
    stdin_task: Option<tokio::task::JoinHandle<()>>,
) {
    if let Some(pgid) = guard.pgid() {
        kill_group(pgid);
    }
    if let Some(c) = capture {
        let _ = join_bytes_bounded(c).await;
    }
    for d in discard {
        let _ = join_bytes_bounded(d).await;
    }
    if let Some(t) = stdin_task {
        t.abort();
    }
    let _ = guard.wait_reap().await;
}

async fn host_exec_once(
    cfg: &RunConfig,
    program: &str,
    args: &[String],
    stdin: Option<&[u8]>,
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    path_override: Option<&str>,
) -> Option<ExecResult> {
    let stage = prepare_host_stage(cfg, program, args, path_override, drops)?;
    let mut cmd = tokio::process::Command::new(&stage.program);
    cmd.args(&stage.args);
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut merged: Option<PipeEnd> = None;
    match stderr {
        StderrMode::Merge => {
            let (pe, w1, w2) = merged_stdio_pipe().ok()?;
            cmd.stdout(w1);
            cmd.stderr(w2);
            merged = Some(pe);
        }
        StderrMode::Captured => {
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());
        }
    }
    if let Some(p) = path_override {
        cmd.env("PATH", p);
    }
    let mut guard = spawn_guarded(&mut cmd).ok()?;
    drop(cmd);

    let out_task = match merged {
        Some(mut pe) => tokio::spawn(async move { pe.read_all().await }),
        None => {
            let o = guard.child_mut().and_then(|c| c.stdout.take());
            tokio::spawn(read_pipe_opt(o))
        }
    };
    let err_task = {
        let e = match stderr {
            StderrMode::Captured => guard.child_mut().and_then(|c| c.stderr.take()),
            StderrMode::Merge => None,
        };
        tokio::spawn(read_pipe_opt(e))
    };
    let stdin_task = if let Some(data) = stdin {
        match guard.child_mut().and_then(|c| c.stdin.take()) {
            Some(mut sin) => {
                let data = data.to_vec();
                Some(tokio::spawn(async move {
                    let _ = sin.write_all(&data).await;
                    let _ = sin.shutdown().await;
                }))
            }
            None => None,
        }
    } else {
        None
    };

    let deadline = tokio::time::Instant::now() + budget;
    let outcome = wait_for_exit(&mut guard, deadline, cancel).await;
    match outcome {
        WaitEnd::Done(status) => {
            guard.disarm();
            drop(guard);
            let status = status.ok()?;
            let stdout_bytes = join_bytes_bounded(out_task).await;
            let _stderr_bytes = join_bytes_bounded(err_task).await;
            if let Some(t) = stdin_task {
                let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
            }
            Some(ExecResult {
                code: status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                stderr: String::new(),
                timed_out: false,
            })
        }
        WaitEnd::Cancel | WaitEnd::Timeout | WaitEnd::Lost => {
            let timed_out = matches!(outcome, WaitEnd::Timeout);
            terminate_host_guard(&mut guard, Some(out_task), vec![err_task], stdin_task).await;
            if timed_out {
                Some(ExecResult {
                    code: 124,
                    stdout: String::new(),
                    stderr: String::new(),
                    timed_out: true,
                })
            } else if matches!(outcome, WaitEnd::Cancel) {
                None
            } else {
                None
            }
        }
    }
}

async fn host_pipe(
    cfg: &RunConfig,
    stages: &[(&str, Vec<String>)],
    stdin: Option<&[u8]>,
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    path_override: Option<&str>,
) -> Option<ExecResult> {
    if stages.is_empty() {
        return None;
    }
    let mut valid: Vec<ValidStage> = Vec::with_capacity(stages.len());
    for (program, args) in stages {
        valid.push(prepare_host_stage(cfg, program, args, path_override, drops)?);
    }
    let n = valid.len();
    let mut guards: Vec<SpawnGuard> = Vec::with_capacity(n);
    let mut handles: Vec<tokio::task::JoinHandle<std::io::Result<std::process::ExitStatus>>> =
        Vec::with_capacity(n);
    let mut discard_tasks: Vec<tokio::task::JoinHandle<Vec<u8>>> = Vec::new();
    let mut capture_task: Option<tokio::task::JoinHandle<Vec<u8>>> = None;
    let mut stdin_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut pending_read: Option<Stdio> = None;

    for (i, st) in valid.iter().enumerate() {
        let is_last = i + 1 == n;
        let mut cmd = tokio::process::Command::new(&st.program);
        cmd.args(&st.args);
        if let Some(r) = pending_read.take() {
            cmd.stdin(r);
        } else if i == 0 && stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        if is_last {
            match stderr {
                StderrMode::Merge => {
                    let (pe, w1, w2) = merged_stdio_pipe().ok()?;
                    cmd.stdout(w1);
                    cmd.stderr(w2);
                    capture_task = Some(tokio::spawn(async move {
                        let mut pe = pe;
                        pe.read_all().await
                    }));
                }
                StderrMode::Captured => {
                    cmd.stdout(Stdio::piped());
                    cmd.stderr(Stdio::piped());
                }
            }
        } else {
            let (rd, wr) = raw_pipe_ends().ok()?;
            cmd.stdout(wr);
            pending_read = Some(rd);
            cmd.stderr(Stdio::piped());
        }
        if let Some(p) = path_override {
            cmd.env("PATH", p);
        }
        let mut guard = spawn_guarded(&mut cmd).ok()?;
        drop(cmd);
        if is_last && matches!(stderr, StderrMode::Captured) {
            let o = guard.child_mut().and_then(|c| c.stdout.take());
            let e = guard.child_mut().and_then(|c| c.stderr.take());
            capture_task = Some(tokio::spawn(read_pipe_opt(o)));
            discard_tasks.push(tokio::spawn(read_pipe_opt(e)));
        } else if !is_last {
            let e = guard.child_mut().and_then(|c| c.stderr.take());
            discard_tasks.push(tokio::spawn(read_pipe_opt(e)));
        }
        if i == 0 {
            if let Some(data) = stdin {
                if let Some(mut sin) = guard.child_mut().and_then(|c| c.stdin.take()) {
                    let data = data.to_vec();
                    stdin_task = Some(tokio::spawn(async move {
                        let _ = sin.write_all(&data).await;
                        let _ = sin.shutdown().await;
                    }));
                }
            }
        }
        if let Some(child) = guard.take_child() {
            handles.push(tokio::spawn(async move {
                let mut child = child;
                child.wait().await
            }));
        }
        guards.push(guard);
    }

    let mut last_handle = handles.pop()?;
    let deadline = tokio::time::Instant::now() + budget;
    let cancel_check = async {
        loop {
            tokio::time::sleep(CANCEL_TICK).await;
            if cancel.load(Ordering::Relaxed) {
                break;
            }
        }
    };
    tokio::pin!(cancel_check);
    enum StageEnd {
        Done(Result<std::io::Result<std::process::ExitStatus>, tokio::task::JoinError>),
        Cancel,
        Timeout,
    }
    let outcome = tokio::select! {
        biased;
        r = &mut last_handle => StageEnd::Done(r),
        _ = &mut cancel_check => StageEnd::Cancel,
        _ = tokio::time::sleep_until(deadline) => StageEnd::Timeout,
    };

    match outcome {
        StageEnd::Done(last) => {
            let last_status = last.ok().and_then(|r| r.ok());
            for (idx, mut h) in handles.into_iter().enumerate() {
                match tokio::time::timeout(Duration::from_secs(1), &mut h).await {
                    Ok(_) => {}
                    Err(_) => {
                        let pgid = guards.get(idx).and_then(|g| g.pgid());
                        if let Some(pgid) = pgid {
                            kill_group(pgid);
                        }
                        let _ = tokio::time::timeout(Duration::from_secs(1), &mut h).await;
                        if let Some(pgid) = pgid {
                            sweep_group(pgid).await;
                        }
                    }
                }
            }
            for g in guards.iter_mut() {
                g.disarm();
            }
            drop(guards);
            let stdout_bytes = match capture_task {
                Some(c) => join_bytes_bounded(c).await,
                None => Vec::new(),
            };
            for d in discard_tasks {
                let _ = join_bytes_bounded(d).await;
            }
            if let Some(t) = stdin_task {
                let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
            }
            let status = last_status?;
            Some(ExecResult {
                code: status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                stderr: String::new(),
                timed_out: false,
            })
        }
        StageEnd::Cancel | StageEnd::Timeout => {
            let timed_out = matches!(outcome, StageEnd::Timeout);
            for g in guards.iter() {
                if let Some(pgid) = g.pgid() {
                    kill_group(pgid);
                }
            }
            let mut idx = 0usize;
            for mut h in handles.into_iter().chain(std::iter::once(last_handle)) {
                let _ = tokio::time::timeout(Duration::from_secs(1), &mut h).await;
                if let Some(pgid) = guards.get(idx).and_then(|g| g.pgid()) {
                    sweep_group(pgid).await;
                }
                idx += 1;
            }
            for g in guards.iter_mut() {
                g.disarm();
            }
            drop(guards);
            if let Some(c) = capture_task {
                let _ = join_bytes_bounded(c).await;
            }
            for d in discard_tasks {
                let _ = join_bytes_bounded(d).await;
            }
            if let Some(t) = stdin_task {
                t.abort();
            }
            if timed_out {
                Some(ExecResult {
                    code: 124,
                    stdout: String::new(),
                    stderr: String::new(),
                    timed_out: true,
                })
            } else {
                None
            }
        }
    }
}

fn finalize_outcome(res: Option<ExecResult>) -> Option<ExecOutcome> {
    let res = res?;
    if res.timed_out {
        return None;
    }
    let output = if res.stdout.trim().is_empty() {
        String::new()
    } else {
        res.stdout
    };
    Some(ExecOutcome {
        output,
        code: res.code,
    })
}

async fn exec_one_sandbox(
    backend: &dyn FunnelBackend,
    cfg: &RunConfig,
    program: &str,
    args: &[String],
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> Option<ExecResult> {
    let stage = prepare_sandbox_stage(cfg, program, args, drops)?;
    let mut argv = Vec::with_capacity(1 + stage.args.len());
    argv.push(stage.program);
    argv.extend(stage.args);
    let lease = backend.acquire().await.ok()?;
    let mut stream = lease
        .exec_stream(&argv, None, stderr, budget, cancel, drops)
        .await
        .ok()?;
    let res = stream.finish().await.ok()?;
    drop(lease);
    Some(res)
}

async fn pipe_sandbox(
    backend: &dyn FunnelBackend,
    cfg: &RunConfig,
    stages: &[(&str, Vec<String>)],
    stdin: Option<&[u8]>,
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> Option<ExecResult> {
    if stages.is_empty() {
        return None;
    }
    let mut argvs: Vec<Vec<String>> = Vec::with_capacity(stages.len());
    for (program, args) in stages {
        let stage = prepare_sandbox_stage(cfg, program, args, drops)?;
        let mut argv = Vec::with_capacity(1 + stage.args.len());
        argv.push(stage.program);
        argv.extend(stage.args);
        argvs.push(argv);
    }
    let lease = backend.acquire().await.ok()?;
    let n = argvs.len();
    let mut streams: Vec<Box<dyn FunnelStream>> = Vec::with_capacity(n);
    let mut pending_errs: Vec<PipeEnd> = Vec::new();
    let mut prev_pipe: Option<PipeEnd> = None;

    for (i, argv) in argvs.iter().enumerate() {
        let is_last = i + 1 == n;
        let stdin_src = if i == 0 {
            stdin.map(|b| StageStdin::Bytes(b.to_vec()))
        } else {
            prev_pipe.take().map(StageStdin::Pipe)
        };
        let mode = if is_last { stderr } else { StderrMode::Captured };
        let mut stream = match lease
            .exec_stream(argv, stdin_src, mode, budget, cancel, drops)
            .await
        {
            Ok(s) => s,
            Err(_) => {
                drop(streams);
                drop(lease);
                return None;
            }
        };
        if !is_last {
            let Some(pe) = stream.take_stdout() else {
                drop(streams);
                drop(lease);
                return None;
            };
            prev_pipe = Some(pe);
            if let Some(pe_err) = stream.take_stderr() {
                pending_errs.push(pe_err);
            }
        }
        streams.push(stream);
    }
    drop(prev_pipe);
    let mut discard_tasks: Vec<tokio::task::JoinHandle<Vec<u8>>> = Vec::new();
    for mut pe in pending_errs {
        discard_tasks.push(tokio::spawn(async move { pe.read_all().await }));
    }
    let mut finish_tasks = Vec::with_capacity(n);
    for s in streams {
        finish_tasks.push(tokio::spawn(async move { s.finish().await }));
    }
    let results = futures::future::join_all(finish_tasks).await;
    let mut last_res: Option<Result<ExecResult, String>> = None;
    for (idx, r) in results.into_iter().enumerate() {
        let val = match r {
            Ok(v) => v,
            Err(_) => Err("stream finish join failed".to_string()),
        };
        if idx + 1 == n {
            last_res = Some(val);
        }
    }
    for d in discard_tasks {
        let _ = join_bytes_bounded(d).await;
    }
    drop(lease);
    match last_res {
        Some(Ok(res)) if !res.timed_out => Some(res),
        _ => None,
    }
}

pub(crate) async fn exec_one_sandbox_with_backend(
    backend: &dyn FunnelBackend,
    cfg: &RunConfig,
    program: &str,
    args: &[String],
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> Option<ExecResult> {
    exec_one_sandbox(backend, cfg, program, args, stderr, budget, cancel, drops).await
}

pub(crate) async fn pipe_sandbox_with_backend(
    backend: &dyn FunnelBackend,
    cfg: &RunConfig,
    stages: &[(&str, Vec<String>)],
    stdin: Option<&[u8]>,
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> Option<ExecResult> {
    pipe_sandbox(backend, cfg, stages, stdin, stderr, budget, cancel, drops).await
}

pub(crate) async fn recon_exec_status<S: AsRef<str>>(
    cfg: &RunConfig,
    program: &str,
    args: &[S],
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> Option<ExecOutcome> {
    let args_v: Vec<String> = args.iter().map(|a| a.as_ref().to_string()).collect();
    let res = if cfg.sandbox.is_some() {
        let Some(backend) = sandbox_backend_for(cfg) else { return None; };
        exec_one_sandbox(&backend, cfg, program, &args_v, stderr, budget, cancel, drops).await
    } else {
        host_exec_once(cfg, program, &args_v, None, stderr, budget, cancel, drops, None).await
    };
    finalize_outcome(res)
}

pub(crate) async fn recon_exec<S: AsRef<str>>(
    cfg: &RunConfig,
    program: &str,
    args: &[S],
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> Option<String> {
    let o = recon_exec_status(cfg, program, args, stderr, budget, cancel, drops).await?;
    if o.output.is_empty() {
        None
    } else {
        Some(o.output)
    }
}

pub(crate) async fn recon_exec_with_path<S: AsRef<str>>(
    cfg: &RunConfig,
    program: &str,
    args: &[S],
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
    path_env: &str,
) -> Option<ExecOutcome> {
    let args_v: Vec<String> = args.iter().map(|a| a.as_ref().to_string()).collect();
    let res = host_exec_once(
        cfg,
        program,
        &args_v,
        None,
        stderr,
        budget,
        cancel,
        drops,
        Some(path_env),
    )
    .await;
    finalize_outcome(res)
}

pub(crate) async fn recon_pipe(
    cfg: &RunConfig,
    stages: &[(&str, Vec<String>)],
    stdin: Option<&[u8]>,
    stderr: StderrMode,
    budget: Duration,
    cancel: &Arc<AtomicBool>,
    drops: &DropLog,
) -> Option<String> {
    let res = if cfg.sandbox.is_some() {
        let Some(backend) = sandbox_backend_for(cfg) else { return None; };
        pipe_sandbox(&backend, cfg, stages, stdin, stderr, budget, cancel, drops).await
    } else {
        host_pipe(cfg, stages, stdin, stderr, budget, cancel, drops, None).await
    };
    let o = finalize_outcome(res)?;
    if o.output.is_empty() {
        None
    } else {
        Some(o.output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    fn cfg() -> RunConfig {
        RunConfig::new("https://example.test")
    }

    fn drops_log() -> (DropLog, tokio::sync::mpsc::Receiver<String>) {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        (DropLog::new(tx), rx)
    }

    static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn scratch_dir(tag: &str) -> PathBuf {
        let n = SCRATCH_SEQ.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!(
            "ns004a-{}-{}-{}-{}",
            tag,
            std::process::id(),
            n,
            crate::types::RunId::generate()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn never() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    fn python3_available() -> bool {
        std::process::Command::new("python3")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[cfg(unix)]
    fn make_executable(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[tokio::test]
    async fn the_funnel_return_semantics_distinguish_status_from_stdout() {
        let cfg = cfg();
        let cancel = never();
        let (drops, _rx) = drops_log();
        let secs = Duration::from_secs(5);
        let empty = recon_exec(&cfg, "true", &[] as &[&str], StderrMode::Captured, secs, &cancel, &drops).await;
        assert_eq!(empty, None);
        let empty_status = recon_exec_status(&cfg, "true", &[] as &[&str], StderrMode::Captured, secs, &cancel, &drops).await.unwrap();
        assert_eq!(empty_status, ExecOutcome { output: String::new(), code: 0 });

        let nonempty = recon_exec(&cfg, "echo", &["hello"], StderrMode::Captured, secs, &cancel, &drops).await.unwrap();
        assert_eq!(nonempty, "hello\n");

        let fail_empty = recon_exec(&cfg, "false", &[] as &[&str], StderrMode::Captured, secs, &cancel, &drops).await;
        assert_eq!(fail_empty, None);
        let fail_empty_status = recon_exec_status(&cfg, "false", &[] as &[&str], StderrMode::Captured, secs, &cancel, &drops).await.unwrap();
        assert_eq!(fail_empty_status, ExecOutcome { output: String::new(), code: 1 });

        if !python3_available() {
            eprintln!("SKIP python3 row: python3 unavailable");
            return;
        }
        let script = "import sys; sys.stdout.write('partial'); sys.stdin.flush() if False else None; sys.exit(3)";
        let partial = recon_exec(&cfg, "python3", &["-c", script], StderrMode::Captured, secs, &cancel, &drops).await.unwrap();
        assert_eq!(partial, "partial");
        let partial_status = recon_exec_status(&cfg, "python3", &["-c", script], StderrMode::Captured, secs, &cancel, &drops).await.unwrap();
        assert_eq!(partial_status, ExecOutcome { output: "partial".into(), code: 3 });

        let ws = "import sys; sys.stdout.write('   \\n'); sys.exit(0)";
        let ws_status = recon_exec_status(&cfg, "python3", &["-c", ws], StderrMode::Captured, secs, &cancel, &drops).await.unwrap();
        assert_eq!(ws_status, ExecOutcome { output: String::new(), code: 0 });
        let ws_exec = recon_exec(&cfg, "python3", &["-c", ws], StderrMode::Captured, secs, &cancel, &drops).await;
        assert_eq!(ws_exec, None);
    }

    #[tokio::test]
    async fn the_funnel_rejects_shell_programs_literal_variable_and_path_form() {
        #[cfg(not(unix))]
        return;
        #[cfg(unix)]
        {
            let cfg = cfg();
            let cancel = never();
            let (drops, mut rx) = drops_log();
            let dir = scratch_dir("shellreject");
            let marker = dir.join("pwned");
            let payload = format!("touch {}", marker.display());
            let sh = concat!("s", "h");
            let bash = concat!("ba", "sh");
            let dash = concat!("da", "sh");

            let r1 = recon_exec(&cfg, sh, &["-c", payload.as_str()], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops).await;
            assert_eq!(r1, None, "literal shell program must be rejected");
            assert!(!marker.exists());
            drops.flush().await;
            assert_eq!(rx.recv().await.as_deref(), Some("dropped: shell program"));
            assert!(rx.try_recv().is_err());

            let bash_owned: String = bash.to_string();
            let r2 = recon_exec(&cfg, bash_owned.as_str(), &["-c", payload.as_str()], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops).await;
            assert_eq!(r2, None, "variable shell program must be rejected");
            assert!(!marker.exists());

            let slash_sh = concat!("/bin/", "sh");
            let r3 = recon_exec(&cfg, slash_sh, &["-c", payload.as_str()], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops).await;
            assert_eq!(r3, None);
            assert!(!marker.exists());

            let xdir = dir.join("x");
            std::fs::create_dir_all(&xdir).unwrap();
            let path_sh = xdir.join("sh");
            let path_sh_s = path_sh.to_string_lossy().into_owned();
            assert!(safe_program_path(&path_sh_s));
            #[cfg(unix)]
            std::os::unix::fs::symlink("/bin/sh", &path_sh).unwrap();
            let r4 = recon_exec(&cfg, path_sh_s.as_str(), &["-c", payload.as_str()], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops).await;
            assert_eq!(r4, None);
            assert!(!marker.exists());

            // Stage 2 is a shell: nothing at all may spawn (stage 1 is touch).
            let stages = [
                ("touch", vec![marker.to_string_lossy().into_owned()]),
                (dash, vec![]),
            ];
            let r5 = recon_pipe(&cfg, &stages, None, StderrMode::Captured, Duration::from_secs(5), &cancel, &drops).await;
            assert_eq!(r5, None);
            assert!(!marker.exists(), "stage 1 must not spawn when a later stage is rejected");

            // 004b exec_argv argv[0] shell row.
            let name = format!("exec-boundary-{}", crate::types::RunId::generate());
            let sb = Sandbox {
                runtime: crate::sandbox::Runtime::Docker,
                cfg: SandboxConfig::for_engagement(&name),
            };
            let sb_drop = drops.clone();
            let shell_argv = vec![sh.to_string()];
            let err = sb.exec_argv(&shell_argv, &[], None, Duration::from_secs(1), &cancel, &sb_drop).await.unwrap_err();
            assert_eq!(err, "shell program");
            assert_eq!(drops.count(), 6);

            // Non-shell rows still spawn (stand-ins for nmap/ssh/analyzeHeadless on an injected PATH).
            let bindir = dir.join("bin");
            std::fs::create_dir_all(&bindir).unwrap();
            let echo = std::fs::canonicalize("/bin/echo").unwrap();
            let nmap_link = bindir.join("nmap");
            let ssh_link = bindir.join("ssh");
            std::os::unix::fs::symlink(&echo, &nmap_link).unwrap();
            std::os::unix::fs::symlink(&echo, &ssh_link).unwrap();
            let path_env = bindir.to_string_lossy().into_owned();
            let outs = recon_exec_with_path(&cfg, "nmap", &["-sV", "h"], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops, &path_env).await.unwrap();
            assert!(outs.output.contains("-sV"));
            let ssh_out = recon_exec_with_path(&cfg, "ssh", &["x"], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops, &path_env).await.unwrap();
            assert!(ssh_out.output.contains('x'));

            let gdir = dir.join("ghidra");
            std::fs::create_dir_all(gdir.join("support")).unwrap();
            let headless = gdir.join("support").join("analyzeHeadless");
            std::os::unix::fs::symlink(&echo, &headless).unwrap();
            let headless_s = headless.to_string_lossy().into_owned();
            assert!(safe_program_path(&headless_s));
            let hout = recon_exec(&cfg, &headless_s, &["arg-one"], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops).await.unwrap();
            assert!(hout.contains("arg-one"));
        }
    }

    #[tokio::test]
    async fn the_funnel_rejects_wrappers_and_symlinks_to_shells() {
        #[cfg(not(unix))]
        return;
        #[cfg(unix)]
        {
            let cfg = cfg();
            let cancel = never();
            let (drops, _rx) = drops_log();
            let dir = scratch_dir("wrapperreject");
            let marker = dir.join("pwned");
            let payload = format!("touch {}", marker.display());
            let shell_operand = concat!("s", "h");

            let wrappers = ["env", "xargs", "busybox", "nohup", "sudo", "time", "proxychains", "proxychains4"];
            for w in wrappers {
                let before = drops.count();
                let res = recon_exec(
                    &cfg,
                    w,
                    &[shell_operand, "-c", payload.as_str()],
                    StderrMode::Captured,
                    Duration::from_secs(5),
                    &cancel,
                    &drops,
                )
                .await;
                assert_eq!(res, None, "{w} must be rejected");
                assert!(!marker.exists(), "{w} must not spawn");
                assert_eq!(drops.count(), before + 1, "one drops line for {w}");
            }
            let path_wrappers = ["/usr/bin/time", "/usr/bin/proxychains", "/usr/bin/proxychains4"];
            for w in path_wrappers {
                let before = drops.count();
                let res = recon_exec(
                    &cfg,
                    w,
                    &[shell_operand, "-c", payload.as_str()],
                    StderrMode::Captured,
                    Duration::from_secs(5),
                    &cancel,
                    &drops,
                )
                .await;
                assert_eq!(res, None, "{w} must be rejected");
                assert!(!marker.exists());
                assert_eq!(drops.count(), before + 1, "one drops line for {w}");
            }

            // env with a non-shell operand is still rejected (wrapper layer).
            let before = drops.count();
            let r = recon_exec(&cfg, "env", &["nmap", "-sV", "h"], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops).await;
            assert_eq!(r, None);
            assert_eq!(drops.count(), before + 1);

            // Symlink path to a shell named like a normal binary.
            let xdir = dir.join("x");
            std::fs::create_dir_all(&xdir).unwrap();
            let link = xdir.join("not-a-shell");
            std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
            let link_s = link.to_string_lossy().into_owned();
            assert!(safe_program_path(&link_s));
            let before = drops.count();
            let r = recon_exec(&cfg, &link_s, &["-c", payload.as_str()], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops).await;
            assert_eq!(r, None);
            assert!(!marker.exists());
            assert_eq!(drops.count(), before + 1);

            // Superset consistency with constraints.rs's wrapper skip-list.
            let src = std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("src/constraints.rs"),
            )
            .unwrap();
            let skip_line = src
                .lines()
                .find(|l| l.contains("matches!(*t,"))
                .expect("constraints wrapper skip list line");
            let mut seen: HashSet<String> = HashSet::new();
            let mut rest = skip_line;
            while let Some(i) = rest.find('"') {
                rest = &rest[i + 1..];
                let Some(j) = rest.find('"') else { break };
                seen.insert(rest[..j].to_string());
                rest = &rest[j + 1..];
            }
            for expected in ["sudo", "env", "nohup", "time", "timeout", "xargs", "proxychains", "proxychains4"] {
                assert!(seen.contains(expected), "constraints.rs skip list must contain {expected}");
                assert!(is_exec_wrapper_basename(expected), "{expected} must be rejected by wrapper denylist");
            }
        }
    }

    #[tokio::test]
    async fn a_bare_program_only_reachable_via_path_spawns_and_a_path_symlink_to_a_shell_is_rejected() {
        #[cfg(not(unix))]
        return;
        #[cfg(unix)]
        {
            let cfg = cfg();
            let cancel = never();
            let (drops, _rx) = drops_log();
            let dir = scratch_dir("pathsearch");
            let bindir = dir.join("bin");
            std::fs::create_dir_all(&bindir).unwrap();
            let path_env = bindir.to_string_lossy().into_owned();

            let standin = bindir.join("ns-standin");
            make_executable(&standin, "#!/bin/sh\necho PATH_SPAWN_OK\n");
            let out = recon_exec_with_path(&cfg, "ns-standin", &[] as &[&str], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops, &path_env).await.unwrap();
            assert!(out.output.contains("PATH_SPAWN_OK"), "bare PATH-resolved program spawns: {out:?}");

            let shell_link = bindir.join("not-a-shell");
            std::os::unix::fs::symlink("/bin/sh", &shell_link).unwrap();
            let marker = dir.join("pwned");
            let payload = format!("touch {}", marker.display());
            let before = drops.count();
            let r = recon_exec_with_path(
                &cfg,
                "not-a-shell",
                &["-c", payload.as_str()],
                StderrMode::Captured,
                Duration::from_secs(5),
                &cancel,
                &drops,
                &path_env,
            )
            .await;
            assert_eq!(r, None);
            assert!(!marker.exists());
            assert_eq!(drops.count(), before + 1);

            let abs_link = dir.join("abs-not-a-shell");
            std::os::unix::fs::symlink("/bin/sh", &abs_link).unwrap();
            let abs_s = abs_link.to_string_lossy().into_owned();
            let before = drops.count();
            let r = recon_exec(&cfg, &abs_s, &["-c", payload.as_str()], StderrMode::Captured, Duration::from_secs(5), &cancel, &drops).await;
            assert_eq!(r, None);
            assert!(!marker.exists());
            assert_eq!(drops.count(), before + 1);
        }
    }

    #[tokio::test]
    async fn recon_pipe_hands_stage_stdout_to_the_next_stage_stdin() {
        let cfg = cfg();
        let cancel = never();
        let (drops, _rx) = drops_log();
        let stages = [
            ("printf", vec!["a\nb\n".to_string()]),
            ("wc", vec!["-l".to_string()]),
        ];
        let out = recon_pipe(&cfg, &stages, None, StderrMode::Captured, Duration::from_secs(10), &cancel, &drops).await.unwrap();
        assert_eq!(out.trim(), "2");

        let cat_stages = [("cat", vec![])];
        let piped = recon_pipe(&cfg, &cat_stages, Some(b"line1\nline2\n"), StderrMode::Captured, Duration::from_secs(10), &cancel, &drops).await.unwrap();
        assert_eq!(piped, "line1\nline2\n");
    }

    #[tokio::test]
    async fn output_larger_than_a_pipe_buffer_is_fully_captured() {
        if !python3_available() {
            eprintln!("SKIP python3 row: python3 unavailable");
            return;
        }
        let cfg = cfg();
        let cancel = never();
        let (drops, _rx) = drops_log();
        let script = "import sys; sys.stdout.write('a' * 1048576)";
        let big = recon_exec(&cfg, "python3", &["-c", script], StderrMode::Captured, Duration::from_secs(20), &cancel, &drops).await.unwrap();
        assert!(big.len() >= 1_048_576, "captured {}", big.len());
        let stages = [
            ("yes", vec!["a".to_string()]),
            ("head", vec!["-c".to_string(), "1048576".to_string()]),
        ];
        let piped = recon_pipe(&cfg, &stages, None, StderrMode::Captured, Duration::from_secs(20), &cancel, &drops).await.unwrap();
        assert_eq!(piped.len(), 1_048_576);
    }

    #[tokio::test]
    async fn the_stderr_mode_merge_preserves_two_to_one_behavior() {
        if !python3_available() {
            eprintln!("SKIP python3 row: python3 unavailable");
            return;
        }
        let cfg = cfg();
        let cancel = never();
        let (drops, _rx) = drops_log();
        let script = "import sys; sys.stdout.write('OUT-MARK\\n'); sys.stdout.flush(); sys.stderr.write('ERR-MARK\\n'); sys.stderr.flush()";
        let merged = recon_exec(&cfg, "python3", &["-c", script], StderrMode::Merge, Duration::from_secs(10), &cancel, &drops).await.unwrap();
        assert!(merged.contains("OUT-MARK"), "{merged}");
        assert!(merged.contains("ERR-MARK"), "Merge must carry stderr bytes: {merged}");
        let captured = recon_exec(&cfg, "python3", &["-c", script], StderrMode::Captured, Duration::from_secs(10), &cancel, &drops).await.unwrap();
        assert!(captured.contains("OUT-MARK"), "{captured}");
        assert!(!captured.contains("ERR-MARK"), "Captured must exclude stderr bytes: {captured}");
    }

    #[tokio::test]
    async fn cancelling_mid_recon_leaves_no_surviving_children() {
        #[cfg(not(unix))]
        return;
        #[cfg(unix)]
        {
            if !python3_available() {
                eprintln!("SKIP python3 row: python3 unavailable");
                return;
            }
            let cfg = cfg();
            let cancel = never();
            let (drops, _rx) = drops_log();
            let dir = scratch_dir("cancel-exec");
            let marker = dir.join("late-marker");
            let pidfile = dir.join("pids");
            let script = concat!(
                "import os,sys,time\n",
                "marker=sys.argv[1]\n",
                "pidfile=sys.argv[2]\n",
                "p=os.fork()\n",
                "if p==0:\n",
                "    time.sleep(2)\n",
                "    open(marker,'w').write('x')\n",
                "    os._exit(0)\n",
                "open(pidfile,'w').write(f'{os.getpid()} {p}')\n",
                "time.sleep(30)\n",
            );
            let cancel_set = cancel.clone();
            let pidfile_w = pidfile.clone();
            let dir_w = dir.clone();
            let observed = Arc::new(AtomicBool::new(false));
            let observed_c = observed.clone();
            let trigger = tokio::spawn(async move {
                let late = dir_w.join("late-marker");
                for _ in 0..100 {
                    if let Ok(txt) = std::fs::read_to_string(&pidfile_w) {
                        let nums: Vec<i32> = txt.split_whitespace().filter_map(|s| s.parse().ok()).collect();
                        if nums.len() == 2
                            && unsafe { libc::kill(nums[0], 0) } == 0
                            && unsafe { libc::kill(nums[1], 0) } == 0
                        {
                            observed_c.store(true, Ordering::SeqCst);
                            cancel_set.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                    let _ = &late;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            });
            let started = std::time::Instant::now();
            let res = recon_exec(
                &cfg,
                "python3",
                &["-c", script, marker.to_string_lossy().as_ref(), pidfile.to_string_lossy().as_ref()],
                StderrMode::Captured,
                Duration::from_secs(30),
                &cancel,
                &drops,
            )
            .await;
            let elapsed = started.elapsed();
            trigger.abort();
            assert_eq!(res, None);
            assert!(observed.load(Ordering::SeqCst), "both processes must be observed running before cancel");
            assert!(elapsed < Duration::from_secs(2), "cancel returned in {elapsed:?}");
            let nums: Vec<i32> = std::fs::read_to_string(&pidfile)
                .unwrap()
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            assert_eq!(unsafe { libc::kill(nums[0], 0) }, -1, "direct child must be reaped (ESRCH)");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH)
            );
            tokio::time::sleep(Duration::from_millis(2200)).await;
            assert!(!marker.exists(), "grandchild marker must not be created after group-kill");
        }
    }

    #[tokio::test]
    async fn cancelling_mid_recon_pipe_kills_every_stage_descendant() {
        #[cfg(not(unix))]
        return;
        #[cfg(unix)]
        {
            if !python3_available() {
                eprintln!("SKIP python3 row: python3 unavailable");
                return;
            }
            let cfg = cfg();
            let cancel = never();
            let (drops, _rx) = drops_log();
            let dir = scratch_dir("cancel-pipe");
            let marker = dir.join("late-marker");
            let pidfile = dir.join("pids");
            let script = concat!(
                "import os,sys,time\n",
                "marker=sys.argv[1]\n",
                "pidfile=sys.argv[2]\n",
                "p=os.fork()\n",
                "if p==0:\n",
                "    time.sleep(2)\n",
                "    open(marker,'w').write('x')\n",
                "    os._exit(0)\n",
                "open(pidfile,'w').write(f'{os.getpid()} {p}')\n",
                "print('stage-one-line', flush=True)\n",
                "time.sleep(30)\n",
            );
            let cancel_set = cancel.clone();
            let pidfile_w = pidfile.clone();
            let observed = Arc::new(AtomicBool::new(false));
            let observed_c = observed.clone();
            let trigger = tokio::spawn(async move {
                for _ in 0..100 {
                    if let Ok(txt) = std::fs::read_to_string(&pidfile_w) {
                        let nums: Vec<i32> = txt.split_whitespace().filter_map(|s| s.parse().ok()).collect();
                        if nums.len() == 2
                            && unsafe { libc::kill(nums[0], 0) } == 0
                            && unsafe { libc::kill(nums[1], 0) } == 0
                        {
                            observed_c.store(true, Ordering::SeqCst);
                            cancel_set.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            });
            let stages = [
                (
                    "python3",
                    vec![
                        "-c".to_string(),
                        script.to_string(),
                        marker.to_string_lossy().into_owned(),
                        pidfile.to_string_lossy().into_owned(),
                    ],
                ),
                ("cat", vec![]),
            ];
            let started = std::time::Instant::now();
            let res = recon_pipe(&cfg, &stages, None, StderrMode::Captured, Duration::from_secs(30), &cancel, &drops).await;
            let elapsed = started.elapsed();
            trigger.abort();
            assert_eq!(res, None);
            assert!(observed.load(Ordering::SeqCst));
            assert!(elapsed < Duration::from_secs(2), "cancel returned in {elapsed:?}");
            let nums: Vec<i32> = std::fs::read_to_string(&pidfile)
                .unwrap()
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            assert_eq!(unsafe { libc::kill(nums[0], 0) }, -1, "stage 1 child must be reaped (ESRCH)");
            tokio::time::sleep(Duration::from_millis(2200)).await;
            assert!(!marker.exists(), "descendant marker must not be created after group-kill");
        }
    }

    struct FakeShared {
        acquires: AtomicUsize,
        execs: AtomicUsize,
        spawns: Mutex<Vec<Vec<String>>>,
        events: Mutex<Vec<String>>,
        live: AtomicUsize,
        live_at_second_spawn: AtomicUsize,
        last_argv: Mutex<Vec<String>>,
    }

    struct FakeBackend {
        shared: Arc<FakeShared>,
    }

    struct FakeLease {
        shared: Arc<FakeShared>,
    }

    struct FakeStream {
        shared: Arc<FakeShared>,
        idx: usize,
        stdout_pipe: Option<PipeEnd>,
        result_stdout: String,
    }

    impl Drop for FakeLease {
        fn drop(&mut self) {
            self.shared.events.lock().unwrap().push("lease_drop".into());
        }
    }

    impl FunnelBackend for FakeBackend {
        fn acquire<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Box<dyn FunnelLease>, String>> + Send + 'a>> {
            self.shared.acquires.fetch_add(1, Ordering::SeqCst);
            let shared = self.shared.clone();
            Box::pin(async move { Ok(Box::new(FakeLease { shared }) as Box<dyn FunnelLease>) })
        }
    }

    impl FunnelLease for FakeLease {
        fn exec_stream<'a>(
            &'a self,
            argv: &'a [String],
            _stdin: Option<StageStdin>,
            _stderr: StderrMode,
            _budget: Duration,
            _cancel: &'a Arc<AtomicBool>,
            _drops: &'a DropLog,
        ) -> Pin<Box<dyn Future<Output = Result<Box<dyn FunnelStream>, String>> + Send + 'a>> {
            let idx = self.shared.execs.fetch_add(1, Ordering::SeqCst);
            if idx == 1 {
                self.shared
                    .live_at_second_spawn
                    .store(self.shared.live.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            self.shared.live.fetch_add(1, Ordering::SeqCst);
            self.shared.spawns.lock().unwrap().push(argv.to_vec());
            self.shared.events.lock().unwrap().push(format!("spawn{idx}"));
            *self.shared.last_argv.lock().unwrap() = argv.to_vec();
            let shared = self.shared.clone();
            Box::pin(async move {
                let stdout_pipe = if idx == 0 {
                    Some(PipeEnd::new(tokio::io::empty()))
                } else {
                    None
                };
                Ok(Box::new(FakeStream {
                    shared,
                    idx,
                    stdout_pipe,
                    result_stdout: format!("stage{idx}-out\n"),
                }) as Box<dyn FunnelStream>)
            })
        }
    }

    impl FunnelStream for FakeStream {
        fn take_stdout(&mut self) -> Option<PipeEnd> {
            self.stdout_pipe.take()
        }

        fn take_stderr(&mut self) -> Option<PipeEnd> {
            None
        }

        fn finish(self: Box<Self>) -> Pin<Box<dyn Future<Output = Result<ExecResult, String>> + Send>> {
            let shared = self.shared.clone();
            let idx = self.idx;
            let out = self.result_stdout;
            Box::pin(async move {
                shared.live.fetch_sub(1, Ordering::SeqCst);
                shared.events.lock().unwrap().push(format!("finish{idx}"));
                Ok(ExecResult {
                    code: 0,
                    stdout: out,
                    stderr: String::new(),
                    timed_out: false,
                })
            })
        }
    }

    fn fake_backend() -> (FakeBackend, Arc<FakeShared>) {
        let shared = Arc::new(FakeShared {
            acquires: AtomicUsize::new(0),
            execs: AtomicUsize::new(0),
            spawns: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
            live: AtomicUsize::new(0),
            live_at_second_spawn: AtomicUsize::new(0),
            last_argv: Mutex::new(Vec::new()),
        });
        (FakeBackend { shared: shared.clone() }, shared)
    }

    #[tokio::test]
    async fn the_funnel_sandbox_path_never_host_canonicalizes_container_program_names() {
        let cfg = cfg();
        let cancel = never();
        let (drops, _rx) = drops_log();
        let (backend, shared) = fake_backend();
        let args = vec!["-sV".to_string(), "h".to_string()];
        let res = exec_one_sandbox_with_backend(
            &backend,
            &cfg,
            "nmap",
            &args,
            StderrMode::Captured,
            Duration::from_secs(5),
            &cancel,
            &drops,
        )
        .await
        .expect("fake sandbox stream returns an ExecResult");
        assert_eq!(res.stdout, "stage0-out\n");
        assert_eq!(*shared.last_argv.lock().unwrap(), vec!["nmap".to_string(), "-sV".to_string(), "h".to_string()]);
        assert_eq!(shared.acquires.load(Ordering::SeqCst), 1);
        assert_eq!(drops.count(), 0);
    }

    async fn daemon_fixture() -> Option<(RunConfig, Sandbox)> {
        let Some(rt) = crate::sandbox::Runtime::detect() else {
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
        let mut sc = SandboxConfig::for_engagement(&run_id);
        sc.image = probe.cfg.image.clone();
        let sb = Sandbox::new(sc).expect("sandbox config");
        sb.ensure().await.expect("ensure sandbox");
        let mut cfg = RunConfig::new("https://example.test");
        cfg.run_id = run_id;
        cfg.sandbox = Some(probe.cfg.image.clone());
        Some((cfg, sb))
    }

    #[tokio::test]
    async fn recon_pipe_sandbox_path_streams_stages_concurrently_without_deadlock() {
        let Some((cfg, sb)) = daemon_fixture().await else { return; };
        let cancel = never();
        let (drops, _rx) = drops_log();
        let stages = [
            ("yes", vec!["a".to_string()]),
            ("head", vec!["-c".to_string(), "1048576".to_string()]),
        ];
        let started = std::time::Instant::now();
        let piped = recon_pipe(&cfg, &stages, None, StderrMode::Captured, Duration::from_secs(20), &cancel, &drops).await.expect("sandbox pipe output");
        let elapsed = started.elapsed();
        assert_eq!(piped.len(), 1_048_576, "captured complete output under one lease");
        assert!(piped.bytes().all(|b| b == b'a'));
        assert!(elapsed < Duration::from_secs(15), "producer and consumer must overlap; sequential buffering deadlocks: {elapsed:?}");

        let ps = sb
            .exec_argv(
                &["ps".to_string(), "-eo".to_string(), "args=".to_string()],
                &[],
                None,
                Duration::from_secs(10),
                &cancel,
                &drops,
            )
            .await
            .expect("ps in sandbox");
        assert!(!ps.stdout.contains("yes a"), "stage 1 must be terminated and reaped: {}", ps.stdout);
        assert!(!ps.stdout.contains("head -c 1048576"), "stage 2 must be reaped: {}", ps.stdout);

        let lease = sb.exec_lease().await.expect("lease released after both clients were reaped");
        drop(lease);
        let follow = recon_exec(&cfg, "echo", &["lease-ok"], StderrMode::Captured, Duration::from_secs(10), &cancel, &drops)
            .await
            .expect("follow-up sandbox call succeeds after cleanup");
        assert!(follow.contains("lease-ok"));
        let _ = sb.teardown().await;
    }

    #[tokio::test]
    async fn the_sandbox_stderr_mode_merge_preserves_two_to_one_interleaving() {
        let Some((cfg, sb)) = daemon_fixture().await else { return; };
        let cancel = never();
        let (drops, _rx) = drops_log();
        let script = concat!(
            "import sys\n",
            "for i in range(3):\n",
            "    sys.stdout.write(f'OUT {i}\\n'); sys.stdout.flush()\n",
            "    sys.stderr.write(f'ERR {i}\\n'); sys.stderr.flush()\n",
        );
        let args = vec!["-c".to_string(), script.to_string()];
        let backend = SandboxBackend { sb: sb.clone() };

        let merged = exec_one_sandbox_with_backend(
            &backend,
            &cfg,
            "python3",
            &args,
            StderrMode::Merge,
            Duration::from_secs(15),
            &cancel,
            &drops,
        )
        .await
        .expect("merged sandbox exec");
        assert_eq!(merged.stdout, "OUT 0\nERR 0\nOUT 1\nERR 1\nOUT 2\nERR 2\n", "merged byte stream keeps write order");
        assert!(merged.stderr.is_empty(), "merge consumes stderr into the single stream");

        let captured = exec_one_sandbox_with_backend(
            &backend,
            &cfg,
            "python3",
            &args,
            StderrMode::Captured,
            Duration::from_secs(15),
            &cancel,
            &drops,
        )
        .await
        .expect("captured sandbox exec");
        assert_eq!(captured.stdout, "OUT 0\nOUT 1\nOUT 2\n", "captured result excludes stderr bytes");
        assert_eq!(captured.stderr, "ERR 0\nERR 1\nERR 2\n", "captured stderr read end carries stderr bytes");

        let svc_row = recon_exec_status(&cfg, "python3", &args, StderrMode::Merge, Duration::from_secs(15), &cancel, &drops)
            .await
            .expect("svc-shaped merged row executes through funnel sandbox path");
        assert_eq!(svc_row.output, "OUT 0\nERR 0\nOUT 1\nERR 1\nOUT 2\nERR 2\n");
        let _ = sb.teardown().await;
    }

    #[tokio::test]
    async fn recon_pipe_sandbox_path_starts_stage_two_while_stage_one_is_live() {
        let cfg = cfg();
        let cancel = never();
        let (drops, _rx) = drops_log();
        let (backend, shared) = fake_backend();
        let stages = [
            ("yes", vec!["a".to_string()]),
            ("head", vec!["-c".to_string(), "1048576".to_string()]),
        ];
        let res = pipe_sandbox_with_backend(
            &backend,
            &cfg,
            &stages,
            None,
            StderrMode::Captured,
            Duration::from_secs(5),
            &cancel,
            &drops,
        )
        .await
        .expect("pipeline result");
        assert_eq!(res.stdout, "stage1-out\n");
        assert_eq!(shared.acquires.load(Ordering::SeqCst), 1, "exactly one ExecLease per call");
        assert_eq!(
            shared.live_at_second_spawn.load(Ordering::SeqCst),
            1,
            "stage 2 spawn must happen while stage 1 is still live"
        );
        let events = shared.events.lock().unwrap().clone();
        assert_eq!(events, vec!["spawn0", "spawn1", "finish0", "finish1", "lease_drop"]);
        assert_eq!(shared.live.load(Ordering::SeqCst), 0);
        let spawns = shared.spawns.lock().unwrap().clone();
        assert_eq!(spawns[0], vec!["yes".to_string(), "a".to_string()]);
        assert_eq!(spawns[1], vec!["head".to_string(), "-c".to_string(), "1048576".to_string()]);
    }
}
