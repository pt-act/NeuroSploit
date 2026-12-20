//! NeuroSploit v4.2.1 — TUI "Mission Control" mode.
//!
//! Concurrent panels that update live while the engagement runs in the
//! background, with a composer input that stays active during execution:
//!
//!   ┌ status header (target · mode · phase · elapsed · tokens · findings) ┐
//!   │ live activity feed              │ findings (live)                   │
//!   │  (recon/exploit/tool/command)   ├───────────────────────────────────┤
//!   │                                 │ targets / queue                   │
//!   └ composer: ask 'summary', 'pause', 'errors', or notes … ────────────┘
//!
//! The engagement runs as a tokio task streaming tagged events over an mpsc
//! channel; the UI drains them each tick. The composer answers locally
//! (summary / what-found / errors / pause) WITHOUT stopping the runner.

use crate::Mode;
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::{execute, terminal};
use harness::{agents, models::ModelRef, pool::ModelPool, types::RunConfig};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use std::collections::VecDeque;
use std::io::stdout;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

struct Ui {
    target: String,
    models: String,
    mode: &'static str,
    phase: String,
    started: Instant,
    feed: VecDeque<String>,
    findings: Vec<(String, String, String)>, // sev, title, endpoint
    targets: Vec<(String, String)>,          // host, state
    tin: u64,
    tout: u64,
    cost: f64,
    input: String,
    filter_errors: bool,
    done: bool,
    paused: bool,
}

impl Ui {
    fn new(target: &str, models: &str, mode: &'static str) -> Self {
        let host = target.replace("https://", "").replace("http://", "");
        let host = host.split('/').next().unwrap_or(&host).to_string();
        Ui {
            target: target.into(), models: models.into(), mode,
            phase: "starting".into(), started: Instant::now(),
            feed: VecDeque::new(), findings: vec![],
            targets: vec![(host, "🔄 running".into())],
            tin: 0, tout: 0, cost: 0.0, input: String::new(),
            filter_errors: false, done: false, paused: false,
        }
    }

    fn ingest(&mut self, raw: String) {
        let line = raw.trim_end().to_string();
        let low = line.to_lowercase();
        // phase tracking
        if low.contains("recon") { self.phase = "🔍 recon".into(); }
        else if low.contains("planning") || low.contains("selected") || low.contains("selection") { self.phase = "🧭 planning".into(); }
        else if low.starts_with("exploit") || low.contains("launching agent") || low.starts_with("analyze") { self.phase = "🧪 exploiting".into(); }
        else if low.starts_with("vote") || low.contains("validating") { self.phase = "✓ validating".into(); }
        else if low.starts_with("chain") { self.phase = "🔗 chaining".into(); }
        else if low.contains("phase complete") || low.contains("✓ complete") { self.phase = "✓ complete".into(); }

        // live findings
        if let Some(rest) = line.strip_prefix("finding: ") {
            // "[sev] title @ endpoint"
            if let Some(b) = rest.strip_prefix('[') {
                if let Some((sev, tail)) = b.split_once(']') {
                    let (title, ep) = tail.trim().split_once(" @ ").unwrap_or((tail.trim(), ""));
                    self.findings.push((sev.to_string(), title.to_string(), ep.to_string()));
                    self.note_target_from(ep);
                }
            }
            return;
        }
        // token telemetry
        if let Some(rest) = line.strip_prefix("@").and_then(|s| s.split_once(' ')).map(|(_, r)| r).filter(|r| r.starts_with("tokens:")).or_else(|| line.strip_prefix("tokens: ").map(|_| line.as_str())) {
            for part in rest.split_whitespace() {
                if let Some(v) = part.strip_prefix("in=") { self.tin += v.parse().unwrap_or(0); }
                else if let Some(v) = part.strip_prefix("out=") { self.tout += v.parse().unwrap_or(0); }
                else if let Some(v) = part.strip_prefix("cost=$") { self.cost += v.parse().unwrap_or(0.0); }
            }
        }
        let is_err = low.contains("fail") || low.contains("error") || low.starts_with('✗');
        if self.filter_errors && !is_err { return; }
        self.feed.push_back(line);
        while self.feed.len() > 500 { self.feed.pop_front(); }
    }

    fn apply_outcome(&mut self, out: &harness::RunOutput) {
        self.done = true;
        if let Some(code) = &out.denied {
            self.phase = format!("⛔ refused — {code}");
            if let Some((_, st)) = self.targets.get_mut(0) { *st = "⛔ refused".into(); }
        } else {
            self.phase = "✓ complete".into();
            if let Some((_, st)) = self.targets.get_mut(0) { *st = "✅ done".into(); }
        }
    }

    fn note_target_from(&mut self, endpoint: &str) {
        let host = endpoint.replace("https://", "").replace("http://", "");
        let host = host.split('/').next().unwrap_or("").to_string();
        if !host.is_empty() && !self.targets.iter().any(|(h, _)| h == &host) {
            self.targets.push((host, "🔄 testing".into()));
        }
    }

    /// Composer command (local, non-blocking). Returns feed lines to show.
    fn composer(&mut self, cmd: &str) -> Vec<String> {
        let c = cmd.trim().to_lowercase();
        match c.as_str() {
            "" => vec![],
            "pause" | "/pause" | "stop" | "/stop" => { self.paused = true; vec!["⏸ pausing — finishing in-flight work, no new agents".into()] }
            "errors" | "/errors" => { self.filter_errors = !self.filter_errors; vec![format!("filter errors: {}", self.filter_errors)] }
            "clear" | "/clear" => { self.feed.clear(); vec![] }
            "summary" | "/summary" | "what" | "o que" | "resumo" => self.summary(),
            "findings" | "/findings" => self.summary(),
            "quit" | "/quit" | "exit" => { self.done = true; vec![] }
            other => vec![format!("noted: {other}")],
        }
    }

    fn summary(&self) -> Vec<String> {
        let mut by: std::collections::BTreeMap<&str, usize> = Default::default();
        for (s, _, _) in &self.findings { *by.entry(s.as_str()).or_insert(0) += 1; }
        let sev = if by.is_empty() { "0".into() } else { by.iter().map(|(k, v)| format!("{k}:{v}")).collect::<Vec<_>>().join(" ") };
        let mut out = vec![format!("── partial summary: {} finding(s) [{}] · phase {} ──", self.findings.len(), sev, self.phase)];
        for (s, t, _) in self.findings.iter().rev().take(5) { out.push(format!("  • [{s}] {t}")); }
        out
    }
}

/// Run the Mission-Control TUI for an engagement.
pub async fn run(base: &Path, mut cfg: RunConfig, mcp: bool, mode: Mode) -> anyhow::Result<()> {
    let lib = agents::load(base);
    let run_id = format!("ns-{}-{}", crate::now_ts_pub(), crate::sanitize_pub(&cfg.target));
    let workdir = base.join("runs").join(&run_id);
    std::fs::create_dir_all(&workdir).ok();
    cfg.workdir = Some(workdir.display().to_string());
    cfg.rl_path = Some(base.join("data").join("rl_state_rs.json").display().to_string());
    cfg.verbose = true;

    let mcp_config = if mcp && cfg.subscription {
        harness::ensure_playwright_mcp().ok().and_then(|_| harness::write_mcp_config(&workdir, None).ok())
            .map(|p| p.display().to_string())
    } else { None };

    let refs: Vec<ModelRef> = cfg.models.iter().map(|s| ModelRef::parse(s)).collect();
    let pool = ModelPool::with_auth(refs, cfg.concurrency, cfg.subscription, mcp_config);
    let cancel = pool.cancel_handle();

    let (tx, rx) = tokio::sync::mpsc::channel::<String>(512);
    let models = cfg.models.join(", ");
    let mode_s = match mode { Mode::White => "white-box", Mode::Grey => "greybox", Mode::Host => "host/infra", Mode::Ai => "ai/llm", Mode::Skills => "skills/n8n", Mode::Mobile => "mobile/binary", Mode::Container => "container-scan", Mode::Black => "black-box" };
    let target_s = cfg.target.clone();

    // ---- terminal setup FIRST: on a non-TTY this errors before we spawn any
    // live engagement, so we never detach a running task. ----
    terminal::enable_raw_mode()?;
    execute!(stdout(), terminal::EnterAlternateScreen)?;
    let term = Terminal::new(CrosstermBackend::new(stdout()))?;
    let mut io = CrosstermIo { term };
    let ui = Ui::new(&target_s, &models, mode_s);

    let task = tokio::spawn(async move {
        let reactive_host = cfg.reactive
            && !cfg.profile.as_deref().is_some_and(|p| p.starts_with("cloud"));
        match mode {
            Mode::White => harness::run_whitebox(cfg, &lib, &pool, tx).await,
            Mode::Grey => harness::run_greybox(cfg, &lib, &pool, tx).await,
            Mode::Host if reactive_host => harness::run_reactive(cfg, &lib, &pool, tx).await,
            Mode::Host => harness::run_host(cfg, &lib, &pool, tx).await,
            Mode::Ai => harness::pipeline::run_ai(cfg, &lib, &pool, tx).await,
            Mode::Skills => harness::pipeline::run_skills_audit(cfg, &lib, &pool, tx).await,
            Mode::Mobile => harness::run_mobile(cfg, &lib, &pool, tx).await,
            Mode::Container => harness::run_container(cfg, &lib, &pool, tx).await,
            Mode::Black if cfg.reactive => harness::run_reactive(cfg, &lib, &pool, tx).await,
            Mode::Black => harness::run(cfg, &lib, &pool, tx).await,
        }
    });

    let session = drive_tui_session(&mut io, ui, rx, task, cancel.clone()).await;
    finish_tui_session(
        &mut io,
        session,
        &workdir,
        cancel.load(Ordering::Relaxed),
        |code| eprintln!("  \x1b[1;31m⛔ RUN REFUSED\x1b[0m — {code}"),
        |p| println!("  report → {}", p.display()),
        |out| println!("  ✓ COMPLETE — {} · {}", crate::findings_summary(&out.findings), workdir.display()),
    )
}

trait TuiIo {
    fn draw(&mut self, ui: &Ui) -> anyhow::Result<()>;
    fn poll(&mut self) -> anyhow::Result<bool>;
    fn read(&mut self) -> anyhow::Result<Event>;
    fn leave_alt(&mut self) -> anyhow::Result<()>;
    fn disable_raw(&mut self) -> anyhow::Result<()>;
}

struct CrosstermIo {
    term: Terminal<CrosstermBackend<std::io::Stdout>>,
}

impl TuiIo for CrosstermIo {
    fn draw(&mut self, ui: &Ui) -> anyhow::Result<()> {
        draw(&mut self.term, ui)
    }
    fn poll(&mut self) -> anyhow::Result<bool> {
        Ok(event::poll(Duration::from_millis(120))?)
    }
    fn read(&mut self) -> anyhow::Result<Event> {
        Ok(event::read()?)
    }
    fn leave_alt(&mut self) -> anyhow::Result<()> {
        execute!(stdout(), terminal::LeaveAlternateScreen)?;
        Ok(())
    }
    fn disable_raw(&mut self) -> anyhow::Result<()> {
        terminal::disable_raw_mode()?;
        Ok(())
    }
}

#[derive(Default)]
struct TuiSessionResult {
    outcome: Option<harness::RunOutput>,
    error: Option<anyhow::Error>,
}

async fn drive_tui_session<I: TuiIo>(
    io: &mut I,
    mut ui: Ui,
    mut rx: tokio::sync::mpsc::Receiver<String>,
    task: tokio::task::JoinHandle<harness::RunOutput>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> TuiSessionResult {
    let mut task = Some(task);
    let mut outcome: Option<harness::RunOutput> = None;
    let mut error: Option<anyhow::Error> = None;
    'ui: loop {
        while let Ok(line) = rx.try_recv() { ui.ingest(line); }
        if outcome.is_none() && task.as_ref().is_some_and(|t| t.is_finished()) {
            let t = task.take().unwrap();
            match crate::classify_join(t.await) {
                crate::RunCompletion::Output(out) => {
                    ui.apply_outcome(&out);
                    outcome = Some(out);
                }
                crate::RunCompletion::Interrupted => {
                    error = Some(anyhow::anyhow!("TUI run task failed to join"));
                    break 'ui;
                }
            }
        }
        if let Err(e) = io.draw(&ui) { error = Some(e); break 'ui; }
        match io.poll() {
            Ok(true) => match io.read() {
                Ok(Event::Key(k)) => {
                    let ctrl_c = k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c');
                    match k.code {
                        KeyCode::Esc => { cancel.store(true, Ordering::Relaxed); if ui.done { break 'ui; } ui.paused = true; }
                        KeyCode::Char('c') if ctrl_c => { cancel.store(true, Ordering::Relaxed); if ui.done { break 'ui; } ui.paused = true; }
                        KeyCode::Enter => {
                            let line = std::mem::take(&mut ui.input);
                            if matches!(line.trim(), "quit" | "/quit" | "exit") && ui.done { break 'ui; }
                            let lines = ui.composer(&line);
                            if ui.paused { cancel.store(true, Ordering::Relaxed); }
                            for l in lines { ui.feed.push_back(l); }
                        }
                        KeyCode::Backspace => { ui.input.pop(); }
                        KeyCode::Char(c) => { ui.input.push(c); }
                        _ => {}
                    }
                }
                Ok(_) => {}
                Err(e) => { error = Some(e); break 'ui; }
            },
            Ok(false) => {}
            Err(e) => { error = Some(e); break 'ui; }
        }
    }
    if outcome.is_none() {
        if let Some(t) = task.take() {
            if !t.is_finished() { t.abort(); }
            match crate::classify_join(t.await) {
                crate::RunCompletion::Output(out) => {
                    ui.apply_outcome(&out);
                    outcome = Some(out);
                }
                crate::RunCompletion::Interrupted => {
                    if error.is_none() {
                        error = Some(anyhow::anyhow!("TUI run interrupted before producing a result"));
                    }
                }
            }
        } else if error.is_none() {
            error = Some(anyhow::anyhow!("TUI run interrupted before producing a result"));
        }
    }
    TuiSessionResult { outcome, error }
}

fn finish_tui_session<I: TuiIo, R, P, C>(
    io: &mut I,
    session: TuiSessionResult,
    workdir: &Path,
    cancelled: bool,
    on_refusal: R,
    on_report: P,
    on_complete: C,
) -> anyhow::Result<()>
where
    R: FnOnce(&str),
    P: FnOnce(&Path),
    C: FnOnce(&harness::RunOutput),
{
    let TuiSessionResult { outcome, error } = session;
    let denied_code = outcome.as_ref().and_then(|o| o.denied.clone());
    let mut denied_persist: Option<anyhow::Result<()>> = None;
    if let Some(code) = &denied_code {
        denied_persist = Some(crate::persist_denied_status(workdir, code).map_err(anyhow::Error::from));
    }

    let mut restore_err: Option<anyhow::Error> = None;
    if let Err(e) = io.leave_alt() {
        restore_err = Some(e);
    }
    match io.disable_raw() {
        Ok(()) => {}
        Err(e) => match restore_err.take() {
            Some(first) => restore_err = Some(anyhow::anyhow!("{first}; disable-raw-mode failed: {e}")),
            None => restore_err = Some(e),
        },
    }

    if let Some(code) = denied_code {
        let persist = denied_persist.unwrap();
        if let Some(err) = error {
            if let Some(re) = restore_err {
                let mut msg = format!("{err}; terminal restore failed: {re}");
                if let Err(pe) = &persist {
                    msg.push_str(&format!("; {}", crate::denial_persist_failure(&code, pe)));
                }
                return Err(anyhow::anyhow!(msg));
            }
            if let Err(pe) = &persist {
                return Err(anyhow::anyhow!(crate::denial_persist_failure(&code, pe)));
            }
            return Err(err);
        }
        if let Some(re) = restore_err {
            let mut msg = format!("{re}");
            if let Err(pe) = &persist {
                msg.push_str(&format!("; {}", crate::denial_persist_failure(&code, pe)));
            }
            return Err(anyhow::anyhow!(msg));
        }
        return match persist {
            Ok(()) => {
                on_refusal(&code);
                Err(anyhow::anyhow!(code))
            }
            Err(pe) => {
                let msg = crate::denial_persist_failure(&code, &pe);
                on_refusal(&msg);
                Err(anyhow::anyhow!(msg))
            }
        };
    }

    if let Some(err) = error {
        let _ = crate::write_status_checked(workdir, "interrupted", "");
        if let Some(re) = restore_err {
            return Err(anyhow::anyhow!("{err}; terminal restore failed: {re}"));
        }
        return Err(err);
    }
    if let Some(re) = restore_err {
        let _ = crate::write_status_checked(workdir, "interrupted", "");
        return Err(re);
    }
    let Some(out) = outcome else {
        let _ = crate::write_status_checked(workdir, "interrupted", "");
        return Err(anyhow::anyhow!("TUI run interrupted before producing a result"));
    };

    if let Ok(p) = harness::report::typst_report(&out.target, &out.findings, workdir) {
        on_report(&p);
    }
    let _ = crate::write_status_checked(workdir, if cancelled { "stopped" } else { "complete" }, "");
    on_complete(&out);
    Ok(())
}

fn sevstyle(s: &str) -> Style {
    match s {
        "Critical" => Style::new().fg(Color::Red).bold(),
        "High" => Style::new().fg(Color::Rgb(251, 146, 60)),
        "Medium" => Style::new().fg(Color::Yellow),
        "Low" => Style::new().fg(Color::Cyan),
        _ => Style::new().fg(Color::Gray),
    }
}

fn draw(term: &mut Terminal<CrosstermBackend<std::io::Stdout>>, ui: &Ui) -> anyhow::Result<()> {
    term.draw(|f| {
        let root = Layout::vertical([
            Constraint::Length(3), // header
            Constraint::Min(5),    // body
            Constraint::Length(3), // composer
        ]).split(f.area());

        // ── header ──
        let el = ui.started.elapsed().as_secs();
        let accent = Style::new().fg(Color::Rgb(139, 92, 246)).bold();
        let header = Line::from(vec![
            Span::styled(" 🧠 NeuroSploit ", accent),
            Span::raw(format!("│ {} ", ui.target)),
            Span::styled(format!("│ {} ", ui.mode), Style::new().fg(Color::Magenta)),
            Span::styled(format!("│ {} ", short_models(&ui.models)), Style::new().fg(Color::DarkGray)),
            Span::styled(format!("│ {} ", ui.phase), Style::new().fg(Color::Cyan)),
            Span::raw(format!("│ {:02}:{:02} ", el / 60, el % 60)),
            Span::styled(format!("│ {} findings ", ui.findings.len()), Style::new().fg(Color::Yellow)),
            Span::raw(format!("│ 🪙 {}/{} ${:.3} ", ui.tin, ui.tout, ui.cost)),
            if ui.paused { Span::styled("│ ⏸ stopping ", Style::new().fg(Color::Red)) } else { Span::raw("") },
        ]);
        f.render_widget(Paragraph::new(header).block(Block::default().borders(Borders::ALL)
            .title(" Mission Control ").border_style(accent)), root[0]);

        // ── body: feed | (findings / targets) ──
        let body = Layout::horizontal([Constraint::Percentage(60), Constraint::Percentage(40)]).split(root[1]);

        let feed_h = body[0].height.saturating_sub(2) as usize;
        let feed: Vec<ListItem> = ui.feed.iter().rev().take(feed_h).rev()
            .map(|l| ListItem::new(feed_span(l))).collect();
        f.render_widget(List::new(feed).block(Block::default().borders(Borders::ALL)
            .title(format!(" Activity{} ", if ui.filter_errors { " [errors]" } else { "" }))), body[0]);

        let right = Layout::vertical([Constraint::Percentage(60), Constraint::Percentage(40)]).split(body[1]);
        let finds: Vec<ListItem> = ui.findings.iter().rev().take(right[0].height.saturating_sub(2) as usize)
            .map(|(s, t, _)| ListItem::new(Line::from(vec![
                Span::styled(format!("[{s}] "), sevstyle(s)), Span::raw(t.clone())]))).collect();
        f.render_widget(List::new(finds).block(Block::default().borders(Borders::ALL)
            .title(format!(" Findings ({}) ", ui.findings.len()))), right[0]);

        let tg: Vec<ListItem> = ui.targets.iter()
            .map(|(h, st)| ListItem::new(format!("{st}  {h}"))).collect();
        f.render_widget(List::new(tg).block(Block::default().borders(Borders::ALL).title(" Targets ")), right[1]);

        // ── composer ──
        let hint = if ui.done { "engagement done — type quit/Esc to exit · summary" }
                   else { "composer (runner active): summary · pause · errors · clear · or a note" };
        let comp = Paragraph::new(Line::from(vec![
            Span::styled("› ", accent), Span::raw(&ui.input),
            Span::styled("▏", Style::new().fg(Color::Rgb(139, 92, 246))),
        ])).block(Block::default().borders(Borders::ALL).title(format!(" {hint} "))).wrap(Wrap { trim: false });
        f.render_widget(comp, root[2]);
    })?;
    Ok(())
}

fn short_models(m: &str) -> String {
    // show just the first model's name, compactly
    m.split(',').next().unwrap_or(m).split(':').next_back().unwrap_or(m).trim().to_string()
}

fn feed_span(l: &str) -> Line<'static> {
    let low = l.to_lowercase();
    let (color, s) = if l.starts_with("finding:") || l.contains("possible finding") { (Color::Yellow, l) }
        else if l.starts_with("notify:") || l.contains('🔔') { (Color::Cyan, l) }
        else if low.contains("fail") || low.contains("error") || l.starts_with('✗') { (Color::Red, l) }
        else if low.contains("exec:") || low.contains("command") || low.contains("curl") { (Color::Rgb(230, 180, 100), l) }
        else if low.contains("recon") || low.contains("vote") || low.contains("chain") { (Color::Cyan, l) }
        else { (Color::Gray, l) };
    Line::from(Span::styled(s.to_string(), Style::new().fg(color)))
}


#[cfg(test)]
struct FakeIo {
    fail_draw: Option<&'static str>,
    fail_poll: Option<&'static str>,
    fail_read: Option<&'static str>,
    fail_leave: Option<&'static str>,
    fail_disable: Option<&'static str>,
    observe_dir: Option<std::path::PathBuf>,
    observed_state_at_leave: Option<String>,
    drawn_phases: Vec<String>,
    calls: Vec<&'static str>,
}

#[cfg(test)]
impl FakeIo {
    fn ok() -> Self {
        FakeIo {
            fail_draw: None, fail_poll: None, fail_read: None,
            fail_leave: None, fail_disable: None,
            observe_dir: None, observed_state_at_leave: None,
            drawn_phases: Vec::new(), calls: Vec::new(),
        }
    }
    fn failing(which: &str) -> Self {
        let mut io = Self::ok();
        match which {
            "draw" => io.fail_draw = Some("injected draw failure"),
            "poll" => io.fail_poll = Some("injected poll failure"),
            "read" => io.fail_read = Some("injected read failure"),
            "leave" => io.fail_leave = Some("injected leave-alternate-screen failure"),
            "disable" => io.fail_disable = Some("injected disable-raw-mode failure"),
            other => panic!("unknown failure injection {other}"),
        }
        io
    }
}

#[cfg(test)]
impl TuiIo for FakeIo {
    fn draw(&mut self, ui: &Ui) -> anyhow::Result<()> {
        self.calls.push("draw");
        self.drawn_phases.push(ui.phase.clone());
        if let Some(e) = self.fail_draw { anyhow::bail!("{e}"); }
        Ok(())
    }
    fn poll(&mut self) -> anyhow::Result<bool> {
        self.calls.push("poll");
        if let Some(e) = self.fail_poll { anyhow::bail!("{e}"); }
        Ok(self.fail_read.is_some())
    }
    fn read(&mut self) -> anyhow::Result<Event> {
        self.calls.push("read");
        if let Some(e) = self.fail_read { anyhow::bail!("{e}"); }
        Ok(Event::Resize(0, 0))
    }
    fn leave_alt(&mut self) -> anyhow::Result<()> {
        self.calls.push("leave_alt");
        if let Some(dir) = &self.observe_dir {
            if let Ok(raw) = std::fs::read_to_string(dir.join("status.json")) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    self.observed_state_at_leave = v["state"].as_str().map(String::from);
                }
            }
        }
        if let Some(e) = self.fail_leave { anyhow::bail!("{e}"); }
        Ok(())
    }
    fn disable_raw(&mut self) -> anyhow::Result<()> {
        self.calls.push("disable_raw");
        if let Some(e) = self.fail_disable { anyhow::bail!("{e}"); }
        Ok(())
    }
}

#[cfg(test)]
fn completed_task(
    rt: &tokio::runtime::Runtime,
    out: harness::RunOutput,
) -> tokio::task::JoinHandle<harness::RunOutput> {
    rt.block_on(async move {
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = ready_tx.send(());
            out
        });
        // The task sends and returns in one poll; after receiving, it is complete.
        ready_rx.await.unwrap();
        tokio::task::yield_now().await;
        handle
    })
}

#[cfg(test)]
pub(crate) fn verify_sec004b_tui_error_ordering() {
    let code = "DENY_TARGET_OUTSIDE_GRANT: target has no host";
    let root = std::env::temp_dir().join(format!(
        "ns-sec004b-tui-err-{}-{}",
        std::process::id(),
        crate::now_ts_pub(),
    ));
    std::fs::create_dir_all(&root).unwrap();

    // Completed denied task + each pre-restore terminal failure separately.
    for inject in ["draw", "poll", "read"] {
        let dir = root.join(format!("pre-{inject}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keep.txt"), b"keep").unwrap();
        let out = harness::RunOutput {
            target: "http://".into(), workdir: dir.display().to_string(),
            denied: Some(code.into()), ..Default::default()
        };
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let task = completed_task(&runtime, out);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        drop(tx);
        let mut io = FakeIo::failing(inject);
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let session = runtime.block_on(drive_tui_session(
            &mut io,
            Ui::new("http://", "m", "Black"),
            rx,
            task,
            cancel,
        ));
        assert!(session.outcome.as_ref().and_then(|o| o.denied.as_deref()) == Some(code),
            "{inject}: completed denied task output was lost on the error path");
        assert!(session.error.is_some(), "{inject}: terminal failure must be returned");
        assert!(io.drawn_phases.iter().all(|p| !p.contains("complete")),
            "{inject}: UI claimed completion on failure: {:?}", io.drawn_phases);

        let refusal = std::cell::RefCell::new(None::<String>);
        let report = std::cell::Cell::new(false);
        let complete = std::cell::Cell::new(false);
        let mut restore_io = FakeIo::ok();
        let res = finish_tui_session(
            &mut restore_io, session, &dir, true,
            |c| *refusal.borrow_mut() = Some(c.to_string()),
            |_| report.set(true),
            |_| complete.set(true),
        );
        assert!(res.is_err(), "{inject}: failure drive must return error");
        assert!(!report.get() && !complete.get(), "{inject}: failure drive produced report/complete");
        assert!(refusal.borrow().is_none(), "{inject}: broken terminal must not claim refusal was displayed");
        let status: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("status.json")).unwrap()).unwrap();
        assert_eq!(status["state"], "denied", "{inject}: acquired denial not finalized");
        assert_eq!(status["reason"], code, "{inject}");
        assert!(dir.join("keep.txt").is_file(), "{inject}");
        for f in ["report.md", "report.json", "report.html", "report.pdf"] {
            assert!(!dir.join(f).exists(), "{inject}: wrote {f}");
        }
    }

    // Restoration failures with a completed denied task: persistence precedes restoration.
    for inject in ["leave", "disable"] {
        let dir = root.join(format!("restore-{inject}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keep.txt"), b"keep").unwrap();
        let out = harness::RunOutput {
            target: "http://".into(), workdir: dir.display().to_string(),
            denied: Some(code.into()), ..Default::default()
        };
        let mut io = FakeIo::failing(inject);
        io.observe_dir = Some(dir.clone());
        let refusal = std::cell::Cell::new(false);
        let report = std::cell::Cell::new(false);
        let complete = std::cell::Cell::new(false);
        let res = finish_tui_session(
            &mut io,
            TuiSessionResult { outcome: Some(out), error: None },
            &dir, true,
            |_| refusal.set(true), |_| report.set(true), |_| complete.set(true),
        );
        let e = res.expect_err("restoration failure must be an error");
        assert!(e.to_string().contains("injected"), "{inject}: {e}");
        assert_eq!(io.observed_state_at_leave.as_deref(), Some("denied"),
            "{inject}: denial must be finalized before fallible restoration");
        assert!(!refusal.get() && !report.get() && !complete.get(),
            "{inject}: broken terminal claimed refusal/report/complete");
        let status: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("status.json")).unwrap()).unwrap();
        assert_eq!(status["state"], "denied", "{inject}");
        assert_eq!(status["reason"], code, "{inject}");
        assert!(dir.join("keep.txt").is_file(), "{inject}");
        for f in ["report.md", "report.json", "report.html", "report.pdf"] {
            assert!(!dir.join(f).exists(), "{inject}: wrote {f}");
        }
    }

    // R4: denial status persistence failure remains non-success and exposes the failure.
    {
        let missing = root.join("missing-denied");
        let out = harness::RunOutput {
            target: "http://".into(), workdir: missing.display().to_string(),
            denied: Some(code.into()), ..Default::default()
        };
        let refusal = std::cell::RefCell::new(None::<String>);
        let report = std::cell::Cell::new(false);
        let complete = std::cell::Cell::new(false);
        let mut io = FakeIo::ok();
        let res = finish_tui_session(
            &mut io,
            TuiSessionResult { outcome: Some(out), error: None },
            &missing, true,
            |c| *refusal.borrow_mut() = Some(c.to_string()),
            |_| report.set(true),
            |_| complete.set(true),
        );
        let e = res.expect_err("persistence failure must be a non-success error");
        let msg = e.to_string();
        assert!(msg.contains(code) && msg.contains("denial status not persisted"), "{msg}");
        let shown = refusal.borrow().clone().unwrap_or_default();
        assert!(shown.contains(code) && shown.contains("denial status not persisted"),
            "refusal must expose persistence failure: {shown}");
        assert!(!report.get() && !complete.get());
        assert!(!missing.join("status.json").exists(), "persistence failure claimed a status file");
    }

    // Unfinished task producing no output: interruption/error, never denial or complete.
    {
        let dir = root.join("unfinished");
        std::fs::create_dir_all(&dir).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let task = runtime.spawn(async { std::future::pending::<harness::RunOutput>().await });
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        drop(tx);
        let mut io = FakeIo::failing("draw");
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let session = runtime.block_on(drive_tui_session(
            &mut io, Ui::new("http://", "m", "Black"), rx, task, cancel,
        ));
        assert!(session.outcome.is_none(), "unfinished task invented output");
        assert!(session.error.is_some(), "unfinished task must classify as interrupted/error");
        assert!(io.drawn_phases.iter().all(|p| !p.contains("complete")),
            "unfinished drive claimed complete phase: {:?}", io.drawn_phases);
        let refusal = std::cell::Cell::new(false);
        let report = std::cell::Cell::new(false);
        let complete = std::cell::Cell::new(false);
        let mut restore_io = FakeIo::ok();
        let res = finish_tui_session(
            &mut restore_io, session, &dir, false,
            |_| refusal.set(true), |_| report.set(true), |_| complete.set(true),
        );
        assert!(res.is_err(), "interrupted TUI run must return error");
        assert!(!refusal.get() && !report.get() && !complete.get());
        let status: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("status.json")).unwrap()).unwrap();
        assert_eq!(status["state"], "interrupted");
        assert_ne!(status["state"], "denied");
        assert_ne!(status["state"], "complete");
        for f in ["report.md", "report.json", "report.html", "report.pdf"] {
            assert!(!dir.join(f).exists(), "interrupted run wrote {f}");
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(test)]
pub(crate) fn verify_sec004b_tui_denial() {
    let code = "DENY_TARGET_OUTSIDE_GRANT: target has no host";
    let dir = std::env::temp_dir().join(format!(
        "ns-sec004b-tui-{}-{}",
        std::process::id(),
        crate::now_ts_pub(),
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("keep.txt"), b"keep").unwrap();
    let out = harness::RunOutput {
        target: "http://".into(),
        workdir: dir.display().to_string(),
        denied: Some(code.into()),
        ..Default::default()
    };

    let mut ui = Ui::new("http://", "m", "Black");
    ui.apply_outcome(&out);
    assert!(ui.done);
    assert!(ui.phase.contains("refused") && !ui.phase.contains("complete"), "phase: {}", ui.phase);
    let (_, target_state) = &ui.targets[0];
    assert!(!target_state.contains("done") && target_state.contains("refused"), "state: {target_state}");

    let refusal = std::cell::RefCell::new(Some(String::new()));
    let report_called = std::cell::Cell::new(false);
    let complete_called = std::cell::Cell::new(false);
    let mut io = FakeIo::ok();
    let session = TuiSessionResult { outcome: Some(out), error: None };
    let res = finish_tui_session(
        &mut io,
        session,
        &dir,
        true,
        |code| { *refusal.borrow_mut() = Some(code.to_string()); },
        |_| report_called.set(true),
        |_| complete_called.set(true),
    );
    assert!(res.is_err(), "denied TUI run must surface an error");
    assert_eq!(res.unwrap_err().to_string(), code);
    assert_eq!(refusal.borrow().as_deref(), Some(code));
    assert!(!report_called.get(), "denied TUI run generated/reported a report");
    assert!(!complete_called.get(), "denied TUI run claimed completion");
    let status: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("status.json")).unwrap()).unwrap();
    assert_eq!(status["state"], "denied");
    assert_eq!(status["reason"], code);
    for f in ["report.md", "report.json", "report.html", "report.pdf"] {
        assert!(!dir.join(f).exists(), "denied TUI run wrote {f}");
    }
    assert!(dir.join("keep.txt").is_file(), "denied TUI run removed workdir");
    let _ = std::fs::remove_dir_all(&dir);

    let src = include_str!("tui.rs");
    let finish = src.find("pub(crate) fn finish_tui_session").unwrap();
    let body = &src[finish..];
    let denied = body.find("if let Some(code) = denied_code").unwrap();
    let typst = body.find("typst_report(").unwrap();
    let complete_status = body.find("write_status_checked(workdir, if cancelled").unwrap();
    assert!(denied < typst, "denied branch must precede report generation");
    assert!(denied < complete_status, "denied branch must precede completion status");
    let persist = body.find("persist_denied_status").unwrap();
    let restore = body.find("io.leave_alt()").unwrap();
    assert!(persist < restore, "acquired denial must be finalized before terminal restoration");
}

#[test]
fn sec004b_tui_denial_ordering() {
    verify_sec004b_tui_denial();
}


#[test]
fn sec004b_tui_terminal_error_ordering() {
    verify_sec004b_tui_error_ordering();
}
