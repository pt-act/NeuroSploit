//! SEC-004a shell-surface gate scanner (A1/A2/B/C) over real source trees.

use std::path::{Path, PathBuf};

const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "ash"];

const MIGRATED_FILES: &[&str] = &[
    "pipeline.rs",
    "reactive_bridge.rs",
    "credtest.rs",
    "privesc.rs",
    "jwt_probe.rs",
    "nday_restore.rs",
    "kernel_recon.rs",
    "svc_probe.rs",
    "winbin_harvest.rs",
    "re_tools.rs",
    "dns_probe.rs",
    "ssl_probe.rs",
    "cloud_probe.rs",
    "graphql_probe.rs",
];

fn gate_tokens() -> Vec<String> {
    vec![
        concat!("recon_", "tool_timed").to_string(),
        concat!("run_shell", "_group").to_string(),
        concat!("fn recon", "_tool").to_string(),
    ]
}

fn a2_patterns() -> Vec<String> {
    vec![
        concat!(".wr", "ap(").to_string(),
        concat!(".ex", "ec(").to_string(),
        concat!(".ins", "tall(").to_string(),
    ]
}

fn rs_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect(root, &mut out);
    out.sort();
    out
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct A1Hit {
    pub file: String,
    pub line: usize,
    pub spelling: String,
    pub marker: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LineHit {
    pub file: String,
    pub line: usize,
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CHit {
    pub file: String,
    pub line: usize,
    pub call: &'static str,
    pub value: String,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct GateReport {
    pub a1: Vec<A1Hit>,
    pub a2: Vec<LineHit>,
    pub b: Vec<LineHit>,
    pub c: Vec<CHit>,
}

impl GateReport {
    pub fn flag_count(&self) -> usize {
        self.a1.len() + self.a2.len() + self.b.len() + self.c.len()
    }
}

fn scan_a1(root: &Path, files: &[PathBuf], report: &mut GateReport) {
    for p in files {
        let Ok(text) = std::fs::read_to_string(p) else { continue };
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            for shell in SHELLS {
                let spelling = format!("Command::new(\"{shell}\")");
                if line.contains(&spelling) {
                    let marker = i > 0
                        && lines[i - 1]
                            .trim_start()
                            .starts_with("// SEC-004 allowlist:");
                    report.a1.push(A1Hit {
                        file: rel(root, p),
                        line: i + 1,
                        spelling,
                        marker,
                    });
                }
            }
        }
    }
}

fn scan_a2(root: &Path, files: &[PathBuf], report: &mut GateReport) {
    for p in files {
        if !MIGRATED_FILES.iter().any(|m| p.file_name().and_then(|f| f.to_str()) == Some(*m)) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(p) else { continue };
        for (i, line) in text.lines().enumerate() {
            for pat in a2_patterns() {
                if line.contains(&pat) {
                    report.a2.push(LineHit {
                        file: rel(root, p),
                        line: i + 1,
                        token: pat.clone(),
                    });
                }
            }
        }
    }
}

fn scan_b(root: &Path, files: &[PathBuf], report: &mut GateReport) {
    let tokens = gate_tokens();
    for p in files {
        let Ok(text) = std::fs::read_to_string(p) else { continue };
        for (i, line) in text.lines().enumerate() {
            for tok in &tokens {
                if line.contains(tok) {
                    report.b.push(LineHit {
                        file: rel(root, p),
                        line: i + 1,
                        token: tok.clone(),
                    });
                }
            }
        }
    }
}

fn scan_doc(doc: &Path) -> Vec<LineHit> {
    let Ok(text) = std::fs::read_to_string(doc) else { return Vec::new() };
    let tokens = gate_tokens();
    let mut hits = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for tok in &tokens {
            if line.contains(tok) {
                hits.push(LineHit {
                    file: doc.display().to_string(),
                    line: i + 1,
                    token: tok.clone(),
                });
            }
        }
    }
    hits
}

fn scan_c(root: &Path, files: &[PathBuf], report: &mut GateReport) -> Vec<CHit> {
    let mut hits = Vec::new();
    for p in files {
        let Ok(text) = std::fs::read_to_string(p) else { continue };
        let file = rel(root, p);

        for (idx, args) in find_calls(&text, "recon_exec") {
            if let Some(arg) = args.get(1) {
                if let Some(lit) = string_literal(arg.trim()) {
                    if is_shell_literal(&lit) {
                        hits.push(CHit {
                            file: file.clone(),
                            line: line_of(&text, idx),
                            call: "recon_exec",
                            value: lit,
                        });
                    }
                }
            }
        }
        for (idx, args) in find_calls(&text, "recon_pipe") {
            if let Some(stages) = args.get(1) {
                for lit in stage_program_literals(stages) {
                    if is_shell_literal(&lit) {
                        hits.push(CHit {
                            file: file.clone(),
                            line: line_of(&text, idx),
                            call: "recon_pipe",
                            value: lit,
                        });
                    }
                }
            }
        }
        for (idx, args) in find_calls(&text, "exec_argv") {
            if let Some(argv) = args.first() {
                for lit in argv_first_literals(argv) {
                    if is_shell_literal(&lit) {
                        hits.push(CHit {
                            file: file.clone(),
                            line: line_of(&text, idx),
                            call: "exec_argv",
                            value: lit,
                        });
                    }
                }
            }
        }
    }
    report.c.extend(hits.clone());
    hits
}

fn is_shell_literal(v: &str) -> bool {
    crate::exec_boundary::is_shell_basename(v)
}

fn line_of(src: &str, idx: usize) -> usize {
    src[..idx].bytes().filter(|b| *b == b'\n').count() + 1
}

fn string_literal(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.first() != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 1;
    while i < b.len() {
        match b[i] {
            b'"' => return (i + 1 == b.len()).then_some(out),
            b'\\' => {
                i += 1;
                if i >= b.len() {
                    return None;
                }
                out.push(match b[i] {
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'\\' => '\\',
                    b'"' => '"',
                    other => other as char,
                });
            }
            other => out.push(other as char),
        }
        i += 1;
    }
    None
}

fn stage_program_literals(arg: &str) -> Vec<String> {
    let b = arg.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'(' {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < b.len() && b[j] == b'"' {
                if let Some((lit, end)) = quoted_at(arg, j) {
                    let rest = arg[end..].trim_start();
                    if rest.starts_with(',') {
                        out.push(lit);
                    }
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn quoted_at(s: &str, start: usize) -> Option<(String, usize)> {
    let b = s.as_bytes();
    if b.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < b.len() {
        match b[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                if i >= b.len() {
                    return None;
                }
                out.push(match b[i] {
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'\\' => '\\',
                    b'"' => '"',
                    other => other as char,
                });
            }
            other => out.push(other as char),
        }
        i += 1;
    }
    None
}

fn argv_first_literals(arg: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut s = arg.trim();
    while let Some(rest) = s.strip_prefix('&') {
        s = rest.trim_start();
    }
    if let Some(rest) = s.strip_prefix('[') {
        let rest = rest.trim_start();
        if rest.starts_with('"') {
            if let Some((lit, _)) = quoted_at(rest, 0) {
                out.push(lit);
            }
        }
    }
    // Vec/array construction that still carries an explicit literal first element.
    if s.contains("vec![") || s.contains("Vec::from([") || s.contains("to_vec()") {
        if !out.is_empty() {
            return out;
        }
    }
    out
}

/// Find calls to `ident(...)` ignoring comments and string literals in the
/// search pass, then split the top-level arguments of each balanced call.
fn find_calls(src: &str, ident: &str) -> Vec<(usize, Vec<String>)> {
    let b = src.as_bytes();
    let ib = ident.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            }
            b'"' => {
                i = skip_string(src, i);
            }
            b'\'' => {
                i = skip_char_or_lifetime(b, i);
            }
            _ => {
                let boundary = i == 0
                    || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
                if boundary && b[i..].starts_with(ib) {
                    let after = i + ib.len();
                    let after_boundary = after >= b.len()
                        || !(b[after].is_ascii_alphanumeric() || b[after] == b'_');
                    if after_boundary {
                        let mut j = after;
                        while j < b.len() && (b[j] as char).is_ascii_whitespace() {
                            j += 1;
                        }
                        if j < b.len() && b[j] == b'(' {
                            if let Some((args, end)) = parse_args(src, j) {
                                out.push((i, args));
                                i = end;
                                continue;
                            }
                        }
                    }
                }
                i += 1;
            }
        }
    }
    out
}

fn skip_string(src: &str, start: usize) -> usize {
    let b = src.as_bytes();
    let mut i = start + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    b.len()
}

fn skip_char_or_lifetime(b: &[u8], start: usize) -> usize {
    if start + 2 < b.len() && b[start + 1] == b'\\' {
        let mut i = start + 2;
        while i < b.len() && b[i] != b'\'' {
            i += 1;
        }
        return (i + 1).min(b.len());
    }
    if start + 2 < b.len() && b[start + 2] == b'\'' {
        return start + 3;
    }
    start + 1
}

fn parse_args(src: &str, open: usize) -> Option<(Vec<String>, usize)> {
    let b = src.as_bytes();
    let mut i = open + 1;
    let mut start = i;
    let mut paren = 1usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut args = Vec::new();
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
            }
            b'"' => i = skip_string(src, i),
            b'\'' => i = skip_char_or_lifetime(b, i),
            b'(' => {
                paren += 1;
                i += 1;
            }
            b')' => {
                paren -= 1;
                if paren == 0 {
                    let tail = src[start..i].trim();
                    if !tail.is_empty() || !args.is_empty() {
                        args.push(tail.to_string());
                    }
                    return Some((args, i + 1));
                }
                i += 1;
            }
            b'[' => {
                bracket += 1;
                i += 1;
            }
            b']' => {
                bracket = bracket.saturating_sub(1);
                i += 1;
            }
            b'{' => {
                brace += 1;
                i += 1;
            }
            b'}' => {
                brace = brace.saturating_sub(1);
                i += 1;
            }
            b',' if paren == 1 && bracket == 0 && brace == 0 => {
                args.push(src[start..i].trim().to_string());
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

pub(crate) fn scan_tree(root: &Path) -> GateReport {
    let files = rs_files(root);
    let mut report = GateReport::default();
    scan_a1(root, &files, &mut report);
    scan_a2(root, &files, &mut report);
    scan_b(root, &files, &mut report);
    scan_c(root, &files, &mut report);
    report
}

fn harness_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn nday_doc() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../agents_md/infra/nday_exploit_verification.md")
}

#[test]
fn the_shell_surface_gate_matches_the_allowlist() {
    let root = harness_src();
    let report = scan_tree(&root);
    assert_eq!(report.a2, Vec::new(), "A2 migrated modules must be free of shell-bearing sandbox APIs");
    assert_eq!(report.b, Vec::new(), "B stale funnel names must be absent from harness source");
    assert_eq!(report.c, Vec::new(), "C program positions must contain no shell literals");

    let mut rows: Vec<(String, String, bool)> = report
        .a1
        .iter()
        .map(|h| (h.file.clone(), h.spelling.clone(), h.marker))
        .collect();
    rows.sort();
    let mut expected = vec![
        ("phish/manager.rs".to_string(), "Command::new(\"sh\")".to_string(), true),
        ("phish/manager.rs".to_string(), "Command::new(\"sh\")".to_string(), true),
        ("toolbox/runner.rs".to_string(), "Command::new(\"sh\")".to_string(), true),
    ];
    expected.sort();
    assert_eq!(rows, expected, "A1 allowlist must be exactly the 3 marked sh spawns");
    assert_eq!(report.a1.len(), 3);
    assert!(report.a1.iter().all(|h| h.marker), "every allowlisted line carries its marker");
    let files: std::collections::BTreeSet<&str> = report.a1.iter().map(|h| h.file.as_str()).collect();
    assert_eq!(files.len(), 2, "exactly two allowlisted files");
}

#[test]
fn the_shell_surface_gate_flags_bash_sandbox_exec_and_funnel_shell_calls_in_a_migrated_module() {
    let dir = std::env::temp_dir().join(format!("ns-sec004a-gate-{}", crate::types::RunId::generate()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let cmd_new_bash = concat!("Command::new(\"", "ba", "sh", "\")");
    let sb_exec = concat!("sb.", "ex", "ec(", "\"x\")");
    let exec_sh = concat!("recon_", "exec", "(&cfg, \"", "s", "h", "\", &[\"-c\", \"id\"])");
    let pipe_bash = concat!("recon_", "pipe", "(&cfg, &[(\"", "ba", "sh", "\", vec![])], None)");
    let argv_dash = concat!("exec_argv", "(&[\"/bin/", "da", "sh", "\"], &[], None)");
    let fixture = format!(
        "fn planted(cfg: &RunConfig, sb: &Sandbox) {{\n    {cmd_new_bash};\n    {sb_exec};\n    {exec_sh};\n    {pipe_bash};\n    {argv_dash};\n}}\n"
    );
    std::fs::write(dir.join("pipeline.rs"), fixture).unwrap();

    let report = scan_tree(&dir);
    assert!(report.a1.iter().any(|h| h.file == "pipeline.rs" && h.spelling == "Command::new(\"bash\")"));
    assert!(report.a2.iter().any(|h| h.file == "pipeline.rs" && h.token == concat!(".ex", "ec(")));
    assert!(report.c.iter().any(|h| h.call == "recon_exec" && h.value == "sh"));
    assert!(report.c.iter().any(|h| h.call == "recon_pipe" && h.value == "bash"));
    assert!(report.c.iter().any(|h| h.call == "exec_argv" && h.value == "/bin/dash"));
    assert_eq!(report.flag_count(), 5, "all five planted shell shapes must be flagged: {report:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_stale_funnel_names_remain_in_harness_source() {
    let root = harness_src();
    let report = scan_tree(&root);
    assert_eq!(report.b, Vec::new(), "gate-B source scan over real harness source");

    let doc = nday_doc();
    assert!(doc.is_file(), "documentation row exists at {}", doc.display());
    assert_eq!(scan_doc(&doc), Vec::new(), "gate-B location-exact doc row");

    let dir = std::env::temp_dir().join(format!("ns-sec004a-stale-{}", crate::types::RunId::generate()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let planted = concat!("recon_", "tool", "_timed");
    std::fs::write(dir.join("stale.rs"), format!("fn x() {{ {planted}(\"x\"); }}\n")).unwrap();
    let doc_fixture = dir.join("doc.md");
    let other = concat!("run_shell", "_group");
    std::fs::write(&doc_fixture, format!("use {other} here\n")).unwrap();
    let fresh = scan_tree(&dir);
    assert_eq!(fresh.b.len(), 1, "planted stale token flagged in fixture source");
    assert!(!scan_doc(&doc_fixture).is_empty(), "planted stale token flagged in fixture doc");
    let _ = std::fs::remove_dir_all(&dir);
}

fn test_module_ranges(src: &str) -> Vec<(usize, usize)> {
    let b = src.as_bytes();
    let pat = b"#[cfg(test)]";
    let mut out = Vec::new();
    let mut search = 0usize;
    while let Some(found) = b[search..].windows(pat.len()).position(|w| w == pat) {
        let attr = search + found;
        let mut i = attr + pat.len();
        while i < b.len() {
            match b[i] {
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    i += 2;
                    while i < b.len() && b[i] != b'\n' { i += 1; }
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; }
                    i = (i + 2).min(b.len());
                }
                b'"' => i = skip_string(src, i),
                b'\'' => i = skip_char_or_lifetime(b, i),
                b'{' => break,
                _ => i += 1,
            }
        }
        if i >= b.len() || b[i] != b'{' {
            search = attr + pat.len();
            continue;
        }
        let open = i;
        let mut depth = 0usize;
        while i < b.len() {
            match b[i] {
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    i += 2;
                    while i < b.len() && b[i] != b'\n' { i += 1; }
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; }
                    i = (i + 2).min(b.len());
                }
                b'"' => i = skip_string(src, i),
                b'\'' => i = skip_char_or_lifetime(b, i),
                b'{' => { depth += 1; i += 1; }
                b'}' => {
                    depth -= 1;
                    i += 1;
                    if depth == 0 { break; }
                }
                _ => i += 1,
            }
        }
        out.push((open, i));
        search = i;
    }
    out
}

#[test]
fn test_modules_have_no_literal_gate_tokens() {
    let root = harness_src();
    let files = rs_files(&root);
    let mut violations = Vec::new();
    let spawn_tokens: Vec<String> = SHELLS
        .iter()
        .map(|s| format!("Command::new(\"{s}\")"))
        .collect();
    let b_tokens = gate_tokens();
    for p in &files {
        let Ok(text) = std::fs::read_to_string(p) else { continue };
        let ranges = test_module_ranges(&text);
        if ranges.is_empty() {
            continue;
        }
        let mut offset = 0usize;
        for (i, line) in text.lines().enumerate() {
            let in_test = ranges.iter().any(|(a, e)| offset >= *a && offset < *e);
            if in_test {
                for tok in spawn_tokens.iter().chain(b_tokens.iter()) {
                    if line.contains(tok) {
                        violations.push(format!("{}:{} literal {tok}", rel(&root, p), i + 1));
                    }
                }
            }
            offset += line.len() + 1;
        }
    }
    assert!(violations.is_empty(), "fixture token rule violated: {violations:?}");
    let report = scan_tree(&root);
    assert!(report.c.is_empty(), "C literal program-position tokens must be concat-assembled: {:?}", report.c);
}
