//! Program-boundary predicates shared by sandbox and funnel exec paths.
//!
//! These are pure string predicates with no spawn and no filesystem access.
//! The shell and wrapper sets are closed lists; a program that names a shell
//! or a dispatch wrapper is rejected at the argv boundary, never executed.

/// Shell basenames rejected at the argv boundary.
pub(crate) fn is_shell_basename(p: &str) -> bool {
    let Some(base) = basename(p) else { return false; };
    matches!(
        base.as_str(),
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" | "csh" | "tcsh" | "ash"
    )
}

/// Shell-dispatch wrapper basenames rejected at the argv boundary.
pub(crate) fn is_exec_wrapper_basename(p: &str) -> bool {
    let Some(base) = basename(p) else { return false; };
    matches!(
        base.as_str(),
        "busybox"
            | "doas"
            | "env"
            | "nohup"
            | "proxychains"
            | "proxychains4"
            | "setsid"
            | "stdbuf"
            | "sudo"
            | "time"
            | "timeout"
            | "xargs"
    )
}

fn basename(p: &str) -> Option<String> {
    std::path::Path::new(p)
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_lowercase())
}

/// `^[A-Za-z0-9._+-]{1,64}$` — bare program name accepted by argv exec.
pub(crate) fn safe_program(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 64
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Absolute path, no NUL, <= 4096 bytes, no `..` component.
pub(crate) fn safe_program_path(p: &str) -> bool {
    p.starts_with('/')
        && !p.contains('\0')
        && p.len() <= 4096
        && !p.split('/').any(|c| c == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_basenames_are_closed_and_match_paths() {
        for s in ["sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "ash"] {
            assert!(is_shell_basename(s), "{s}");
            assert!(is_shell_basename(&format!("/bin/{s}")), "/bin/{s}");
        }
        assert!(!is_shell_basename("shred"));
        assert!(!is_shell_basename("nmap"));
        assert!(!is_shell_basename("${SHELL}"));
        for s in ["SH", "Bash", "/bin/SH", "/usr/bin/DASH"] {
            assert!(is_shell_basename(s), "case-insensitive {s}");
        }
        assert!(is_shell_basename("sh/"));
    }

    #[test]
    fn wrapper_set_is_the_closed_twelve_names() {
        let all = [
            "busybox", "doas", "env", "nohup", "proxychains", "proxychains4",
            "setsid", "stdbuf", "sudo", "time", "timeout", "xargs",
        ];
        for w in all {
            assert!(is_exec_wrapper_basename(w), "{w}");
            assert!(is_exec_wrapper_basename(&format!("/usr/bin/{w}")), "/usr/bin/{w}");
        }
        // `constraints.rs`'s 8 wrappers are a strict subset.
        for w in ["sudo", "env", "nohup", "time", "timeout", "xargs", "proxychains", "proxychains4"] {
            assert!(is_exec_wrapper_basename(w));
        }
        assert!(!is_exec_wrapper_basename("envsubst"));
        assert!(!is_exec_wrapper_basename("nmap"));
        for w in ["ENV", "/usr/bin/Xargs", "Sudo", "PROXYCHAINS4"] {
            assert!(is_exec_wrapper_basename(w), "case-insensitive {w}");
        }
    }

    #[test]
    fn safe_program_and_path_bounds() {
        assert!(safe_program("nmap"));
        assert!(safe_program("sqlmap.py"));
        assert!(safe_program("a+b-c_d.e"));
        assert!(!safe_program(""));
        assert!(!safe_program("a/b"));
        assert!(!safe_program("a b"));
        assert!(!safe_program("$SHELL"));
        assert!(!safe_program(&"a".repeat(65)));

        assert!(safe_program_path("/usr/bin/nmap"));
        assert!(!safe_program_path("usr/bin/nmap"));
        assert!(!safe_program_path("/usr/bin/../bin/nmap"));
        assert!(!safe_program_path("/usr/bin/nul\0"));
        assert!(!safe_program_path(&format!("/{}", "a".repeat(4096))));
    }
}
