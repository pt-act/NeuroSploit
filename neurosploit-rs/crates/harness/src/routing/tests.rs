//! Unit tests for the routing event vocabulary: redaction, capping, and the
//! no-`key`-by-construction entry mask.

use super::*;
use crate::keyrotation::{Credential, KeyState};

#[test]
fn safe_text_redacts_and_caps() {
    let long = format!("run-{}", "A1".repeat(400));
    let out = safe_text(&long);
    assert!(out.chars().count() <= TEXT_CAP, "capped at {TEXT_CAP}");
    let secret = "https://user:CANARY-URLPASS-0123456789@host/x";
    assert!(!safe_text(secret).contains("CANARY-URLPASS"), "redacted: {}", safe_text(secret));
}

#[test]
fn entry_carries_only_the_mask_never_the_key() {
    let c = Credential {
        entry_id: "env:GROQ_API_KEY".to_string(),
        key: "CANARY-ENVVALUE-9876543210".to_string(),
        env: true,
        revision: 0,
        state: KeyState::Eligible,
    };
    let s = entry_json(Some(&c), Some("prev-id")).to_string();
    assert!(!s.contains("CANARY-ENVVALUE-9876543210"), "entry leaked the key: {s}");
    assert!(s.contains("env:GROQ_API_KEY"), "env pseudo-entry id is the variable name: {s}");
    assert!(s.contains("prev-id"), "the from-id rides the entry on rotation: {s}");
    assert_eq!(entry_json(None, None), Value::Null, "keyless is an explicit null");
}
