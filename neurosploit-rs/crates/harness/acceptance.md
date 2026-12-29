# SEC-016 — P0 acceptance gate (human mirror)

Static mirror of `web/test/acceptance.test.js` (SEC-016 v2.0.0, artifact C1). The gate is the
source of truth for status — this file carries no "last run" column and never changes with a
run. It maps each P0 finding to its gate subtest, the exact command that reproduces the check,
the expected output, and its owner spec. Report contract: the gate writes one stdout line
`P0_ACCEPTANCE_REPORT {"c1":…,"h14":…}` — exactly the 12 keys, all booleans.

**Tag gate:** v4.5.0 is taggable only with `h6=true` — i.e. after SEC-013a's allowlist seam
(`isAllowedIntegrationUrl` in `web/server.js` module.exports) is present and A9's HTTP probe
executes. A9 skips loudly (never silently green) only while the seam is absent (R1).

## Running the gate

```bash
cd web && npm run accept            # the gate alone: 12 rows + 12 FN controls + GC-1..GC-4
cd web && npm test                  # the gate runs inside the suite (test/*.test.js glob)
cd web && NEUROSPLOIT_ACCEPT_LIVE_RUST=1 npm run accept   # + live-cargo halves (R3)
cd neurosploit-rs && cargo test -p neurosploit-harness    # Rust authority (unchanged by the gate)
```

Per-row reproduction: `cd web && node --test --test-name-pattern "<gate subtest>" test/acceptance.test.js`.
Live-cargo halves run only when `NEUROSPLOIT_ACCEPT_LIVE_RUST=1` **and** `cargo` is on PATH;
otherwise they `t.skip()` loudly citing the test name and file:line (R3).

## The 12 assertions

| Finding | Gate subtest | Reproduction command | Expected output | Owner spec (GC-2) |
|---|---|---|---|---|
| C1 | `A1 — C1: console bind is loopback` | `cd web && node --test --test-name-pattern "A1 — C1" test/acceptance.test.js` | subtest green; `P0_ACCEPTANCE_REPORT` carries `"c1":true` — `server.address().address` ∈ {`127.0.0.1`, `::1`} and a real request through the bound address returns 200 | SEC-001 (approved) |
| C2 | `A2 — C2: cross-site writes refused` | `cd web && node --test --test-name-pattern "A2 — C2" test/acceptance.test.js` | `"c2":true` — non-JSON Content-Type → 415, `Origin: https://evil.example` → 403, `Host: evil.example` → 403, both repeated on the job-input route; the FP same-origin JSON write → 200 | SEC-002 (approved) |
| C3 | `A3 — C3: stored secrets masked at read` | `cd web && node --test --test-name-pattern "A3 — C3" test/acceptance.test.js` | `"c3":true` — seeded secret bytes absent from `GET /api/config/vault` and `GET /api/config/integrations` raw bodies; the non-secret field passes through intact | SEC-007b (approved) |
| H1 | `A4 — H1: run assets are neutral downloads` | `cd web && node --test --test-name-pattern "A4 — H1" test/acceptance.test.js` | `"h1":true` — every run asset and the c2 payloads route answer 200 + `application/octet-stream` + `attachment; filename="<sanitized basename>"` + nosniff + CSP, bytes identical to seed; the in-run symlink serves 200 | SEC-006 (approved) |
| H2 | `A5 — H2: config ids are server-authoritative` | `cd web && node --test --test-name-pattern "A5 — H2" test/acceptance.test.js` | `"h2":true` — repos/domains/networks each return a fresh UUID-v4 ≠ `body.id`; id-less create → 200 + UUID; fixture `app.js` has 0 dead-template markers and exactly 12 `onclick=` sites | SEC-006 (approved) |
| H3 | `A6 — H3: CRLF refused in launch parameters` | `cd web && node --test --test-name-pattern "A6 — H3" test/acceptance.test.js` | `"h3":true` — `\r\n` in mode, in the positional, and in the creds path each → 400; no injected line appears in any response | SEC-002 (approved) |
| H4 | `A7 — H4: mode/positional/path validated` | `cd web && node --test --test-name-pattern "A7 — H4" test/acceptance.test.js` | `"h4":true` — `mode:"mcp"` → 400 `unsupported mode`, `target:"--offline"` → 400 `must not start with -`, `creds:"/etc/passwd"` → 400; the clean `run` launch → 200 + id | SEC-002 (approved) |
| H5 | `A8 — H5: stdin allowlist on both input routes` | `cd web && node --test --test-name-pattern "A8 — H5" test/acceptance.test.js` | `"h5":true` — job route: `/proxy …` → 400 `command requires confirmation`, `/pause` → 200, smuggled `/status\n/proxy …` → 400 `invalid input line`, unlisted → 400; session route: `/pause` → 200, smuggled line and control byte → 400 | SEC-003 (approved) |
| H6 | `A9 — H6: integration URLs allowlisted (state-dependent)` | `cd web && node --test --test-name-pattern "A9 — H6" test/acceptance.test.js` | `"h6":true` when the seam is present — the HTTP surface and the seam agree on every hostile URL (both refuse); `validateIntegration` refuses with `url-not-allowed` before any fetch (zero transport, zero DNS); post-resolve private/empty/throwing resolutions refuse; the github fetch stays `https://api.github.com/user`; refused configs do not persist. Seam absent → loud `t.skip()` naming SEC-013a + the divergence, `"h6":false` (R1/GC-3) | SEC-013a (approved) |
| H8 | `A10 — H8: no shell in recon spawns` | `cd web && node --test --test-name-pattern "A10 — H8" test/acceptance.test.js` | `"h8":true` — the three funnel test names sit at `recon_funnel.rs:1015`, `:1105`, `:1197`; the `Command::new("sh")` site set is exactly {`phish/manager.rs:932`, `phish/manager.rs:942`, `toolbox/runner.rs:232`} each with its SEC-004 allowlist marker | SEC-004 (approved) |
| H13 | `A11 — H13: atomic state writes` | `cd web && node --test --test-name-pattern "A11 — H13" test/acceptance.test.js` | `"h13":true` — a lossless config write 200s and rotates `.bak`; a torn `repos.json` recovers the previous write from `.bak` (never the torn one); a partial `atomicWriteSync` throws and leaves the previous file intact (`readJson` = previous value) | SEC-014 (approved) |
| H14 | `A12 — H14: run cancel kills children` | `cd web && node --test --test-name-pattern "A12 — H14" test/acceptance.test.js` | `"h14":true` — both cancel tests exist in `recon_funnel.rs` (`cancelling_mid_recon_leaves_no_surviving_children`, `cancelling_mid_recon_pipe_kills_every_stage_descendant`); `spawn_guard.rs:253-255` carries `spawn_guarded` + `cmd.kill_on_drop(true);` | SEC-004 (approved) |

## True-negative matrix (28 mechanical verifiers)

**FN direction — a reverted fix must redden the gate (12 controls).** Each control copies the
fixture into mkdtemp, applies exactly one byte-precise revert (CONTROL-grep: the mutation
marker must occur exactly once before replacement), and asserts its own row turns false while
no other row does. Tracked files are never written.

| Control | Mutation (fixture copy only) | Reddens |
|---|---|---|
| `FN-c1` | default bind `host \|\| '127.0.0.1'` → `host \|\| '0.0.0.0'` | c1 |
| `FN-c2` | Origin-guard condition → `if (false)` | c2 |
| `FN-c3` | integrations GET returns raw entries (no `maskSecrets`) | c3 |
| `FN-h1` | run-asset `Content-Disposition: attachment` → `inline` | h1 |
| `FN-h2` | create honors `body.id \|\| crypto.randomUUID()` | h2 |
| `FN-h3` | `CONTROL_CHARS` class neutered (both CRLF layers: `guardString` + `guardReplText`) | h3 |
| `FN-h4` | positional leading-dash guard → `if (false)` | h4 |
| `FN-h5` | job stdin allowlist passes every command | h5 |
| `FN-h6` | stub seam `isAllowedIntegrationUrl: () => true` — A9 must switch from skip to executing and then redden against the real HTTP surface (a stub can never buy a green h6) | h6 |
| `FN-h8` | checker control: `findRustTest` must report `absent` for a deliberately wrong name (it cannot silently claim "found") | h8 |
| `FN-h13` | `.bak` rotation removed from `atomicWriteSync` | h13 |
| `FN-h14` | checker control: wrong cancel-test name reports `absent` | h14 |

**FP direction — the legit flow must stay green (12 controls).** Folded into the row probes:
A1 reachable bind (real request 200) · A2 well-formed write 200 · A3 non-secret round-trip ·
A4 byte-identical download + C6 symlink-inside 200 · A5 id-less create 200 · A6/A7 clean launch
200 · A8 `/pause` 200 on both routes · A10/A12 the fixed allowlisted-sh set stays exactly the
named set (nothing added, nothing dropped) · A11 lossless write. **A9-allow** (allowlisted host
authenticates) is cited to `web/test/integrations.test.js` FP-1..FP-4 and is NOT executed here —
hermeticity: the gate may not fetch external hosts.

**Gate-integrity controls.**

| Control | Check |
|---|---|
| `GC-1` | report shape: key set exactly `{c1,c2,c3,h1,h2,h3,h4,h5,h6,h8,h13,h14}`, all booleans, `h6` consistent with the A9 skip state (skipped ⇒ `h6=false`); the report line parses as exactly the 12 keys (R4: every `true` comes from a probe that ran) |
| `GC-2` | owner status: when `.agents/manifest.yml` is present, every row's owner spec is `approved` in it (the SEC-020 criterion-13 check, made real); manifest absent → loud skip (R2, never silent green, never fail) |
| `GC-3` | divergence: SEC-013a approved ∧ tree lacks the seam ⇒ A9 must be in loud-skip state with the divergence note; seam present ∧ A9 still skipped ⇒ red |
| `GC-4` | TN-1: probes reach production surfaces only (bound fixture HTTP or exported seams); the gate file imports node builtins only and requires the server only via the fixture copy; the probe module is under the mkdtemp root, never the live `web/server.js`; the gate contains no re-implemented guard |

Counts: 12 assertions · 12 FN controls · 12 FP controls (11 executed in-gate, A9-allow cited) ·
4 gate controls = **28 mechanical verifiers**.

## Live-cargo halves (R3, opt-in)

| Subtest | Cited test(s) | Command |
|---|---|---|
| `A10 live-cargo half (R3)` | `the_funnel_rejects_shell_programs_literal_variable_and_path_form` (`recon_funnel.rs:1015`) | `cd neurosploit-rs && cargo test -p neurosploit-harness the_funnel_rejects_shell_programs_literal_variable_and_path_form` |
| `A11-rust live-cargo half (R3)` | `write_atomic_rotates_bak_and_leaves_no_tmp` (`state.rs:147`), `load_json_recovers_corrupt_main_from_bak` (`:158`), `corrupt_both_is_quarantined_with_warning` (`:171`), `absent_state_is_fresh_and_quarantines_nothing` (`:204`), `torn_partial_tmp_never_yields_empty_history` (`:212`) | `cd neurosploit-rs && cargo test -p neurosploit-harness <test>` (each of the five) |
| `A12 live-cargo half (R3)` | `cancelling_mid_recon_leaves_no_surviving_children` (`recon_funnel.rs:1302`) | `cd neurosploit-rs && cargo test -p neurosploit-harness cancelling_mid_recon_leaves_no_surviving_children` |

## Citations and drift notes (static)

- The 17-field CRLF sweep stays in `web/test/repl-integrity.test.js:249` (cited, not duplicated).
- The A9 allow direction lives in `web/test/integrations.test.js` (SEC-013a owner suite).
- `web/package.json` `accept` reads `node --test test/acceptance.test.js` (package-relative) so
  the spec's acceptance command `cd web && npm run accept` works; the spec's C3 literal
  (`node --test web/test/acceptance.test.js`) is repo-root-relative and unrunnable under npm.
- Row-10 letter says "the two SEC-004-allowlisted ones"; the live tree carries exactly three
  `Command::new("sh")` sites, each with a SEC-004 allowlist marker — the gate asserts the
  three-site set named by A10's probe letter.
- Row-12 cites `recon_funnel.rs:1382` for the pipe-cancel test; the live function sits at
  `:1384` — A12 asserts presence (its letter) and the anchor drift is recorded in
  `.agents/sec016-implement-COMPLETION.md`.
