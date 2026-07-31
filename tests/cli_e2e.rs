//! End-to-end characterization tests that drive the compiled `h33-verify`
//! binary as a subprocess and pin its OBSERVED behavior: verdicts, the
//! exit-code contract, and fail-closed input validation.
//!
//! These tests are deliberately CHARACTERIZATION tests. They do NOT define
//! or alter what makes a receipt verify — that decision logic lives in
//! `report::verify_receipt` and `decode_substrate` and is left untouched.
//! They pin the binary's externally-observable contract so a future change
//! that silently alters an exit code, a verdict, or an error path is caught.
//!
//! Exit-code contract (as observed on v0.3.0 / commit b757026):
//!   0  — verdict PASS
//!   1  — verdict FAIL (bad Mode-1 binding, --data mismatch, decode failure,
//!        or verify-report signature failure)
//!   2  — input / IO error (missing file, bad hex, missing JSON field,
//!        non-JSON) — the fail-closed path: a malformed input is NEVER
//!        allowed to produce a PASS.
//!
//! The binary path is provided by Cargo via CARGO_BIN_EXE_<name>; the
//! per-test scratch dir is CARGO_TARGET_TMPDIR. No network, no fixtures
//! outside the repo.

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_h33-verify")
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture(rel: &str) -> PathBuf {
    manifest_dir().join("tests").join("fixtures").join(rel)
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    dir.join(name)
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str]) -> Run {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("failed to spawn h33-verify binary");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn write_scratch(name: &str, contents: &str) -> PathBuf {
    let p = scratch(name);
    std::fs::write(&p, contents).expect("write scratch file");
    p
}

fn stdout_json(r: &Run) -> serde_json::Value {
    serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("stdout was not JSON ({e}):\n{}", r.stdout))
}

// ---------------------------------------------------------------------------
// PASS path
// ---------------------------------------------------------------------------

#[test]
fn verify_real_production_receipt_passes_with_exit_0() {
    let f = fixture("real/production-anchor-2026-05-26.json");
    let r = run(&["verify", f.to_str().unwrap()]);
    assert_eq!(r.code, Some(0), "expected exit 0 (PASS); stderr:\n{}", r.stderr);
    let v = stdout_json(&r);
    assert_eq!(v["verdict"], "PASS");
    // Every deterministic check must be satisfied for a PASS.
    let checks = &v["deterministic_checks"];
    assert_eq!(checks["substrate_decodes"], true);
    assert_eq!(checks["version_byte_v1"], true);
    assert_eq!(checks["computation_type_recognized"], true);
    assert_eq!(checks["signing_message_matches_on_chain_hash"], true);
    assert_eq!(checks["receipt_length_42"], true);
    assert_eq!(checks["on_chain_hash_length_32"], true);
    // The honesty contract: a report always names what it did NOT prove.
    assert!(v["what_was_not_proven"].as_array().unwrap().len() >= 3);
}

#[test]
fn verify_with_matching_data_binds_fhe_commitment_and_passes() {
    let json = fixture("real/production-anchor-2026-05-26.json");
    let input = fixture("real/production-anchor-2026-05-26.input");
    let r = run(&[
        "verify",
        json.to_str().unwrap(),
        "--data",
        input.to_str().unwrap(),
    ]);
    assert_eq!(r.code, Some(0), "stderr:\n{}", r.stderr);
    let v = stdout_json(&r);
    assert_eq!(v["verdict"], "PASS");
    assert_eq!(v["optional_data_check"]["fhe_commitment_matches"], true);
}

#[test]
fn inspect_decodes_real_substrate_without_verifying() {
    let f = fixture("real/production-anchor-2026-05-26.json");
    let r = run(&["inspect", f.to_str().unwrap()]);
    assert_eq!(r.code, Some(0), "stderr:\n{}", r.stderr);
    let v = stdout_json(&r);
    assert_eq!(v["version"], 1);
    assert_eq!(v["computation_type"], "GenericFhe");
    // inspect does not render a verdict — it only decodes.
    assert!(v.get("verdict").is_none());
}

// ---------------------------------------------------------------------------
// FAIL path (exit 1) — the verifier doing its job
// ---------------------------------------------------------------------------

#[test]
fn verify_synthetic_receipt_fails_with_exit_1() {
    // Fixture whose on_chain_hash was chosen for shape, not as
    // SHA3-256(substrate). A correct verifier MUST reject it.
    let f = fixture("sample-receipt-generic.json");
    let r = run(&["verify", f.to_str().unwrap()]);
    assert_eq!(r.code, Some(1), "expected exit 1 (FAIL); stderr:\n{}", r.stderr);
    let v = stdout_json(&r);
    assert_eq!(v["verdict"], "FAIL");
    assert_eq!(
        v["deterministic_checks"]["signing_message_matches_on_chain_hash"],
        false
    );
}

#[test]
fn verify_with_wrong_data_fails_closed_on_fhe_commitment() {
    let json = fixture("real/production-anchor-2026-05-26.json");
    let wrong = write_scratch("wrong.input", "not the declared input");
    let r = run(&[
        "verify",
        json.to_str().unwrap(),
        "--data",
        wrong.to_str().unwrap(),
    ]);
    assert_eq!(r.code, Some(1), "expected FAIL when --data does not match");
    let v = stdout_json(&r);
    assert_eq!(v["verdict"], "FAIL");
    assert_eq!(v["optional_data_check"]["fhe_commitment_matches"], false);
}

#[test]
fn verify_valid_hex_but_wrong_length_substrate_fails() {
    // Hex is well-formed, so decoding to bytes succeeds; but the substrate is
    // not 58 bytes, so decode_substrate rejects it → FAIL, not an input error.
    let body = r#"{"on_chain_hash":"673c3412fa861f9a928761661ef1e6e4ee5eaf93da21516c5e0b3a7eee5416cc","receipt_hex":"012d26fc3f5b9a602ac67f116410005b9a42c9f6d7dac273cc1183c1e4137127a60000019e61524dd307","substrate_hex":"0102"}"#;
    let p = write_scratch("shortsub.json", body);
    let r = run(&["verify", p.to_str().unwrap()]);
    assert_eq!(r.code, Some(1), "expected exit 1 (FAIL) for short substrate");
    let v = stdout_json(&r);
    assert_eq!(v["verdict"], "FAIL");
    assert_eq!(v["deterministic_checks"]["substrate_decodes"], false);
}

// ---------------------------------------------------------------------------
// Fail-closed input validation (exit 2) — malformed input NEVER yields PASS
// ---------------------------------------------------------------------------

#[test]
fn missing_receipt_file_is_input_error_exit_2() {
    let missing = scratch("does-not-exist-xyz.json");
    let r = run(&["verify", missing.to_str().unwrap()]);
    assert_eq!(r.code, Some(2), "expected exit 2 for missing file");
    assert!(r.stderr.contains("could not read receipt"), "stderr:\n{}", r.stderr);
    assert!(r.stdout.trim().is_empty(), "no report should be emitted on input error");
}

#[test]
fn invalid_hex_is_input_error_exit_2() {
    let p = write_scratch(
        "badhex.json",
        r#"{"on_chain_hash":"ZZ","receipt_hex":"01","substrate_hex":"01"}"#,
    );
    let r = run(&["verify", p.to_str().unwrap()]);
    assert_eq!(r.code, Some(2), "expected exit 2 for invalid hex");
    assert!(r.stderr.contains("hex decode"), "stderr:\n{}", r.stderr);
}

#[test]
fn missing_required_field_is_input_error_exit_2() {
    let p = write_scratch("missfield.json", r#"{"on_chain_hash":"aa"}"#);
    let r = run(&["verify", p.to_str().unwrap()]);
    assert_eq!(r.code, Some(2), "expected exit 2 for missing field");
    assert!(r.stderr.contains("could not read receipt"), "stderr:\n{}", r.stderr);
}

#[test]
fn non_json_receipt_is_input_error_exit_2() {
    let p = write_scratch("notjson.json", "this is not json at all");
    let r = run(&["verify", p.to_str().unwrap()]);
    assert_eq!(r.code, Some(2), "expected exit 2 for non-JSON input");
}

// ---------------------------------------------------------------------------
// verify-report fail-closed
// ---------------------------------------------------------------------------

#[test]
fn verify_report_on_garbage_fails_closed() {
    let p = write_scratch("badreport.json", r#"{"garbage":true}"#);
    let r = run(&["verify-report", p.to_str().unwrap()]);
    assert_eq!(r.code, Some(1), "a non-report must not verify");
    assert!(
        r.stderr.contains("verification FAILED"),
        "stderr:\n{}",
        r.stderr
    );
}

// ---------------------------------------------------------------------------
// Round-trip: a signed report produced by this binary verifies with this
// binary (drives keygen + verify --signed-report + verify-report through an
// isolated identity file so no real user identity is touched).
// ---------------------------------------------------------------------------

#[test]
fn signed_report_roundtrip_through_the_binary() {
    let id_path = scratch("roundtrip-identity.json");
    // Best-effort clean slate for reruns.
    let _ = std::fs::remove_file(&id_path);

    let receipt = fixture("real/production-anchor-2026-05-26.json");
    let signed_path = scratch("attested.json");

    // Produce a signed report against an isolated identity file.
    let produce = run(&[
        "verify",
        receipt.to_str().unwrap(),
        "--signed-report",
        "--identity",
        id_path.to_str().unwrap(),
    ]);
    assert_eq!(produce.code, Some(0), "signing a PASS should exit 0; stderr:\n{}", produce.stderr);
    std::fs::write(&signed_path, &produce.stdout).unwrap();
    // Sanity: the signed envelope is JSON and carries a signature field-shape.
    let signed: serde_json::Value = serde_json::from_str(&produce.stdout)
        .expect("signed report must be JSON");
    assert!(signed.is_object());

    // Verify it back.
    let verify = run(&["verify-report", signed_path.to_str().unwrap()]);
    assert_eq!(verify.code, Some(0), "roundtrip verify-report should exit 0; stderr:\n{}", verify.stderr);
    let v = stdout_json(&verify);
    assert_eq!(v["signature_verified"], true);
    assert_eq!(v["report_verdict"], "PASS");
}

// Guard: the binary path Cargo handed us actually exists and is executable.
#[test]
fn binary_under_test_exists() {
    assert!(Path::new(bin()).exists(), "CARGO_BIN_EXE path missing: {}", bin());
}
