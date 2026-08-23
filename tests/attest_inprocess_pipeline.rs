//! End-to-end pipeline test for Wave 5A · P integration.
//!
//! Proves that `h33_verify::attest::run_attest` correctly threads the
//! in-process triple-PQ verdict from `inprocess_verify` through per-pillar
//! records and report-level counters — with a real manifest, real bundle
//! files on disk, and real ML-DSA-65 + FALCON-512 + SLH-DSA-128f signatures.
//!
//! Tests here explicitly do NOT touch the network: fixture manifests +
//! bundles live in a per-test temp directory and are referenced by
//! filesystem path (which `attest::fetch` reads directly, not via curl).

use h33_envelope::signing_policy::{
    PolicySignatureBundle, PolicySigner, TriplePqPolicy, TriplePqPolicySigner,
};
use h33_verify::attest::run_attest;
use h33_verify::inprocess_verify::InProcessTriplePqVerdict;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Per-test scratch dir under env::temp_dir(). Deterministic per-test
/// name so parallel test runs don't collide; cleaned at teardown.
fn scratch(test_name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "h33_verify_wave5a_p_{}_{}",
        test_name,
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir scratch");
    dir
}

fn write_json(path: &Path, value: &Value) {
    let bytes = serde_json::to_vec_pretty(value).expect("serialize");
    std::fs::write(path, bytes).expect("write fixture");
}

/// Build a real triple-PQ signed bundle payload for the given message.
fn signed_bundle_payload(message: &[u8]) -> (Value, PolicySignatureBundle) {
    let (signer, policy) = TriplePqPolicySigner::generate(
        TriplePqPolicy::POLICY_ID_V1,
        "pipeline-test-ml-dsa-65",
        "pipeline-test-falcon-512",
        "pipeline-test-slh-dsa-128f",
    )
    .expect("triple-PQ keygen");
    let sig_bundle = signer.sign_message(message).expect("sign");
    let pks = signer.export_verifying_key_bundle_hex(&policy);

    let payload = json!({
        "schema_version": "h33-pq-verified/pillar1-evidence-receipt/v1.0",
        "artifact_note": "wave5a-p pipeline fixture",
        "triple_pq_signature_bundle": {
            "policy_id": TriplePqPolicy::POLICY_ID_V1,
            "signed_message_hex": hex::encode(message),
            "verifying_keys": {
                "ml_dsa_65_hex": pks[0].1,
                "falcon_512_hex": pks[1].1,
                "slh_dsa_128f_hex": pks[2].1,
            },
            "signatures": {
                "ml_dsa_65_hex": hex::encode(&sig_bundle.components[0].bytes),
                "falcon_512_hex": hex::encode(&sig_bundle.components[1].bytes),
                "slh_dsa_128f_hex": hex::encode(&sig_bundle.components[2].bytes),
            }
        }
    });
    (payload, sig_bundle)
}

fn base_manifest(bundle_path: &Path, verifier_command: &str) -> Value {
    json!({
        "schema_version": "h33-pq-verified/attestation-manifest/v1.0",
        "cycle_id": "wave5a-p-pipeline-test",
        "standard": {
            "name": "H33-PQ Verified",
            "version": "v1.0",
            "url": "https://h33.ai/standards/post-quantum-verified/"
        },
        "issuer": {
            "name": "H33.ai, Inc.",
            "principal": "wave5a-p-test",
            "url": "https://h33.ai/"
        },
        "pillars": [{
            "pillar": 1,
            "name": "Evidence Receipt",
            "status": "VERIFIED",
            "bundle_url": format!("file://{}", bundle_path.display()),
            "verifier_command": verifier_command
        }]
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Success criterion 1 · existing shell-out path still works when the bundle
// does NOT carry the opt-in marker.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn shell_out_path_preserved_when_bundle_has_no_marker() {
    let dir = scratch("shell_out_preserved");
    let bundle_path = dir.join("bundle.json");
    // Bundle has no triple_pq_signature_bundle — the pre-Wave-5A shape.
    let bundle = json!({
        "schema_version": "h33-pq-verified/pillar1-evidence-receipt/v1.0",
        "artifact_note": "no-marker bundle — verifier_command remains the trust path"
    });
    write_json(&bundle_path, &bundle);

    let manifest_path = dir.join("manifest.json");
    write_json(
        &manifest_path,
        &base_manifest(&bundle_path, "external-verifier --strict"),
    );

    let (report, ok) = run_attest(
        manifest_path.to_str().unwrap(),
        "wave5a-p-pipeline-test",
    )
    .expect("run_attest");

    // Pillar's verifier_command field is intact — external trust path
    // available as before.
    assert_eq!(report.pillars.len(), 1);
    assert_eq!(
        report.pillars[0].verifier_command, "external-verifier --strict",
        "verifier_command must survive the wave 5A P integration",
    );
    // In-process verdict: NotApplicable (marker absent).
    match &report.pillars[0].in_process_triple_pq {
        Some(InProcessTriplePqVerdict::NotApplicable { .. }) => {}
        other => panic!(
            "bundle without marker MUST classify NotApplicable; got {other:?}",
        ),
    }
    // Report-level counters both zero: no in-process work happened.
    assert_eq!(report.in_process_triple_pq_verified, 0);
    assert_eq!(report.in_process_triple_pq_failed, 0);
    // Pillar verdict remains PASS (SHA3-384 hash + manifest VERIFIED
    // status + no failures).
    assert_eq!(report.pillars[0].verdict, "PASS");
    assert!(ok, "no-marker bundle path must not flip overall to FAIL");
}

// ─────────────────────────────────────────────────────────────────────────────
// Success criterion 2 · in-process triple-PQ path verifies a valid bundle.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn in_process_path_verifies_valid_bundle_end_to_end() {
    let dir = scratch("valid_bundle");
    let bundle_path = dir.join("bundle.json");
    let message = b"wave5a-p-pipeline-e2e-valid";
    let (payload, _sigs) = signed_bundle_payload(message);
    write_json(&bundle_path, &payload);

    let manifest_path = dir.join("manifest.json");
    write_json(
        &manifest_path,
        &base_manifest(&bundle_path, "h33-verify --version"),
    );

    let (report, ok) = run_attest(
        manifest_path.to_str().unwrap(),
        "wave5a-p-pipeline-test",
    )
    .expect("run_attest");

    match &report.pillars[0].in_process_triple_pq {
        Some(InProcessTriplePqVerdict::Verified {
            policy_id,
            signed_message_len_bytes,
            ..
        }) => {
            assert_eq!(policy_id, TriplePqPolicy::POLICY_ID_V1);
            assert_eq!(*signed_message_len_bytes, message.len());
        }
        other => panic!(
            "valid triple-PQ bundle MUST classify Verified end-to-end; got {other:?}",
        ),
    }
    assert_eq!(
        report.in_process_triple_pq_verified, 1,
        "report counter must reflect one in-process verification",
    );
    assert_eq!(report.in_process_triple_pq_failed, 0);
    assert_eq!(report.pillars[0].verdict, "PASS");
    // verifier_command still present — shell-out path untouched.
    assert_eq!(report.pillars[0].verifier_command, "h33-verify --version");
    assert!(ok);
}

// ─────────────────────────────────────────────────────────────────────────────
// Success criterion 3 · tampered bundle fails and flips pillar + overall
// verdict to FAIL. Fail-closed discipline: a bundle that offered the
// material cannot then decline to be trusted by it.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn tampered_bundle_flips_pillar_and_overall_to_fail() {
    let dir = scratch("tampered_bundle");
    let bundle_path = dir.join("bundle.json");
    let message = b"wave5a-p-pipeline-tamper";
    let (mut payload, _sigs) = signed_bundle_payload(message);
    // Flip the first hex nibble of the ML-DSA-65 signature.
    let sig_hex = payload["triple_pq_signature_bundle"]["signatures"]["ml_dsa_65_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let mut chars: Vec<char> = sig_hex.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    let tampered: String = chars.into_iter().collect();
    payload["triple_pq_signature_bundle"]["signatures"]["ml_dsa_65_hex"] =
        Value::String(tampered);
    write_json(&bundle_path, &payload);

    let manifest_path = dir.join("manifest.json");
    write_json(
        &manifest_path,
        &base_manifest(&bundle_path, "h33-verify --version"),
    );

    let (report, ok) = run_attest(
        manifest_path.to_str().unwrap(),
        "wave5a-p-pipeline-test",
    )
    .expect("run_attest");

    assert!(
        matches!(
            report.pillars[0].in_process_triple_pq,
            Some(InProcessTriplePqVerdict::Failed { .. }),
        ),
        "tampered bundle MUST classify Failed; got {:?}",
        report.pillars[0].in_process_triple_pq,
    );
    assert_eq!(report.in_process_triple_pq_verified, 0);
    assert_eq!(
        report.in_process_triple_pq_failed, 1,
        "failure counter must fire",
    );
    assert_eq!(
        report.pillars[0].verdict, "FAIL",
        "tamper MUST flip pillar verdict to FAIL",
    );
    assert_eq!(
        report.overall, "FAIL",
        "tamper MUST flip overall verdict to FAIL",
    );
    assert!(!ok, "run_attest ok flag must be false on any FAIL");
}

// ─────────────────────────────────────────────────────────────────────────────
// Success criterion 4 · result is replayable/deterministic across two
// independent run_attest invocations against the same fixtures.
// ─────────────────────────────────────────────────────────────────────────────
#[test]
fn pipeline_verdict_is_replayable_across_runs() {
    let dir = scratch("replay_deterministic");
    let bundle_path = dir.join("bundle.json");
    let message = b"wave5a-p-pipeline-replay";
    let (payload, _sigs) = signed_bundle_payload(message);
    write_json(&bundle_path, &payload);

    let manifest_path = dir.join("manifest.json");
    write_json(
        &manifest_path,
        &base_manifest(&bundle_path, "h33-verify --version"),
    );

    let (report_a, ok_a) = run_attest(
        manifest_path.to_str().unwrap(),
        "wave5a-p-pipeline-test",
    )
    .expect("run_attest a");
    let (report_b, ok_b) = run_attest(
        manifest_path.to_str().unwrap(),
        "wave5a-p-pipeline-test",
    )
    .expect("run_attest b");

    assert_eq!(ok_a, ok_b);
    assert_eq!(
        report_a.pillars[0].in_process_triple_pq,
        report_b.pillars[0].in_process_triple_pq,
        "in-process verdict MUST be deterministic across runs",
    );
    assert_eq!(
        report_a.in_process_triple_pq_verified,
        report_b.in_process_triple_pq_verified,
    );
    assert_eq!(
        report_a.in_process_triple_pq_failed,
        report_b.in_process_triple_pq_failed,
    );

    // Report top-level fields depend on runtime inputs — but for the
    // in-process verdict layer specifically, the JSON must match.
    let a_verdict = serde_json::to_string(&report_a.pillars[0].in_process_triple_pq).unwrap();
    let b_verdict = serde_json::to_string(&report_b.pillars[0].in_process_triple_pq).unwrap();
    assert_eq!(
        a_verdict, b_verdict,
        "serialized in-process verdict must be byte-identical across replays",
    );
}
