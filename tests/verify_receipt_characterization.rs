//! Characterization tests for `report::verify_receipt` — the function that
//! assembles the full verification report and computes the PASS/FAIL verdict.
//!
//! Its component functions (`decode_substrate`, `signing_message`, `sha3_256`)
//! are covered elsewhere, but the report-ASSEMBLY logic — which booleans gate
//! the verdict, and the exact "what was proven / not proven" disclosure — had
//! no direct test. These tests PIN that observed contract. They intentionally
//! do not change the decision logic; if a future edit alters which conditions
//! yield PASS, or drops a disclosure line, these fail.

use h33_verify::report::{verify_receipt, VerifyInput, NOT_PROVEN_LIST, PROVEN_LIST};

// The real production vector (same bytes as the integration/CLI fixtures).
const SUBSTRATE_HEX: &str = "01fff6a298ea7a07d9a951f9e42fe3ba1e13615333df03375fee17d544b36fd93d180000019e61524dd37964a4fcd9c7c1ef7c7220b37efa331e";
const ON_CHAIN_HEX: &str = "673c3412fa861f9a928761661ef1e6e4ee5eaf93da21516c5e0b3a7eee5416cc";
const RECEIPT_HEX: &str = "012d26fc3f5b9a602ac67f116410005b9a42c9f6d7dac273cc1183c1e4137127a60000019e61524dd307";
const INPUT_DATA: &[u8] = b"h33-verify v0.1 production test vector 2026-05-26";

fn bytes(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).unwrap()
}

#[test]
fn full_pass_report_has_every_check_true_and_pass_verdict() {
    let on_chain = bytes(ON_CHAIN_HEX);
    let receipt = bytes(RECEIPT_HEX);
    let substrate = bytes(SUBSTRATE_HEX);
    let input = VerifyInput {
        receipt_path_display: "test".into(),
        on_chain_hash: &on_chain,
        receipt_bytes: &receipt,
        substrate_bytes: &substrate,
        data: None,
    };
    let report = verify_receipt(&input);

    assert_eq!(report.verdict, "PASS");
    let c = &report.deterministic_checks;
    assert!(c.substrate_decodes);
    assert!(c.version_byte_v1);
    assert!(c.computation_type_recognized);
    assert_eq!(c.computation_type_name.as_deref(), Some("GenericFhe"));
    assert!(c.signing_message_matches_on_chain_hash);
    assert!(c.receipt_length_42);
    assert!(c.on_chain_hash_length_32);
    assert!(report.decoded_substrate.is_some());
    assert!(report.optional_data_check.is_none());

    // Disclosure lists are pinned by content, not just length.
    assert_eq!(report.what_was_proven, PROVEN_LIST.to_vec());
    assert_eq!(report.what_was_not_proven, NOT_PROVEN_LIST.to_vec());
    assert_eq!(report.what_was_proven.len(), 3);
    assert_eq!(report.what_was_not_proven.len(), 3);
}

#[test]
fn matching_data_yields_optional_check_true_and_keeps_pass() {
    let on_chain = bytes(ON_CHAIN_HEX);
    let receipt = bytes(RECEIPT_HEX);
    let substrate = bytes(SUBSTRATE_HEX);
    let input = VerifyInput {
        receipt_path_display: "test".into(),
        on_chain_hash: &on_chain,
        receipt_bytes: &receipt,
        substrate_bytes: &substrate,
        data: Some((INPUT_DATA, "input".into())),
    };
    let report = verify_receipt(&input);
    assert_eq!(report.verdict, "PASS");
    let odc = report.optional_data_check.expect("data check present");
    assert!(odc.fhe_commitment_matches);
}

#[test]
fn mismatched_data_flips_verdict_to_fail() {
    let on_chain = bytes(ON_CHAIN_HEX);
    let receipt = bytes(RECEIPT_HEX);
    let substrate = bytes(SUBSTRATE_HEX);
    let input = VerifyInput {
        receipt_path_display: "test".into(),
        on_chain_hash: &on_chain,
        receipt_bytes: &receipt,
        substrate_bytes: &substrate,
        data: Some((b"WRONG payload bytes", "input".into())),
    };
    let report = verify_receipt(&input);
    assert_eq!(report.verdict, "FAIL");
    assert!(!report
        .optional_data_check
        .expect("data check present")
        .fhe_commitment_matches);
}

#[test]
fn wrong_on_chain_hash_flips_signing_check_and_verdict() {
    // Flip one byte of the claimed on-chain hash: the Mode-1 binding must break.
    let mut on_chain = bytes(ON_CHAIN_HEX);
    on_chain[0] ^= 0x01;
    let receipt = bytes(RECEIPT_HEX);
    let substrate = bytes(SUBSTRATE_HEX);
    let input = VerifyInput {
        receipt_path_display: "test".into(),
        on_chain_hash: &on_chain,
        receipt_bytes: &receipt,
        substrate_bytes: &substrate,
        data: None,
    };
    let report = verify_receipt(&input);
    assert_eq!(report.verdict, "FAIL");
    assert!(!report.deterministic_checks.signing_message_matches_on_chain_hash);
}

#[test]
fn wrong_receipt_length_flips_verdict_but_leaves_binding_intact() {
    let on_chain = bytes(ON_CHAIN_HEX);
    let mut receipt = bytes(RECEIPT_HEX);
    receipt.push(0x00); // 43 bytes — not the canonical 42
    let substrate = bytes(SUBSTRATE_HEX);
    let input = VerifyInput {
        receipt_path_display: "test".into(),
        on_chain_hash: &on_chain,
        receipt_bytes: &receipt,
        substrate_bytes: &substrate,
        data: None,
    };
    let report = verify_receipt(&input);
    assert_eq!(report.verdict, "FAIL");
    assert!(!report.deterministic_checks.receipt_length_42);
    // The SHA3 binding itself is independent of receipt length and still holds.
    assert!(report.deterministic_checks.signing_message_matches_on_chain_hash);
}

#[test]
fn short_on_chain_hash_is_fail_and_suppresses_binding_check() {
    // A 31-byte on-chain hash cannot be a SHA3-256 output; the report must
    // fail closed and NOT claim the binding held.
    let on_chain = bytes(&ON_CHAIN_HEX[..62]); // 31 bytes
    let receipt = bytes(RECEIPT_HEX);
    let substrate = bytes(SUBSTRATE_HEX);
    let input = VerifyInput {
        receipt_path_display: "test".into(),
        on_chain_hash: &on_chain,
        receipt_bytes: &receipt,
        substrate_bytes: &substrate,
        data: None,
    };
    let report = verify_receipt(&input);
    assert_eq!(report.verdict, "FAIL");
    assert!(!report.deterministic_checks.on_chain_hash_length_32);
    assert!(!report.deterministic_checks.signing_message_matches_on_chain_hash);
}

#[test]
fn undecodable_substrate_is_fail_with_no_decoded_view() {
    let on_chain = bytes(ON_CHAIN_HEX);
    let receipt = bytes(RECEIPT_HEX);
    let substrate = vec![0x01, 0x02]; // far too short to be a substrate
    let input = VerifyInput {
        receipt_path_display: "test".into(),
        on_chain_hash: &on_chain,
        receipt_bytes: &receipt,
        substrate_bytes: &substrate,
        data: None,
    };
    let report = verify_receipt(&input);
    assert_eq!(report.verdict, "FAIL");
    assert!(!report.deterministic_checks.substrate_decodes);
    assert!(report.decoded_substrate.is_none());
    // Even on failure, the honesty disclosure is always present.
    assert_eq!(report.what_was_not_proven.len(), 3);
}
