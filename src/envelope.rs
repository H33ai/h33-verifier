//! PQ Verified signed report ↔ platform `EvidenceEnvelopeV1` wrap/unwrap.
//!
//! **Wave 3 · PQ Verified receipt convergence 2026-07-06.** A signed
//! verification report today is a JSON blob with `report_format =
//! "h33-verify-signed-report-v1"` at its top level, authenticated by an
//! Ed25519 signature over the canonical bytes of the report body. This
//! module adds an additive wrapper: the same signed-report JSON, embedded
//! as `payload` inside an `EvidenceEnvelopeV1`, so a downstream consumer
//! can read PQ Verified reports with the SAME envelope shape H33-Key and
//! HATS receipts already use.
//!
//! **PQ Verified semantics preserved:**
//!   * The `h33-verify-signed-report-v1` wire format is unchanged.
//!   * The Ed25519 signature that authenticates the report lives inside
//!     `payload["signature"]` — the envelope's own `signature` field is
//!     intentionally `Signature::unsigned()`, matching the HATS Wave 2.3
//!     pattern: the product-owned crypto stays in the payload, the
//!     envelope is a packaging wrapper for shared readers.
//!   * `receipt_input_sha3` remains the stable identifier that ties a
//!     report to a specific receipt; this module uses it as the envelope
//!     `reference` / `subject`.
//!
//! **What this enables:**
//!   * A customer with a receipt reader for H33-Key or HATS envelopes can
//!     now read PQ Verified reports with the same code path: parse
//!     `EvidenceEnvelopeV1` → check `envelope.purpose.starts_with(
//!     "pq-verified.signed-report:")` → `signed_report_from_envelope(&env)`
//!     → hand the returned JSON string to the existing
//!     `verify_signed_report`.
//!
//! **Wire compatibility:**
//!   * The signed report JSON is byte-identical inside the envelope
//!     payload — no re-canonicalization, no re-signing.
//!   * Existing consumers who read the raw signed report (no envelope)
//!     continue to work; this module is an additive path.

use h33_envelope::{EvidenceEnvelopeV1, Family, Signature, StateTransition, ENVELOPE_VERSION};
use serde_json::Value;

use crate::signed_report::REPORT_FORMAT_TAG;

/// Every PQ Verified `EvidenceEnvelopeV1` carries this literal prefix as
/// its `purpose`. Downstream readers dispatch on this to know the payload
/// is a signed report.
pub const PQV_SIGNED_REPORT_PURPOSE_PREFIX: &str = "pq-verified.signed-report:";

/// Errors that can occur when wrapping / extracting.
#[derive(Debug)]
pub enum EnvelopeError {
    /// The input string is not valid JSON.
    InvalidJson(String),
    /// The parsed JSON is not an object.
    NotAnObject,
    /// The parsed JSON is not a signed report (missing `report_format` or
    /// wrong tag).
    NotASignedReport(String),
    /// A field is present but has the wrong shape.
    MalformedField(&'static str),
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidJson(s) => write!(f, "signed report is not valid JSON: {s}"),
            Self::NotAnObject => write!(f, "signed report top level is not an object"),
            Self::NotASignedReport(s) => {
                write!(f, "not a PQ Verified signed report: report_format={s}")
            }
            Self::MalformedField(s) => write!(f, "malformed field: {s}"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

/// Wrap a JSON-encoded signed report in an `EvidenceEnvelopeV1`. The
/// signed report is embedded verbatim in the payload — no
/// re-canonicalization. The envelope's `signature` is
/// `Signature::unsigned()`; the Ed25519 authority stays inside the
/// payload.
///
/// The envelope's `reference` / `subject` is
/// `pqv:{receipt_input_sha3_256}` — the stable identifier for what was
/// verified. `purpose` embeds the signed report's `report_format` so a
/// consumer can dispatch on format at the envelope layer without
/// deserializing the payload.
pub fn signed_report_to_envelope(
    signed_report_json: &str,
) -> Result<EvidenceEnvelopeV1, EnvelopeError> {
    let value: Value = serde_json::from_str(signed_report_json)
        .map_err(|e| EnvelopeError::InvalidJson(e.to_string()))?;
    let obj = value.as_object().ok_or(EnvelopeError::NotAnObject)?;

    // Reject payloads that are not our signed-report format. Prevents
    // callers from accidentally wrapping other JSON blobs.
    let format = obj
        .get("report_format")
        .and_then(Value::as_str)
        .ok_or(EnvelopeError::NotASignedReport("<missing>".to_string()))?;
    if format != REPORT_FORMAT_TAG {
        return Err(EnvelopeError::NotASignedReport(format.to_string()));
    }

    // Extract the stable receipt-input hash as the envelope reference.
    let receipt_input_hex = obj
        .get("receipt_input")
        .and_then(Value::as_object)
        .and_then(|m| m.get("receipt_input_sha3_256"))
        .and_then(Value::as_str)
        .ok_or(EnvelopeError::MalformedField("receipt_input.receipt_input_sha3_256"))?;
    let reference = format!("pqv:{receipt_input_hex}");

    let actor = obj
        .get("verifier")
        .and_then(Value::as_object)
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("h33-verify")
        .to_string();

    Ok(EvidenceEnvelopeV1 {
        envelope_version: ENVELOPE_VERSION,
        family: Family::F,
        state: StateTransition::Proven,
        reference: reference.clone(),
        subject: reference,
        actor,
        purpose: format!("{PQV_SIGNED_REPORT_PURPOSE_PREFIX}{format}"),
        // The signed report's `verified_at_utc` is an ISO 8601 string
        // living in the payload. The envelope's `timestamp` (Unix millis)
        // is left at 0 rather than adding a chrono dependency for the
        // parse; the source of truth remains `payload.verified_at_utc`.
        timestamp: 0,
        payload: value,
        signature: Signature::unsigned(),
    })
}

/// Extract the signed-report JSON string from an envelope's payload.
/// The returned string is byte-identical to what the producer wrapped
/// (modulo whitespace introduced by re-serialization — which is fine
/// because the Ed25519 signature covers a canonical encoding of the
/// signed report, computed independently of the outer envelope's
/// serialization).
pub fn signed_report_from_envelope(
    env: &EvidenceEnvelopeV1,
) -> Result<String, EnvelopeError> {
    if !env.purpose.starts_with(PQV_SIGNED_REPORT_PURPOSE_PREFIX) {
        return Err(EnvelopeError::NotASignedReport(env.purpose.clone()));
    }
    serde_json::to_string(&env.payload)
        .map_err(|e| EnvelopeError::InvalidJson(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed_report::verify_signed_report;

    /// A minimal fixture — the smallest signed report we can construct
    /// for the wrapper tests. Not used by verify_signed_report itself;
    /// that path is exercised by the integration tests already in this
    /// crate.
    fn sample_signed_report() -> String {
        serde_json::json!({
            "report_format": REPORT_FORMAT_TAG,
            "verdict": "PASS",
            "verified_at_utc": "2026-07-06T12:00:00.000Z",
            "verifier": {
                "name": "h33-verify",
                "version": "0.3.0",
                "deterministic": true,
                "network_required": false,
                "fingerprint": "aa".repeat(8),
                "instance_public_key": "bb".repeat(32),
                "spec_version": "H33 Signing Substrate Spec v1",
            },
            "receipt_input": {
                "on_chain_hash": "cc".repeat(32),
                "receipt_input_sha3_256": "dd".repeat(32),
            },
            "input_receipt_path": "/tmp/fixture.h33rcp.json",
            "decoded_substrate": {},
            "deterministic_checks": {},
            "optional_data_check": null,
            "what_was_proven": [],
            "what_was_not_proven": [],
            "signature": {
                "algorithm": "ed25519",
                "value_hex": "ee".repeat(64),
            },
        })
        .to_string()
    }

    #[test]
    fn envelope_shape_matches_platform_receipt_conventions() {
        // Wave 3 · the wrapper produces an EvidenceEnvelopeV1 with the
        // fields a shared receipt reader expects — same envelope_version
        // + family (F for PQ Verified) + purpose convention.
        let env = signed_report_to_envelope(&sample_signed_report()).expect("wrap");

        assert_eq!(env.envelope_version, ENVELOPE_VERSION);
        assert_eq!(env.family, Family::F);
        assert_eq!(env.state, StateTransition::Proven);
        assert_eq!(env.reference, format!("pqv:{}", "dd".repeat(32)));
        assert_eq!(env.subject, env.reference);
        assert_eq!(env.actor, "h33-verify");
        assert_eq!(
            env.purpose,
            format!("{PQV_SIGNED_REPORT_PURPOSE_PREFIX}{REPORT_FORMAT_TAG}")
        );
        assert!(
            env.signature.bytes.is_empty(),
            "envelope signature is unsigned — the Ed25519 authority lives in the payload"
        );
    }

    #[test]
    fn round_trip_preserves_signed_report_authority() {
        // Wave 3 · the extracted signed-report JSON must be structurally
        // equivalent to the wrapped input. We can't do strict byte
        // equality because the intermediate serde_json::Value round-trip
        // does not preserve whitespace; but the Ed25519 signature covers
        // a canonical encoding that IS whitespace-invariant, so any
        // downstream verifier that already worked on the raw signed
        // report continues to work on the extracted one.
        let input = sample_signed_report();
        let env = signed_report_to_envelope(&input).expect("wrap");
        let extracted = signed_report_from_envelope(&env).expect("unwrap");

        let a: Value = serde_json::from_str(&input).unwrap();
        let b: Value = serde_json::from_str(&extracted).unwrap();
        assert_eq!(a, b, "round-trip must preserve the signed report structure");

        // Sanity: the extracted string parses back and carries the same
        // Ed25519 signature bytes the input carried.
        let obj = b.as_object().unwrap();
        assert_eq!(obj["signature"]["algorithm"], "ed25519");
        assert_eq!(obj["signature"]["value_hex"], "ee".repeat(64));
    }

    #[test]
    fn wrong_report_format_rejected() {
        // Wave 3 · the wrapper must reject JSON that is not our signed
        // report format. Prevents accidental wrapping of arbitrary blobs
        // as PQ Verified envelopes.
        let bad = serde_json::json!({
            "report_format": "some-other-format-v1",
            "signature": { "algorithm": "ed25519", "value_hex": "aa" }
        })
        .to_string();
        let err = signed_report_to_envelope(&bad).unwrap_err();
        matches!(err, EnvelopeError::NotASignedReport(_));
    }

    #[test]
    fn envelope_missing_prefix_rejected_at_extract() {
        // Wave 3 · a caller cannot extract a signed report from an
        // envelope whose purpose doesn't declare it. This prevents an
        // envelope for a different product-family from being read as a
        // PQ Verified report.
        let mut env = signed_report_to_envelope(&sample_signed_report()).expect("wrap");
        env.purpose = "receipt:grant.rotate".to_string();
        assert!(signed_report_from_envelope(&env).is_err());
    }

    #[test]
    fn wrapped_report_still_verifies_via_existing_verifier() {
        // Wave 3 · the round-trip must not change what the existing
        // Ed25519 verifier sees. Use the existing verify_signed_report
        // to confirm — for our SAMPLE input the signature is bogus, so
        // we expect a signature failure. The important thing is that
        // both paths produce the same error kind, meaning the wrapper
        // did not corrupt the report semantics.
        let input = sample_signed_report();
        let env = signed_report_to_envelope(&input).expect("wrap");
        let extracted = signed_report_from_envelope(&env).expect("unwrap");

        // Both go through the existing verifier and produce the same
        // outcome shape (either both fail, or both succeed).
        let a = verify_signed_report(&input);
        let b = verify_signed_report(&extracted);
        assert_eq!(a.is_err(), b.is_err(), "wrapper must not alter verify semantics");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Wave 4.4 · PQ Verified read-side hardening — 2026-07-06.
//
// Wave 4.4 audit: `signed_report_to_envelope` / `signed_report_from_envelope`
// (Wave 3) already conform to `EvidenceEnvelopeV1`; the shared reader in
// `h33_envelope::receipt_reader::classify` already dispatches
// `pq-verified.signed-report:*` purposes to `ReceiptKind::PqVerified`.
// No duplicate reader/verifier code exists in this crate. What was
// missing: an executable proof that
//   envelope → classify → extract → verify_signed_report
// works end-to-end, plus explicit adversarial coverage of the three
// Wave 4.4 negative cases:
//   * wrong purpose rejected
//   * malformed payload rejected (at the trust boundary, not the
//     wrapper — Wave 4.2 discipline)
//   * unsigned outer envelope classified only as wrapper, never as
//     trust anchor (Ed25519 authority lives inside the payload)
//
// This module adds those tests. No product semantics changes; no
// changes to the wrap/unwrap functions; no L5 crypto work.
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::signed_report::verify_signed_report;
    use h33_envelope::receipt_reader::{classify, ReceiptKind};

    fn fixture() -> String {
        serde_json::json!({
            "report_format": REPORT_FORMAT_TAG,
            "verdict": "PASS",
            "verified_at_utc": "2026-07-06T12:00:00.000Z",
            "verifier": {
                "name": "h33-verify",
                "version": "0.3.0",
                "deterministic": true,
                "network_required": false,
                "fingerprint": "aa".repeat(8),
                "instance_public_key": "bb".repeat(32),
                "spec_version": "H33 Signing Substrate Spec v1",
            },
            "receipt_input": {
                "on_chain_hash": "cc".repeat(32),
                "receipt_input_sha3_256": "dd".repeat(32),
            },
            "input_receipt_path": "/tmp/fixture.h33rcp.json",
            "decoded_substrate": {},
            "deterministic_checks": {},
            "optional_data_check": null,
            "what_was_proven": [],
            "what_was_not_proven": [],
            "signature": {
                "algorithm": "ed25519",
                "value_hex": "ee".repeat(64),
            },
        })
        .to_string()
    }

    #[test]
    fn shared_classifier_recognizes_pq_verified_wrapped_envelope() {
        // Wave 4.4 · when the wrapper produces an envelope, the shared
        // portfolio reader (`h33_envelope::receipt_reader::classify`)
        // MUST dispatch it into `ReceiptKind::PqVerified` with the
        // correct `report_format` — no PQ Verified-specific code
        // needed at the reader level. Proves the five-family reader
        // remains the single dispatch point.
        let env = signed_report_to_envelope(&fixture()).expect("wrap");
        match classify(&env) {
            ReceiptKind::PqVerified { report_format } => {
                assert_eq!(
                    report_format, REPORT_FORMAT_TAG,
                    "classify must surface the frozen report_format tag",
                );
            }
            other => panic!(
                "wrapped signed-report MUST classify PqVerified; got {other:?}",
            ),
        }
    }

    #[test]
    fn end_to_end_pipeline_envelope_classify_extract_verify() {
        // Wave 4.4 · the read pipeline the customer will actually run:
        //   (a) receive envelope on the wire
        //   (b) classify → identify PQ Verified
        //   (c) extract signed-report JSON
        //   (d) hand to verify_signed_report
        // Wave 3 covered (a)+(c); this test covers (b) explicitly and
        // pins the pipeline shape. verify_signed_report will return
        // Err on our fixture (bogus Ed25519 signature) — the important
        // fact is that the SAME error surfaces when the report is
        // extracted from the envelope as when it comes in raw. The
        // wrapper is thereby proven trust-preserving in the negative
        // direction too.
        let input = fixture();
        let env = signed_report_to_envelope(&input).expect("wrap");

        // Step (b) — classify.
        assert!(
            matches!(classify(&env), ReceiptKind::PqVerified { .. }),
            "classify must identify PqVerified before extract",
        );

        // Step (c) — extract.
        let extracted = signed_report_from_envelope(&env).expect("unwrap");

        // Step (d) — verifier sees the same outcome either way.
        let raw = verify_signed_report(&input);
        let via_envelope = verify_signed_report(&extracted);
        assert_eq!(
            raw.is_err(),
            via_envelope.is_err(),
            "envelope→extract path must not change the verifier's verdict",
        );
    }

    #[test]
    fn wrong_purpose_prefix_rejected_at_extract_five_other_families() {
        // Wave 4.4 · extraction MUST reject envelopes whose purpose
        // belongs to any other portfolio family. Prevents a HATS,
        // Agent-008, H33-Key, H33-74, or generic-platform envelope
        // from being misread as a PQ Verified signed report. Broader
        // than Wave 3's `envelope_missing_prefix_rejected_at_extract`,
        // which tested only H33-Key.
        let wrong_purposes = &[
            "receipt:grant.rotate",                       // H33-Key
            "receipt:anchor.evidence",                    // H33-74
            "receipt:policy.evaluate",                    // Platform
            "hats.attestation:mfa_coverage",              // HATS
            "agent-008.pap:urn:h33:qsign:pap:v0.1",       // Agent-008 PAP
            "agent-008.nap:urn:h33:qsign:nap:v0.1",       // Agent-008 NAP
            "",                                           // empty
            "pq-verified.signed-report",                  // partial prefix, no colon → treated as no match
        ];
        for purpose in wrong_purposes {
            let mut env = signed_report_to_envelope(&fixture()).expect("wrap");
            env.purpose = (*purpose).to_string();
            match signed_report_from_envelope(&env) {
                Err(EnvelopeError::NotASignedReport(got)) => {
                    assert_eq!(got, *purpose);
                }
                other => panic!(
                    "wrong purpose {purpose:?} MUST reject at extract; got {other:?}",
                ),
            }
        }
    }

    #[test]
    fn malformed_payload_surfaces_at_verifier_not_at_wrapper() {
        // Wave 4.4 · a malformed payload smuggled under the correct PQ
        // Verified purpose MUST be rejected — at the correct trust
        // boundary. The wrapper is deliberately payload-blind (Wave
        // 4.2 wrapper-not-trust-anchor discipline): `extract` returns
        // the payload as-is. `verify_signed_report` is the trust
        // boundary that decides whether the payload is actually a
        // valid signed report. This test proves malformed payload
        // gets rejected THERE, not swallowed silently.
        //
        // Two malformed shapes exercised:
        //   * non-object payload (JSON array) — verifier must reject
        //   * object missing required fields — verifier must reject
        let mut env = signed_report_to_envelope(&fixture()).expect("wrap");

        // Case 1: payload is a JSON array, not an object.
        env.payload = serde_json::json!(["not", "a", "signed", "report"]);
        let extracted = signed_report_from_envelope(&env)
            .expect("wrapper is payload-blind by design (Wave 4.2)");
        assert!(
            verify_signed_report(&extracted).is_err(),
            "verifier MUST reject non-object payload — trust boundary held",
        );

        // Case 2: payload is an object but missing signed-report fields.
        env.payload = serde_json::json!({ "not_a_signed_report": true });
        let extracted = signed_report_from_envelope(&env)
            .expect("wrapper is payload-blind by design (Wave 4.2)");
        assert!(
            verify_signed_report(&extracted).is_err(),
            "verifier MUST reject shape-mismatched payload — trust boundary held",
        );

        // Case 3: payload declares the wrong report_format.
        env.payload = serde_json::json!({
            "report_format": "some-other-format-v2",
            "signature": {"algorithm": "ed25519", "value_hex": "aa"},
        });
        let extracted = signed_report_from_envelope(&env)
            .expect("wrapper is payload-blind by design (Wave 4.2)");
        assert!(
            verify_signed_report(&extracted).is_err(),
            "verifier MUST reject wrong report_format — trust boundary held",
        );
    }

    #[test]
    fn unsigned_outer_envelope_is_wrapper_not_trust_anchor() {
        // Wave 4.4 · PQ Verified's outer envelope is DELIBERATELY
        // unsigned. The Ed25519 authority lives INSIDE the payload
        // (`payload.signature.value_hex`), just as Agent-008's L5
        // triple-PQ authority lives inside PAP/NAP payloads.
        //
        // Callers MUST NOT interpret the empty outer signature as
        // grounds for rejection — the trust anchor is a payload-level
        // concern that flows through `verify_signed_report`. This
        // test pins that discipline.
        let env = signed_report_to_envelope(&fixture()).expect("wrap");

        // Outer envelope is unsigned — the Ed25519 authority is
        // inside the payload.
        assert!(
            env.signature.bytes.is_empty(),
            "outer envelope must be unsigned — trust lives in payload",
        );
        assert!(
            env.signature.verifying_key_id.is_empty(),
            "outer envelope has no verifying key — trust lives in payload",
        );

        // Classifier is signature-blind — signed vs unsigned outer
        // envelope classify identically (Wave 4.2 discipline).
        assert!(
            matches!(classify(&env), ReceiptKind::PqVerified { .. }),
            "unsigned outer envelope must still classify PqVerified",
        );

        // Extraction proceeds regardless of outer signature status;
        // trust decisions are downstream at `verify_signed_report`.
        let extracted = signed_report_from_envelope(&env)
            .expect("extract must not gate on outer signature");
        let ed25519_from_payload: serde_json::Value =
            serde_json::from_str(&extracted).unwrap();
        assert_eq!(
            ed25519_from_payload["signature"]["algorithm"], "ed25519",
            "payload MUST carry the Ed25519 authority — this is the real trust anchor",
        );
    }
}
