//! In-process HATS triple-PQ verification for `h33-verify attest` bundles.
//!
//! **Wave 5A · P · 2026-07-06.** `h33-verify attest` v0.3 walks pillar
//! bundles, hashes them (SHA3-384), records the pillar's declared
//! `verifier_command`, and leaves cryptographic verification of the
//! signature material to whatever external tool the manifest publisher
//! named (typically shelled out via `verifier_command`). This module ADDS
//! an in-process, Rust-native, replayable triple-PQ verify path when the
//! bundle carries the material to do so — WITHOUT changing the manifest
//! contract, WITHOUT removing the `verifier_command` field, and WITHOUT
//! demoting the HATS L3 crypto stack.
//!
//! # Opt-in marker
//!
//! A bundle enables in-process verification by including a top-level
//! JSON object named `triple_pq_signature_bundle` with this shape:
//!
//! ```json
//! {
//!   "triple_pq_signature_bundle": {
//!     "policy_id": "hats-triple-pq-v1",
//!     "signed_message_hex": "<hex bytes the three signatures sign>",
//!     "verifying_keys": {
//!       "ml_dsa_65_hex":  "<pk hex>",
//!       "falcon_512_hex": "<pk hex>",
//!       "slh_dsa_128f_hex":"<pk hex>"
//!     },
//!     "signatures": {
//!       "ml_dsa_65_hex":  "<sig hex>",
//!       "falcon_512_hex": "<sig hex>",
//!       "slh_dsa_128f_hex":"<sig hex>"
//!     }
//!   }
//! }
//! ```
//!
//! Bundles without this marker classify as
//! [`InProcessTriplePqVerdict::NotApplicable`] and the wider `attest`
//! flow behaves exactly as before (SHA3-384 hash + `verifier_command`
//! shell-out remains the trust path).
//!
//! # Trust model
//!
//! In-process verification is **fail-closed**: if the marker is present,
//! the pillar's overall verdict fails on any of malformed marker fields,
//! decode error, signature verification failure. The shell-out
//! `verifier_command` remains available in every pillar result whether
//! or not in-process verification was applicable — customers keep the
//! external path they already had.
//!
//! # Determinism / replayability
//!
//! For a given `(signed_message_hex, verifying_keys, signatures)` tuple,
//! `verify_in_process` is a pure function: no wall-clock, no environment,
//! no filesystem. Two callers on any two machines get byte-identical
//! [`InProcessTriplePqVerdict`] JSON.

use h33_envelope::signing_policy::{
    PolicySignatureBundle, PolicySignatureComponent, SigningPolicy, TriplePqPolicy,
};
use serde::{Deserialize, Serialize};

/// The top-level marker field name a bundle must expose to opt in to
/// in-process triple-PQ verification. Keep this constant public so
/// bundle publishers and downstream tools can grep for it.
pub const TRIPLE_PQ_MARKER_FIELD: &str = "triple_pq_signature_bundle";

/// Machine-readable in-process verdict for a single bundle. Flows into
/// the `AttestReport` per-pillar record without changing any pre-existing
/// field.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InProcessTriplePqVerdict {
    /// The bundle does NOT carry a `triple_pq_signature_bundle` marker.
    /// External `verifier_command` shell-out remains the only trust
    /// path for this pillar — no state change vs pre-Wave-5A behavior.
    NotApplicable {
        /// Human-readable reason. Constant across replays.
        reason: &'static str,
    },
    /// The marker was present, decoded cleanly, and all three PQ
    /// signatures verified under the pinned [`TriplePqPolicy`]
    /// (ML-DSA-65 + FALCON-512 + SLH-DSA-128f, `AllOf`).
    Verified {
        policy_id: String,
        signed_message_len_bytes: usize,
        /// Each of the three signature slots that verified — canonical
        /// order [ml_dsa_65, falcon_512, slh_dsa_128f]. Useful for
        /// downstream evidence packs.
        schemes_verified: Vec<String>,
    },
    /// The marker was present but in-process verification failed. This
    /// classifies the pillar as FAIL — a bundle that offered the
    /// material cannot then decline to be trusted by it.
    Failed {
        policy_id: Option<String>,
        error: String,
    },
    /// The marker was present but structurally malformed (missing
    /// required fields, wrong types, unparseable hex). Distinct from
    /// `Failed` so operators can tell "bundle emitted a broken marker"
    /// apart from "bundle emitted a real signature that didn't
    /// verify."
    MalformedMarker {
        error: String,
    },
}

/// Attempt in-process triple-PQ verification against the payload of a
/// pillar bundle. Fail-closed; pure; deterministic.
///
/// The `bundle_json` argument is the parsed top-level JSON of the
/// bundle payload — typically what
/// [`crate::attest::run_attest`] produces via
/// `serde_json::from_slice(&body)`. Bundles that are not JSON, or that
/// lack the top-level [`TRIPLE_PQ_MARKER_FIELD`] object, classify as
/// `NotApplicable` — callers should NOT treat that as a defect.
pub fn verify_in_process(bundle_json: &serde_json::Value) -> InProcessTriplePqVerdict {
    let marker = match bundle_json.get(TRIPLE_PQ_MARKER_FIELD) {
        Some(m) => m,
        None => {
            return InProcessTriplePqVerdict::NotApplicable {
                reason: "bundle lacks triple_pq_signature_bundle field",
            };
        }
    };

    if !marker.is_object() {
        return InProcessTriplePqVerdict::MalformedMarker {
            error: format!(
                "{TRIPLE_PQ_MARKER_FIELD} must be a JSON object; got {}",
                json_kind(marker),
            ),
        };
    }

    let raw: TriplePqMarker = match serde_json::from_value(marker.clone()) {
        Ok(v) => v,
        Err(e) => {
            return InProcessTriplePqVerdict::MalformedMarker {
                error: format!("marker deserialize: {e}"),
            };
        }
    };

    let signed_message = match hex::decode(&raw.signed_message_hex) {
        Ok(b) => b,
        Err(e) => {
            return InProcessTriplePqVerdict::MalformedMarker {
                error: format!("signed_message_hex decode: {e}"),
            };
        }
    };

    let policy = match TriplePqPolicy::from_bundle_hex(
        (
            "in-process-ml-dsa-65-key",
            raw.verifying_keys.ml_dsa_65_hex.as_str(),
        ),
        (
            "in-process-falcon-512-key",
            raw.verifying_keys.falcon_512_hex.as_str(),
        ),
        (
            "in-process-slh-dsa-128f-key",
            raw.verifying_keys.slh_dsa_128f_hex.as_str(),
        ),
        raw.policy_id.clone(),
    ) {
        Ok(p) => p,
        Err(e) => {
            return InProcessTriplePqVerdict::MalformedMarker {
                error: format!("verifying-key parse: {e}"),
            };
        }
    };

    let ml_sig = match hex::decode(&raw.signatures.ml_dsa_65_hex) {
        Ok(b) => b,
        Err(e) => {
            return InProcessTriplePqVerdict::MalformedMarker {
                error: format!("ml_dsa_65_hex decode: {e}"),
            };
        }
    };
    let falcon_sig = match hex::decode(&raw.signatures.falcon_512_hex) {
        Ok(b) => b,
        Err(e) => {
            return InProcessTriplePqVerdict::MalformedMarker {
                error: format!("falcon_512_hex decode: {e}"),
            };
        }
    };
    let slh_sig = match hex::decode(&raw.signatures.slh_dsa_128f_hex) {
        Ok(b) => b,
        Err(e) => {
            return InProcessTriplePqVerdict::MalformedMarker {
                error: format!("slh_dsa_128f_hex decode: {e}"),
            };
        }
    };

    let bundle = PolicySignatureBundle {
        policy_id: raw.policy_id.clone(),
        components: vec![
            PolicySignatureComponent {
                scheme: TriplePqPolicy::SCHEME_ML_DSA_65.to_string(),
                bytes: ml_sig,
                verifying_key_id: "in-process-ml-dsa-65-key".to_string(),
            },
            PolicySignatureComponent {
                scheme: TriplePqPolicy::SCHEME_FALCON_512.to_string(),
                bytes: falcon_sig,
                verifying_key_id: "in-process-falcon-512-key".to_string(),
            },
            PolicySignatureComponent {
                scheme: TriplePqPolicy::SCHEME_SLH_DSA_128F.to_string(),
                bytes: slh_sig,
                verifying_key_id: "in-process-slh-dsa-128f-key".to_string(),
            },
        ],
    };

    let signed_message_len_bytes = signed_message.len();
    match policy.verify_bundle(&signed_message, &bundle) {
        Ok(()) => InProcessTriplePqVerdict::Verified {
            policy_id: raw.policy_id,
            signed_message_len_bytes,
            schemes_verified: TriplePqPolicy::SCHEMES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        },
        Err(e) => InProcessTriplePqVerdict::Failed {
            policy_id: Some(raw.policy_id),
            error: format!("{e}"),
        },
    }
}

// ---- private wire shape ----

#[derive(Debug, Deserialize)]
struct TriplePqMarker {
    policy_id: String,
    signed_message_hex: String,
    verifying_keys: TriplePqKeys,
    signatures: TriplePqSignatures,
}

#[derive(Debug, Deserialize)]
struct TriplePqKeys {
    ml_dsa_65_hex: String,
    falcon_512_hex: String,
    slh_dsa_128f_hex: String,
}

#[derive(Debug, Deserialize)]
struct TriplePqSignatures {
    ml_dsa_65_hex: String,
    falcon_512_hex: String,
    slh_dsa_128f_hex: String,
}

fn json_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests · Wave 5A · P · 2026-07-06
//
// Each test pins one of the four success-criterion items:
//   1. `existing_shell_out_path_untouched_when_marker_absent`
//        — no marker → NotApplicable, verifier_command remains the trust path
//   2. `in_process_verifies_valid_bundle_with_real_pq_keys`
//        — real TriplePqPolicySigner-generated bundle → Verified
//   3. `tampered_bundle_fails_at_verify`
//        — flip one signature byte → Failed with policy-error surface
//   4. `verdict_is_replayable_and_deterministic`
//        — verify twice, byte-identical InProcessTriplePqVerdict JSON
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;
    use h33_envelope::signing_policy::{PolicySigner, TriplePqPolicySigner};
    use serde_json::json;

    /// Build a bundle payload wrapping a real triple-PQ signature over
    /// `signed_message`. Used by the positive + tamper + replay tests.
    fn signed_bundle_json(signed_message: &[u8]) -> (serde_json::Value, TriplePqPolicySigner) {
        let (signer, policy) = TriplePqPolicySigner::generate(
            TriplePqPolicy::POLICY_ID_V1,
            "test-ml-dsa-65",
            "test-falcon-512",
            "test-slh-dsa-128f",
        )
        .expect("keygen");

        let sig_bundle = signer.sign_message(signed_message).expect("sign");
        // Canonical order [ml_dsa_65, falcon_512, slh_dsa_128f] per
        // TriplePqPolicy::SCHEMES.
        let pks = signer.export_verifying_key_bundle_hex(&policy);

        let bundle = json!({
            "schema_version": "h33-pq-verified/pillar4-inprocess-triple-pq/v1.0",
            "triple_pq_signature_bundle": {
                "policy_id": TriplePqPolicy::POLICY_ID_V1,
                "signed_message_hex": hex::encode(signed_message),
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
        (bundle, signer)
    }

    #[test]
    fn existing_shell_out_path_untouched_when_marker_absent() {
        // Bundle with no triple_pq_signature_bundle field — the pre-Wave-5A
        // shape — must classify NotApplicable. `verifier_command` in the
        // manifest remains the pillar's trust path; nothing in this
        // module blocks it.
        let bundle = json!({
            "schema_version": "h33-pq-verified/pillar1-evidence-receipt/v1.0",
            "artifact": "example-payload"
        });
        match verify_in_process(&bundle) {
            InProcessTriplePqVerdict::NotApplicable { reason } => {
                assert_eq!(reason, "bundle lacks triple_pq_signature_bundle field");
            }
            other => panic!(
                "bundle without marker must classify NotApplicable; got {other:?}",
            ),
        }
    }

    #[test]
    fn in_process_verifies_valid_bundle_with_real_pq_keys() {
        // Real ML-DSA-65 + FALCON-512 + SLH-DSA-128f keys via
        // TriplePqPolicySigner::generate; sign a canonical message;
        // verify_in_process must return Verified with all three schemes
        // named.
        let message = b"h33-pq-verified/pillar4/inprocess-wave5A-2026-07-06";
        let (bundle, _signer) = signed_bundle_json(message);

        match verify_in_process(&bundle) {
            InProcessTriplePqVerdict::Verified {
                policy_id,
                signed_message_len_bytes,
                schemes_verified,
            } => {
                assert_eq!(policy_id, TriplePqPolicy::POLICY_ID_V1);
                assert_eq!(signed_message_len_bytes, message.len());
                assert_eq!(
                    schemes_verified,
                    vec![
                        TriplePqPolicy::SCHEME_ML_DSA_65.to_string(),
                        TriplePqPolicy::SCHEME_FALCON_512.to_string(),
                        TriplePqPolicy::SCHEME_SLH_DSA_128F.to_string(),
                    ],
                );
            }
            other => panic!("valid triple-PQ bundle must verify; got {other:?}"),
        }
    }

    #[test]
    fn tampered_bundle_fails_at_verify() {
        // Flip a byte in the ML-DSA-65 signature. Verify must return
        // Failed with policy-error surface — pillar verdict propagation
        // becomes the run_attest layer's responsibility.
        let message = b"tamper-test";
        let (mut bundle, _signer) = signed_bundle_json(message);
        let sig_hex = bundle["triple_pq_signature_bundle"]["signatures"]["ml_dsa_65_hex"]
            .as_str()
            .unwrap()
            .to_string();
        // Flip the first hex nibble (guarantees a real bit change).
        let mut chars: Vec<char> = sig_hex.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        let tampered: String = chars.into_iter().collect();
        bundle["triple_pq_signature_bundle"]["signatures"]["ml_dsa_65_hex"] =
            serde_json::Value::String(tampered);

        match verify_in_process(&bundle) {
            InProcessTriplePqVerdict::Failed { policy_id, error } => {
                assert_eq!(policy_id.as_deref(), Some(TriplePqPolicy::POLICY_ID_V1));
                assert!(
                    error.contains("ml-dsa-65") || error.contains("component"),
                    "error surface must name the failing scheme; got {error:?}",
                );
            }
            other => panic!("tampered bundle must fail verification; got {other:?}"),
        }
    }

    #[test]
    fn tampered_signed_message_fails_at_verify() {
        // Same as above but tamper the SIGNED MESSAGE instead of the
        // signature. Signatures were computed over a different message
        // and MUST NOT verify against the changed bytes.
        let message = b"original-message";
        let (mut bundle, _signer) = signed_bundle_json(message);
        bundle["triple_pq_signature_bundle"]["signed_message_hex"] =
            serde_json::Value::String(hex::encode(b"tampered-message"));

        assert!(
            matches!(
                verify_in_process(&bundle),
                InProcessTriplePqVerdict::Failed { .. },
            ),
            "message tamper must fail verification",
        );
    }

    #[test]
    fn verdict_is_replayable_and_deterministic() {
        // Verify the same bundle twice. The InProcessTriplePqVerdict
        // JSON must be byte-identical across replays — no wall-clock,
        // no environment, no randomness in the verdict shape.
        let message = b"replay-determinism-check";
        let (bundle, _signer) = signed_bundle_json(message);

        let a = verify_in_process(&bundle);
        let b = verify_in_process(&bundle);
        assert_eq!(a, b, "verdict must be identical across replays");

        let a_json = serde_json::to_string(&a).unwrap();
        let b_json = serde_json::to_string(&b).unwrap();
        assert_eq!(
            a_json, b_json,
            "serialized verdict must be byte-identical across replays",
        );
    }

    #[test]
    fn malformed_marker_classifies_as_malformed_not_failed() {
        // Marker present but missing required fields (no signatures at
        // all) → MalformedMarker, distinct from Failed. Operators need
        // this distinction to tell "publisher emitted broken marker"
        // apart from "publisher emitted a real signature that didn't
        // verify."
        let bundle = json!({
            "triple_pq_signature_bundle": {
                "policy_id": TriplePqPolicy::POLICY_ID_V1,
                "signed_message_hex": "deadbeef",
                "verifying_keys": {
                    "ml_dsa_65_hex": "00",
                    "falcon_512_hex": "00",
                    "slh_dsa_128f_hex": "00",
                }
                // signatures missing
            }
        });
        match verify_in_process(&bundle) {
            InProcessTriplePqVerdict::MalformedMarker { error } => {
                assert!(
                    error.contains("marker deserialize") || error.contains("signatures"),
                    "MalformedMarker must name the missing field family; got {error:?}",
                );
            }
            other => panic!("missing signatures MUST be MalformedMarker; got {other:?}"),
        }
    }

    #[test]
    fn non_object_marker_classifies_as_malformed() {
        // Marker present but wrong JSON type. Must be MalformedMarker,
        // not NotApplicable — the caller opted in incorrectly and
        // deserves a distinct signal.
        let bundle = json!({
            "triple_pq_signature_bundle": "this should have been an object",
        });
        assert!(
            matches!(
                verify_in_process(&bundle),
                InProcessTriplePqVerdict::MalformedMarker { .. },
            ),
            "string marker must classify MalformedMarker",
        );
    }
}
