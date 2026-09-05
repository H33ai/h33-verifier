//! Mode 2 verification — orchestrates bundle + pubkeys + the receipt digest
//! + the three PQ checks into a single verdict the CLI / report can attach.
//!
//! Mode 2 PASS requires ALL of:
//!   1. Bundle decodes (`h33-substrate-bundle-v1` magic + version).
//!   2. Pubkeys file decodes (`h33-substrate-pubkeys-v1` format + names).
//!   3. Bundle's `signing_message` equals the receipt's `on_chain_hash`.
//!   4. The receipt's own verification digest `c` (`receipt[1..33]`)
//!      RE-COMPUTES from the supplied bundle and public keys.
//!   5. ML-DSA-65 signature opens to the signing_message under the
//!      dilithium public key.
//!   6. FALCON-512 signature opens to the signing_message under the
//!      falcon public key.
//!   7. SPHINCS+-SHA2-128f-simple signature opens to the signing_message
//!      under the sphincs public key.
//!
//! Items 1+2 are gate conditions; 3+4 together are the bundle↔receipt link;
//! 5–7 are the cryptographic verifications.
//!
//! # Why item 4 is not redundant with item 3
//!
//! Check 3 only says "this bundle is over the same `m(S)`". It is satisfied
//! by ANY bundle signed over that same 32-byte message — including one
//! re-signed under a completely different key epoch. Before check 4 existed,
//! Mode 2's verdict therefore did NOT bind the bundle to the receipt: the
//! 42-byte receipt reached the verdict through its length alone, and a
//! receipt whose entire 32-byte cryptographic payload was zero still passed.
//! Check 4 is what makes "this bundle is for THIS receipt" true rather than
//! merely asserted. See `src/receipt_digest.rs` and the arms in this
//! module's test section.
//!
//! Check 4 is a byte commitment (SHA3-256 over bytes). It opens no
//! signature, so it is independent of any SLH-DSA / SPHINCS+ parameter-set
//! or standards-revision question.
//!
//! All checks are independent: any single failure → Mode 2 FAIL with a
//! specific error. PASS means simultaneous binding to all three NIST
//! hardness assumptions — module lattices, NTRU lattices, and stateless
//! hash signatures.

use crate::bundle::{self, BundleError};
use crate::pq::{verify_dilithium, verify_falcon, verify_sphincs, Algorithm, PqError};
use crate::pubkeys::{self, ParsedPubkeys, PubkeysError};
use crate::receipt_digest::{self, ReceiptDigestError};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Mode2Report {
    pub bundle_size_bytes: usize,
    pub bundle_hash_hex: String,
    pub bundle_signing_message_hex: String,
    pub bundle_matches_receipt_on_chain_hash: bool,
    pub pubkeys_epoch_id: String,
    pub pubkeys_epoch: String,
    /// `c` as stored in the receipt (`receipt[1..33]`), when the receipt was
    /// the canonical 42 bytes.
    pub receipt_c_hex: Option<String>,
    /// `c` as INDEPENDENTLY recomputed from the supplied bundle + pubkeys.
    pub recomputed_receipt_c_hex: Option<String>,
    pub checks: Mode2Checks,
    pub verdict: String, // "PASS" | "FAIL"
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Mode2Checks {
    pub bundle_decodes: bool,
    pub pubkeys_decode: bool,
    pub signing_message_links_bundle_to_receipt: bool,
    /// The receipt's stored verification digest `c` was recomputed from the
    /// supplied bundle + public keys and matched byte-for-byte.
    ///
    /// This is the check that makes the 42-byte half of the 74-byte product
    /// contribute more than `len == 42` to the verdict.
    pub receipt_digest_recomputed: bool,
    pub dilithium_signature_verifies: bool,
    pub falcon_signature_verifies: bool,
    pub sphincs_signature_verifies: bool,
}

#[derive(Debug)]
pub enum Mode2Error {
    BundleDecode(BundleError),
    PubkeysDecode(PubkeysError),
    SigningMessageMismatch {
        bundle_signing_message_hex: String,
        receipt_on_chain_hash_hex: String,
    },
    ReceiptDigest(ReceiptDigestError),
    PqVerify(PqError),
}

impl std::fmt::Display for Mode2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BundleDecode(e) => write!(f, "bundle decode failed: {e}"),
            Self::PubkeysDecode(e) => write!(f, "pubkeys decode failed: {e}"),
            Self::SigningMessageMismatch { bundle_signing_message_hex, receipt_on_chain_hash_hex } => {
                write!(
                    f,
                    "bundle signing_message ({bundle_signing_message_hex}) does not match receipt on_chain_hash ({receipt_on_chain_hash_hex}) — bundle is for a DIFFERENT receipt"
                )
            }
            Self::ReceiptDigest(e) => write!(f, "receipt verification digest check failed: {e}"),
            Self::PqVerify(e) => write!(f, "PQ signature verification failed: {e}"),
        }
    }
}

impl std::error::Error for Mode2Error {}

/// Run Mode 2 verification. All four of `bundle_bytes`, `pubkeys_json`,
/// `receipt_on_chain_hash` and `receipt_bytes` are required.
///
/// `receipt_bytes` is the raw compact receipt. It is REQUIRED, not optional:
/// the receipt's verification digest `c` is a Mode 2 PASS conjunct, and a
/// receipt that cannot be examined must be refused rather than skipped.
pub fn run_mode2(
    bundle_bytes: &[u8],
    pubkeys_json: &str,
    receipt_on_chain_hash: &[u8; 32],
    receipt_bytes: &[u8],
) -> Mode2Report {
    let bundle_hash_bytes = bundle::bundle_hash(bundle_bytes);
    let bundle_hash_hex = hex::encode(bundle_hash_bytes);

    // Read the stored `c` up front so it appears in the report even when a
    // later check fails. A wrong-length receipt yields None here AND is
    // refused by the digest conjunct below — it is never silently skipped.
    let stored_c_hex = receipt_digest::stored_c(receipt_bytes).ok().map(hex::encode);

    let view = match bundle::parse(bundle_bytes) {
        Ok(v) => v,
        Err(e) => {
            return fail(
                bundle_bytes.len(),
                bundle_hash_hex,
                "(undecoded)".to_string(),
                false,
                "(no link check — bundle did not decode)".to_string(),
                "(no epoch — bundle did not decode)".to_string(),
                stored_c_hex,
                None,
                Mode2Checks {
                    bundle_decodes: false,
                    pubkeys_decode: false,
                    signing_message_links_bundle_to_receipt: false,
                    receipt_digest_recomputed: false,
                    dilithium_signature_verifies: false,
                    falcon_signature_verifies: false,
                    sphincs_signature_verifies: false,
                },
                format!("bundle decode failed: {e}"),
            );
        }
    };

    let signing_message_hex = hex::encode(view.signing_message);

    let pk: ParsedPubkeys = match pubkeys::parse(pubkeys_json) {
        Ok(p) => p,
        Err(e) => {
            return fail(
                bundle_bytes.len(),
                bundle_hash_hex,
                signing_message_hex,
                false,
                "(no epoch — pubkeys did not decode)".to_string(),
                "(no epoch — pubkeys did not decode)".to_string(),
                stored_c_hex,
                None,
                Mode2Checks {
                    bundle_decodes: true,
                    pubkeys_decode: false,
                    signing_message_links_bundle_to_receipt: false,
                    receipt_digest_recomputed: false,
                    dilithium_signature_verifies: false,
                    falcon_signature_verifies: false,
                    sphincs_signature_verifies: false,
                },
                format!("pubkeys decode failed: {e}"),
            );
        }
    };

    let epoch_id = pk.file.epoch_id.clone();
    let epoch = pk.file.epoch.clone();

    let link_ok = view.signing_message == *receipt_on_chain_hash;
    if !link_ok {
        return fail(
            bundle_bytes.len(),
            bundle_hash_hex,
            signing_message_hex.clone(),
            false,
            epoch_id,
            epoch,
            stored_c_hex,
            None,
            Mode2Checks {
                bundle_decodes: true,
                pubkeys_decode: true,
                signing_message_links_bundle_to_receipt: false,
                receipt_digest_recomputed: false,
                dilithium_signature_verifies: false,
                falcon_signature_verifies: false,
                sphincs_signature_verifies: false,
            },
            format!(
                "bundle signing_message ({}) does not match receipt on_chain_hash ({}) — bundle is for a DIFFERENT receipt",
                signing_message_hex,
                hex::encode(receipt_on_chain_hash)
            ),
        );
    }

    // ── Check 4: independently recompute the receipt's verification digest.
    //
    // This is what stops a well-formed-but-wrong bundle, a bundle re-signed
    // under another key epoch, and a receipt whose payload is zero. Its
    // failure is a REFUSAL — never a downgrade to "unchecked".
    let digest_outcome = receipt_digest::check_against_bundle(&view, &pk, receipt_bytes);
    let (digest_ok, recomputed_c_hex, digest_reason) = match &digest_outcome {
        Ok(m) => (true, Some(m.recomputed_c_hex.clone()), None),
        Err(ReceiptDigestError::DigestMismatch { recomputed_hex, .. }) => (
            false,
            Some(recomputed_hex.clone()),
            Some(digest_outcome.as_ref().unwrap_err().to_string()),
        ),
        Err(e) => (false, None, Some(e.to_string())),
    };

    let dil_ok =
        verify_dilithium(view.dilithium_signed_message, &pk.dilithium, &view.signing_message).is_ok();
    let fal_ok =
        verify_falcon(view.falcon_signed_message, &pk.falcon, &view.signing_message).is_ok();
    let sph_ok =
        verify_sphincs(view.sphincs_signed_message, &pk.sphincs, &view.signing_message).is_ok();

    let all_ok = link_ok && digest_ok && dil_ok && fal_ok && sph_ok;
    let checks = Mode2Checks {
        bundle_decodes: true,
        pubkeys_decode: true,
        signing_message_links_bundle_to_receipt: link_ok,
        receipt_digest_recomputed: digest_ok,
        dilithium_signature_verifies: dil_ok,
        falcon_signature_verifies: fal_ok,
        sphincs_signature_verifies: sph_ok,
    };

    if all_ok {
        Mode2Report {
            bundle_size_bytes: bundle_bytes.len(),
            bundle_hash_hex,
            bundle_signing_message_hex: signing_message_hex,
            bundle_matches_receipt_on_chain_hash: true,
            pubkeys_epoch_id: epoch_id,
            pubkeys_epoch: epoch,
            receipt_c_hex: stored_c_hex,
            recomputed_receipt_c_hex: recomputed_c_hex,
            checks,
            verdict: "PASS".to_string(),
            failure_reason: None,
        }
    } else {
        let mut reasons = Vec::new();
        if let Some(r) = digest_reason {
            reasons.push(r);
        }
        let mut sig_failures = Vec::new();
        if !dil_ok {
            sig_failures.push(Algorithm::Dilithium.name().to_string());
        }
        if !fal_ok {
            sig_failures.push(Algorithm::Falcon.name().to_string());
        }
        if !sph_ok {
            sig_failures.push(Algorithm::Sphincs.name().to_string());
        }
        if !sig_failures.is_empty() {
            reasons.push(format!("signature(s) failed: {}", sig_failures.join(", ")));
        }
        let reason = reasons.join(" | ");
        fail(
            bundle_bytes.len(),
            bundle_hash_hex,
            signing_message_hex,
            true,
            epoch_id,
            epoch,
            stored_c_hex,
            recomputed_c_hex,
            checks,
            reason,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn fail(
    bundle_size_bytes: usize,
    bundle_hash_hex: String,
    bundle_signing_message_hex: String,
    bundle_matches_receipt_on_chain_hash: bool,
    pubkeys_epoch_id: String,
    pubkeys_epoch: String,
    receipt_c_hex: Option<String>,
    recomputed_receipt_c_hex: Option<String>,
    checks: Mode2Checks,
    reason: String,
) -> Mode2Report {
    Mode2Report {
        bundle_size_bytes,
        bundle_hash_hex,
        bundle_signing_message_hex,
        bundle_matches_receipt_on_chain_hash,
        pubkeys_epoch_id,
        pubkeys_epoch,
        receipt_c_hex,
        recomputed_receipt_c_hex,
        checks,
        verdict: "FAIL".to_string(),
        failure_reason: Some(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle;
    use pqcrypto_traits::sign::{PublicKey as PqPk, SignedMessage as PqSm};
    use sha3::{Digest, Sha3_256};

    /// A complete, self-consistent Mode 2 subject: a bundle, the pubkeys
    /// that match it, and the 42-byte receipt that commits to both.
    struct Subject {
        signing_message: [u8; 32],
        bundle: Vec<u8>,
        pubkeys_json: String,
        receipt: Vec<u8>,
        dilithium_public_key: Vec<u8>,
        falcon_public_key: Vec<u8>,
        sphincs_public_key: Vec<u8>,
    }

    /// PRODUCER-SIDE reference construction of the 42-byte compact receipt.
    ///
    /// Written directly from the H33-74 receipt definition and DELIBERATELY
    /// NOT routed through `crate::receipt_digest`. If the verifier's consumer
    /// implementation and this producer implementation ever diverge, the
    /// positive-control arm below stops passing. A fixture built by the code
    /// under test could not detect that.
    ///
    /// Layout: `version(1) || c(32) || timestamp_ms u64 BE(8) || algo_flags(1)`.
    fn mint_receipt(
        signing_message: &[u8; 32],
        dpk: &[u8],
        fpk: &[u8],
        spk: &[u8],
        dil_sig: &[u8],
        fal_sig: &[u8],
        sph_sig: &[u8],
        timestamp_ms: u64,
        algo_flags: u8,
    ) -> Vec<u8> {
        fn framed(h: &mut Sha3_256, x: &[u8]) {
            // LITTLE-endian u32 length prefix. Three independent sources agree
            // on LE; the whitepaper's big-endian text is documentation drift.
            h.update((x.len() as u32).to_le_bytes());
            h.update(x);
        }
        let mut h = Sha3_256::new();
        h.update(b"h33:pq3:v1:full:");
        h.update(signing_message);
        framed(&mut h, dpk);
        framed(&mut h, fpk);
        framed(&mut h, spk);
        framed(&mut h, dil_sig);
        framed(&mut h, fal_sig);
        framed(&mut h, sph_sig);
        let c: [u8; 32] = h.finalize().into();

        let mut receipt = Vec::with_capacity(42);
        receipt.push(0x01);
        receipt.extend_from_slice(&c);
        receipt.extend_from_slice(&timestamp_ms.to_be_bytes());
        receipt.push(algo_flags);
        assert_eq!(receipt.len(), 42);
        receipt
    }

    fn pubkeys_json_for(dpk: &[u8], fpk: &[u8], spk: &[u8]) -> String {
        format!(
            r#"{{
                "format": "h33-substrate-pubkeys-v1",
                "epoch_id": "self-generated-test-vector-2026-05-26",
                "epoch": "2026-05-26",
                "issued_at_utc": "2026-05-26T00:00:00Z",
                "algorithms": {{
                    "dilithium": {{ "name": "ML-DSA-65",                 "public_key_hex": "{}" }},
                    "falcon":    {{ "name": "FALCON-512",                "public_key_hex": "{}" }},
                    "sphincs":   {{ "name": "SPHINCS+-SHA2-128f-simple", "public_key_hex": "{}" }}
                }}
            }}"#,
            hex::encode(dpk),
            hex::encode(fpk),
            hex::encode(spk),
        )
    }

    fn build_subject(signing_message: &[u8; 32]) -> Subject {
        use pqcrypto_falcon::falcon512;
        use pqcrypto_mldsa::mldsa65;
        use pqcrypto_sphincsplus::sphincssha2128fsimple as sph;

        let (dpk, dsk) = mldsa65::keypair();
        let dsm = mldsa65::sign(signing_message, &dsk);
        let (fpk, fsk) = falcon512::keypair();
        let fsm = falcon512::sign(signing_message, &fsk);
        let (spk, ssk) = sph::keypair();
        let ssm = sph::sign(signing_message, &ssk);

        let bundle = bundle::build(
            signing_message,
            dsm.as_bytes(),
            fsm.as_bytes(),
            ssm.as_bytes(),
        );

        // `c` commits to SIGNATURE-ONLY bytes; the transported signed
        // messages carry a 32-byte message tail that must be stripped.
        let dil_sig = &dsm.as_bytes()[..dsm.as_bytes().len() - 32];
        let fal_sig = &fsm.as_bytes()[..fsm.as_bytes().len() - 32];
        let sph_sig = &ssm.as_bytes()[..ssm.as_bytes().len() - 32];

        let receipt = mint_receipt(
            signing_message,
            dpk.as_bytes(),
            fpk.as_bytes(),
            spk.as_bytes(),
            dil_sig,
            fal_sig,
            sph_sig,
            1_780_360_120_145,
            0x07,
        );

        Subject {
            signing_message: *signing_message,
            bundle,
            pubkeys_json: pubkeys_json_for(dpk.as_bytes(), fpk.as_bytes(), spk.as_bytes()),
            receipt,
            dilithium_public_key: dpk.as_bytes().to_vec(),
            falcon_public_key: fpk.as_bytes().to_vec(),
            sphincs_public_key: spk.as_bytes().to_vec(),
        }
    }

    // ───────────────────────────────────────────────────────────────────
    // ARM 1 — POSITIVE CONTROL.
    // A constant-deny verifier is worthless. This arm is what makes every
    // refusal below meaningful.
    // ───────────────────────────────────────────────────────────────────
    #[test]
    fn arm1_correct_receipt_passes() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let report = run_mode2(&s.bundle, &s.pubkeys_json, &sm, &s.receipt);
        assert_eq!(report.verdict, "PASS", "{:?}", report);
        assert!(report.checks.bundle_decodes);
        assert!(report.checks.pubkeys_decode);
        assert!(report.checks.signing_message_links_bundle_to_receipt);
        assert!(
            report.checks.receipt_digest_recomputed,
            "the receipt digest conjunct must FIRE on an honest subject, not merely not-refuse"
        );
        assert!(report.checks.dilithium_signature_verifies);
        assert!(report.checks.falcon_signature_verifies);
        assert!(report.checks.sphincs_signature_verifies);
        assert_eq!(report.receipt_c_hex, report.recomputed_receipt_c_hex);
        assert!(report.receipt_c_hex.is_some());
    }

    // ───────────────────────────────────────────────────────────────────
    // ARM 2 — c BIT FLIP -> REFUSE.
    // Previously: PASS. One flipped bit inside the receipt's own digest.
    // ───────────────────────────────────────────────────────────────────
    #[test]
    fn arm2_receipt_c_bit_flip_is_refused() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let mut tampered = s.receipt.clone();
        tampered[1] ^= 0x01; // ONE BIT of c
        let report = run_mode2(&s.bundle, &s.pubkeys_json, &sm, &tampered);
        assert_eq!(report.verdict, "FAIL", "{:?}", report);
        assert!(!report.checks.receipt_digest_recomputed);
        // Everything else still holds — the refusal is attributable.
        assert!(report.checks.signing_message_links_bundle_to_receipt);
        assert!(report.checks.dilithium_signature_verifies);
        assert!(report.checks.falcon_signature_verifies);
        assert!(report.checks.sphincs_signature_verifies);
        assert!(report
            .failure_reason
            .unwrap()
            .contains("verification digest c does not match"));
    }

    // ───────────────────────────────────────────────────────────────────
    // ARM 3 — NULLED RECEIPT -> REFUSE.
    // 42 bytes of zero payload. Previously: PASS, exit 0.
    // ───────────────────────────────────────────────────────────────────
    #[test]
    fn arm3_nulled_receipt_is_refused() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let mut nulled = vec![0u8; 42];
        nulled[0] = 0x01; // keep it structurally well-formed
        let report = run_mode2(&s.bundle, &s.pubkeys_json, &sm, &nulled);
        assert_eq!(report.verdict, "FAIL", "{:?}", report);
        assert!(!report.checks.receipt_digest_recomputed);
        assert_eq!(report.receipt_c_hex.as_deref(), Some(&"00".repeat(32)[..]));
    }

    // A receipt that is not 42 bytes cannot have `c` located. It must be
    // REFUSED, never treated as "no digest to check".
    #[test]
    fn arm3b_wrong_length_receipt_is_refused_not_skipped() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let short = &s.receipt[..41];
        let report = run_mode2(&s.bundle, &s.pubkeys_json, &sm, short);
        assert_eq!(report.verdict, "FAIL", "{:?}", report);
        assert!(!report.checks.receipt_digest_recomputed);
        assert!(report.receipt_c_hex.is_none());
        assert!(report.failure_reason.unwrap().contains("not the canonical 42"));
    }

    // ───────────────────────────────────────────────────────────────────
    // ARM 4 — WRONG BUNDLE -> REFUSE.
    // The trap: a bundle re-signed under a DIFFERENT key epoch over the SAME
    // m(S). The signing_message link check (check 3) still passes and all
    // three signatures still open — so before check 4 existed this produced
    // a PASS whose verdict did not bind the bundle to the receipt.
    // ───────────────────────────────────────────────────────────────────
    #[test]
    fn arm4_wrong_bundle_over_the_same_signing_message_is_refused() {
        let sm = [0x7Eu8; 32];
        let honest = build_subject(&sm);
        let other = build_subject(&sm); // same m(S), different keys/signatures

        let report = run_mode2(&other.bundle, &other.pubkeys_json, &sm, &honest.receipt);

        // The OLD checks are all satisfied by this substitution:
        assert!(report.checks.signing_message_links_bundle_to_receipt);
        assert!(report.checks.dilithium_signature_verifies);
        assert!(report.checks.falcon_signature_verifies);
        assert!(report.checks.sphincs_signature_verifies);
        // The NEW check is the only thing that catches it:
        assert!(!report.checks.receipt_digest_recomputed);
        assert_eq!(report.verdict, "FAIL", "{:?}", report);
    }

    // ───────────────────────────────────────────────────────────────────
    // ARM 5 — WRONG PUBKEYS -> REFUSE.
    // ───────────────────────────────────────────────────────────────────
    #[test]
    fn arm5_wrong_pubkeys_are_refused() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let other = build_subject(&sm);
        let report = run_mode2(&s.bundle, &other.pubkeys_json, &sm, &s.receipt);
        assert_eq!(report.verdict, "FAIL", "{:?}", report);
        assert!(!report.checks.receipt_digest_recomputed);
        assert!(!report.checks.dilithium_signature_verifies);
    }

    // The subtler case: only ONE public key is swapped, for a key of the
    // correct length. The digest must still refuse.
    #[test]
    fn arm5b_single_swapped_public_key_is_refused() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let other = build_subject(&sm);
        let mixed = pubkeys_json_for(
            &other.dilithium_public_key,
            &s.falcon_public_key,
            &s.sphincs_public_key,
        );
        assert_eq!(
            other.dilithium_public_key.len(),
            s.dilithium_public_key.len(),
            "the swap must be same-length, so length alone cannot catch it"
        );
        let report = run_mode2(&s.bundle, &mixed, &sm, &s.receipt);
        assert_eq!(report.verdict, "FAIL", "{:?}", report);
        assert!(!report.checks.receipt_digest_recomputed);
        assert!(report.checks.falcon_signature_verifies);
        assert!(report.checks.sphincs_signature_verifies);
    }

    // ───────────────────────────────────────────────────────────────────
    // ARM 6 — NON-EMPTY BUT INVALID SUBSTRATE EVIDENCE -> REFUSE.
    // The bundle is structurally perfect and every field is populated with
    // the right number of bytes. The bytes are simply not the signatures the
    // receipt commits to. A presence-only check promotes this; a
    // recomputation refuses it.
    // ───────────────────────────────────────────────────────────────────
    #[test]
    fn arm6_non_empty_but_invalid_evidence_is_refused_not_promoted() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let view = bundle::parse(&s.bundle).expect("honest bundle parses");

        // Same lengths, non-zero, non-empty — and wrong.
        let dil = vec![0x5Au8; view.dilithium_signed_message.len()];
        let fal = vec![0x5Au8; view.falcon_signed_message.len()];
        let sph = vec![0x5Au8; view.sphincs_signed_message.len()];
        let garbage_bundle = bundle::build(&sm, &dil, &fal, &sph);
        assert_eq!(
            garbage_bundle.len(),
            s.bundle.len(),
            "the adverse bundle must be the same size as the honest one"
        );

        let report = run_mode2(&garbage_bundle, &s.pubkeys_json, &sm, &s.receipt);
        assert_eq!(report.verdict, "FAIL", "{:?}", report);
        assert!(report.checks.bundle_decodes, "it is well-formed, and that is the point");
        assert!(report.checks.signing_message_links_bundle_to_receipt);
        assert!(!report.checks.receipt_digest_recomputed);
        assert!(!report.checks.dilithium_signature_verifies);
    }

    // ───────────────────────────────────────────────────────────────────
    // RESTORING MUTATION — the arms above are load-bearing, not decorative.
    // Undo the tampering and the verdict must return, byte-identically.
    // ───────────────────────────────────────────────────────────────────
    #[test]
    fn restoring_mutation_returns_the_pass_byte_identically() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);

        let mut receipt = s.receipt.clone();
        receipt[1] ^= 0x01;
        let refused = run_mode2(&s.bundle, &s.pubkeys_json, &sm, &receipt);
        assert_eq!(refused.verdict, "FAIL");
        assert!(!refused.checks.receipt_digest_recomputed);

        receipt[1] ^= 0x01; // restore
        assert_eq!(receipt, s.receipt, "the restore must be byte-identical");
        let restored = run_mode2(&s.bundle, &s.pubkeys_json, &sm, &receipt);
        assert_eq!(restored.verdict, "PASS", "{:?}", restored);
        assert!(restored.checks.receipt_digest_recomputed);

        // And the same for the bundle side.
        let mut b = s.bundle.clone();
        b[crate::bundle::HEADER_SIZE + 4] ^= 0xFF;
        let refused_b = run_mode2(&b, &s.pubkeys_json, &sm, &s.receipt);
        assert_eq!(refused_b.verdict, "FAIL");
        assert!(!refused_b.checks.receipt_digest_recomputed);
        b[crate::bundle::HEADER_SIZE + 4] ^= 0xFF;
        assert_eq!(b, s.bundle, "the restored bundle must be byte-identical");
        let restored_b = run_mode2(&b, &s.pubkeys_json, &sm, &s.receipt);
        assert_eq!(restored_b.verdict, "PASS", "{:?}", restored_b);
    }

    // ───────────────────────────────────────────────────────────────────
    // DOCUMENTATION-DRIFT ARMS. These pin the two rules an external
    // implementer cannot get from the published documents as written.
    // ───────────────────────────────────────────────────────────────────

    /// The whitepaper's Definition 6 says the length prefixes are 4-byte
    /// BIG-endian. The implementation, the published verification kit and the
    /// substrate's own functional-proof vector all say LITTLE-endian. This
    /// arm proves a verifier following the whitepaper computes the WRONG `c`.
    #[test]
    fn big_endian_length_prefixes_are_refused() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let view = bundle::parse(&s.bundle).unwrap();
        let pk = pubkeys::parse(&s.pubkeys_json).unwrap();

        fn strip(x: &[u8]) -> &[u8] { &x[..x.len() - 32] }
        let mut h = Sha3_256::new();
        h.update(b"h33:pq3:v1:full:");
        h.update(sm);
        for x in [
            &pk.dilithium[..],
            &pk.falcon[..],
            &pk.sphincs[..],
            strip(view.dilithium_signed_message),
            strip(view.falcon_signed_message),
            strip(view.sphincs_signed_message),
        ] {
            h.update((x.len() as u32).to_be_bytes()); // BIG-endian: the drift
            h.update(x);
        }
        let c_be: [u8; 32] = h.finalize().into();
        let c_stored = receipt_digest::stored_c(&s.receipt).unwrap();
        assert_ne!(
            c_be, c_stored,
            "if these ever match, the endianness question is not what we think it is"
        );
    }

    /// `c` commits to SIGNATURE-ONLY bytes. The bundle transports
    /// `signature || message`. Neither the whitepaper nor the verification
    /// guide states the strip rule, so an implementer who omits it gets a
    /// mismatch. This arm pins the consequence.
    #[test]
    fn full_signed_message_without_strip_is_refused() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let view = bundle::parse(&s.bundle).unwrap();
        let pk = pubkeys::parse(&s.pubkeys_json).unwrap();

        let c_unstripped = receipt_digest::recompute_c(
            &sm,
            &pk.dilithium,
            &pk.falcon,
            &pk.sphincs,
            view.dilithium_signed_message, // NOT stripped
            view.falcon_signed_message,
            view.sphincs_signed_message,
        );
        let c_stored = receipt_digest::stored_c(&s.receipt).unwrap();
        assert_ne!(c_unstripped, c_stored);
    }

    /// The stale domain tag (`h33:pq3:v1:` without `full:`) must not match.
    #[test]
    fn stale_domain_tag_is_refused() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let view = bundle::parse(&s.bundle).unwrap();
        let pk = pubkeys::parse(&s.pubkeys_json).unwrap();
        fn strip(x: &[u8]) -> &[u8] { &x[..x.len() - 32] }

        let mut h = Sha3_256::new();
        h.update(b"h33:pq3:v1:"); // stale tag
        h.update(sm);
        for x in [
            &pk.dilithium[..],
            &pk.falcon[..],
            &pk.sphincs[..],
            strip(view.dilithium_signed_message),
            strip(view.falcon_signed_message),
            strip(view.sphincs_signed_message),
        ] {
            h.update((x.len() as u32).to_le_bytes());
            h.update(x);
        }
        let c_stale: [u8; 32] = h.finalize().into();
        assert_ne!(c_stale, receipt_digest::stored_c(&s.receipt).unwrap());
    }

    // ───────────────────────────────────────────────────────────────────
    // PRE-EXISTING MODE 2 ARMS — retained, now supplied a real receipt.
    // ───────────────────────────────────────────────────────────────────

    #[test]
    fn mode2_fails_when_receipt_hash_does_not_match_bundle() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let wrong_hash = [0x99u8; 32];
        let report = run_mode2(&s.bundle, &s.pubkeys_json, &wrong_hash, &s.receipt);
        assert_eq!(report.verdict, "FAIL");
        assert!(!report.checks.signing_message_links_bundle_to_receipt);
        assert!(report.failure_reason.unwrap().contains("DIFFERENT receipt"));
    }

    #[test]
    fn mode2_fails_when_dilithium_signature_is_tampered() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let mut b = s.bundle.clone();
        b[44] ^= 0xFF; // dilithium signed_message starts at offset 44
        let report = run_mode2(&b, &s.pubkeys_json, &sm, &s.receipt);
        assert_eq!(report.verdict, "FAIL");
        assert!(!report.checks.dilithium_signature_verifies);
        assert!(!report.checks.receipt_digest_recomputed);
        assert!(report.checks.falcon_signature_verifies);
        assert!(report.checks.sphincs_signature_verifies);
    }

    #[test]
    fn mode2_fails_on_malformed_bundle() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let report = run_mode2(b"H33B not really a bundle", &s.pubkeys_json, &sm, &s.receipt);
        assert_eq!(report.verdict, "FAIL");
        assert!(!report.checks.bundle_decodes);
        assert!(!report.checks.receipt_digest_recomputed);
    }

    #[test]
    fn mode2_fails_on_malformed_pubkeys() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let report = run_mode2(&s.bundle, "{ invalid }", &sm, &s.receipt);
        assert_eq!(report.verdict, "FAIL");
        assert!(report.checks.bundle_decodes);
        assert!(!report.checks.pubkeys_decode);
        assert!(!report.checks.receipt_digest_recomputed);
    }

    #[test]
    fn signing_message_field_is_reported_verbatim() {
        let sm = [0x7Eu8; 32];
        let s = build_subject(&sm);
        let report = run_mode2(&s.bundle, &s.pubkeys_json, &sm, &s.receipt);
        assert_eq!(report.bundle_signing_message_hex, hex::encode(s.signing_message));
    }
}
