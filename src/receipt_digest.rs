//! Independent recomputation of the compact receipt's verification digest `c`.
//!
//! # Why this module exists
//!
//! The H33-74 persistent footprint is 74 bytes: a 32-byte on-chain anchor
//! `m(S) = SHA3-256(S)` plus a 42-byte off-chain compact receipt `R`. Bytes
//! `R[1..33]` are `c`, the digest that commits the receipt to the exact
//! public keys and the exact signature bytes that were produced over `m(S)`.
//!
//! Before this module existed, the verifier consumed `R` **for its length
//! only**. A receipt whose 32-byte cryptographic payload was entirely zero
//! still produced `PASS`, because `len == 42` was the only bit of `R` that
//! reached the verdict. A 42-byte length check alone can never establish
//! receipt validity.
//!
//! This module closes that. It recomputes `c` from material a consumer can
//! hold without any H33 dependency — the `h33-substrate-bundle-v1` bundle and
//! the three published epoch public keys — and compares it to the stored
//! `R[1..33]` in constant time.
//!
//! # The preimage rule
//!
//! ```text
//! c = SHA3-256( "h33:pq3:v1:full:"
//!             || m(S)                      (32 bytes, the bundle's signing_message)
//!             || LP(dilithium_public_key)
//!             || LP(falcon_public_key)
//!             || LP(sphincs_public_key)
//!             || LP(dilithium_signature)
//!             || LP(falcon_signature)
//!             || LP(sphincs_signature) )
//!
//! LP(x) = u32 LITTLE-ENDIAN len(x) || x
//! ```
//!
//! ## Two rules an external implementer must not get wrong
//!
//! 1. **The length prefixes are LITTLE-ENDIAN.** Three independent sources
//!    agree (the production `h33-substrate` implementation, the published
//!    independent-verification-kit guide, and `h33-substrate`'s own
//!    functional-proof test vector). The whitepaper's Definition 6, which
//!    says big-endian, is documentation drift; a verifier that follows it
//!    computes a mismatching `c` against every real production receipt.
//!    Test `big_endian_length_prefixes_are_refused` pins this.
//!
//! 2. **`c` commits to SIGNATURE-ONLY bytes.** The bundle transports
//!    `pqcrypto` *signed messages*, which are `signature || message` with the
//!    32-byte `signing_message` appended as the tail. The trailing 32 bytes
//!    MUST be stripped before hashing. Neither the whitepaper nor the
//!    verification guide states this, so it is stated here and pinned by
//!    `full_signed_message_without_strip_is_refused`.
//!
//! This check is a **byte commitment**, not a signature opening. It is
//! SHA3-256 over bytes and opens nothing, so it is entirely independent of
//! which SLH-DSA/SPHINCS+ parameter set or standard revision is in force.

use crate::sha3_256;
use sha3::{Digest, Sha3_256};

/// Domain separation tag for the full three-family receipt digest.
pub const DOMAIN_TAG_FULL: &[u8] = b"h33:pq3:v1:full:";

/// `pqcrypto` signed messages are `signature || message`; the message here is
/// always the 32-byte `signing_message`.
pub const PQ_MESSAGE_TAIL_LEN: usize = 32;

/// Byte offsets of `c` inside the 42-byte compact receipt.
pub const RECEIPT_C_RANGE: std::ops::Range<usize> = 1..33;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptDigestError {
    /// The receipt buffer is not the canonical 42 bytes, so `c` cannot even
    /// be located. Fail closed — never treat an unlocatable `c` as absent.
    ReceiptWrongLength(usize),
    /// A transported signed message is too short to carry the 32-byte
    /// message tail, so the signature bytes cannot be isolated.
    SignedMessageTooShort { which: &'static str, len: usize },
    /// `c` was recomputed and does not equal the stored `R[1..33]`.
    DigestMismatch {
        stored_hex: String,
        recomputed_hex: String,
    },
}

impl std::fmt::Display for ReceiptDigestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptWrongLength(n) => write!(
                f,
                "receipt is {n} bytes, not the canonical 42 — the verification digest c cannot be located"
            ),
            Self::SignedMessageTooShort { which, len } => write!(
                f,
                "{which} signed_message is {len} bytes, too short to carry the {PQ_MESSAGE_TAIL_LEN}-byte message tail"
            ),
            Self::DigestMismatch { stored_hex, recomputed_hex } => write!(
                f,
                "receipt verification digest c does not match: stored {stored_hex}, recomputed {recomputed_hex} — the supplied bundle and public keys are NOT the ones this receipt commits to"
            ),
        }
    }
}

impl std::error::Error for ReceiptDigestError {}

/// Extract the stored `c` from a 42-byte compact receipt.
pub fn stored_c(receipt_bytes: &[u8]) -> Result<[u8; 32], ReceiptDigestError> {
    if receipt_bytes.len() != crate::RECEIPT_SIZE {
        return Err(ReceiptDigestError::ReceiptWrongLength(receipt_bytes.len()));
    }
    let mut c = [0u8; 32];
    c.copy_from_slice(&receipt_bytes[RECEIPT_C_RANGE]);
    Ok(c)
}

/// Strip the 32-byte `signing_message` tail from a `pqcrypto` signed message,
/// yielding the signature-only bytes that `c` commits to.
pub fn signature_bytes<'a>(
    signed_message: &'a [u8],
    which: &'static str,
) -> Result<&'a [u8], ReceiptDigestError> {
    if signed_message.len() < PQ_MESSAGE_TAIL_LEN {
        return Err(ReceiptDigestError::SignedMessageTooShort {
            which,
            len: signed_message.len(),
        });
    }
    Ok(&signed_message[..signed_message.len() - PQ_MESSAGE_TAIL_LEN])
}

fn length_prefixed(hasher: &mut Sha3_256, bytes: &[u8]) {
    hasher.update((bytes.len() as u32).to_le_bytes());
    hasher.update(bytes);
}

/// Recompute `c` from published material. Pure: no I/O, no globals.
///
/// `dilithium_signature` / `falcon_signature` / `sphincs_signature` are the
/// SIGNATURE-ONLY bytes — see [`signature_bytes`].
#[allow(clippy::too_many_arguments)]
pub fn recompute_c(
    signing_message: &[u8; 32],
    dilithium_public_key: &[u8],
    falcon_public_key: &[u8],
    sphincs_public_key: &[u8],
    dilithium_signature: &[u8],
    falcon_signature: &[u8],
    sphincs_signature: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_TAG_FULL);
    hasher.update(signing_message);
    length_prefixed(&mut hasher, dilithium_public_key);
    length_prefixed(&mut hasher, falcon_public_key);
    length_prefixed(&mut hasher, sphincs_public_key);
    length_prefixed(&mut hasher, dilithium_signature);
    length_prefixed(&mut hasher, falcon_signature);
    length_prefixed(&mut hasher, sphincs_signature);
    hasher.finalize().into()
}

/// Constant-time equality for two 32-byte digests. Comparison time does not
/// depend on where the first differing byte is.
fn digests_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Outcome of a successful recomputation, for reporting.
#[derive(Debug, Clone)]
pub struct ReceiptDigestMatch {
    pub receipt_c_hex: String,
    pub recomputed_c_hex: String,
}

/// Recompute `c` from a parsed bundle + parsed pubkeys and compare it to the
/// receipt's stored `c`.
///
/// Fail-closed in every direction: a receipt of the wrong length, a truncated
/// signed message, or any digest difference is an `Err`. There is no path on
/// which an unexaminable receipt is treated as an acceptable one.
pub fn check_against_bundle(
    view: &crate::bundle::BundleView<'_>,
    pubkeys: &crate::pubkeys::ParsedPubkeys,
    receipt_bytes: &[u8],
) -> Result<ReceiptDigestMatch, ReceiptDigestError> {
    let stored = stored_c(receipt_bytes)?;

    let dil = signature_bytes(view.dilithium_signed_message, "dilithium")?;
    let fal = signature_bytes(view.falcon_signed_message, "falcon")?;
    let sph = signature_bytes(view.sphincs_signed_message, "sphincs")?;

    let recomputed = recompute_c(
        &view.signing_message,
        &pubkeys.dilithium,
        &pubkeys.falcon,
        &pubkeys.sphincs,
        dil,
        fal,
        sph,
    );

    if digests_equal(&stored, &recomputed) {
        Ok(ReceiptDigestMatch {
            receipt_c_hex: hex::encode(stored),
            recomputed_c_hex: hex::encode(recomputed),
        })
    } else {
        Err(ReceiptDigestError::DigestMismatch {
            stored_hex: hex::encode(stored),
            recomputed_hex: hex::encode(recomputed),
        })
    }
}

/// SHA3-256 helper re-export used by callers building their own preimages.
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    sha3_256(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_c_refuses_a_receipt_that_is_not_42_bytes() {
        let short = vec![0u8; 41];
        assert_eq!(
            stored_c(&short),
            Err(ReceiptDigestError::ReceiptWrongLength(41))
        );
        let long = vec![0u8; 43];
        assert_eq!(
            stored_c(&long),
            Err(ReceiptDigestError::ReceiptWrongLength(43))
        );
    }

    #[test]
    fn stored_c_reads_bytes_1_through_33() {
        let mut r = vec![0u8; 42];
        r[0] = 0x01;
        for i in 1..33 {
            r[i] = i as u8;
        }
        r[41] = 0x07;
        let c = stored_c(&r).expect("42 bytes");
        assert_eq!(c[0], 1);
        assert_eq!(c[31], 32);
    }

    #[test]
    fn signature_bytes_strips_exactly_the_32_byte_message_tail() {
        let sm = vec![0xAAu8; 100];
        let sig = signature_bytes(&sm, "dilithium").expect("long enough");
        assert_eq!(sig.len(), 68);
        let too_short = vec![0xAAu8; 31];
        assert_eq!(
            signature_bytes(&too_short, "falcon"),
            Err(ReceiptDigestError::SignedMessageTooShort { which: "falcon", len: 31 })
        );
    }

    #[test]
    fn recompute_c_is_deterministic_and_every_input_participates() {
        let m = [0x11u8; 32];
        let base = recompute_c(&m, b"dpk", b"fpk", b"spk", b"dsig", b"fsig", b"ssig");
        assert_eq!(base, recompute_c(&m, b"dpk", b"fpk", b"spk", b"dsig", b"fsig", b"ssig"));

        // Each coordinate probed ALONE — a digest that ignores any one of
        // them is a digest that cannot bind the receipt.
        let mut m2 = m;
        m2[0] ^= 0xFF;
        assert_ne!(base, recompute_c(&m2, b"dpk", b"fpk", b"spk", b"dsig", b"fsig", b"ssig"));
        assert_ne!(base, recompute_c(&m, b"XXX", b"fpk", b"spk", b"dsig", b"fsig", b"ssig"));
        assert_ne!(base, recompute_c(&m, b"dpk", b"XXX", b"spk", b"dsig", b"fsig", b"ssig"));
        assert_ne!(base, recompute_c(&m, b"dpk", b"fpk", b"XXX", b"dsig", b"fsig", b"ssig"));
        assert_ne!(base, recompute_c(&m, b"dpk", b"fpk", b"spk", b"XXXX", b"fsig", b"ssig"));
        assert_ne!(base, recompute_c(&m, b"dpk", b"fpk", b"spk", b"dsig", b"XXXX", b"ssig"));
        assert_ne!(base, recompute_c(&m, b"dpk", b"fpk", b"spk", b"dsig", b"fsig", b"XXXX"));
    }

    #[test]
    fn length_prefixes_are_not_decorative_concatenation() {
        // Without length framing, ("ab","c") and ("a","bc") would collide.
        let m = [0u8; 32];
        let a = recompute_c(&m, b"ab", b"c", b"spk", b"d", b"f", b"s");
        let b = recompute_c(&m, b"a", b"bc", b"spk", b"d", b"f", b"s");
        assert_ne!(a, b, "length framing must make the split unambiguous");
    }

    #[test]
    fn digests_equal_is_correct() {
        let a = [7u8; 32];
        let mut b = [7u8; 32];
        assert!(digests_equal(&a, &b));
        b[31] ^= 0x01;
        assert!(!digests_equal(&a, &b));
        b[31] ^= 0x01;
        b[0] ^= 0x80;
        assert!(!digests_equal(&a, &b));
    }
}
