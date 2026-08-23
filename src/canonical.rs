//! Canonical JSON encoding for signed verification reports.
//!
//! **HV1 · Platform canonical adoption 2026-07-06.** The local
//! implementation (85 LOC of JCS-subset encoding: keys sorted lex, no
//! whitespace, RFC 8259 §7 string escapes, integer numbers only) has been
//! replaced by delegation to `h33_envelope::canonical::to_canonical`.
//!
//! The platform implementation carries the SAME rules — object keys
//! sorted lexicographically, no insignificant whitespace, string escape
//! rules matching RFC 8259 §7 minimal form, integer numbers via
//! `serde_json::Number::to_string()`. The single behavioural difference
//! is float handling: the local impl panicked on non-integer numbers; the
//! platform impl serializes them via `to_string()`. Neither the H33-74
//! substrate receipt schema nor the PQ Verified attestation manifest
//! schema uses floats, so the difference is unreachable — the byte
//! outputs are identical for every input either verifier will ever see.
//!
//! Two implementations producing byte-identical output was the load-bearing
//! invariant. That invariant now holds because there is ONE implementation
//! shared across every consumer — h33-envelope's signature verify path,
//! h33-verifier's signed-report signing/verification, and any future
//! product that adopts h33_envelope::canonical.
//!
//! The tests below survive as regression invariants: they assert the
//! platform impl continues to produce the same byte outputs for the
//! specific inputs h33-verifier depends on. Any drift caught here is a
//! platform-side wire-break signal.

use serde_json::Value;

/// Write a `serde_json::Value` in canonical form to `out`.
///
/// Delegates to `h33_envelope::canonical::to_canonical`. Retained as a
/// wrapper so existing call sites (`canonical::write` / `canonical::encode`)
/// keep working without touching the caller.
pub fn write(value: &Value, out: &mut Vec<u8>) {
    out.extend_from_slice(&h33_envelope::canonical::to_canonical(value));
}

/// Convenience: build the canonical byte string from a `Value`.
pub fn encode(value: &Value) -> Vec<u8> {
    h33_envelope::canonical::to_canonical(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // These tests were originally invariants over the local impl. After HV1
    // they act as regression invariants over the SHARED platform impl —
    // if h33-envelope's canonical output drifts, h33-verifier's
    // Ed25519-signed reports break, and these tests catch it here first.

    #[test]
    fn keys_sorted() {
        let v = json!({"z": 1, "a": 2, "m": 3});
        assert_eq!(encode(&v), br#"{"a":2,"m":3,"z":1}"#);
    }

    #[test]
    fn no_whitespace() {
        let v = json!({"k": [1, 2, 3], "x": "y"});
        assert_eq!(encode(&v), br#"{"k":[1,2,3],"x":"y"}"#);
    }

    #[test]
    fn nested_objects_sorted_recursively() {
        let v = json!({"outer": {"z": 1, "a": 2}, "alpha": "first"});
        assert_eq!(
            encode(&v),
            br#"{"alpha":"first","outer":{"a":2,"z":1}}"#
        );
    }

    #[test]
    fn strings_escape_correctly() {
        let v = json!({"k": "with \"quotes\" and \\ slash and \n newline"});
        assert_eq!(
            encode(&v),
            br#"{"k":"with \"quotes\" and \\ slash and \n newline"}"#
        );
    }

    #[test]
    fn deterministic_across_runs() {
        let v = json!({"b": 2, "a": 1, "c": [3, 2, 1], "nested": {"y": "y", "x": "x"}});
        let a = encode(&v);
        let b = encode(&v);
        assert_eq!(a, b);
    }
}
