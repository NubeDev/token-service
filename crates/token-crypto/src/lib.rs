//! Cryptographic primitives shared by both `rubixd` and `rubix-agent`.
//!
//! All tokens are 32 bytes of OS-backed randomness, base64url-encoded
//! (no padding, 43 chars). On disk we store only the SHA-256 hex digest
//! of `owner_token`. Verification always uses `subtle::ConstantTimeEq`
//! so timing side-channels cannot leak token values.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Number of raw bytes in a freshly-generated token.
pub const TOKEN_BYTES: usize = 32;

/// Generate a base64url-encoded 32-byte token from OS randomness.
///
/// The returned string is 43 characters long (no padding). It is safe
/// to use directly in `Authorization: Bearer` headers, JSON bodies,
/// and CLI arguments without additional encoding.
pub fn generate() -> String {
    let mut buf = [0u8; TOKEN_BYTES];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Compute the SHA-256 digest of a token and return it as lowercase hex.
///
/// The input is decoded from base64url first; if decoding fails the raw
/// UTF-8 bytes are hashed instead (forward-compat with opaque tokens).
/// Storing only the digest means a DB dump cannot be replayed directly.
pub fn digest_hex(token: &str) -> String {
    let bytes = URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .unwrap_or_else(|_| token.as_bytes().to_vec());
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

/// Constant-time equality of two hex-encoded digests.
///
/// Length mismatch is not secret (both are fixed-length SHA-256 hex)
/// so a fast short-circuit on unequal lengths is acceptable.
pub fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    ab.ct_eq(bb).into()
}

/// Constant-time equality of two byte slices.
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_distinct_and_43_chars() {
        let a = generate();
        let b = generate();
        assert_ne!(a, b);
        // 32 bytes → 43 base64url-nopad characters.
        assert_eq!(a.len(), 43);
        assert_eq!(b.len(), 43);
    }

    #[test]
    fn digest_is_stable_and_matches_known_sha256_vector() {
        // SHA-256("") = e3b0c44...
        let d = digest_hex("");
        assert_eq!(
            d,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hex_equality_is_constant_time() {
        assert!(constant_time_eq_hex("abcd", "abcd"));
        assert!(!constant_time_eq_hex("abcd", "abce"));
        assert!(!constant_time_eq_hex("abcd", "abcdef"));
    }

    #[test]
    fn bytes_equality_is_constant_time() {
        assert!(constant_time_eq_bytes(b"hello", b"hello"));
        assert!(!constant_time_eq_bytes(b"hello", b"world"));
        assert!(!constant_time_eq_bytes(b"hi", b"hello"));
    }
}
