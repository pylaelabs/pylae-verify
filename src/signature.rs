//! Block signatures — Pylae Evidence Format Specification §7, format 5.
//!
//! A deployment that holds a host secret signs each block it seals with its
//! Ed25519 key. Whoever got the public key of that deployment by another way
//! checks those signatures here. The key is never taken from the bundle:
//! whoever rewrites a bundle would put their own in it.
//!
//! Verification is strict (`verify_strict`): a signature or a key of small
//! order, or a signature that is not in canonical form, does not verify.

use ed25519_dalek::{Signature, VerifyingKey};

/// The public key of a deployment.
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// The key 64 hexadecimal digits write. `None` for anything else, and for
    /// 32 bytes that are no point of the curve or one of small order, under
    /// which a signature says nothing.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(text, &mut bytes).ok()?;
        let key = VerifyingKey::from_bytes(&bytes).ok()?;
        (!key.is_weak()).then_some(Self(key))
    }

    /// Whether `signature`, 64 bytes in hexadecimal, is this key's signature
    /// over `message`.
    #[must_use]
    pub fn signed(&self, message: &[u8], signature: &str) -> bool {
        let mut bytes = [0u8; 64];
        hex::decode_to_slice(signature, &mut bytes).is_ok()
            && self
                .0
                .verify_strict(message, &Signature::from_bytes(&bytes))
                .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032 §7.1, TEST 2: a one-byte message.
    const KEY: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const MESSAGE: &[u8] = &[0x72];
    const SIGNATURE: &str = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

    #[test]
    fn a_signature_verifies_over_its_message_and_no_other() {
        let key = PublicKey::from_hex(KEY).expect("a key");
        assert!(key.signed(MESSAGE, SIGNATURE));
        assert!(key.signed(MESSAGE, &SIGNATURE.to_uppercase()));
        assert!(!key.signed(&[0x73], SIGNATURE));
        assert!(!key.signed(MESSAGE, &SIGNATURE[..126]));
        assert!(!key.signed(MESSAGE, ""));
        assert!(!key.signed(MESSAGE, &"zz".repeat(64)));
    }

    #[test]
    fn a_key_is_32_bytes_in_hex_that_are_a_point_of_no_small_order() {
        assert!(PublicKey::from_hex(KEY).is_some());
        for not_a_key in [
            "",
            &KEY[..62],
            &format!("{KEY}00"),
            &"zz".repeat(32),
            // The identity, a point of order 1.
            "0100000000000000000000000000000000000000000000000000000000000000",
            // No point of the curve has this encoding.
            "0200000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert!(PublicKey::from_hex(not_a_key).is_none(), "{not_a_key:?}");
        }
    }
}
