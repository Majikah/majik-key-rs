//! Frozen HKDF-SHA-512 derivation recipes shared with the TypeScript implementation.
//!
//! Ordinary registered keys use the namespaced majik/v1/<KeyId> context.
//! Composite profiles and specialized algorithms use explicit permanent
//! context labels. Never change a released label: it changes account keys.

use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::key_id::KeyId;

/// Frozen salt label for version 1 of the optional-key HKDF recipe.
pub const HKDF_SALT: &str = "MajikKey/hkdf-sha512/v1";

/// Build the versioned HKDF context string for a registered key ID.
pub fn hkdf_info(id: KeyId) -> String {
    format!("majik/v1/{}", id.as_str())
}

/// Expand a BIP-39 seed using a caller-supplied permanent domain-separation label.
///
/// The bounds match the TypeScript implementation: exactly 64 seed bytes,
/// 1–512 UTF-16 code units of info, and 1–1024 output bytes. The returned
/// secret buffer zeroizes on drop.
pub fn derive_seed_hkdf_with_info(
    seed64: &[u8],
    info: &str,
    length: usize,
) -> MajikKeyResult<Zeroizing<Vec<u8>>> {
    if seed64.len() != 64 {
        return Err(MajikKeyError::msg(format!(
            "Expected the 64-byte BIP-39 seed, got {} bytes",
            seed64.len()
        )));
    }
    let info_chars = info.encode_utf16().count();
    if info_chars == 0 || info_chars > 512 {
        return Err(MajikKeyError::msg(
            "HKDF info must be a non-empty string of at most 512 characters",
        ));
    }
    if !(1..=1024).contains(&length) {
        return Err(MajikKeyError::msg(
            "HKDF output length must be an integer from 1 to 1024 bytes",
        ));
    }

    let hk = Hkdf::<Sha512>::new(Some(HKDF_SALT.as_bytes()), seed64);
    let mut out = Zeroizing::new(vec![0u8; length]);
    hk.expand(info.as_bytes(), &mut out[..])
        .map_err(|_| MajikKeyError::crypto("HKDF output length is invalid"))?;
    Ok(out)
}

/// Expand one registered key using its frozen namespaced HKDF info value.
pub fn derive_seed_hkdf(
    seed64: &[u8],
    id: KeyId,
    length: usize,
) -> MajikKeyResult<Zeroizing<Vec<u8>>> {
    derive_seed_hkdf_with_info(seed64, &hkdf_info(id), length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_wrapper_equals_explicit_frozen_info() {
        let seed = [0x42u8; 64];
        for id in [KeyId::MlKem512, KeyId::MlDsa44, KeyId::SlhDsaSha2_128s] {
            let wrapped = derive_seed_hkdf(&seed, id, 32).unwrap();
            let explicit =
                derive_seed_hkdf_with_info(&seed, &format!("majik/v1/{}", id.as_str()), 32)
                    .unwrap();
            assert_eq!(&wrapped[..], &explicit[..]);
        }
    }

    #[test]
    fn explicit_info_and_output_bounds_are_enforced() {
        let seed = [0x24u8; 64];
        assert!(derive_seed_hkdf_with_info(&seed, "", 32).is_err());
        assert!(derive_seed_hkdf_with_info(&seed, &"x".repeat(513), 32).is_err());
        assert!(derive_seed_hkdf_with_info(&seed, "valid", 0).is_err());
        assert!(derive_seed_hkdf_with_info(&seed, "valid", 1025).is_err());
        assert!(derive_seed_hkdf_with_info(&seed[..63], "valid", 32).is_err());
    }

    #[test]
    fn explicit_info_counts_unicode_as_javascript_does() {
        let seed = [0x7au8; 64];
        assert!(derive_seed_hkdf_with_info(&seed, &"é".repeat(512), 32).is_ok());
        assert!(derive_seed_hkdf_with_info(&seed, &"é".repeat(513), 32).is_err());
    }
}
