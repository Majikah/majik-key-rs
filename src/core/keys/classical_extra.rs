//! TypeScript-compatible seeded classical key derivation for Ed448, X448,
//! and Brainpool P-256/P-384.
//!
//! These routines mirror Noble's seed-length selection and
//! `mapHashToField(seed) = OS2IP(seed) mod (n - 1) + 1` scalar mapping.
//! Brainpool P-512 is intentionally not implemented here: the only published
//! crate found during the port uses a non-commercial-only license.

use num_bigint_dig::BigUint;
use zeroize::Zeroizing;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::hkdf_recipe::derive_seed_hkdf_with_info;
use crate::core::keys::key_id::KeyId;

fn assert_seed(seed64: &[u8]) -> MajikKeyResult<()> {
    if seed64.len() != 64 {
        return Err(MajikKeyError::msg(format!(
            "Expected the 64-byte BIP-39 seed, got {} bytes",
            seed64.len()
        )));
    }
    Ok(())
}

fn noble_seed(seed64: &[u8], id: KeyId, length: usize) -> MajikKeyResult<Zeroizing<Vec<u8>>> {
    assert_seed(seed64)?;
    let info = format!("majik/v1/{}/noble-seeded-keygen-v1", id.as_str());
    Ok(derive_seed_hkdf_with_info(seed64, &info, length)?)
}

/// Derive the RFC 8032 Ed448 seed (57 bytes) and compressed public key.
pub(crate) fn derive_ed448(seed64: &[u8]) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let seed = noble_seed(seed64, KeyId::Ed448, 57)?;
    let signing = ed448_goldilocks_plus::ed448::SigningKey::try_from(seed.as_slice())
        .map_err(|_| MajikKeyError::crypto("Invalid Ed448 seed"))?;
    let public = signing.verifying_key().to_bytes().to_vec();
    Ok((public, Zeroizing::new(seed.to_vec())))
}

/// Derive an RFC 7748 X448 scalar (56 bytes) and its basepoint public key.
pub(crate) fn derive_x448(seed64: &[u8]) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    use ed448_goldilocks_plus::x448::{PublicKey, StaticSecret};

    let seed = noble_seed(seed64, KeyId::X448, 56)?;
    let bytes = Zeroizing::new(
        <[u8; 56]>::try_from(seed.as_slice())
            .map_err(|_| MajikKeyError::crypto("Invalid X448 seed length"))?,
    );
    let secret = StaticSecret::from(*bytes);
    let public = PublicKey::from(&secret).to_bytes().to_vec();
    Ok((public, Zeroizing::new(seed.to_vec())))
}

fn noble_brainpool_scalar(
    seed: &[u8],
    order_hex: &str,
    scalar_length: usize,
) -> MajikKeyResult<Zeroizing<Vec<u8>>> {
    if seed.is_empty() || seed.len() > 128 || scalar_length == 0 || scalar_length > 64 {
        return Err(MajikKeyError::msg(
            "Brainpool seeded-keygen input is outside its supported bound",
        ));
    }
    let order = BigUint::parse_bytes(order_hex.as_bytes(), 16)
        .ok_or_else(|| MajikKeyError::crypto("Invalid Brainpool curve order"))?;
    let one = BigUint::from(1u8);
    let modulus = &order - &one;
    let hash = Zeroizing::new(BigUint::from_bytes_be(seed));
    let scalar = Zeroizing::new((&*hash % &modulus) + &one);
    let raw = Zeroizing::new(scalar.to_bytes_be());
    if raw.len() > scalar_length {
        return Err(MajikKeyError::crypto(
            "Brainpool scalar does not fit its curve encoding",
        ));
    }
    let mut output = Zeroizing::new(vec![0u8; scalar_length]);
    output[scalar_length - raw.len()..].copy_from_slice(&raw);
    Ok(output)
}

/// Derive BrainpoolP256r1 using Noble's deterministic seeded scalar mapping.
pub(crate) fn derive_brainpool_p256(
    seed64: &[u8],
) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let seed = noble_seed(seed64, KeyId::EcdsaBrainpoolP256r1, 48)?;
    let scalar = noble_brainpool_scalar(
        &seed,
        "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
        32,
    )?;
    let secret = bp256::r1::SecretKey::from_slice(&scalar)
        .map_err(|_| MajikKeyError::crypto("Invalid Brainpool P-256 scalar"))?;
    use bp256::elliptic_curve::sec1::ToSec1Point;
    let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
    Ok((public, scalar))
}

/// Derive BrainpoolP384r1 using Noble's deterministic seeded scalar mapping.
pub(crate) fn derive_brainpool_p384(
    seed64: &[u8],
) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let seed = noble_seed(seed64, KeyId::EcdsaBrainpoolP384r1, 72)?;
    let scalar = noble_brainpool_scalar(
        &seed,
        "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
        48,
    )?;
    let secret = bp384::r1::SecretKey::from_slice(&scalar)
        .map_err(|_| MajikKeyError::crypto("Invalid Brainpool P-384 scalar"))?;
    use bp384::elliptic_curve::sec1::ToSec1Point;
    let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
    Ok((public, scalar))
}



/// Derive BrainpoolP512r1 using Noble's deterministic seeded scalar mapping.
pub(crate) fn derive_brainpool_p512(
    seed64: &[u8],
) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let seed = noble_seed(seed64, KeyId::EcdsaBrainpoolP512r1, 96)?;
    let scalar = noble_brainpool_scalar(
        &seed,
        "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
        64,
    )?;
    let secret = crate::core::keys::bp512_curve::SecretKey::from_slice(&scalar)
        .map_err(|_| MajikKeyError::crypto("Invalid Brainpool P-512 scalar"))?;
    use elliptic_curve::sec1::ToSec1Point;
    let public = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
    Ok((public, scalar))
}


/// Check the Ed448 public key associated with a stored 57-byte seed.
pub(crate) fn validate_ed448_pair(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 57 || private.len() != 57 {
        return false;
    }
    let Ok(signing) = ed448_goldilocks_plus::ed448::SigningKey::try_from(private) else {
        return false;
    };
    let derived = signing.verifying_key().to_bytes();
    equal_bytes(public, &derived)
}

/// Check the X448 public key associated with a stored 56-byte scalar.
pub(crate) fn validate_x448_pair(public: &[u8], private: &[u8]) -> bool {
    use ed448_goldilocks_plus::x448::{PublicKey, StaticSecret};

    if public.len() != 56 || private.len() != 56 {
        return false;
    }
    let Ok(bytes) = <[u8; 56]>::try_from(private) else {
        return false;
    };
    let bytes = Zeroizing::new(bytes);
    let secret = StaticSecret::from(*bytes);
    let derived = PublicKey::from(&secret).to_bytes();
    equal_bytes(public, &derived)
}

/// Check the Brainpool P-256 public/private relationship.
pub(crate) fn validate_brainpool_p256(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 65 || private.len() != 32 {
        return false;
    }
    let Ok(secret) = bp256::r1::SecretKey::from_slice(private) else {
        return false;
    };
    use bp256::elliptic_curve::sec1::ToSec1Point;
    equal_bytes(public, secret.public_key().to_sec1_point(false).as_bytes())
}

/// Check the Brainpool P-384 public/private relationship.
pub(crate) fn validate_brainpool_p384(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 97 || private.len() != 48 {
        return false;
    }
    let Ok(secret) = bp384::r1::SecretKey::from_slice(private) else {
        return false;
    };
    use bp384::elliptic_curve::sec1::ToSec1Point;
    equal_bytes(public, secret.public_key().to_sec1_point(false).as_bytes())
}



/// Check the Brainpool P-512 public/private relationship.
pub(crate) fn validate_brainpool_p512(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 129 || private.len() != 64 {
        return false;
    }
    let Ok(secret) = crate::core::keys::bp512_curve::SecretKey::from_slice(private) else {
        return false;
    };
    use elliptic_curve::sec1::ToSec1Point;
    equal_bytes(public, secret.public_key().to_sec1_point(false).as_bytes())
}

fn equal_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}
