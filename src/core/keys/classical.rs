//! TypeScript-compatible classical curve derivation primitives.
//!
//! The current Rust port implements deterministic secp256k1 seeded-keygen.
//! Other 1.6.0 classical IDs remain registered but disabled until their
//! byte-for-byte derivation and validation implementations are available.

use k256::elliptic_curve::sec1::ToEncodedPoint;
use zeroize::Zeroizing;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::hkdf_recipe::derive_seed_hkdf_with_info;
use crate::core::keys::key_id::KeyId;

const SECP256K1_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0xx3b,
    0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

fn subtract_one(value: &[u8]) -> Vec<u8> {
    let mut output = value.to_vec();
    for byte in output.iter_mut().rev() {
        if *byte != 0 {
            *byte -= 1;
            return output;
        }
        *byte = 0xff;
    }
    output
}

fn add_one(value: &mut [u8]) {
    for byte in value.iter_mut().rev() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            return;
        }
    }
}

/// Reduce an unsigned big-endian byte string modulo a non-zero modulus.
fn reduce_be(input: &[u8], modulus: &[u8]) -> Vec<u8> {
    let mut remainder = vec![0u8; modulus.len()];
    for byte in input {
        for shift in (0..8).rev() {
            let mut carry = (byte >> shift) & 1;
            for slot in remainder.iter_mut().rev() {
                let doubled = (u16::from(*slot) * 2) + u16::from(carry);
                *slot = doubled as u8;
                carry = (doubled >> 8) as u8;
            }
            if carry != 0 || remainder.as_slice() >= modulus {
                let mut borrow = 0u16;
                for index in (0..remainder.len()).rev() {
                    let rhs = u16::from(modulus[index]) + borrow;
                    let lhs = u16::from(remainder[index]);
                    if lhs >= rhs {
                        remainder[index] = (lhs - rhs) as u8;
                        borrow = 0;
                    } else {
                        remainder[index] = (lhs + 256 - rhs) as u8;
                        borrow = 1;
                    }
                }
            }
        }
    }
    remainder
}

/// Match Noble's mapHashToField: reduce modulo order minus one, then add one.
fn noble_seeded_scalar(seed: &[u8], order: &[u8]) -> MajikKeyResult<Zeroizing<Vec<u8>>> {
    let minimum = order.len() + order.len().div_ceil(2);
    if seed.len() < minimum || seed.len() > 1024 {
        return Err(MajikKeyError::msg(format!(
            "Seed must contain {minimum} to 1024 bytes for this curve"
        )));
    }
    let modulus = subtract_one(order);
    let mut scalar = Zeroizing::new(reduce_be(seed, &modulus));
    add_one(&mut scalar);
    Ok(scalar)
}

/// Derive the TypeScript-compatible secp256k1 classical keypair.
///
/// Uses the exact TypeScript HKDF context and Noble's seeded scalar mapping.
/// Public material is an uncompressed SEC1 point.
pub(crate) fn derive_secp256k1(
    seed64: &[u8],
) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    if seed64.len() != 64 {
        return Err(MajikKeyError::msg(format!(
            "Expected the 64-byte BIP-39 seed, got {} bytes",
            seed64.len()
        )));
    }
    let id = KeyId::EcdsaSecp256k1;
    let info = format!("majik/v1/{}/noble-seeded-keygen-v1", id.as_str());
    let seed = derive_seed_hkdf_with_info(seed64, &info, 48)?;
    let scalar = noble_seeded_scalar(&seed, &SECP256K1_ORDER)?;
    let secret = k256::SecretKey::from_slice(&scalar)
        .map_err(|_| MajikKeyError::crypto("Derived secp256k1 scalar is invalid"))?;
    let public = secret.public_key().to_encoded_point(false);
    Ok((public.as_bytes().to_vec(), Zeroizing::new(scalar.to_vec())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_scalar_is_non_zero_and_curve_width() {
        let value = noble_seeded_scalar(&[0x31; 48], &SECP256K1_ORDER).unwrap();
        assert_eq!(value.len(), 32);
        assert!(value.iter().any(|byte| *byte != 0));
    }

    #[test]
    fn derived_pair_is_deterministic_and_uncompressed() {
        let seed = [0x39; 64];
        let first = derive_secp256k1(&seed).unwrap();
        let second = derive_secp256k1(&seed).unwrap();
        assert_eq!(first.0, second.0);
        assert_eq!(&first.1[..], &second.1[..]);
        assert_eq!(first.0.len(), 65);
        assert_eq!(first.0[0], 0x04);
    }
}
