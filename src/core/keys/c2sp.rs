//! C2SP deterministic ECDSA key generation primitives.
//!
//! This module mirrors the bounded HMAC_DRBG-SHA-256 request schedule used by
//! the TypeScript implementation and the C2SP deterministic-keygen profile.
//! The DRBG state and intermediate candidate buffers are zeroized on drop.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::hkdf_recipe::derive_seed_hkdf_with_info;
use crate::core::keys::key_id::KeyId;

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], input: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of every length");
    mac.update(input);
    let digest = mac.finalize().into_bytes();
    let mut output = Zeroizing::new([0u8; 32]);
    output.copy_from_slice(&digest);
    output
}

pub(crate) struct HmacDrbgSha256 {
    key: Zeroizing<[u8; 32]>,
    value: Zeroizing<[u8; 32]>,
    seed: Zeroizing<Vec<u8>>,
    personalization: Zeroizing<Vec<u8>>,
    first: bool,
}

impl HmacDrbgSha256 {
    pub(crate) fn new(seed: &[u8], personalization: &[u8]) -> MajikKeyResult<Self> {
        if seed.len() < 16 || seed.len() > 64 || personalization.len() > 64 {
            return Err(MajikKeyError::msg(
                "C2SP DRBG seed or personalization length is outside its supported bound",
            ));
        }

        let mut state = Self {
            key: Zeroizing::new([0u8; 32]),
            value: Zeroizing::new([1u8; 32]),
            seed: Zeroizing::new(seed.to_vec()),
            personalization: Zeroizing::new(personalization.to_vec()),
            first: true,
        };
        let mut update = Zeroizing::new(Vec::with_capacity(
            32 + 1 + state.seed.len() + state.personalization.len(),
        ));
        update.extend_from_slice(&state.value[..]);
        update.push(0);
        update.extend_from_slice(&state.seed);
        update.extend_from_slice(&state.personalization);

        let next_key = hmac_sha256(&state.key[..], &update);
        state.key.copy_from_slice(&next_key[..]);
        let next_value = hmac_sha256(&state.key[..], &state.value[..]);
        state.value.copy_from_slice(&next_value[..]);
        Ok(state)
    }

    pub(crate) fn generate(&mut self, length: usize) -> MajikKeyResult<Zeroizing<Vec<u8>>> {
        if length == 0 || length > 4096 {
            return Err(MajikKeyError::msg(
                "C2SP DRBG request length is outside its supported bound",
            ));
        }

        let mut update = Zeroizing::new(Vec::with_capacity(
            32 + 1
                + if self.first {
                    self.seed.len() + self.personalization.len()
                } else {
                    0
                },
        ));
        update.extend_from_slice(&self.value[..]);
        update.push(u8::from(self.first));
        if self.first {
            update.extend_from_slice(&self.seed);
            update.extend_from_slice(&self.personalization);
        }

        let next_key = hmac_sha256(&self.key[..], &update);
        self.key.copy_from_slice(&next_key[..]);
        let next_value = hmac_sha256(&self.key[..], &self.value[..]);
        self.value.copy_from_slice(&next_value[..]);
        self.first = false;

        let mut output = Zeroizing::new(vec![0u8; length]);
        let mut offset = 0;
        while offset < length {
            let next = hmac_sha256(&self.key[..], &self.value[..]);
            self.value.copy_from_slice(&next[..]);
            let count = core::cmp::min(32, length - offset);
            output[offset..offset + count].copy_from_slice(&self.value[..count]);
            offset += count;
        }
        Ok(output)
    }
}

#[derive(Clone, Copy)]
struct NistProfile {
    id: KeyId,
    name: &'static str,
    order: &'static str,
    bits: usize,
    seed_length: usize,
    secret_length: usize,
}

const P256: NistProfile = NistProfile {
    id: KeyId::EcdsaP256,
    name: "P-256",
    order: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    bits: 256,
    seed_length: 24,
    secret_length: 32,
};
const P384: NistProfile = NistProfile {
    id: KeyId::EcdsaP384,
    name: "P-384",
    order: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    bits: 384,
    seed_length: 36,
    secret_length: 48,
};
const P521: NistProfile = NistProfile {
    id: KeyId::EcdsaP521,
    name: "P-521",
    order: "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    bits: 521,
    seed_length: 48,
    secret_length: 66,
};

fn decode_order(hex: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let high = (pair[0] as char).to_digit(16).expect("static hex") as u8;
        let low = (pair[1] as char).to_digit(16).expect("static hex") as u8;
        bytes.push((high << 4) | low);
    }
    bytes
}

fn bits2int(bytes: &mut [u8], bits: usize) {
    let excess = bytes.len() * 8 - bits;
    for _ in 0..excess {
        let mut carry = 0u8;
        for byte in bytes.iter_mut() {
            let next_carry = *byte & 1;
            *byte = (*byte >> 1) | (carry << 7);
            carry = next_carry;
        }
    }
}

fn scalar_is_valid(candidate: &[u8], order: &[u8]) -> bool {
    candidate.iter().any(|byte| *byte != 0) && candidate < order
}

fn deterministic_ecdsa_scalar(
    seed: &[u8],
    profile: NistProfile,
) -> MajikKeyResult<Zeroizing<Vec<u8>>> {
    let personalization = format!("det ECDSA key gen {}", profile.name);
    let mut drbg = HmacDrbgSha256::new(seed, personalization.as_bytes())?;
    let order = decode_order(profile.order);
    let byte_length = profile.bits.div_ceil(8);

    let mut candidate = drbg.generate(byte_length)?;
    bits2int(&mut candidate, profile.bits);

    if profile.id == KeyId::EcdsaP256 && !scalar_is_valid(&candidate, &order) {
        // C2SP specifies one retry when the P-256 candidate is >= the order.
        // A zero scalar is invalid and is not retried.
        if candidate.iter().all(|byte| *byte == 0) {
            return Err(MajikKeyError::crypto(
                "C2SP ECDSA generation produced a zero P-256 scalar",
            ));
        }
        candidate = drbg.generate(byte_length)?;
        bits2int(&mut candidate, profile.bits);
    }

    if !scalar_is_valid(&candidate, &order) {
        return Err(MajikKeyError::crypto(format!(
            "C2SP {} generation produced an invalid scalar",
            profile.name
        )));
    }
    if candidate.len() != profile.secret_length {
        return Err(MajikKeyError::crypto(
            "C2SP ECDSA scalar length does not match its curve profile",
        ));
    }
    Ok(candidate)
}

fn derive_profile(
    seed64: &[u8],
    profile: NistProfile,
) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    if seed64.len() != 64 {
        return Err(MajikKeyError::msg(format!(
            "Expected the 64-byte BIP-39 seed, got {} bytes",
            seed64.len()
        )));
    }

    let info = format!(
        "majik/v1/{}/deterministic-ecdsa-c2sp-v1",
        profile.id.as_str()
    );
    let seed = Zeroizing::new(derive_seed_hkdf_with_info(
        seed64,
        &info,
        profile.seed_length,
    )?);
    let scalar = deterministic_ecdsa_scalar(&seed, profile)?;

    let public = match profile.id {
        KeyId::EcdsaP256 => {
            use p256::elliptic_curve::sec1::ToSec1Point;
            let secret = p256::SecretKey::from_slice(&scalar)
                .map_err(|_| MajikKeyError::crypto("Invalid C2SP P-256 scalar"))?;
            secret.public_key().to_sec1_point(false).as_bytes().to_vec()
        }
        KeyId::EcdsaP384 => {
            use p384::elliptic_curve::sec1::ToSec1Point;
            let secret = p384::SecretKey::from_slice(&scalar)
                .map_err(|_| MajikKeyError::crypto("Invalid C2SP P-384 scalar"))?;
            secret.public_key().to_sec1_point(false).as_bytes().to_vec()
        }
        KeyId::EcdsaP521 => {
            use p521::elliptic_curve::sec1::ToSec1Point;
            let secret = p521::SecretKey::from_slice(&scalar)
                .map_err(|_| MajikKeyError::crypto("Invalid C2SP P-521 scalar"))?;
            secret.public_key().to_sec1_point(false).as_bytes().to_vec()
        }
        _ => return Err(MajikKeyError::msg("Unsupported C2SP ECDSA profile")),
    };

    Ok((public, scalar))
}

pub(crate) fn derive_nist_ecdsa(
    seed64: &[u8],
    id: KeyId,
) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let profile = match id {
        KeyId::EcdsaP256 => P256,
        KeyId::EcdsaP384 => P384,
        KeyId::EcdsaP521 => P521,
        _ => {
            return Err(MajikKeyError::msg(
                "Requested KeyId is not a NIST ECDSA profile",
            ))
        }
    };
    derive_profile(seed64, profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c2sp_ecdsa_kat_p256() {
        let seed = [0x42; 24];
        let profile = deterministic_ecdsa_scalar(&seed, P256).unwrap();
        assert_eq!(
            hex::encode(&profile[..]),
            "1b2185d5f67ed9cccba7a0f9e0bb46e95e386e868f3975fc09b9cf59a12df2d8"
        );
    }

    #[test]
    fn c2sp_ecdsa_kat_p384() {
        let seed = [0x42; 36];
        let profile = deterministic_ecdsa_scalar(&seed, P384).unwrap();
        assert_eq!(
            hex::encode(&profile[..]),
            "dca571f155084f2d303d0d1ec63670a7d176b478e82619c409fcc972eec38aa4bf4252b1d03027c1d71ab1a9d6419648"
        );
    }

    #[test]
    fn c2sp_ecdsa_kat_p521() {
        let seed = [0x42; 48];
        let profile = deterministic_ecdsa_scalar(&seed, P521).unwrap();
        assert_eq!(
            hex::encode(&profile[..]),
            "00f139b6a83e285af1dbb060addd889715d4ff23c6747a998687ac7b01a44215aa55fb22810a9aabdc03bde51e9a9b91cdf0af16af281633bcae804cf98d45e47c7a"
        );
    }

    fn read_der<'a>(bytes: &'a [u8], offset: usize, tag: u8) -> (&'a [u8], usize) {
        assert!(offset + 2 <= bytes.len());
        assert_eq!(bytes[offset], tag);
        let mut cursor = offset + 1;
        let first = bytes[cursor];
        cursor += 1;
        let length = if first & 0x80 == 0 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            assert!((1..=4).contains(&count));
            assert!(cursor + count <= bytes.len());
            let mut length = 0usize;
            for _ in 0..count {
                length = length * 256 + bytes[cursor] as usize;
                cursor += 1;
            }
            length
        };
        let end = cursor.checked_add(length).expect("DER length overflow");
        assert!(end <= bytes.len());
        (&bytes[cursor..end], end)
    }

    fn extract_pkcs8_ec_scalar(pkcs8: &[u8]) -> Vec<u8> {
        let (outer, outer_end) = read_der(pkcs8, 0, 0x30);
        assert_eq!(outer_end, pkcs8.len());
        let (_, version_end) = read_der(outer, 0, 0x02);
        let (_, algorithm_end) = read_der(outer, version_end, 0x30);
        let (private_octets, octet_end) = read_der(outer, algorithm_end, 0x04);
        assert_eq!(octet_end, outer.len());

        let (ec_private, ec_end) = read_der(private_octets, 0, 0x30);
        assert_eq!(ec_end, private_octets.len());
        let (_, ec_version_end) = read_der(ec_private, 0, 0x02);
        let (scalar, _) = read_der(ec_private, ec_version_end, 0x04);
        scalar.to_vec()
    }

    #[test]
    fn c2sp_ecdsa_matches_typescript_pkcs8_known_answer_vectors() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;
        use serde_json::Value;

        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/classical-ecdsa-c2sp.vectors.json"
        ))
        .expect("valid TypeScript ECDSA vector fixture");

        for vector in fixture["vectors"].as_array().expect("vectors array") {
            let curve = vector["curve"].as_str().expect("curve string");
            let profile = match curve {
                "secp256r1" => P256,
                "secp384r1" => P384,
                "secp521r1" => P521,
                _ => panic!("unexpected TypeScript ECDSA curve: {curve}"),
            };
            let seed = STANDARD
                .decode(vector["seed"].as_str().expect("seed string"))
                .expect("valid base64 seed");
            let pkcs8 = STANDARD
                .decode(
                    vector["privateKeyPkcs8"]
                        .as_str()
                        .expect("PKCS#8 string"),
                )
                .expect("valid base64 PKCS#8");

            let expected_scalar = extract_pkcs8_ec_scalar(&pkcs8);
            let actual_scalar = deterministic_ecdsa_scalar(&seed, profile).unwrap();
            assert_eq!(
                actual_scalar.as_slice(),
                expected_scalar.as_slice(),
                "{curve} scalar must match TypeScript C2SP vector"
            );
        }
    }

}
