//! Registry-backed cryptographic validation for standalone keypairs.
// ML-KEM's expanded-key decoder is deprecated upstream, but this expanded
// secret-key representation is the established TS-compatible vault format.
#![allow(deprecated)]
//!
//! A key length is never treated as proof of an algorithm. Each enabled
//! namespace is validated using its native public/private relationship:
//! curve public-key derivation, KEM encapsulation/decapsulation, or a
//! sign/verify challenge.

use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::SigningKey as EdSigningKey;
use fips204::traits::KeyGen as DsaKeyGen;
use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use fips205::traits::{SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier};
use k256::ecdsa::SigningKey as Secp256k1SigningKey;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate as _, Encapsulate as _, TryKeyInit as _};
use ml_kem::{
    DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, MlKem1024, MlKem512, MlKem768,
};
use zeroize::Zeroizing;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::classical_extra::{
    validate_brainpool_p256, validate_brainpool_p384, validate_brainpool_p512, validate_ed448_pair,
    validate_x448_pair,
};
use crate::core::keys::key_id::KeyId;
use crate::core::keys::registry::{enableable_key_ids, get_algorithm};
use crate::core::keys::rsa_c2sp::{validate_rsa_keypair, validate_rsa_public_key};
use crate::core::keys::types::KeyStatus;

const VALIDATION_MESSAGE: &[u8] = b"MajikKey standalone keypair validation v1";
const MAX_KEYPAIR_MATERIAL_BYTES: usize = 64 * 1024;

fn equal_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn validate_ed25519(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 32 || private.len() != 64 {
        return false;
    }
    let Ok(seed) = <&[u8; 32]>::try_from(&private[..32]) else {
        return false;
    };
    let signing = EdSigningKey::from_bytes(seed);
    let derived_public = signing.verifying_key().to_bytes();
    equal_bytes(public, &derived_public) && equal_bytes(&private[32..], &derived_public)
}

fn validate_x25519(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 32 || private.len() != 32 {
        return false;
    }
    let Ok(scalar) = <[u8; 32]>::try_from(private) else {
        return false;
    };
    let scalar = Zeroizing::new(scalar);
    let mut basepoint_bytes = [0u8; 32];
    basepoint_bytes[0] = 9;
    let basepoint = MontgomeryPoint(basepoint_bytes);
    let derived = basepoint.mul_clamped(*scalar).to_bytes();
    equal_bytes(public, &derived)
}

fn validate_secp256k1(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 33 || private.len() != 32 {
        return false;
    }
    let Ok(scalar) = <[u8; 32]>::try_from(private) else {
        return false;
    };
    let scalar = Zeroizing::new(scalar);
    let Ok(signing) = Secp256k1SigningKey::from_bytes((&*scalar).into()) else {
        return false;
    };
    let derived = signing.verifying_key().to_sec1_point(true);
    equal_bytes(public, derived.as_bytes())
}

fn validate_composite_ml_dsa_44_ed25519(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 1344 || private.len() != 64 {
        return false;
    }
    let Ok(ml_seed) = <&[u8; 32]>::try_from(&private[..32]) else {
        return false;
    };
    let Ok(ed_seed) = <&[u8; 32]>::try_from(&private[32..]) else {
        return false;
    };
    let (ml_public, ml_secret) = fips204::ml_dsa_44::KG::keygen_from_seed(ml_seed);
    let _ml_secret = Zeroizing::new(ml_secret.into_bytes());
    let ed_public = EdSigningKey::from_bytes(ed_seed).verifying_key().to_bytes();
    equal_bytes(&public[..1312], &ml_public.into_bytes())
        && equal_bytes(&public[1312..], &ed_public)
}

fn validate_composite_ml_dsa_65_ed25519(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 1984 || private.len() != 64 {
        return false;
    }
    let Ok(ml_seed) = <&[u8; 32]>::try_from(&private[..32]) else {
        return false;
    };
    let Ok(ed_seed) = <&[u8; 32]>::try_from(&private[32..]) else {
        return false;
    };
    let (ml_public, ml_secret) = fips204::ml_dsa_65::KG::keygen_from_seed(ml_seed);
    let _ml_secret = Zeroizing::new(ml_secret.into_bytes());
    let ed_public = EdSigningKey::from_bytes(ed_seed).verifying_key().to_bytes();
    equal_bytes(&public[..1952], &ml_public.into_bytes())
        && equal_bytes(&public[1952..], &ed_public)
}

fn validate_ecdsa_p256(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 65 || private.len() != 32 {
        return false;
    }
    let Ok(secret) = p256::SecretKey::from_slice(private) else {
        return false;
    };
    use p256::elliptic_curve::sec1::ToSec1Point;
    equal_bytes(public, secret.public_key().to_sec1_point(false).as_bytes())
}

fn validate_ecdsa_p384(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 97 || private.len() != 48 {
        return false;
    }
    let Ok(secret) = p384::SecretKey::from_slice(private) else {
        return false;
    };
    use p384::elliptic_curve::sec1::ToSec1Point;
    equal_bytes(public, secret.public_key().to_sec1_point(false).as_bytes())
}

fn validate_ecdsa_p521(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 133 || private.len() != 66 {
        return false;
    }
    let Ok(secret) = p521::SecretKey::from_slice(private) else {
        return false;
    };
    use p521::elliptic_curve::sec1::ToSec1Point;
    equal_bytes(public, secret.public_key().to_sec1_point(false).as_bytes())
}

fn validate_composite_ml_dsa_65_ecdsa_p256(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 2017 || private.len() != 64 {
        return false;
    }
    let Ok(ml_seed) = <&[u8; 32]>::try_from(&private[..32]) else {
        return false;
    };
    let scalar = Zeroizing::new(private[32..].to_vec());
    let Ok(secret) = p256::SecretKey::from_slice(&scalar) else {
        return false;
    };
    use p256::elliptic_curve::sec1::ToSec1Point;
    let (ml_public, ml_secret) = fips204::ml_dsa_65::KG::keygen_from_seed(ml_seed);
    let _ml_secret = Zeroizing::new(ml_secret.into_bytes());
    let classical_public = secret.public_key().to_sec1_point(false);
    equal_bytes(&public[..1952], &ml_public.into_bytes())
        && equal_bytes(&public[1952..], classical_public.as_bytes())
}

fn validate_secp256k1_uncompressed(public: &[u8], private: &[u8]) -> bool {
    if public.len() != 65 || private.len() != 32 {
        return false;
    }
    let Ok(scalar) = <[u8; 32]>::try_from(private) else {
        return false;
    };
    let scalar = Zeroizing::new(scalar);
    let Ok(signing) = Secp256k1SigningKey::from_bytes((&*scalar).into()) else {
        return false;
    };
    let derived = signing.verifying_key().to_sec1_point(false);
    equal_bytes(public, derived.as_bytes())
}

macro_rules! validate_ml_kem {
    ($fn_name:ident, $parameter_set:ty) => {
        fn $fn_name(public: &[u8], private: &[u8]) -> bool {
            let Ok(encapsulation_key) = EncapsulationKey::<$parameter_set>::new_from_slice(public)
            else {
                return false;
            };
            type Encoded = <DecapsulationKey<$parameter_set> as ExpandedKeyEncoding>::EncodedSize;
            let Ok(expanded) = Array::<u8, Encoded>::try_from(private) else {
                return false;
            };
            let Ok(decapsulation_key) =
                DecapsulationKey::<$parameter_set>::from_expanded_bytes(&expanded)
            else {
                return false;
            };
            let (ciphertext, sent_secret) = encapsulation_key.encapsulate();
            let received_secret = decapsulation_key.decapsulate(&ciphertext);
            equal_bytes(sent_secret.as_slice(), received_secret.as_slice())
        }
    };
}

validate_ml_kem!(validate_ml_kem_512, MlKem512);
validate_ml_kem!(validate_ml_kem_768, MlKem768);
validate_ml_kem!(validate_ml_kem_1024, MlKem1024);

macro_rules! validate_ml_dsa {
    ($fn_name:ident, $module:ident) => {
        fn $fn_name(public: &[u8], private: &[u8]) -> bool {
            use fips204::$module as alg;
            let Ok(public_bytes) = <[u8; alg::PK_LEN]>::try_from(public) else {
                return false;
            };
            let Ok(private_bytes) = <[u8; alg::SK_LEN]>::try_from(private) else {
                return false;
            };
            let private_bytes = Zeroizing::new(private_bytes);
            let Ok(public_key) = alg::PublicKey::try_from_bytes(public_bytes) else {
                return false;
            };
            let Ok(private_key) = alg::PrivateKey::try_from_bytes(*private_bytes) else {
                return false;
            };
            let Ok(signature) = private_key.try_sign(VALIDATION_MESSAGE, &[]) else {
                return false;
            };
            public_key.verify(VALIDATION_MESSAGE, &signature, &[])
        }
    };
}

validate_ml_dsa!(validate_ml_dsa_44, ml_dsa_44);
validate_ml_dsa!(validate_ml_dsa_65, ml_dsa_65);
validate_ml_dsa!(validate_ml_dsa_87, ml_dsa_87);

macro_rules! validate_slh_dsa {
    ($fn_name:ident, $module:ident) => {
        fn $fn_name(public: &[u8], private: &[u8]) -> bool {
            use fips205::$module as alg;
            let Ok(public_bytes) = <[u8; alg::PK_LEN]>::try_from(public) else {
                return false;
            };
            let Ok(private_bytes) = <[u8; alg::SK_LEN]>::try_from(private) else {
                return false;
            };
            let Ok(public_key) = alg::PublicKey::try_from_bytes(public_bytes) else {
                return false;
            };
            let Ok(private_key) = alg::PrivateKey::try_from_bytes(private_bytes) else {
                return false;
            };
            let Ok(signature) = private_key.try_sign(VALIDATION_MESSAGE, b"", false) else {
                return false;
            };
            public_key.verify(VALIDATION_MESSAGE, &signature, b"")
        }
    };
}

validate_slh_dsa!(validate_slh_sha2_128s, slh_dsa_sha2_128s);
validate_slh_dsa!(validate_slh_sha2_128f, slh_dsa_sha2_128f);
validate_slh_dsa!(validate_slh_sha2_192s, slh_dsa_sha2_192s);
validate_slh_dsa!(validate_slh_sha2_192f, slh_dsa_sha2_192f);
validate_slh_dsa!(validate_slh_sha2_256s, slh_dsa_sha2_256s);
validate_slh_dsa!(validate_slh_sha2_256f, slh_dsa_sha2_256f);
validate_slh_dsa!(validate_slh_shake_128s, slh_dsa_shake_128s);
validate_slh_dsa!(validate_slh_shake_128f, slh_dsa_shake_128f);
validate_slh_dsa!(validate_slh_shake_192s, slh_dsa_shake_192s);
validate_slh_dsa!(validate_slh_shake_192f, slh_dsa_shake_192f);
validate_slh_dsa!(validate_slh_shake_256s, slh_dsa_shake_256s);
validate_slh_dsa!(validate_slh_shake_256f, slh_dsa_shake_256f);

/// Validate the public-key encoding for a supported stored namespace.
///
/// This mirrors the TypeScript registry adapter's exact public-key length
/// boundary. Pair correspondence is checked separately whenever private
/// material is available.
pub(crate) fn validate_public_key(id: KeyId, public: &[u8]) -> MajikKeyResult<()> {
    let expected = match id {
        KeyId::X25519 | KeyId::Ed25519 | KeyId::Sol => 32,
        KeyId::Ed448 => 57,
        KeyId::X448 => 56,
        KeyId::Btc | KeyId::Eth => 33,
        KeyId::EcdsaP256 | KeyId::EcdsaBrainpoolP256r1 => 65,
        KeyId::EcdsaP384 | KeyId::EcdsaBrainpoolP384r1 => 97,
        KeyId::EcdsaP521 => 133,
        KeyId::EcdsaSecp256k1 => 65,
        KeyId::EcdsaBrainpoolP512r1 => 129,
        KeyId::CompositeMlDsa44Ed25519 => 1344,
        KeyId::CompositeMlDsa65Ed25519 => 1984,
        KeyId::CompositeMlDsa65EcdsaP256 => 2017,
        KeyId::Rsa2048 | KeyId::Rsa3072 | KeyId::Rsa4096 => {
            let bits = match id {
                KeyId::Rsa2048 => 2048,
                KeyId::Rsa3072 => 3072,
                KeyId::Rsa4096 => 4096,
                _ => unreachable!(),
            };
            if public.len() > MAX_KEYPAIR_MATERIAL_BYTES || !validate_rsa_public_key(public, bits) {
                return Err(MajikKeyError::msg(
                    "RSA public-key DER is malformed or has an unexpected modulus size",
                ));
            }
            return Ok(());
        }
        KeyId::MlKem512 => 800,
        KeyId::MlKem768 => 1184,
        KeyId::MlKem1024 => 1568,
        KeyId::MlDsa44 => 1312,
        KeyId::MlDsa65 => 1952,
        KeyId::MlDsa87 => 2592,
        KeyId::SlhDsaSha2_128s
        | KeyId::SlhDsaSha2_128f
        | KeyId::SlhDsaShake128s
        | KeyId::SlhDsaShake128f => 32,
        KeyId::SlhDsaSha2_192s
        | KeyId::SlhDsaSha2_192f
        | KeyId::SlhDsaShake192s
        | KeyId::SlhDsaShake192f => 48,
        KeyId::SlhDsaSha2_256s
        | KeyId::SlhDsaSha2_256f
        | KeyId::SlhDsaShake256s
        | KeyId::SlhDsaShake256f => 64,
        KeyId::Falcon512
        | KeyId::Falcon1024
        | KeyId::Hqc128
        | KeyId::Hqc192
        | KeyId::Hqc256
        | KeyId::FnDsa512
        | KeyId::FnDsa1024
        | KeyId::Lms => {
            return Err(MajikKeyError::msg(format!(
                "Public-key validation is unavailable for namespace {id} in this Rust version"
            )));
        }
    };
    if public.len() != expected {
        return Err(MajikKeyError::msg(format!(
            "Public key for {id} must contain exactly {expected} bytes"
        )));
    }
    Ok(())
}

fn validate_for_id(id: KeyId, public: &[u8], private: &[u8]) -> bool {
    use KeyId::*;
    match id {
        X25519 => validate_x25519(public, private),
        Ed25519 | Sol => validate_ed25519(public, private),
        Ed448 => validate_ed448_pair(public, private),
        X448 => validate_x448_pair(public, private),

        Btc | Eth => validate_secp256k1(public, private),
        EcdsaSecp256k1 => validate_secp256k1_uncompressed(public, private),
        EcdsaP256 => validate_ecdsa_p256(public, private),
        EcdsaP384 => validate_ecdsa_p384(public, private),
        EcdsaP521 => validate_ecdsa_p521(public, private),
        EcdsaBrainpoolP256r1 => validate_brainpool_p256(public, private),
        EcdsaBrainpoolP384r1 => validate_brainpool_p384(public, private),
        EcdsaBrainpoolP512r1 => validate_brainpool_p512(public, private),
        Rsa2048 => validate_rsa_keypair(public, private, 2048),
        Rsa3072 => validate_rsa_keypair(public, private, 3072),
        Rsa4096 => validate_rsa_keypair(public, private, 4096),
        CompositeMlDsa65EcdsaP256 => validate_composite_ml_dsa_65_ecdsa_p256(public, private),
        CompositeMlDsa44Ed25519 => validate_composite_ml_dsa_44_ed25519(public, private),
        CompositeMlDsa65Ed25519 => validate_composite_ml_dsa_65_ed25519(public, private),
        MlKem512 => validate_ml_kem_512(public, private),
        MlKem768 => validate_ml_kem_768(public, private),
        MlKem1024 => validate_ml_kem_1024(public, private),
        MlDsa44 => validate_ml_dsa_44(public, private),
        MlDsa65 => validate_ml_dsa_65(public, private),
        MlDsa87 => validate_ml_dsa_87(public, private),
        SlhDsaSha2_128s => validate_slh_sha2_128s(public, private),
        SlhDsaSha2_128f => validate_slh_sha2_128f(public, private),
        SlhDsaSha2_192s => validate_slh_sha2_192s(public, private),
        SlhDsaSha2_192f => validate_slh_sha2_192f(public, private),
        SlhDsaSha2_256s => validate_slh_sha2_256s(public, private),
        SlhDsaSha2_256f => validate_slh_sha2_256f(public, private),
        SlhDsaShake128s => validate_slh_shake_128s(public, private),
        SlhDsaShake128f => validate_slh_shake_128f(public, private),
        SlhDsaShake192s => validate_slh_shake_192s(public, private),
        SlhDsaShake192f => validate_slh_shake_192f(public, private),
        SlhDsaShake256s => validate_slh_shake_256s(public, private),
        SlhDsaShake256f => validate_slh_shake_256f(public, private),
        // Rust intentionally cannot validate Falcon keys: this port does not
        // implement the Round-3 Falcon key format used by the TS implementation.
        Falcon512 | Falcon1024 | Hqc128 | Hqc192 | Hqc256 | FnDsa512
        | FnDsa1024 | Lms => false,
    }
}

/// Validate untrusted key bytes and resolve their registry namespace.
/// Explicit ids are never trusted without verifying the actual keypair.
pub(crate) fn validate_keypair(
    requested_id: Option<&str>,
    public: &[u8],
    private: &[u8],
) -> MajikKeyResult<KeyId> {
    if public.is_empty()
        || private.is_empty()
        || public.len() > MAX_KEYPAIR_MATERIAL_BYTES
        || private.len() > MAX_KEYPAIR_MATERIAL_BYTES
    {
        return Err(MajikKeyError::msg(
            "Standalone keypair public and private fields must be non-empty and no larger than 64 KiB",
        ));
    }

    if let Some(raw_id) = requested_id {
        let definition = get_algorithm(raw_id)
            .ok_or_else(|| MajikKeyError::msg(format!("Unknown keypair namespace \"{raw_id}\"")))?;
        if matches!(
            definition.status,
            KeyStatus::Reserved | KeyStatus::Unsupported
        ) {
            return Err(MajikKeyError::msg(format!(
                "Keypair namespace \"{raw_id}\" is not supported: {}",
                definition.note.as_deref().unwrap_or("")
            )));
        }
        if !definition.implemented || !enableable_key_ids().contains(&definition.id) {
            return Err(MajikKeyError::msg(format!(
                "Keypair namespace \"{raw_id}\" is not implemented in this Rust version"
            )));
        }
        if !validate_for_id(definition.id, public, private) {
            return Err(MajikKeyError::msg(format!(
                "Public/private key material does not match namespace \"{raw_id}\""
            )));
        }
        return Ok(definition.id);
    }

    let matches: Vec<KeyId> = enableable_key_ids()
        .into_iter()
        .filter(|id| validate_for_id(*id, public, private))
        .collect();

    match matches.as_slice() {
        [] => Err(MajikKeyError::msg(
            "Unable to identify a supported keypair namespace from the supplied public/private material",
        )),
        [id] => Ok(*id),
        _ => Err(MajikKeyError::msg(format!(
            "Keypair namespace is ambiguous ({}). Supply an explicit id.",
            matches
                .iter()
                .map(KeyId::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Validate a standalone input and return a detached pair.
/// The private buffer is zeroizing and remains owned by the caller.
pub(crate) fn validate_keypair_material(
    requested_id: Option<&str>,
    public: Vec<u8>,
    private: crate::core::types::SecretBytes,
) -> MajikKeyResult<(KeyId, Vec<u8>, crate::core::types::SecretBytes)> {
    let id = validate_keypair(requested_id, &public, &private)?;
    Ok((id, public, private))
}
