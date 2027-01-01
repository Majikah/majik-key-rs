//! Temporary exporter for Rust → TypeScript 1.6.0 interop fixture generation.
//! The JSON records the exact registry derivation metadata used by the Rust import validator.
//!
//! Run with:
//! cargo test --test rust_interop_export -- --ignored --nocapture
//! The generated account files contain only encrypted private-key material.

use std::fs;
use std::path::Path;

use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions, MajikKeyToJsonOptions};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "CrossLanguageInterop2027Passphrase!";

const NEW_PROFILES: [KeyId; 15] = [
    KeyId::Ed448,
    KeyId::X448,
    KeyId::EcdsaP256,
    KeyId::EcdsaP384,
    KeyId::EcdsaP521,
    KeyId::EcdsaSecp256k1,
    KeyId::EcdsaBrainpoolP256r1,
    KeyId::EcdsaBrainpoolP384r1,
    KeyId::EcdsaBrainpoolP512r1,
    KeyId::Rsa2048,
    KeyId::Rsa3072,
    KeyId::Rsa4096,
    KeyId::CompositeMlDsa44Ed25519,
    KeyId::CompositeMlDsa65Ed25519,
    KeyId::CompositeMlDsa65EcdsaP256,
];

#[test]
#[ignore = "temporary fixture exporter; run through rust-interop-fixtures workflow only"]
fn export_rust_1_6_0_account_and_mjkc_fixtures_for_typescript() {
    let mut account = MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("Rust interoperability fixture"),
        &MajikKeyCreateOptions {
            keys: NEW_PROFILES
                .into_iter()
                .chain([KeyId::MlDsa44, KeyId::MlKem512])
                .collect(),
            ..Default::default()
        },
    )
    .unwrap();

    let mut bundle = account
        .compose_keypair(&[KeyId::MlDsa44, KeyId::MlKem512])
        .unwrap();
    let public = bundle.public().unwrap();
    assert_eq!(
        public.as_slice(),
        include_bytes!("fixtures/ts-mjkc-public.bin"),
        "Rust and TypeScript public MJKC encoding must match"
    );

    let mut private = bundle.private().unwrap();
    let private_digest = hex::encode(Sha256::digest(private.as_slice()));
    assert_eq!(
        private_digest,
        include_str!("fixtures/ts-mjkc-private.sha256").trim(),
        "Rust and TypeScript private MJKC encoding must match"
    );
    private.zeroize();
    bundle.destroy();

    let output = Path::new("interop-fixtures");
    fs::create_dir_all(output).unwrap();

    let json = account.to_json_with(&MajikKeyToJsonOptions { legacy: false });
    fs::write(
        output.join("rust-account.json"),
        serde_json::to_vec(&json).unwrap(),
    )
    .unwrap();

    let mjkkey = account.to_mjkkey().unwrap();
    fs::write(output.join("rust-account.mjkkey"), &mjkkey).unwrap();
    fs::write(output.join("rust-mjkc-public.bin"), &public).unwrap();
    fs::write(
        output.join("rust-mjkc-private.sha256"),
        format!("{private_digest}\n"),
    )
    .unwrap();
    assert!(account.is_locked());
}
