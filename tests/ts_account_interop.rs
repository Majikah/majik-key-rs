//! Cross-language account and MJKC v1 fixtures exported by TypeScript 1.6.0.

use majik_key::{KeyId, MajikKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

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

fn assert_typescript_account(account: &mut MajikKey) {
    assert!(account.is_locked(), "imports must never auto-unlock");
    let available = account.available_keys(None);
    for id in NEW_PROFILES
        .into_iter()
        .chain([KeyId::MlDsa44, KeyId::MlKem512])
    {
        assert!(
            available.contains(&id),
            "TypeScript account must include {id}"
        );
    }

    account.unlock(PASSPHRASE).unwrap();
    let mut bundle = account
        .compose_keypair(&[KeyId::MlDsa44, KeyId::MlKem512])
        .unwrap();
    assert_eq!(bundle.algorithms(), &[KeyId::MlDsa44, KeyId::MlKem512]);
    assert_eq!(
        bundle.public().unwrap().as_slice(),
        include_bytes!("fixtures/ts-mjkc-public.bin"),
        "Rust public MJKC bytes must match the TypeScript 1.6.0 encoder"
    );

    let mut private = bundle.private().unwrap();
    let actual_private_digest = hex::encode(Sha256::digest(private.as_slice()));
    assert_eq!(
        actual_private_digest.trim(),
        include_str!("fixtures/ts-mjkc-private.sha256").trim(),
        "Rust private MJKC bytes must match the TypeScript 1.6.0 encoder"
    );
    private.zeroize();
    bundle.destroy();
    assert!(bundle.is_destroyed());
}

#[test]
fn imports_typescript_1_6_account_json_and_matches_mjkc_v1_bytes() {
    let mut account = MajikKey::from_json_str(include_str!("fixtures/ts-account.json")).unwrap();
    assert_typescript_account(&mut account);
}

#[test]
fn imports_typescript_1_6_mjkkey_and_matches_mjkc_v1_bytes() {
    let mut account = MajikKey::from_mjkkey(include_bytes!("fixtures/ts-account.mjkkey")).unwrap();
    assert_typescript_account(&mut account);
}
