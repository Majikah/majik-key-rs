//! Rust integration coverage corresponding to the TypeScript `majik-key.test.ts` suite.
//!
//! These tests exercise the public account API; frozen derivation and lower-level
//! KeyStore behavior are covered by `ts_key_impls.rs` and `ts_key_store.rs`.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use majik_key::*;
use serde_json::Value;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "TestPassphrase123!";
const NEW_PASSPHRASE: &str = "NewSecurePassphrase456!";

fn create(keys: &[KeyId]) -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("Rust test account"),
        &MajikKeyCreateOptions {
            keys: keys.to_vec(),
            ..Default::default()
        },
    )
    .unwrap()
}

fn secret_snapshot(key: &MajikKey) -> Vec<(KeyId, Vec<u8>)> {
    key.available_keys(None)
        .into_iter()
        .filter(|id| algorithm(*id).kind == KeyKind::Stored)
        .map(|id| (id, key.get_private_key(id).unwrap().to_vec()))
        .collect()
}

#[test]
fn creation_registry_accessors_and_metadata_match_the_account() {
    let key = create(&[]);
    assert_eq!(key.id(), key.fingerprint());
    assert!(key.is_unlocked() && key.is_argon2id() && key.is_core_complete());
    assert!(key.is_fully_upgraded());
    assert_eq!(
        key.available_keys(None),
        [CORE_KEYS.as_slice(), &[KeyId::Sol]].concat()
    );
    assert!(!key.has_ethereum() && !key.has_key(KeyId::Btc));
    assert!(key.missing_keys(None).is_empty());
    assert!(key.has_keys(&[KeyId::X25519, KeyId::Ed25519, KeyId::Sol]));
    assert_eq!(key.get_public_key(KeyId::X25519).unwrap().len(), 32);
    assert_eq!(key.get_private_key(KeyId::Ed25519).unwrap().len(), 64);

    let extra = create(&[KeyId::Btc, KeyId::Eth, KeyId::MlKem1024, KeyId::MlDsa65]);
    assert!(extra.has_keys(&[KeyId::Btc, KeyId::Eth, KeyId::MlKem1024, KeyId::MlDsa65,]));
    assert_eq!(extra.get_public_key(KeyId::MlKem1024).unwrap().len(), 1568);
    assert_eq!(extra.get_private_key(KeyId::MlDsa65).unwrap().len(), 4032);
    assert_eq!(extra.get_ethereum_address().unwrap().len(), 42);

    let metadata = extra.metadata();
    assert_eq!(metadata.id, extra.id());
    assert_eq!(metadata.fingerprint, extra.fingerprint());
    assert_eq!(metadata.label, "Rust test account");
    assert_eq!(metadata.web3.has_bitcoin, Some(true));
    assert_eq!(metadata.web3.has_ethereum, Some(true));
    assert_eq!(metadata.web3.has_solana, Some(true));
    assert_eq!(metadata.keys.unwrap(), extra.available_keys(None));

    let listed = extra.list_keys();
    assert_eq!(listed.len(), extra.available_keys(None).len());
    for info in listed {
        assert_eq!(info.family, algorithm(info.id).family);
        assert_eq!(info.kind, algorithm(info.id).kind);
        assert!(info.public_key_base64.is_some());
    }
    assert!(MajikKey::supported_keys().contains(&KeyId::Eth));
    assert!(!MajikKey::supported_keys().contains(&KeyId::Hqc128));
}

#[test]
fn phase_b_c_classical_and_composite_keys_roundtrip_through_account_lifecycle() {
    // Exercise the new algorithms through both account creation and add_keys.
    // The account is locked while adding so the sealed-store mutation path is covered.
    let mut key = create(&[KeyId::MlDsa65, KeyId::EcdsaP256]);
    let initial_public = key.get_public_key(KeyId::EcdsaP256).unwrap();

    key.lock();
    let additional = [
        KeyId::Ed448,
        KeyId::X448,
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
    let added = key.add_keys(&additional, MNEMONIC, PASSPHRASE).unwrap();
    assert_eq!(added.len(), additional.len());
    for id in additional {
        assert!(added.contains(&id), "add_keys must include {id}");
    }
    assert!(key.is_locked());
    assert!(key.get_private_key(KeyId::Rsa2048).is_err());

    key.unlock(PASSPHRASE).unwrap();
    assert_eq!(
        key.get_public_key(KeyId::EcdsaP256).unwrap(),
        initial_public
    );

    let composite_public = key
        .get_public_key(KeyId::CompositeMlDsa65EcdsaP256)
        .unwrap();
    let composite_private = key
        .get_private_key(KeyId::CompositeMlDsa65EcdsaP256)
        .unwrap();
    assert_eq!(composite_public.len(), 2017);
    assert_eq!(composite_private.len(), 64);
    assert_eq!(composite_public[1952], 0x04);
    assert_ne!(
        &composite_public[..1952],
        key.get_public_key(KeyId::MlDsa65).unwrap().as_slice(),
        "the composite ML-DSA component must not reuse the standalone account slot"
    );
    assert_ne!(
        &composite_public[1952..],
        key.get_public_key(KeyId::EcdsaP256).unwrap().as_slice(),
        "the composite P-256 component must not reuse the standalone account slot"
    );
    assert_ne!(
        &composite_private[32..],
        key.get_private_key(KeyId::EcdsaP256).unwrap().as_slice(),
        "the composite P-256 scalar must have its own domain-separated label"
    );

    for (id, public_len, private_len) in [
        (KeyId::Ed448, 57, 57),
        (KeyId::X448, 56, 56),
        (KeyId::EcdsaP384, 97, 48),
        (KeyId::EcdsaP521, 133, 66),
        (KeyId::EcdsaSecp256k1, 65, 32),
        (KeyId::EcdsaBrainpoolP256r1, 65, 32),
        (KeyId::EcdsaBrainpoolP384r1, 97, 48),
        (KeyId::EcdsaBrainpoolP512r1, 129, 64),
    ] {
        assert_eq!(key.get_public_key(id).unwrap().len(), public_len, "{id}");
        assert_eq!(key.get_private_key(id).unwrap().len(), private_len, "{id}");
    }
    assert!(key.get_public_key(KeyId::Rsa2048).unwrap().len() > 250);
    assert!(key.get_private_key(KeyId::Rsa2048).unwrap().len() > 1_000);

    let before = secret_snapshot(&key);
    let json = key.to_json_with(&MajikKeyToJsonOptions { legacy: false });
    let encoded = serde_json::to_string(&json).unwrap();
    let mut restored = MajikKey::from_json_str(&encoded).unwrap();
    assert!(restored.is_locked());
    assert_eq!(restored.available_keys(None), key.available_keys(None));
    restored.unlock(PASSPHRASE).unwrap();
    assert_eq!(secret_snapshot(&restored), before);

    // MJKKEY v1 retains the full 1.6.0 registry without changing its schema.
    let binary_file = restored.to_mjkkey().unwrap();
    assert!(restored.is_locked());
    let mut binary_restored = MajikKey::from_mjkkey(&binary_file).unwrap();
    assert!(binary_restored.is_locked());
    assert_eq!(
        binary_restored.available_keys(None),
        key.available_keys(None)
    );
    binary_restored.unlock(PASSPHRASE).unwrap();
    assert_eq!(secret_snapshot(&binary_restored), before);

    restored.lock();
    binary_restored.lock();
    assert!(restored.is_locked());
    assert!(binary_restored.is_locked());
    for id in additional {
        assert!(
            restored.get_private_key(id).is_err(),
            "{id} must be inaccessible while locked"
        );
    }
}

#[test]
fn lock_unlock_and_verify_are_atomic() {
    let mut key = create(&[KeyId::Eth, KeyId::Btc]);
    let before = secret_snapshot(&key);
    key.lock();
    key.lock();
    assert!(key.is_locked());
    assert!(key.get_public_key(KeyId::Eth).is_ok());
    assert!(key.get_private_key(KeyId::Eth).is_err());
    assert!(key.get_public_key(KeyId::Sol).is_err());
    assert!(key.web3().is_none());

    assert!(key.verify(PASSPHRASE));
    assert!(!key.verify("wrong passphrase"));
    assert!(key.is_locked());
    assert!(key.unlock("wrong passphrase").is_err());
    assert!(key.is_locked());

    key.unlock(PASSPHRASE).unwrap();
    assert_eq!(secret_snapshot(&key), before);
    assert!(key.unlock(PASSPHRASE).is_err());

    let mut auto = create(&[]);
    let result = auto
        .with_auto_lock(|account| account.get_solana_address(None).unwrap())
        .unwrap();
    assert!(!result.is_empty());
    assert!(auto.is_locked());
    auto.unlock(PASSPHRASE).unwrap();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = auto.with_auto_lock(|_| panic!("operation failed"));
    }));
    assert!(panicked.is_err());
    assert!(auto.is_locked());
}

#[test]
fn safe_json_roundtrips_registry_and_migrates_legacy_shape() {
    let key = create(&[KeyId::Eth, KeyId::MlKem1024]);
    let original_secrets = secret_snapshot(&key);
    let json = key.to_json();
    let encoded = serde_json::to_string(&json).unwrap();
    for (_, secret) in &original_secrets {
        assert!(!encoded.contains(&B64.encode(secret)));
    }
    assert!(!encoded.contains("secretKeys") && !encoded.contains("privateKeyBase64"));

    let mut restored = MajikKey::from_json_str(&encoded).unwrap();
    assert!(restored.is_locked());
    assert_eq!(restored.available_keys(None), key.available_keys(None));
    restored.unlock(PASSPHRASE).unwrap();
    assert_eq!(secret_snapshot(&restored), original_secrets);

    let lean = key.to_json_with(&MajikKeyToJsonOptions { legacy: false });
    let lean_value = serde_json::to_value(&lean).unwrap();
    assert!(lean_value.get("encryptedMlKemSecretKey").is_none());
    assert!(lean_value.get("keys").is_some());
    assert!(MajikKey::from_json_str(&lean_value.to_string()).is_ok());

    let mut legacy = json;
    legacy.keys = None;
    legacy.keys_version = None;
    let migrated = MajikKey::from_json(&legacy).unwrap();
    assert_eq!(
        migrated.available_keys(None),
        vec![
            KeyId::X25519,
            KeyId::Ed25519,
            KeyId::MlKem768,
            KeyId::MlDsa87,
            KeyId::Sol,
        ]
    );
    assert!(migrated.is_core_complete());

    let mut invalid: Value = serde_json::from_str(&encoded).unwrap();
    invalid["publicKey"] = "AAAA".into();
    assert!(MajikKey::from_json_str(&invalid.to_string()).is_err());
    invalid["publicKey"] = json_public_key(&key);
    invalid["keysVersion"] = 99.into();
    assert!(MajikKey::from_json_str(&invalid.to_string()).is_err());

    invalid["keysVersion"] = 0.into();
    assert!(MajikKey::from_json_str(&invalid.to_string()).is_err());

    invalid["keysVersion"] = 1.into();
    invalid["kdfVersion"] = 99.into();
    assert!(MajikKey::from_json_str(&invalid.to_string()).is_err());

    invalid["kdfVersion"] = 2.into();
    invalid["fingerprint"] = B64.encode([3u8; 32]).into();
    assert!(MajikKey::from_json_str(&invalid.to_string()).is_err());
}

fn json_public_key(key: &MajikKey) -> Value {
    Value::String(B64.encode(key.get_public_key(KeyId::X25519).unwrap()))
}

#[test]
fn account_json_boundaries_reject_oversized_fields_registries_and_documents() {
    let key = create(&[KeyId::MlKem768]);
    let mut oversized_field = serde_json::to_value(key.to_json()).unwrap();
    oversized_field["publicKey"] = "A".repeat(256 * 1024 + 1).into();
    assert!(MajikKey::from_json_str(&oversized_field.to_string()).is_err());

    let mut oversized_registry = serde_json::to_value(key.to_json()).unwrap();
    let entry = oversized_registry["keys"][0].clone();
    oversized_registry["keys"] = Value::Array(vec![entry; 65]);
    assert!(MajikKey::from_json_str(&oversized_registry.to_string()).is_err());

    assert!(MajikKey::from_json_str(&" ".repeat(5 * 1024 * 1024 + 1)).is_err());
}

#[test]
fn dangerous_json_roundtrips_every_secret_and_rejects_locked_export() {
    let key = create(&[KeyId::Btc, KeyId::Eth, KeyId::MlKem1024]);
    let before = secret_snapshot(&key);
    let exported = key.to_dangerous_json().unwrap();
    assert_eq!(exported.secret_keys.as_ref().unwrap().len(), before.len());

    let restored = MajikKey::from_dangerous_json(&exported).unwrap();
    assert!(restored.is_unlocked());
    assert_eq!(secret_snapshot(&restored), before);
    assert_eq!(
        restored.get_ethereum_address().unwrap(),
        key.get_ethereum_address().unwrap()
    );

    let locked = MajikKey::from_json(&key.to_json()).unwrap();
    assert!(locked.to_dangerous_json().is_err());

    let mut mismatched_pair = exported.clone();
    let wrong_ed = B64.encode([0u8; 64]);
    mismatched_pair.ed_secret_key_base64 = wrong_ed.clone();
    mismatched_pair
        .secret_keys
        .as_mut()
        .unwrap()
        .insert(KeyId::Ed25519.to_string(), wrong_ed);
    assert!(MajikKey::from_dangerous_json(&mismatched_pair).is_err());

    let mut unsupported_kdf = exported.clone();
    unsupported_kdf.base.kdf_version = Some(99);
    assert!(MajikKey::from_dangerous_json(&unsupported_kdf).is_err());

    let mut unknown_secret = exported.clone();
    unknown_secret
        .secret_keys
        .as_mut()
        .unwrap()
        .insert("pq:future-secret".into(), B64.encode([1u8; 32]));
    assert!(MajikKey::from_dangerous_json(&unknown_secret).is_err());

    let mut incomplete = exported;
    incomplete.private_key_base64.clear();
    assert!(MajikKey::from_dangerous_json(&incomplete).is_err());
}

#[test]
fn mnemonic_json_and_backup_restore_identity_and_language() {
    let japanese = MajikKey::generate_mnemonic(128, MnemonicLanguage::Ja).unwrap();
    let japanese_key = MajikKey::create(
        &japanese,
        PASSPHRASE,
        Some("Japanese phrase"),
        &MajikKeyCreateOptions {
            mnemonic_language: Some(MnemonicLanguage::Ja),
            ..Default::default()
        },
    )
    .unwrap();
    let japanese_export = japanese_key.to_mnemonic_json(&japanese, None).unwrap();
    assert_eq!(japanese_export.language, Some(MnemonicLanguage::Ja));
    let japanese_restored =
        MajikKey::from_mnemonic_json(&japanese_export, NEW_PASSPHRASE, None, &Default::default())
            .unwrap();
    assert_eq!(japanese_restored.mnemonic_language(), MnemonicLanguage::Ja);
    assert_eq!(japanese_restored.id(), japanese_key.id());

    let english = create(&[]);
    let exported = english
        .to_mnemonic_json(MNEMONIC, Some(PASSPHRASE))
        .unwrap();
    assert_eq!(exported.seed.len(), 12);
    assert_eq!(exported.id, english.backup());
    assert_eq!(exported.phrase.as_deref(), Some(PASSPHRASE));
    let recovered =
        MajikKey::from_mnemonic_json(&exported, NEW_PASSPHRASE, None, &Default::default()).unwrap();
    assert_eq!(recovered.fingerprint(), english.fingerprint());
    assert!(recovered.verify(NEW_PASSPHRASE));

    let mut unsupported_version = exported.clone();
    unsupported_version.version = Some(99);
    assert!(MajikKey::from_mnemonic_json(
        &unsupported_version,
        NEW_PASSPHRASE,
        None,
        &Default::default()
    )
    .is_err());
    let mut extra_field = serde_json::to_value(exported.clone()).unwrap();
    extra_field["unexpected"] = true.into();
    assert!(MajikKey::from_mnemonic_json_str(
        &extra_field.to_string(),
        NEW_PASSPHRASE,
        None,
        &Default::default()
    )
    .is_err());
    assert!(MajikKey::from_mnemonic_json_str(
        &format!("{{}}{}", " ".repeat(256 * 1024)),
        NEW_PASSPHRASE,
        None,
        &Default::default()
    )
    .is_err());

    let backup = english.export_mnemonic_backup(MNEMONIC).unwrap();
    let restored = MajikKey::import_from_mnemonic_backup(
        &backup,
        MNEMONIC,
        NEW_PASSPHRASE,
        Some("Recovered"),
        &MajikKeyCreateOptions {
            keys: vec![KeyId::Eth],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(restored.fingerprint(), english.fingerprint());
    assert!(restored.has_ethereum() && restored.is_unlocked());
    assert!(MajikKey::import_from_mnemonic_backup(
        &backup,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        NEW_PASSPHRASE,
        None,
        &Default::default(),
    )
    .is_err());

    let mut altered_identity: Value =
        serde_json::from_slice(&B64.decode(&backup).unwrap()).unwrap();
    altered_identity["fingerprint"] = B64.encode([8u8; 32]).into();
    let altered_identity = B64.encode(serde_json::to_vec(&altered_identity).unwrap());
    assert!(MajikKey::import_from_mnemonic_backup(
        &altered_identity,
        MNEMONIC,
        NEW_PASSPHRASE,
        None,
        &Default::default()
    )
    .is_err());

    let mut unknown_kdf: Value = serde_json::from_slice(&B64.decode(&backup).unwrap()).unwrap();
    unknown_kdf["backupKdfVersion"] = 99.into();
    let unknown_kdf = B64.encode(serde_json::to_vec(&unknown_kdf).unwrap());
    assert!(MajikKey::import_from_mnemonic_backup(
        &unknown_kdf,
        MNEMONIC,
        NEW_PASSPHRASE,
        None,
        &Default::default()
    )
    .is_err());

    let mut unknown_salt: Value = serde_json::from_slice(&B64.decode(&backup).unwrap()).unwrap();
    unknown_salt["backupSaltVersion"] = 99.into();
    let unknown_salt = B64.encode(serde_json::to_vec(&unknown_salt).unwrap());
    assert!(MajikKey::import_from_mnemonic_backup(
        &unknown_salt,
        MNEMONIC,
        NEW_PASSPHRASE,
        None,
        &Default::default()
    )
    .is_err());

    let mut contradictory_versions: Value =
        serde_json::from_slice(&B64.decode(&backup).unwrap()).unwrap();
    contradictory_versions["backupKdfVersion"] = 1.into();
    contradictory_versions["backupSaltVersion"] = 2.into();
    let contradictory_versions = B64.encode(serde_json::to_vec(&contradictory_versions).unwrap());
    assert!(MajikKey::import_from_mnemonic_backup(
        &contradictory_versions,
        MNEMONIC,
        NEW_PASSPHRASE,
        None,
        &Default::default()
    )
    .is_err());
}

#[test]
fn passphrase_rotation_and_add_keys_preserve_state_on_failure() {
    let mut key = create(&[]);
    let before = secret_snapshot(&key);
    let json_before = serde_json::to_value(key.to_json()).unwrap();
    assert!(key
        .update_passphrase("wrong current", NEW_PASSPHRASE)
        .is_err());
    assert_eq!(serde_json::to_value(key.to_json()).unwrap(), json_before);

    key.update_passphrase(PASSPHRASE, NEW_PASSPHRASE).unwrap();
    assert!(!key.verify(PASSPHRASE) && key.verify(NEW_PASSPHRASE));
    assert_eq!(secret_snapshot(&key), before);

    assert!(key.add_keys(&[KeyId::Eth], MNEMONIC, PASSPHRASE).is_err());
    assert!(key
        .add_keys(
            &[KeyId::Eth],
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            NEW_PASSPHRASE
        )
        .is_err());
    assert!(!key.has_ethereum());
    assert_eq!(
        key.add_keys(
            &[KeyId::Eth, KeyId::Eth, KeyId::Sol],
            MNEMONIC,
            NEW_PASSPHRASE
        )
        .unwrap(),
        vec![KeyId::Eth]
    );
    assert!(key.get_private_key(KeyId::Eth).is_ok());

    key.lock();
    assert_eq!(
        key.add_keys(&[KeyId::MlDsa44], MNEMONIC, NEW_PASSPHRASE)
            .unwrap(),
        vec![KeyId::MlDsa44]
    );
    assert!(key.is_locked() && key.get_private_key(KeyId::MlDsa44).is_err());
    key.unlock(NEW_PASSPHRASE).unwrap();
    assert_eq!(key.get_private_key(KeyId::MlDsa44).unwrap().len(), 2560);
}
