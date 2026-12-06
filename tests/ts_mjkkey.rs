//! Cross-implementation coverage for the MJKKEY v1 binary container.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use majik_key::*;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "MJKKEY-Test-Passphrase-2026!";

fn create() -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("MJKKEY Rust test account"),
        &MajikKeyCreateOptions {
            keys: vec![KeyId::Btc, KeyId::Eth],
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

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[test]
fn binary_export_roundtrips_the_account_and_always_locks() {
    let mut original = create();
    let expected_secrets = secret_snapshot(&original);
    let json = original.to_json_with(&MajikKeyToJsonOptions { legacy: false });
    let compact_json = serde_json::to_vec(&json).unwrap();

    let file = original.to_mjkkey().unwrap();

    // Export always locks before serialization and leaves the source locked.
    assert!(original.is_locked());
    assert_eq!(&file[..MJKKEY_MAGIC_LENGTH], MJKKEY_MAGIC);
    assert_eq!(file[MJKKEY_MAGIC_LENGTH], MJKKEY_CONTAINER_VERSION);
    assert_eq!(file[MJKKEY_MAGIC_LENGTH + 1], MJKKEY_RESERVED_FLAGS);
    let declared_len = u32::from_be_bytes(file[8..12].try_into().unwrap()) as usize;
    assert_eq!(declared_len, file.len() - MJKKEY_HEADER_LENGTH);
    assert!(file.len() < compact_json.len());

    // Binary cryptographic values are CBOR byte strings, not embedded Base64.
    assert!(!contains_bytes(&file, json.id.as_bytes()));
    assert!(!contains_bytes(&file, json.fingerprint.as_bytes()));
    assert!(!contains_bytes(&file, json.salt.as_bytes()));
    assert!(!contains_bytes(&file, json.backup.as_bytes()));
    for (_, secret) in &expected_secrets {
        assert!(!contains_bytes(&file, secret));
    }
    for entry in json.keys.as_ref().unwrap() {
        assert!(!contains_bytes(&file, entry.public_key.as_bytes()));
        if let Some(encrypted) = &entry.encrypted_secret_key {
            assert!(!contains_bytes(&file, encrypted.as_bytes()));
        }
    }

    let artifact = MajikKeyMJKKEY::from_bytes(&file).unwrap();
    assert_eq!(artifact.to_bytes().unwrap(), file);
    assert_eq!(artifact.to_json().fingerprint, original.fingerprint());

    let mut imported = MajikKey::from_mjkkey(&file).unwrap();
    assert!(imported.is_locked());
    assert_eq!(imported.id(), original.id());
    assert_eq!(imported.fingerprint(), original.fingerprint());
    assert_eq!(imported.label(), original.label());
    assert_eq!(imported.to_json().timestamp, json.timestamp);
    assert_eq!(imported.mnemonic_language(), original.mnemonic_language());
    assert_eq!(imported.kdf_version(), original.kdf_version());
    assert_eq!(imported.backup(), original.backup());
    assert_eq!(imported.available_keys(None), original.available_keys(None));

    assert!(imported.unlock("incorrect passphrase").is_err());
    assert!(imported.is_locked());
    imported.unlock(PASSPHRASE).unwrap();
    assert!(imported.is_unlocked());
    assert_eq!(secret_snapshot(&imported), expected_secrets);
}

#[test]
fn mnemonic_backup_survives_the_binary_roundtrip() {
    let mut original = create();
    let file = original.to_mjkkey().unwrap();
    let imported = MajikKey::from_mjkkey(&file).unwrap();

    let recovered = MajikKey::import_from_mnemonic_backup(
        imported.backup(),
        MNEMONIC,
        PASSPHRASE,
        Some("Recovered MJKKEY account"),
        &MajikKeyCreateOptions {
            keys: vec![KeyId::Btc, KeyId::Eth],
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(recovered.fingerprint(), original.fingerprint());
    assert!(recovered.is_unlocked());
    assert!(recovered.has_keys(&[KeyId::Btc, KeyId::Eth]));
}

#[test]
fn raw_bytes_alias_and_media_type_are_stable() {
    let original = create();
    let snapshot = original.to_json_with(&MajikKeyToJsonOptions { legacy: false });
    let restored = MajikKey::from_json(&snapshot).unwrap();
    let mut restored = restored;

    let bytes = restored.to_mjkkey_bytes().unwrap();
    assert!(restored.is_locked());
    assert_eq!(
        MajikKeyMJKKEY::media_type(),
        "application/vnd.majikah.mjkkey"
    );
    assert_eq!(MajikKeyMJKKEY::file_extension(), ".mjkkey");

    let parsed = MajikKeyMJKKEY::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.to_json().fingerprint, original.fingerprint());
    assert_eq!(&bytes[..6], b"MJKKEY");
}

#[test]
fn supported_binary_fields_use_decoded_raw_bytes() {
    let original = create();
    let snapshot = original.to_json_with(&MajikKeyToJsonOptions { legacy: false });
    let artifact = MajikKeyMJKKEY::from_json(&snapshot).unwrap();
    let roundtrip = artifact.to_json();

    assert_eq!(
        B64.decode(roundtrip.public_key).unwrap(),
        B64.decode(snapshot.public_key).unwrap()
    );
    for (before, after) in snapshot.keys.unwrap().iter().zip(roundtrip.keys.unwrap()) {
        assert_eq!(before.id, after.id);
        assert_eq!(
            B64.decode(before.public_key.as_bytes()).unwrap(),
            B64.decode(after.public_key).unwrap()
        );
        assert_eq!(before.encrypted_secret_key, after.encrypted_secret_key);
    }
}

#[test]
fn rejects_malformed_headers_and_cbor_payloads() {
    let truncated = vec![0u8; 8];
    assert!(MajikKeyMJKKEY::from_bytes(&truncated).is_err());

    let mut bad_magic = test_container(&[0xf6]);
    bad_magic[0] ^= 0xff;
    assert!(MajikKeyMJKKEY::from_bytes(&bad_magic).is_err());

    let mut bad_version = test_container(&[0xf6]);
    bad_version[MJKKEY_MAGIC_LENGTH] = 2;
    assert!(MajikKeyMJKKEY::from_bytes(&bad_version).is_err());

    let mut bad_flags = test_container(&[0xf6]);
    bad_flags[MJKKEY_MAGIC_LENGTH + 1] = 1;
    assert!(MajikKeyMJKKEY::from_bytes(&bad_flags).is_err());

    let mut wrong_length = test_container(&[0xf6]);
    wrong_length[8..12].copy_from_slice(&2u32.to_be_bytes());
    assert!(MajikKeyMJKKEY::from_bytes(&wrong_length).is_err());

    let trailing = test_container(&[0xf6, 0x01]);
    assert!(MajikKeyMJKKEY::from_bytes(&trailing).is_err());

    assert!(MajikKeyMJKKEY::from_cbor(&[0x18, 0x01]).is_err()); // non-minimal integer
    assert!(MajikKeyMJKKEY::from_cbor(&[0xc0, 0x00]).is_err()); // semantic tag
    assert!(MajikKeyMJKKEY::from_cbor(&[0x9f, 0xff]).is_err()); // indefinite array
    assert!(MajikKeyMJKKEY::from_cbor(&[0xf6, 0x01]).is_err()); // second top-level item
    assert!(MajikKeyMJKKEY::from_cbor(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]).is_err()); // duplicate map key

    let oversized_declared_len = {
        let mut bytes = vec![0u8; MJKKEY_HEADER_LENGTH];
        bytes[..MJKKEY_MAGIC_LENGTH].copy_from_slice(MJKKEY_MAGIC);
        bytes[MJKKEY_MAGIC_LENGTH] = MJKKEY_CONTAINER_VERSION;
        bytes[MJKKEY_MAGIC_LENGTH + 1] = MJKKEY_RESERVED_FLAGS;
        bytes[8..12].copy_from_slice(&((MAX_MJKKEY_PAYLOAD_BYTES as u32) + 1).to_be_bytes());
        bytes
    };
    assert!(MajikKeyMJKKEY::from_bytes(&oversized_declared_len).is_err());
}

fn test_container(payload: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(MJKKEY_HEADER_LENGTH + payload.len());
    output.extend_from_slice(MJKKEY_MAGIC);
    output.push(MJKKEY_CONTAINER_VERSION);
    output.push(MJKKEY_RESERVED_FLAGS);
    output.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    output.extend_from_slice(payload);
    output
}

#[test]
fn export_failure_still_leaves_the_source_account_locked() {
    let key = create();
    let mut json =
        serde_json::to_value(key.to_json_with(&MajikKeyToJsonOptions { legacy: false })).unwrap();
    json["keys"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "future:opaque",
            "publicKey": "AQ==",
            "encryptedSecretKey": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "derivation": {
                "scheme": "future-v1",
                "version": 1
            },
            "futureField": "preserve-me"
        }));

    let parsed: MajikKeyJson = serde_json::from_value(json).unwrap();
    let mut future_account = MajikKey::from_json(&parsed).unwrap();
    future_account.unlock(PASSPHRASE).unwrap();
    assert!(future_account.is_unlocked());

    // Future opaque fields are intentionally not silently discarded by MJKKEY v1.
    assert!(future_account.to_mjkkey().is_err());
    assert!(future_account.is_locked());
}
