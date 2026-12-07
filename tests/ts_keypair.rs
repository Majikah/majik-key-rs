//! Standalone keypair serialization/import coverage aligned with the TS port.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use majik_key::*;
use serde_json::Value;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "StandaloneKeypairPassphrase123!";
const OTHER_MNEMONIC: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

fn create(keys: &[KeyId]) -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("Standalone keypair test"),
        &MajikKeyCreateOptions {
            keys: keys.to_vec(),
            ..Default::default()
        },
    )
    .unwrap()
}

fn no_id(mut value: Value) -> Value {
    value.as_object_mut().unwrap().remove("id");
    value
}

fn push_cbor_text(out: &mut Vec<u8>, value: &str) {
    assert!(value.len() < 24);
    out.push(0x60 | value.len() as u8);
    out.extend_from_slice(value.as_bytes());
}

fn push_cbor_bytes(out: &mut Vec<u8>, value: &[u8]) {
    if value.len() < 24 {
        out.push(0x40 | value.len() as u8);
    } else if value.len() <= u8::MAX as usize {
        out.extend_from_slice(&[0x58, value.len() as u8]);
    } else {
        out.push(0x59);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(value);
}

fn idless_cbor(public: &[u8], private: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa2];
    push_cbor_text(&mut out, "public");
    push_cbor_bytes(&mut out, public);
    push_cbor_text(&mut out, "private");
    push_cbor_bytes(&mut out, private);
    out
}

#[test]
fn standalone_pair_json_base64_cbor_and_namespace_validation() {
    let key = create(&[KeyId::MlDsa65, KeyId::Btc]);
    let pair = key.get_keypair(KeyId::MlDsa65).unwrap();

    // Byte-array JSON is cross-language compatible with TS MajikKeypair.toJSON().
    let json = pair.to_json().unwrap();
    assert_eq!(json.id, KeyId::MlDsa65);
    assert!(!json.public.is_empty() && !json.private.is_empty());
    let encoded_json = serde_json::to_string(&json).unwrap();
    let restored = MajikKeypair::from_json_str(&encoded_json).unwrap();
    let direct = MajikKeypair::from_json(pair.to_json().unwrap()).unwrap();
    assert_eq!(direct.id, KeyId::MlDsa65);
    assert_eq!(restored.id, KeyId::MlDsa65);
    assert_eq!(restored.public().unwrap(), json.public);
    assert_eq!(
        restored.private().unwrap().as_slice(),
        json.private.as_slice()
    );

    // Namespace inference works only where the raw pair is unambiguous.
    let inferred =
        MajikKeypair::from_json_value(&no_id(serde_json::to_value(&json).unwrap())).unwrap();
    assert_eq!(inferred.id, KeyId::MlDsa65);

    // Base64 JSON is the other TS wire representation.
    let base64_json = pair.to_json_base64().unwrap();
    assert_eq!(base64_json.id, KeyId::MlDsa65);
    let base64_text = serde_json::to_string(&base64_json).unwrap();
    let base64_restored = MajikKeypair::from_json_str(&base64_text).unwrap();
    let direct_base64 = MajikKeypair::from_json(pair.to_json_base64().unwrap()).unwrap();
    assert_eq!(direct_base64.id, KeyId::MlDsa65);
    assert_eq!(base64_restored.id, KeyId::MlDsa65);
    assert_eq!(base64_restored.public().unwrap(), json.public);
    assert_eq!(
        base64_restored.private().unwrap().as_slice(),
        json.private.as_slice()
    );

    // CBOR is one deterministic map with byte-string key material.
    let cbor = pair.to_cbor().unwrap();
    assert_eq!(cbor[0], 0xa3);
    let cbor_restored = MajikKeypair::from_cbor(&cbor).unwrap();
    assert_eq!(cbor_restored.id, KeyId::MlDsa65);
    assert_eq!(cbor_restored.public().unwrap(), json.public);
    assert_eq!(
        cbor_restored.private().unwrap().as_slice(),
        json.private.as_slice()
    );

    let inferred_cbor = idless_cbor(&json.public, &json.private);
    assert_eq!(
        MajikKeypair::from_cbor(&inferred_cbor).unwrap().id,
        KeyId::MlDsa65
    );

    // An id is a claim, not trusted metadata: the pair must match its algorithm.
    let mut wrong_id = serde_json::to_value(&json).unwrap();
    wrong_id["id"] = Value::String(KeyId::Ed25519.to_string());
    assert!(MajikKeypair::from_json_value(&wrong_id).is_err());

    // Secp256k1 bytes alone cannot distinguish the Bitcoin and Ethereum namespaces.
    let btc = key.get_keypair(KeyId::Btc).unwrap().to_json().unwrap();
    let btc_without_id = no_id(serde_json::to_value(&btc).unwrap());
    let error = match MajikKeypair::from_json_value(&btc_without_id) {
        Ok(_) => panic!("Bitcoin/Ethereum keypair inference should be ambiguous"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("ambiguous"));

    // Corrupt public material is rejected even when the namespace id is present.
    let mut tampered = serde_json::to_value(&json).unwrap();
    tampered["public"][0] = Value::from(tampered["public"][0].as_u64().unwrap() ^ 0xff);
    assert!(MajikKeypair::from_json_value(&tampered).is_err());

    // Unsupported/reserved ids do not gain support through import.
    let mut unsupported = serde_json::to_value(&json).unwrap();
    unsupported["id"] = Value::String(KeyId::Lms.to_string());
    assert!(MajikKeypair::from_json_value(&unsupported).is_err());
}

#[test]
fn standalone_keypair_parsers_reject_oversized_inputs_and_unknown_fields() {
    assert!(MajikKeypair::from_json_str(&" ".repeat(1024 * 1024 + 1)).is_err());
    assert!(MajikKeypair::from_cbor(&vec![0u8; 256 * 1024 + 1]).is_err());

    let key = create(&[KeyId::MlDsa65]);
    let pair = key.get_keypair(KeyId::MlDsa65).unwrap();
    let mut value = serde_json::to_value(pair.to_json().unwrap()).unwrap();
    value["unexpected"] = Value::Bool(true);
    assert!(MajikKeypair::from_json_value(&value).is_err());

    let oversized_base64 = serde_json::json!({
        "id": "pq:ml-dsa-65",
        "public": "A".repeat(90 * 1024),
        "private": "A"
    });
    assert!(MajikKeypair::from_json_value(&oversized_base64).is_err());
}

#[test]
fn account_backed_exports_require_unlock_and_keep_borrowed_semantics() {
    let key = create(&[]);
    let locked = MajikKey::from_json(&key.to_json()).unwrap();
    assert!(locked.is_locked());

    let pair = locked.get_keypair(KeyId::MlDsa87).unwrap();
    assert!(pair.public().is_ok());
    assert!(pair.private().is_err());
    assert!(pair.to_json().is_err());
    assert!(pair.to_json_base64().is_err());
    assert!(pair.to_cbor().is_err());
}

#[test]
fn add_keypair_accepts_json_cbor_and_handles_and_preserves_lock_state() {
    let source = create(&[KeyId::MlDsa44, KeyId::MlDsa65, KeyId::MlKem512]);
    let destination = create(&[]);
    let destination_json = destination.to_json();

    // A locked destination remains locked when importing either JSON or CBOR.
    let mut target = MajikKey::from_json(&destination_json).unwrap();
    assert!(target.is_locked());

    let dsa65 = source
        .get_keypair(KeyId::MlDsa65)
        .unwrap()
        .to_json_base64()
        .unwrap();
    let before = target.available_keys(None);
    assert!(target
        .add_keypair(&dsa65, MNEMONIC, "WrongDestinationPassphrase123!")
        .is_err());
    assert_eq!(target.available_keys(None), before);
    assert!(target.is_locked());

    assert_eq!(
        target.add_keypair(&dsa65, MNEMONIC, PASSPHRASE).unwrap(),
        KeyId::MlDsa65
    );
    assert!(target.is_locked());

    let kem_cbor = source
        .get_keypair(KeyId::MlKem512)
        .unwrap()
        .to_cbor()
        .unwrap();
    assert_eq!(
        target
            .add_keypair(kem_cbor.as_slice(), MNEMONIC, PASSPHRASE)
            .unwrap(),
        KeyId::MlKem512
    );
    assert!(target.is_locked());

    // No account JSON change: newly imported secrets are stored encrypted.
    let safe_json =
        serde_json::to_string(&target.to_json_with(&MajikKeyToJsonOptions { legacy: false }))
            .unwrap();
    let imported_secret = source.get_private_key(KeyId::MlDsa65).unwrap();
    assert!(!safe_json.contains(&B64.encode(&*imported_secret)));

    target.unlock(PASSPHRASE).unwrap();
    assert_eq!(
        target.get_private_key(KeyId::MlDsa65).unwrap().as_slice(),
        source.get_private_key(KeyId::MlDsa65).unwrap().as_slice()
    );
    assert_eq!(
        target.get_private_key(KeyId::MlKem512).unwrap().as_slice(),
        source.get_private_key(KeyId::MlKem512).unwrap().as_slice()
    );

    // A cryptographically valid standalone pair from another account is
    // rejected, even when the destination passphrase is correct. Supplying
    // the foreign phrase must also fail because it does not reproduce the
    // destination X25519 identity. Neither failure mutates the registry.
    let foreign = MajikKey::create(
        OTHER_MNEMONIC,
        PASSPHRASE,
        Some("Foreign account"),
        &MajikKeyCreateOptions {
            keys: vec![KeyId::MlDsa44],
            ..Default::default()
        },
    )
    .unwrap();
    let foreign_pair = foreign.get_keypair(KeyId::MlDsa44).unwrap();
    let before_foreign_import = target.available_keys(None);
    assert!(target
        .add_keypair(&foreign_pair, MNEMONIC, PASSPHRASE)
        .is_err());
    assert!(target
        .add_keypair(&foreign_pair, OTHER_MNEMONIC, PASSPHRASE)
        .is_err());
    assert_eq!(target.available_keys(None), before_foreign_import);
    assert!(target.is_unlocked());

    // The unlocked destination stays unlocked after importing a borrowed handle.
    let dsa44 = source.get_keypair(KeyId::MlDsa44).unwrap();
    assert_eq!(
        target.add_keypair(&dsa44, MNEMONIC, PASSPHRASE).unwrap(),
        KeyId::MlDsa44
    );
    assert!(target.is_unlocked());
    assert!(target.add_keypair(&dsa44, MNEMONIC, PASSPHRASE).is_err()); // duplicate id

    // Derived views can be exported but cannot be installed as stored slots.
    let sol = source.get_keypair(KeyId::Sol).unwrap();
    assert!(target.add_keypair(&sol, MNEMONIC, PASSPHRASE).is_err());
}
