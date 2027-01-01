//! Regression coverage for TypeScript 1.6.0 composite and classical key derivation.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use majik_key::{algorithm, derive_key, enableable_key_ids, known_key_ids, KeyId, MajikKeypair};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const TEST_SEED: [u8; 64] = [0x5a; 64];

fn assert_keypair_imports(id: KeyId, public: &[u8], private: &[u8]) {
    let value = json!({
        "id": id.as_str(),
        "public": public,
        "private": private,
    });
    assert!(
        MajikKeypair::from_json_value(&value).is_ok(),
        "expected {id} public/private material to pass the registry validator"
    );
}

#[test]
fn registry_knows_all_type_script_1_6_0_classical_and_composite_ids() {
    let expected = [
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
    let known = known_key_ids(None);
    for id in expected {
        assert!(known.contains(&id), "registry is missing {id}");
    }
    assert!(enableable_key_ids().contains(&KeyId::CompositeMlDsa44Ed25519));
    assert!(enableable_key_ids().contains(&KeyId::CompositeMlDsa65Ed25519));
    assert!(enableable_key_ids().contains(&KeyId::EcdsaSecp256k1));
    for id in [
        KeyId::Ed448,
        KeyId::X448,
        KeyId::EcdsaP256,
        KeyId::EcdsaP384,
        KeyId::EcdsaP521,
        KeyId::EcdsaBrainpoolP256r1,
        KeyId::EcdsaBrainpoolP384r1,
        KeyId::EcdsaBrainpoolP512r1,
        KeyId::CompositeMlDsa65EcdsaP256,
        KeyId::Rsa2048,
        KeyId::Rsa3072,
        KeyId::Rsa4096,
    ] {
        assert!(algorithm(id).implemented, "{id} should be implemented");
        assert!(enableable_key_ids().contains(&id));
    }
}

#[test]
fn composite_ml_dsa44_ed25519_is_an_independent_registered_pair() {
    let composite = derive_key(KeyId::CompositeMlDsa44Ed25519, &TEST_SEED).unwrap();
    let standalone_ml = derive_key(KeyId::MlDsa44, &TEST_SEED).unwrap();
    let standalone_ed = derive_key(KeyId::Ed25519, &TEST_SEED).unwrap();

    assert_eq!(composite.public_key.len(), 1344);
    assert_eq!(composite.secret_key.len(), 64);
    assert_eq!(
        composite.public_key[..1312].len(),
        standalone_ml.public_key.len()
    );
    assert_ne!(
        &composite.public_key[..1312],
        standalone_ml.public_key.as_slice()
    );
    assert_ne!(
        &composite.public_key[1312..],
        standalone_ed.public_key.as_slice()
    );
    assert_ne!(&composite.secret_key[32..], &standalone_ed.secret_key[..32]);

    assert_keypair_imports(
        KeyId::CompositeMlDsa44Ed25519,
        &composite.public_key,
        &composite.secret_key[..],
    );
}

#[test]
fn composite_ml_dsa65_ed25519_is_an_independent_registered_pair() {
    let composite = derive_key(KeyId::CompositeMlDsa65Ed25519, &TEST_SEED).unwrap();
    let standalone_ml = derive_key(KeyId::MlDsa65, &TEST_SEED).unwrap();
    let standalone_ed = derive_key(KeyId::Ed25519, &TEST_SEED).unwrap();

    assert_eq!(composite.public_key.len(), 1984);
    assert_eq!(composite.secret_key.len(), 64);
    assert_ne!(
        &composite.public_key[..1952],
        standalone_ml.public_key.as_slice()
    );
    assert_ne!(
        &composite.public_key[1952..],
        standalone_ed.public_key.as_slice()
    );
    assert_ne!(&composite.secret_key[32..], &standalone_ed.secret_key[..32]);

    assert_keypair_imports(
        KeyId::CompositeMlDsa65Ed25519,
        &composite.public_key,
        &composite.secret_key[..],
    );
}

#[test]
fn native_composite_profiles_do_not_reuse_each_others_component_seeds() {
    let c44 = derive_key(KeyId::CompositeMlDsa44Ed25519, &TEST_SEED).unwrap();
    let c65 = derive_key(KeyId::CompositeMlDsa65Ed25519, &TEST_SEED).unwrap();

    assert_ne!(&c44.secret_key[32..], &c65.secret_key[32..]);
    let c65p256 = derive_key(KeyId::CompositeMlDsa65EcdsaP256, &TEST_SEED).unwrap();
    assert_eq!(c65p256.public_key.len(), 2017);
    assert_eq!(c65p256.secret_key.len(), 64);
    assert_keypair_imports(
        KeyId::CompositeMlDsa65EcdsaP256,
        &c65p256.public_key,
        &c65p256.secret_key[..],
    );
}

#[test]
fn secp256k1_seeded_keygen_is_deterministic_and_validates_uncompressed_sec1() {
    let first = derive_key(KeyId::EcdsaSecp256k1, &TEST_SEED).unwrap();
    let second = derive_key(KeyId::EcdsaSecp256k1, &TEST_SEED).unwrap();

    assert_eq!(first.public_key.len(), 65);
    assert_eq!(first.public_key[0], 0x04);
    assert_eq!(first.secret_key.len(), 32);
    assert_eq!(
        hex::encode(&first.secret_key[..]),
        "5df0d8ea6c02dd7a65e08c68924f0b7c23d93241a5a2fdac4bca407d5ff239f4"
    );
    assert_eq!(
        hex::encode(&first.public_key),
        "04c0e51071d47818bcbec0e6661f133a1a67d0e962e69ccf18304c4762e0687aa2216a7a19c8340b880cba58d528647f17795ee3fbca58c2eda9a6f01de546d3e2"
    );
    assert_eq!(first.public_key, second.public_key);
    assert_eq!(&first.secret_key[..], &second.secret_key[..]);

    assert_keypair_imports(
        KeyId::EcdsaSecp256k1,
        &first.public_key,
        &first.secret_key[..],
    );
}

#[test]
fn nist_ecdsa_profiles_match_c2sp_lengths_and_import_validation() {
    for (id, public_len, secret_len) in [
        (KeyId::EcdsaP256, 65, 32),
        (KeyId::EcdsaP384, 97, 48),
        (KeyId::EcdsaP521, 133, 66),
    ] {
        let first = derive_key(id, &TEST_SEED).unwrap();
        let second = derive_key(id, &TEST_SEED).unwrap();
        assert_eq!(first.public_key.len(), public_len, "{id} public length");
        assert_eq!(first.secret_key.len(), secret_len, "{id} secret length");
        assert_eq!(
            first.public_key, second.public_key,
            "{id} deterministic public"
        );
        assert_eq!(
            &first.secret_key[..],
            &second.secret_key[..],
            "{id} deterministic secret"
        );
        assert_eq!(
            first.public_key[0], 0x04,
            "{id} public point must be uncompressed"
        );
        assert_keypair_imports(id, &first.public_key, &first.secret_key[..]);
    }
}

#[test]
fn ed448_x448_and_brainpool_profiles_derive_and_validate() {
    for (id, public_len, secret_len) in [
        (KeyId::Ed448, 57, 57),
        (KeyId::X448, 56, 56),
        (KeyId::EcdsaBrainpoolP256r1, 65, 32),
        (KeyId::EcdsaBrainpoolP384r1, 97, 48),
        (KeyId::EcdsaBrainpoolP512r1, 129, 64),
    ] {
        let first = derive_key(id, &TEST_SEED).unwrap();
        let second = derive_key(id, &TEST_SEED).unwrap();
        assert_eq!(first.public_key.len(), public_len, "{id} public length");
        assert_eq!(first.secret_key.len(), secret_len, "{id} secret length");
        assert_eq!(
            first.public_key, second.public_key,
            "{id} deterministic public"
        );
        assert_eq!(
            &first.secret_key[..],
            &second.secret_key[..],
            "{id} deterministic secret"
        );
        assert_keypair_imports(id, &first.public_key, &first.secret_key[..]);
    }
}

#[test]
fn rsa_2048_registry_dispatch_derives_pkcs1_material() {
    let pair = derive_key(KeyId::Rsa2048, &TEST_SEED).unwrap();
    assert!(pair.public_key.len() > 250);
    assert!(pair.secret_key.len() > 1_000);
    assert!(
        pair.public_key[0] == 0x30,
        "RSA public material must be DER SEQUENCE"
    );
    assert!(
        pair.secret_key[0] == 0x30,
        "RSA private material must be DER SEQUENCE"
    );
    assert!(enableable_key_ids().contains(&KeyId::Rsa2048));
}

#[test]
fn every_new_profile_roundtrips_standalone_json_base64_and_cbor() {
    let fixture: Value = serde_json::from_str(include_str!(
        "fixtures/ts-v1.6.0-derived-keypairs.sha256.json"
    ))
    .expect("valid TypeScript 1.6.0 keypair digest fixture");
    let seed = B64
        .decode(fixture["seed"].as_str().expect("fixture seed"))
        .expect("valid TypeScript vector seed");

    for vector in fixture["vectors"]
        .as_array()
        .expect("fixture vectors array")
    {
        let raw_id = vector["keyId"].as_str().expect("serialized KeyId");
        let id = raw_id.parse::<KeyId>().unwrap();
        let material = derive_key(id, &seed).unwrap();
        let input = json!({
            "id": raw_id,
            "public": material.public_key,
            "private": &material.secret_key[..],
        });
        let pair = MajikKeypair::from_json_value(&input)
            .unwrap_or_else(|error| panic!("{id}: initial JSON import: {error}"));

        let byte_json = pair.to_json().unwrap();
        let from_json = MajikKeypair::from_json(byte_json)
            .unwrap_or_else(|error| panic!("{id}: byte-array JSON import: {error}"));
        assert_eq!(
            from_json.public().unwrap(),
            material.public_key,
            "{id} JSON public"
        );
        assert_eq!(
            from_json.private().unwrap().as_slice(),
            &material.secret_key[..],
            "{id} JSON private"
        );

        let base64_json = pair.to_json_base64().unwrap();
        let from_base64 = MajikKeypair::from_json(base64_json)
            .unwrap_or_else(|error| panic!("{id}: Base64 JSON import: {error}"));
        assert_eq!(
            from_base64.public().unwrap(),
            material.public_key,
            "{id} Base64 public"
        );
        assert_eq!(
            from_base64.private().unwrap().as_slice(),
            &material.secret_key[..],
            "{id} Base64 private"
        );

        let cbor = pair.to_cbor().unwrap();
        let from_cbor = MajikKeypair::from_cbor(&cbor)
            .unwrap_or_else(|error| panic!("{id}: CBOR import: {error}"));
        assert_eq!(
            from_cbor.public().unwrap(),
            material.public_key,
            "{id} CBOR public"
        );
        assert_eq!(
            from_cbor.private().unwrap().as_slice(),
            &material.secret_key[..],
            "{id} CBOR private"
        );
    }
}

#[test]
fn all_new_algorithms_match_typescript_1_6_0_keypair_vectors() {
    let fixture: Value = serde_json::from_str(include_str!(
        "fixtures/ts-v1.6.0-derived-keypairs.sha256.json"
    ))
    .expect("valid TypeScript 1.6.0 keypair digest fixture");
    assert_eq!(
        fixture["sourceCommit"].as_str(),
        Some("a3d04663525894e6a5195815e996ccaac206366f")
    );
    let seed = B64
        .decode(fixture["seed"].as_str().expect("fixture seed"))
        .expect("valid TypeScript vector seed");
    assert_eq!(seed.as_slice(), &TEST_SEED);

    let vectors = fixture["vectors"]
        .as_array()
        .expect("fixture vectors array");
    assert_eq!(vectors.len(), 15);

    for vector in vectors {
        let label = vector["id"].as_str().expect("vector id");
        let raw_id = vector["keyId"].as_str().expect("serialized KeyId");
        let id = raw_id
            .parse::<KeyId>()
            .unwrap_or_else(|_| panic!("unknown TypeScript vector KeyId {raw_id}"));
        let pair = derive_key(id, &seed)
            .unwrap_or_else(|error| panic!("Rust derivation failed for {label}: {error}"));
        assert_keypair_imports(id, &pair.public_key, &pair.secret_key[..]);

        assert_eq!(
            pair.public_key.len(),
            vector["publicLength"].as_u64().unwrap() as usize,
            "{label} public length"
        );
        assert_eq!(
            pair.secret_key.len(),
            vector["secretLength"].as_u64().unwrap() as usize,
            "{label} private length"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&pair.public_key)),
            vector["publicSha256"].as_str().unwrap(),
            "{label} public bytes differ from the TypeScript 1.6.0 reference"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&pair.secret_key[..])),
            vector["secretSha256"].as_str().unwrap(),
            "{label} private bytes differ from the TypeScript 1.6.0 reference"
        );
    }
}
