//! MJKC v1 generic ordered keypair composition compatibility and lifecycle tests.

use majik_key::{
    CompositeKeyPurpose, KeyId, KeyPurpose, MajikKey, MajikKeyCreateOptions,
};
use zeroize::Zeroize;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE: &str = "MJKC-Composition-Passphrase-2027!";

fn create_account() -> MajikKey {
    MajikKey::create(
        MNEMONIC,
        PASSPHRASE,
        Some("MJKC integration test"),
        &MajikKeyCreateOptions {
            keys: vec![
                KeyId::MlDsa44,
                KeyId::MlKem512,
                KeyId::EcdsaP256,
                KeyId::Btc,
                KeyId::CompositeMlDsa65Ed25519,
            ],
            ..Default::default()
        },
    )
    .unwrap()
}

fn read_component_id(bytes: &[u8], mut offset: usize) -> (String, usize) {
    let id_len = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
    offset += 2;
    let id = String::from_utf8(bytes[offset..offset + id_len].to_vec()).unwrap();
    offset += id_len;
    let material_len =
        u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
    offset += 4 + material_len;
    (id, offset)
}

#[test]
fn compose_keypair_preserves_order_and_emits_independent_mjkc_v1_bundles() {
    let mut account = create_account();
    let mut bundle = account
        .compose_keypair(&[KeyId::MlDsa44, KeyId::MlKem512, KeyId::MlDsa44])
        .unwrap();

    assert_eq!(bundle.id(), "cmp:pq-ml-dsa-44+pq-ml-kem-512");
    assert_eq!(bundle.algorithms(), &[KeyId::MlDsa44, KeyId::MlKem512]);
    assert_eq!(bundle.purposes(), &[KeyPurpose::Signature, KeyPurpose::Kem]);
    assert_eq!(bundle.purpose(), CompositeKeyPurpose::Mixed);

    let public = bundle.public().unwrap();
    let private = bundle.private().unwrap();
    assert_eq!(&public[..8], b"MJKC\x01\x01\x00\x02");
    assert_eq!(&private[..8], b"MJKC\x01\x02\x00\x02");

    let (first, offset) = read_component_id(&public, 8);
    let (second, offset) = read_component_id(&public, offset);
    assert_eq!(first, KeyId::MlDsa44.as_str());
    assert_eq!(second, KeyId::MlKem512.as_str());
    assert_eq!(offset, public.len());

    let (first, offset) = read_component_id(&private, 8);
    let (second, offset) = read_component_id(&private, offset);
    assert_eq!(first, KeyId::MlDsa44.as_str());
    assert_eq!(second, KeyId::MlKem512.as_str());
    assert_eq!(offset, private.len());

    let mut component = bundle.get_component(KeyId::MlDsa44).unwrap();
    assert_eq!(
        component.public_key,
        account.get_public_key(KeyId::MlDsa44).unwrap()
    );
    assert_eq!(
        component.private_key.as_slice(),
        account.get_private_key(KeyId::MlDsa44).unwrap().as_slice()
    );
    component.private_key.zeroize();

    account.lock();
    assert!(account.is_locked());
    assert!(account.get_private_key(KeyId::MlDsa44).is_err());
    assert!(
        bundle.private().is_ok(),
        "the detached bundle survives account locking"
    );

    let mut exported_private = private;
    exported_private.zeroize();

    bundle.destroy();
    assert!(bundle.is_destroyed());
    assert!(bundle.public().is_err());
    assert!(bundle.private().is_err());
    assert!(bundle.get_component(KeyId::MlDsa44).is_err());
}

#[test]
fn compose_keypair_rejects_invalid_counts_missing_derived_wallet_and_native_composite_keys() {
    let account = create_account();

    assert!(account
        .compose_keypair(&[KeyId::MlDsa44, KeyId::MlDsa44])
        .is_err());

    let too_many_inputs = vec![KeyId::MlDsa44; 65];
    assert!(account.compose_keypair(&too_many_inputs).is_err());

    let too_many_distinct = KeyId::ALL[..17].to_vec();
    assert!(account.compose_keypair(&too_many_distinct).is_err());

    assert!(account
        .compose_keypair(&[KeyId::MlDsa44, KeyId::X448])
        .is_err());
    // Sol is available as a derived view from the core Ed25519 key, not as a stored slot.
    assert!(account
        .compose_keypair(&[KeyId::MlDsa44, KeyId::Sol])
        .is_err());
    assert!(account
        .compose_keypair(&[KeyId::MlDsa44, KeyId::Btc])
        .is_err());
    assert!(account
        .compose_keypair(&[KeyId::MlDsa44, KeyId::CompositeMlDsa65Ed25519])
        .is_err());

    let mut locked = account;
    locked.lock();
    assert!(locked.is_locked());
    assert!(locked
        .compose_keypair(&[KeyId::MlDsa44, KeyId::MlKem512])
        .is_err());
    assert!(locked.is_locked());
}
