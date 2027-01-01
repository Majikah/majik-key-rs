//! Multi-key registry types, frozen derivation recipes, and secret storage.
//!
//! Algorithm IDs are stable wire identities; consult registry metadata to determine
//! whether an algorithm is supported, implemented, or experimental in this crate.
pub(crate) mod bp512_curve;
pub(crate) mod c2sp;
pub(crate) mod classical;
pub(crate) mod classical_extra;
pub mod composite_keypair;
pub mod hkdf_recipe;
pub mod key_id;
pub mod key_impls;
pub mod key_store;
pub(crate) mod keypair_cbor;
pub mod keypair_handle;
pub mod keypair_types;
pub(crate) mod keypair_validator;
pub mod registry;
pub(crate) mod rsa_c2sp;
pub mod types;
