//! # majik-key
//!
//! Pure-Rust port of the TypeScript `@majikah/majik-key` 1.6.0 multi-key registry:
//! every keypair of an account — X25519, Ed25519, ML-KEM, ML-DSA, SLH-DSA, BTC/ETH/SOL —
//! derived deterministically from one BIP-39 mnemonic and sealed with Argon2id + AES-256-GCM.
//!
//! Layout mirrors the TS source tree: `index.ts` → this file / `mod.rs`,
//! `majik-key.ts` → `majik_key`, `core/**` → [`core`].
//!
//! JSON and MJKKEY v1 account files produced here are interchangeable with the TypeScript
//! implementation (camelCase fields, the same secret-key encodings, and the same KDF
//! profiles), verified against shared cross-language vectors in `tests/`. Majik Contact
//! exports use the canonical V2 algorithm-indexed format and continue to read legacy V1
//! contacts, matching `@majikah/majik-contact` 1.0.0.
//!
//! Ordered MJKC v1 bundles are available through [`MajikKey::compose_keypair`] and
//! [`MajikCompositeKeypair`]. MJKC contains independent keypairs; it is not a
//! signature/KEM combiner or a native RFC 10073 composite profile.
//!
//! # Quick start
//!
//! ```rust,no_run
//! use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
//!
//! # fn main() -> majik_key::MajikKeyResult<()> {
//! let mnemonic = MajikKey::generate_mnemonic(256, MnemonicLanguage::default())?;
//! let options = MajikKeyCreateOptions {
//!     keys: vec![KeyId::MlKem768, KeyId::MlDsa87],
//!     ..Default::default()
//! };
//! let mut account = MajikKey::create(&mnemonic, "a-long-unique-passphrase", Some("Example"), &options)?;
//! let public_key = account.get_public_key(KeyId::X25519)?;
//! account.lock();
//! let encrypted_json = account.to_json_string(true)?;
//! # let _ = (public_key, encrypted_json);
//! # Ok(())
//! # }
//! ```
//!
//! # Security-sensitive exports
//!
//! `to_json()` and `.mjkkey` account serialization retain passphrase-encrypted secret
//! material. In contrast, `to_dangerous_json()`, mnemonic transport/backup objects, and
//! standalone keypair JSON/Base64/CBOR exports can contain plaintext recovery or private
//! key material. Protect those values as credentials and do not persist them unencrypted.
//!
//! # Optional CLI
//!
//! The library has no default features. Enable the `cli` Cargo feature only when building
//! the `majik-key` or `mjkkey` command-line binaries.

pub mod core;
mod majik_key;

/// Command-line interface (`majik-key` binary). Only built with the `cli` feature.
#[cfg(feature = "cli")]
pub mod cli;
/// Shared command-line parsing, I/O, prompt, and operation helpers. Only built with `cli`.
#[cfg(feature = "cli")]
pub mod cli_core;

pub use crate::core::backup::{
    build_readme_text, looks_like_png, looks_like_zip, to_safe_file_name, BackupResult, BackupSeed,
    BackupSource, CreateBackupParams, MajikKeyBackup, MajikKeyBackupError, PngCodec, ToZipOptions,
    BACKUP_FORMAT_VERSION, README_TEXT,
};
pub use crate::core::crypto::constants::*;
pub use crate::core::crypto::crypto_provider::*;
pub use crate::core::crypto::wordlist::*;
pub use crate::core::database::system::identity::*;
pub use crate::core::error::*;
pub use crate::core::keys::composite_keypair::*;
pub use crate::core::keys::hkdf_recipe::*;
pub use crate::core::keys::key_id::*;
pub use crate::core::keys::key_impls::*;
pub use crate::core::keys::key_store::*;
pub use crate::core::keys::keypair_handle::*;
pub use crate::core::keys::keypair_types::{
    MajikKeypairBase64Json, MajikKeypairBytesInput, MajikKeypairJson, MajikKeypairJsonInput,
};
pub use crate::core::keys::registry::*;
pub use crate::core::keys::types::*;
pub use crate::core::mjkkey::*;
pub use crate::core::types::*;
pub use crate::core::validator::*;
pub use crate::core::web3::{
    bitcoin::bitcoin::*,
    bitcoin::constants::*,
    bitcoin::types::*,
    ethereum::constants::*,
    ethereum::ethereum::*,
    ethereum::types::*,
    solana::constants::*,
    solana::solana::*,
    solana::types::*,
    types::MajikKeyWeb3Namespace,
    utils::{base58_encode, base58check_encode},
};
pub use crate::majik_key::*;

/// The contact model used by [`MajikKey::to_contact`] (re-exported so callers share one version).
pub use majik_contact;
pub use majik_contact::{
    ContactExpectedSignerV2, ContactKeyId, ContactPublicKeyEntry, MajikContact, MajikContactCardV2,
    MajikContactDataV2, MajikContactGroup, MajikContactMeta, SerializedContactPublicKeyEntry,
    SerializedMajikContact, SerializedMajikContactV1, SerializedMajikContactV2,
};
