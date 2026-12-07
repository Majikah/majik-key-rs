//! Implementation modules for the Majik Key library.
//!
//! This module tree forbids unsafe Rust. The optional CLI is a separate feature-gated
//! crate module and is not part of the cryptographic core.
#![forbid(unsafe_code)]

/// Mnemonic backup validation and JSON/PNG/ZIP serialization.
pub mod backup;
/// Cryptographic primitives, KDF profiles, and BIP-39 language support.
pub mod crypto;
/// Majik Message identity structures and user/contact integration models.
pub mod database;
/// Error types and result aliases shared by the public API.
pub mod error;
/// Namespaced key IDs, derivation registry, key stores, and standalone keypairs.
pub mod keys;
/// Native MJKKEY v1 binary account container and deterministic CBOR schema.
pub mod mjkkey;
/// Serializable account, metadata, and secret-buffer types.
pub mod types;
/// Byte encoding, timestamp, and mnemonic transport helpers.
pub mod utils;
/// Account input and serialized-boundary validation.
pub mod validator;
/// Experimental Bitcoin, Ethereum, and Solana adapters.
pub mod web3;
