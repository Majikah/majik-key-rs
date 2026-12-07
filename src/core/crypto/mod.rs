//! Cryptographic primitives and frozen compatibility parameters.
//!
//! KDF profile values, salt labels, and legacy derivation labels are persisted-format
//! commitments. Changing them requires a versioned migration and cross-language vectors.
pub mod constants;
pub mod crypto_provider;
pub mod encryption_engine;
pub mod wordlist;
