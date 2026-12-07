//! Errors — port of `core/error.ts` (+ `CryptoError` from the encryption engine).
//!
//! The TS lib has one `MajikKeyError` class carrying a message and an optional
//! `cause`. In Rust that becomes a single `thiserror` enum: the common failure
//! modes get their own variants (so callers can `match` instead of
//! string-comparing), everything else goes through [`MajikKeyError::Message`].

use thiserror::Error;

/// Result type returned by fallible Majik Key operations.
///
/// Error variants distinguish common state, validation, decryption, and serialization failures.
pub type MajikKeyResult<T> = Result<T, MajikKeyError>;

/// Errors returned by account, key-store, cryptographic, and serialization operations.
///
/// Match on a specific variant when callers need to handle a failure programmatically;
/// use `Display` for a concise user-facing message.
#[derive(Debug, Error)]
pub enum MajikKeyError {
    /// Generic error with a human-readable message (TS: `new MajikKeyError(msg)`).
    #[error("{0}")]
    Message(String),

    /// A message plus the underlying error (TS: `new MajikKeyError(msg, cause)`).
    #[error("{message}: {source}")]
    WithCause {
        message: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// A private-key operation was requested while the account is locked.
    #[error("MajikKey is locked. Call unlock() first.")]
    Locked,

    /// An unlock operation was requested for an account that is already unlocked.
    #[error("MajikKey is already unlocked")]
    AlreadyUnlocked,

    /// The requested key ID is not stored on this account.
    #[error("No \"{0}\" key on this account")]
    KeyNotFound(String),

    /// A recovery phrase failed BIP-39 wordlist or checksum validation.
    #[error("Invalid BIP39 mnemonic phrase")]
    InvalidMnemonic,

    /// Serialized account JSON failed structural or semantic validation.
    #[error("Invalid MajikKey JSON: {0}")]
    InvalidJson(String),

    /// AES-GCM authentication failed (wrong passphrase / corrupted blob).
    #[error("Failed to decrypt {0} — incorrect passphrase or corrupted data")]
    DecryptionFailed(String),

    /// Mirrors the TS `CryptoError` thrown by the encryption engine.
    #[error("Crypto error: {0}")]
    Crypto(String),

    /// Base64 decoding failed at a serialized input boundary.
    #[error("Base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    /// JSON parsing or serialization failed.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl MajikKeyError {
    /// Create a generic message error.
    pub fn msg(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }

    /// Create a message error while retaining its underlying source error.
    pub fn with_cause(
        message: impl Into<String>,
        cause: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::WithCause {
            message: message.into(),
            source: Box::new(cause),
        }
    }

    /// Create an error for a cryptographic operation that cannot be completed safely.
    pub fn crypto(message: impl Into<String>) -> Self {
        Self::Crypto(message.into())
    }
}
