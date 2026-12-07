//! CBOR-native MJKKEY v1 logical payload types.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MJKKEYBackup {
    /// Optional backup identifier/fingerprint bytes.
    pub id: Option<Vec<u8>>,
    /// AES-256-GCM nonce bytes (12 bytes in v1).
    pub iv: Vec<u8>,
    /// Encrypted backup payload including the GCM authentication tag.
    pub ciphertext: Vec<u8>,
    /// Raw X25519 public-key bytes associated with the backup.
    pub public_key: Vec<u8>,
    /// Raw SHA-256 account fingerprint bytes.
    pub fingerprint: Vec<u8>,
    /// Version of the KDF used to encrypt the backup.
    pub backup_kdf_version: u8,
    /// Optional generation of the mnemonic-backup salt label.
    pub backup_salt_version: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MJKKEYDerivation {
    /// Stable scheme identifier such as `legacy-v1`, `hkdf-sha512-v1`, or `bip32`.
    pub scheme: String,
    /// Version of the derivation scheme.
    pub version: u32,
    /// Optional domain-separation or HKDF info string.
    pub info: Option<String>,
    /// Optional hierarchical derivation path for wallet keys.
    pub path: Option<String>,
    /// Optional human-readable derivation note.
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MJKKEYKeyEntry {
    /// Namespaced algorithm identifier; kept as text to preserve future IDs.
    pub id: String,
    /// Raw public-key bytes encoded as a CBOR byte string.
    pub public_key: Vec<u8>,
    /// Optional AES-256-GCM IV and ciphertext bytes; never plaintext private-key data.
    pub encrypted_secret_key: Option<Vec<u8>>,
    /// Derivation scheme and compatibility metadata for this key.
    pub derivation: MJKKEYDerivation,
    /// Optional ISO 8601 creation timestamp.
    pub created_at: Option<String>,
}

/// Native representation of the MJKKEY v1 CBOR root map.
/// Binary/cryptographic values are byte vectors and encode as CBOR byte strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MJKKEYPayload {
    /// MJKKEY payload schema version (currently 1).
    pub version: u32,
    /// Raw account identifier bytes.
    pub id: Vec<u8>,
    /// Raw SHA-256 account fingerprint bytes.
    pub fingerprint: Vec<u8>,
    /// User-editable, non-secret account label.
    pub label: String,
    /// Raw account KDF salt bytes.
    pub salt: Vec<u8>,
    /// Encrypted mnemonic-verification backup fields.
    pub backup: MJKKEYBackup,
    /// Account creation timestamp in ISO 8601 form.
    pub timestamp: String,
    /// Persisted account-vault KDF version.
    pub kdf_version: u8,
    /// BIP-39 language identifier recorded for the account.
    pub mnemonic_language: String,
    /// Version of the account's key registry schema.
    pub keys_version: u32,
    /// Stored key slots in canonical registry order.
    pub keys: Vec<MJKKEYKeyEntry>,
}
