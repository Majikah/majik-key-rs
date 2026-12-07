//! CBOR-native MJKKEY v1 logical payload types.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MJKKEYBackup {
    pub id: Option<Vec<u8>>,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub public_key: Vec<u8>,
    pub fingerprint: Vec<u8>,
    pub backup_kdf_version: u8,
    pub backup_salt_version: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MJKKEYDerivation {
    pub scheme: String,
    pub version: u32,
    pub info: Option<String>,
    pub path: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MJKKEYKeyEntry {
    pub id: String,
    pub public_key: Vec<u8>,
    pub encrypted_secret_key: Option<Vec<u8>>,
    pub derivation: MJKKEYDerivation,
    pub created_at: Option<String>,
}

/// Native representation of the MJKKEY v1 CBOR root map.
/// Binary/cryptographic values are byte vectors and encode as CBOR byte strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MJKKEYPayload {
    pub version: u32,
    pub id: Vec<u8>,
    pub fingerprint: Vec<u8>,
    pub label: String,
    pub salt: Vec<u8>,
    pub backup: MJKKEYBackup,
    pub timestamp: String,
    pub kdf_version: u8,
    pub mnemonic_language: String,
    pub keys_version: u32,
    pub keys: Vec<MJKKEYKeyEntry>,
}
