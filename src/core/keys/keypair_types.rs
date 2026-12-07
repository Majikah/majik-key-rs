//! Portable standalone keypair wire types shared with the TypeScript port.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::key_id::KeyId;
use crate::core::types::SecretBytes;

pub(crate) const MAX_KEYPAIR_MATERIAL_BYTES: usize = 64 * 1024;
const MAX_KEYPAIR_BASE64_CHARS: usize = MAX_KEYPAIR_MATERIAL_BYTES.div_ceil(3) * 4;

/// Byte material accepted by standalone JSON import: JSON byte array or base64 string.
///
/// Both variants own zeroizing storage because they may contain private material.
pub enum MajikKeypairBytesInput {
    /// Raw key bytes held in zeroizing storage.
    Bytes(SecretBytes),
    /// Base64-encoded plaintext key bytes held in zeroizing storage.
    Base64(Zeroizing<String>),
}

impl<'de> Deserialize<'de> for MajikKeypairBytesInput {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Bytes(Vec<u8>),
            Base64(String),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Bytes(bytes) => Ok(Self::Bytes(Zeroizing::new(bytes))),
            Repr::Base64(value) => Ok(Self::Base64(Zeroizing::new(value))),
        }
    }
}

impl MajikKeypairBytesInput {
    pub(crate) fn copy_to_secret_bytes(&self, field: &str) -> MajikKeyResult<SecretBytes> {
        match self {
            Self::Bytes(bytes) => {
                if bytes.is_empty() || bytes.len() > MAX_KEYPAIR_MATERIAL_BYTES {
                    return Err(MajikKeyError::msg(format!(
                        "Standalone keypair {field} must be non-empty and no larger than 64 KiB"
                    )));
                }
                Ok(Zeroizing::new(bytes.to_vec()))
            }
            Self::Base64(value) => {
                if value.is_empty() || value.len() > MAX_KEYPAIR_BASE64_CHARS {
                    return Err(MajikKeyError::msg(format!(
                        "Standalone keypair {field} base64 exceeds the 64 KiB decoded-material limit"
                    )));
                }
                let decoded = Zeroizing::new(B64.decode(value.as_bytes())?);
                if decoded.is_empty()
                    || decoded.len() > MAX_KEYPAIR_MATERIAL_BYTES
                    || B64.encode(&decoded[..]) != value.as_str()
                {
                    return Err(MajikKeyError::msg(format!(
                        "Standalone keypair {field} must use canonical padded base64 within the 64 KiB limit"
                    )));
                }
                Ok(decoded)
            }
        }
    }

    pub(crate) fn into_secret_bytes(self, field: &str) -> MajikKeyResult<SecretBytes> {
        match self {
            Self::Bytes(bytes) => {
                if bytes.is_empty() || bytes.len() > MAX_KEYPAIR_MATERIAL_BYTES {
                    return Err(MajikKeyError::msg(format!(
                        "Standalone keypair {field} must be non-empty and no larger than 64 KiB"
                    )));
                }
                Ok(bytes)
            }
            Self::Base64(value) => {
                if value.is_empty() || value.len() > MAX_KEYPAIR_BASE64_CHARS {
                    return Err(MajikKeyError::msg(format!(
                        "Standalone keypair {field} base64 exceeds the 64 KiB decoded-material limit"
                    )));
                }
                let decoded = Zeroizing::new(B64.decode(value.as_bytes())?);
                if decoded.is_empty()
                    || decoded.len() > MAX_KEYPAIR_MATERIAL_BYTES
                    || B64.encode(&decoded[..]) != value.as_str()
                {
                    return Err(MajikKeyError::msg(format!(
                        "Standalone keypair {field} must use canonical padded base64 within the 64 KiB limit"
                    )));
                }
                Ok(decoded)
            }
        }
    }
}

fn serialize_secret_bytes<S>(value: &SecretBytes, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    value.as_slice().serialize(serializer)
}

fn deserialize_secret_bytes<'de, D>(deserializer: D) -> Result<SecretBytes, D::Error>
where
    D: Deserializer<'de>,
{
    Vec::<u8>::deserialize(deserializer).map(Zeroizing::new)
}

fn serialize_secret_string<S>(value: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    value.as_str().serialize(serializer)
}

fn deserialize_secret_string<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Zeroizing::new)
}

/// JSON-compatible standalone keypair; public/private are byte arrays.
/// ⚠️ The private field is plaintext and is zeroized when this value is dropped.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MajikKeypairJson {
    /// Algorithm ID associated with the key material.
    pub id: KeyId,
    /// Raw public-key bytes.
    pub public: Vec<u8>,
    #[serde(
        serialize_with = "serialize_secret_bytes",
        deserialize_with = "deserialize_secret_bytes"
    )]
    pub private: SecretBytes,
}

/// JSON-compatible standalone keypair with base64 byte material.
/// ⚠️ The private field is plaintext and is zeroized when this value is dropped.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MajikKeypairBase64Json {
    /// Algorithm ID associated with the key material.
    pub id: KeyId,
    /// Base64-encoded public-key bytes.
    pub public: String,
    #[serde(
        serialize_with = "serialize_secret_string",
        deserialize_with = "deserialize_secret_string"
    )]
    /// Base64-encoded plaintext private-key bytes; zeroized when dropped.
    pub private: Zeroizing<String>,
}

/// Standalone JSON input. The namespace can be omitted only when the supplied
/// public/private pair uniquely identifies one supported algorithm.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MajikKeypairJsonInput {
    #[serde(default)]
    /// Optional namespaced ID. If absent, import requires unambiguous pair validation.
    pub id: Option<String>,
    /// Public key as a byte array or canonical Base64 string.
    pub public: MajikKeypairBytesInput,
    /// Plaintext private key as a zeroizing byte array or Base64 string.
    pub private: MajikKeypairBytesInput,
}

impl From<MajikKeypairJson> for MajikKeypairJsonInput {
    fn from(value: MajikKeypairJson) -> Self {
        Self {
            id: Some(value.id.to_string()),
            public: MajikKeypairBytesInput::Bytes(Zeroizing::new(value.public)),
            private: MajikKeypairBytesInput::Bytes(value.private),
        }
    }
}

impl From<MajikKeypairBase64Json> for MajikKeypairJsonInput {
    fn from(value: MajikKeypairBase64Json) -> Self {
        Self {
            id: Some(value.id.to_string()),
            public: MajikKeypairBytesInput::Base64(Zeroizing::new(value.public)),
            private: MajikKeypairBytesInput::Base64(value.private),
        }
    }
}
