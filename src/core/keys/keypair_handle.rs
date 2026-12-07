//! Live account-backed handles and owned standalone keypairs.
//!
//! Account handles continue to borrow MajikKey. Standalone instances own
//! detached buffers (the private buffer is zeroizing), so a reconstructed
//! pair can outlive the account from which it was exported.

use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::key_id::{KeyFamily, KeyId};
use crate::core::keys::keypair_cbor;
use crate::core::keys::keypair_types::MAX_KEYPAIR_MATERIAL_BYTES;
use crate::core::keys::keypair_types::{
    MajikKeypairBase64Json, MajikKeypairBytesInput, MajikKeypairJson, MajikKeypairJsonInput,
};
use crate::core::keys::keypair_validator::validate_keypair_material;
use crate::core::keys::registry::algorithm;
use crate::core::keys::types::{KeyKind, KeyPurpose, KeyStatus};
use crate::core::types::SecretBytes;

const MAX_KEYPAIR_JSON_BYTES: usize = 1024 * 1024;
const MAX_KEYPAIR_ID_CHARS: usize = 128;
const MAX_KEYPAIR_BASE64_CHARS: usize = MAX_KEYPAIR_MATERIAL_BYTES.div_ceil(3) * 4;
use crate::core::utils::array_to_base64;
use crate::majik_key::MajikKey;

pub use crate::core::keys::keypair_types::{
    MajikKeypairBase64Json as MajikKeypairBase64JSON, MajikKeypairJson as MajikKeypairJSON,
    MajikKeypairJsonInput as MajikKeypairJSONInput,
};

enum KeypairSource<'a> {
    Account(&'a MajikKey),
    Standalone {
        public: Vec<u8>,
        private: SecretBytes,
    },
}

/// Borrowed account-backed keypair handle or owned standalone keypair.
///
/// Account-backed handles borrow the owning `MajikKey`, so Rust prevents that
/// account from being mutably borrowed or locked while the handle is alive.
/// Standalone imports own their private bytes in zeroizing storage.
pub struct MajikKeypair<'a> {
    /// Namespaced algorithm identifier represented by this handle.
    pub id: KeyId,
    source: KeypairSource<'a>,
}

impl<'a> MajikKeypair<'a> {
    pub(crate) fn new(id: KeyId, key: &'a MajikKey) -> Self {
        Self {
            id,
            source: KeypairSource::Account(key),
        }
    }

    fn standalone(id: KeyId, public: Vec<u8>, private: SecretBytes) -> MajikKeypair<'static> {
        MajikKeypair {
            id,
            source: KeypairSource::Standalone { public, private },
        }
    }

    /// Namespaced algorithm id, e.g. `pq:ml-dsa-87`.
    pub fn algorithm(&self) -> KeyId {
        self.id
    }
    /// Return the registry family for this key.
    pub fn family(&self) -> KeyFamily {
        algorithm(self.id).family
    }
    /// Return the registered cryptographic purpose for this key.
    pub fn purpose(&self) -> KeyPurpose {
        algorithm(self.id).purpose
    }
    /// Return the maturity status assigned by the registry.
    pub fn status(&self) -> KeyStatus {
        algorithm(self.id).status
    }
    /// Return whether the registry models this key as stored or derived.
    pub fn kind(&self) -> KeyKind {
        algorithm(self.id).kind
    }
    /// Whether private material can currently be read through this handle.
    pub fn is_unlocked(&self) -> bool {
        match &self.source {
            KeypairSource::Account(key) => key.is_unlocked(),
            KeypairSource::Standalone { .. } => true,
        }
    }

    /// Public key bytes. Available while the owning account is locked.
    pub fn public(&self) -> MajikKeyResult<Vec<u8>> {
        match &self.source {
            KeypairSource::Account(key) => key.get_public_key(self.id),
            KeypairSource::Standalone { public, .. } => Ok(public.clone()),
        }
    }

    /// Return the public-key bytes encoded as standard Base64 text.
    pub fn public_base64(&self) -> MajikKeyResult<String> {
        Ok(array_to_base64(&self.public()?))
    }

    /// Secret key bytes as a zeroizing copy.
    pub fn private(&self) -> MajikKeyResult<SecretBytes> {
        match &self.source {
            KeypairSource::Account(key) => key.get_private_key(self.id),
            KeypairSource::Standalone { private, .. } => Ok(Zeroizing::new(private.to_vec())),
        }
    }

    /// Export the public/private material as JSON byte arrays.
    ///
    /// ⚠️ The private field is plaintext. For account-backed handles, this
    /// method fails unless the owning MajikKey is currently unlocked.
    pub fn to_json(&self) -> MajikKeyResult<MajikKeypairJson> {
        self.ensure_export_unlocked()?;
        Ok(MajikKeypairJson {
            id: self.id,
            public: self.public()?,
            private: self.private()?,
        })
    }

    /// Export the public/private material as base64 JSON strings.
    ///
    /// ⚠️ The private field is plaintext. Protect the returned value as a secret.
    pub fn to_json_base64(&self) -> MajikKeyResult<MajikKeypairBase64Json> {
        self.ensure_export_unlocked()?;
        Ok(MajikKeypairBase64Json {
            id: self.id,
            public: array_to_base64(&self.public()?),
            private: Zeroizing::new(array_to_base64(&self.private()?)),
        })
    }

    /// Export the complete standalone keypair as deterministic CBOR bytes.
    ///
    /// ⚠️ The returned byte buffer contains plaintext private key material.
    pub fn to_cbor(&self) -> MajikKeyResult<SecretBytes> {
        self.ensure_export_unlocked()?;
        let public = self.public()?;
        let private = self.private()?;
        keypair_cbor::encode(self.id.as_str(), &public, &private)
    }

    /// Reconstruct and strictly validate a standalone pair from a JSON object.
    /// The id may be omitted only when raw key material identifies one namespace.
    pub fn from_json(
        input: impl Into<MajikKeypairJsonInput>,
    ) -> MajikKeyResult<MajikKeypair<'static>> {
        let input = input.into();
        if input
            .id
            .as_ref()
            .is_some_and(|id| id.chars().count() > MAX_KEYPAIR_ID_CHARS)
        {
            return Err(MajikKeyError::msg(
                "Standalone keypair id exceeds the 128-character limit",
            ));
        }
        let public = input.public.into_secret_bytes("public")?.to_vec();
        let private = input.private.into_secret_bytes("private")?;
        Self::from_material(input.id.as_deref(), public, private)
    }

    /// Reconstruct and strictly validate a borrowed JSON input without
    /// converting secret bytes through an ordinary temporary Vec.
    pub fn from_json_ref(input: &MajikKeypairJsonInput) -> MajikKeyResult<MajikKeypair<'static>> {
        if input
            .id
            .as_ref()
            .is_some_and(|id| id.chars().count() > MAX_KEYPAIR_ID_CHARS)
        {
            return Err(MajikKeyError::msg(
                "Standalone keypair id exceeds the 128-character limit",
            ));
        }
        let public = input.public.copy_to_secret_bytes("public")?.to_vec();
        let private = input.private.copy_to_secret_bytes("private")?;
        Self::from_material(input.id.as_deref(), public, private)
    }

    /// Reconstruct and validate from JSON text.
    pub fn from_json_str(input: &str) -> MajikKeyResult<MajikKeypair<'static>> {
        if input.is_empty() || input.len() > MAX_KEYPAIR_JSON_BYTES {
            return Err(MajikKeyError::msg(
                "Standalone keypair JSON must be non-empty and no larger than 1 MiB",
            ));
        }
        let parsed: MajikKeypairJsonInput = serde_json::from_str(input)
            .map_err(|e| MajikKeyError::with_cause("Failed to parse standalone keypair JSON", e))?;
        Self::from_json(parsed)
    }

    /// Reconstruct and validate from an already parsed JSON value.
    pub fn from_json_value(input: &Value) -> MajikKeyResult<MajikKeypair<'static>> {
        let object = input
            .as_object()
            .ok_or_else(|| MajikKeyError::msg("Standalone keypair JSON must be an object"))?;
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "id" | "public" | "private"))
            || object.len() < 2
            || !object.contains_key("public")
            || !object.contains_key("private")
        {
            return Err(MajikKeyError::msg(
                "Standalone keypair JSON must contain only public, private and optional id",
            ));
        }
        if object
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| id.chars().count() > MAX_KEYPAIR_ID_CHARS)
        {
            return Err(MajikKeyError::msg(
                "Standalone keypair id exceeds the 128-character limit",
            ));
        }
        for field in ["public", "private"] {
            let value = object.get(field).expect("required key checked");
            match value {
                Value::Array(bytes)
                    if !bytes.is_empty() && bytes.len() <= MAX_KEYPAIR_MATERIAL_BYTES =>
                {
                    if bytes.iter().any(|byte| byte.as_u64().is_none_or(|value| value > 255)) {
                        return Err(MajikKeyError::msg(format!(
                            "Standalone keypair {field} must be a dense byte array containing integers from 0 to 255"
                        )));
                    }
                }
                Value::String(base64)
                    if !base64.is_empty() && base64.len() <= MAX_KEYPAIR_BASE64_CHARS => {}
                _ => {
                    return Err(MajikKeyError::msg(format!(
                        "Standalone keypair {field} exceeds the 64 KiB material limit or has an invalid type"
                    )))
                }
            }
        }
        let parsed: MajikKeypairJsonInput = serde_json::from_value(input.clone())
            .map_err(|e| MajikKeyError::with_cause("Invalid standalone keypair JSON", e))?;
        Self::from_json(parsed)
    }

    /// Reconstruct and validate from CBOR bytes.
    pub fn from_cbor(input: &[u8]) -> MajikKeyResult<MajikKeypair<'static>> {
        if input.is_empty() || input.len() > keypair_cbor::MAX_KEYPAIR_CBOR_BYTES {
            return Err(MajikKeyError::msg(
                "Standalone keypair CBOR must be non-empty and no larger than 256 KiB",
            ));
        }
        let decoded = keypair_cbor::decode(input)?;
        Self::from_material(decoded.id.as_deref(), decoded.public, decoded.private)
    }

    fn from_material(
        id: Option<&str>,
        public: Vec<u8>,
        private: SecretBytes,
    ) -> MajikKeyResult<MajikKeypair<'static>> {
        if id.is_some_and(|value| value.chars().count() > MAX_KEYPAIR_ID_CHARS) {
            return Err(MajikKeyError::msg(
                "Standalone keypair id exceeds the 128-character limit",
            ));
        }
        if public.is_empty()
            || public.len() > MAX_KEYPAIR_MATERIAL_BYTES
            || private.is_empty()
            || private.len() > MAX_KEYPAIR_MATERIAL_BYTES
        {
            return Err(MajikKeyError::msg(
                "Standalone keypair material must be non-empty and no larger than 64 KiB per field",
            ));
        }
        let (id, public, private) = validate_keypair_material(id, public, private)?;
        Ok(Self::standalone(id, public, private))
    }

    fn ensure_export_unlocked(&self) -> MajikKeyResult<()> {
        if !self.is_unlocked() {
            return Err(MajikKeyError::Locked);
        }
        Ok(())
    }
}

/// Input accepted by `MajikKey::add_keypair()`.
///
/// References avoid silently copying large byte vectors before validation.
pub enum MajikKeypairInput<'a, 'key> {
    Keypair(&'a MajikKeypair<'key>),
    JsonInput(&'a MajikKeypairJsonInput),
    JsonValue(&'a Value),
    JsonString(&'a str),
    JsonBytes(&'a MajikKeypairJson),
    Base64Json(&'a MajikKeypairBase64Json),
    Cbor(&'a [u8]),
}

impl<'a, 'key> From<&'a MajikKeypair<'key>> for MajikKeypairInput<'a, 'key> {
    fn from(value: &'a MajikKeypair<'key>) -> Self {
        Self::Keypair(value)
    }
}
impl<'a, 'key> From<&'a MajikKeypairJsonInput> for MajikKeypairInput<'a, 'key> {
    fn from(value: &'a MajikKeypairJsonInput) -> Self {
        Self::JsonInput(value)
    }
}
impl<'a, 'key> From<&'a Value> for MajikKeypairInput<'a, 'key> {
    fn from(value: &'a Value) -> Self {
        Self::JsonValue(value)
    }
}
impl<'a, 'key> From<&'a str> for MajikKeypairInput<'a, 'key> {
    fn from(value: &'a str) -> Self {
        Self::JsonString(value)
    }
}
impl<'a, 'key> From<&'a [u8]> for MajikKeypairInput<'a, 'key> {
    fn from(value: &'a [u8]) -> Self {
        Self::Cbor(value)
    }
}
impl<'a, 'key> From<&'a Vec<u8>> for MajikKeypairInput<'a, 'key> {
    fn from(value: &'a Vec<u8>) -> Self {
        Self::Cbor(value.as_slice())
    }
}
impl<'a, 'key> From<&'a MajikKeypairJson> for MajikKeypairInput<'a, 'key> {
    fn from(value: &'a MajikKeypairJson) -> Self {
        Self::JsonBytes(value)
    }
}
impl<'a, 'key> From<&'a MajikKeypairBase64Json> for MajikKeypairInput<'a, 'key> {
    fn from(value: &'a MajikKeypairBase64Json) -> Self {
        Self::Base64Json(value)
    }
}

impl<'a, 'key> MajikKeypairInput<'a, 'key> {
    pub(crate) fn into_standalone(self) -> MajikKeyResult<MajikKeypair<'static>> {
        match self {
            Self::Keypair(pair) => {
                let json = pair.to_json()?;
                MajikKeypair::from_json(MajikKeypairJsonInput {
                    id: Some(json.id.to_string()),
                    public: MajikKeypairBytesInput::Bytes(Zeroizing::new(json.public)),
                    private: MajikKeypairBytesInput::Bytes(json.private),
                })
            }
            Self::JsonInput(input) => MajikKeypair::from_json_ref(input),
            Self::JsonValue(value) => MajikKeypair::from_json_value(value),
            Self::JsonString(value) => MajikKeypair::from_json_str(value),
            Self::Cbor(bytes) => MajikKeypair::from_cbor(bytes),
            Self::JsonBytes(value) => {
                if value.public.len() > MAX_KEYPAIR_MATERIAL_BYTES
                    || value.private.len() > MAX_KEYPAIR_MATERIAL_BYTES
                {
                    return Err(MajikKeyError::msg(
                        "Standalone keypair material exceeds the 64 KiB per-field limit",
                    ));
                }
                let id = value.id.to_string();
                MajikKeypair::from_material(
                    Some(&id),
                    value.public.clone(),
                    Zeroizing::new(value.private.to_vec()),
                )
            }
            Self::Base64Json(value) => {
                if value.public.len() > MAX_KEYPAIR_BASE64_CHARS
                    || value.private.len() > MAX_KEYPAIR_BASE64_CHARS
                {
                    return Err(MajikKeyError::msg(
                        "Standalone keypair base64 exceeds the 64 KiB per-field limit",
                    ));
                }
                let id = value.id.to_string();
                let public = MajikKeypairBytesInput::Base64(Zeroizing::new(value.public.clone()))
                    .into_secret_bytes("public")?;
                let private = MajikKeypairBytesInput::Base64(value.private.clone())
                    .into_secret_bytes("private")?;
                MajikKeypair::from_material(Some(&id), public.to_vec(), private)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
/// Non-secret registry inventory record returned by `MajikKey::list_keys()`.
pub struct KeyInfo {
    /// Namespaced algorithm identifier.
    pub id: KeyId,
    /// Registry family containing the algorithm.
    pub family: KeyFamily,
    /// Cryptographic purpose assigned by the registry.
    pub purpose: KeyPurpose,
    /// Whether the key is stored or represented as an on-demand derived view.
    pub kind: KeyKind,
    /// Registry maturity status.
    pub status: KeyStatus,
    /// `None` for derived views while locked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_base64: Option<String>,
}
