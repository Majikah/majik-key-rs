//! Port of `core/validator.ts`.

use serde_json::Value;

use crate::core::crypto::constants::KEYS_VERSION;
use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::types::MajikKeyJson;

const MAX_MNEMONIC_CHARS: usize = 4096;
const MAX_PASSPHRASE_CHARS: usize = 4096;
const MAX_LABEL_CHARS: usize = 256;
const MAX_ID_CHARS: usize = 256;
const MAX_PUBLIC_KEY_FIELD_CHARS: usize = 256 * 1024;
const MAX_ENCRYPTED_FIELD_CHARS: usize = 256 * 1024;
const MAX_BACKUP_FIELD_CHARS: usize = 64 * 1024;
const MAX_REGISTRY_ENTRIES: usize = 64;
const MAX_REGISTRY_KEY_FIELD_CHARS: usize = 64 * 1024;
const MAX_REGISTRY_ID_CHARS: usize = 128;
const MAX_DERIVATION_FIELD_CHARS: usize = 128;

/// Shared input and serialized-boundary validation used by the account API.
pub struct MajikKeyValidator;

impl MajikKeyValidator {
    /// Validate basic mnemonic shape and allowed BIP-39 word count.
    ///
    /// This does not validate a wordlist or checksum; use the language-aware
    /// validator during account creation and recovery.
    pub fn validate_mnemonic(mnemonic: &str) -> MajikKeyResult<()> {
        if mnemonic.is_empty() {
            return Err(MajikKeyError::msg("Mnemonic must be a non-empty string"));
        }
        if mnemonic.encode_utf16().count() > MAX_MNEMONIC_CHARS {
            return Err(MajikKeyError::msg(
                "Mnemonic exceeds the maximum input length",
            ));
        }
        let trimmed = mnemonic.trim();
        if trimmed.is_empty() {
            return Err(MajikKeyError::msg("Mnemonic cannot be empty or whitespace"));
        }
        if !matches!(trimmed.split_whitespace().count(), 12 | 15 | 18 | 21 | 24) {
            return Err(MajikKeyError::msg(
                "Mnemonic must contain 12, 15, 18, 21 or 24 words",
            ));
        }
        Ok(())
    }

    /// Validate passphrase input without trimming or normalizing its contents.
    ///
    /// `field_name` is included in error messages for caller context.
    pub fn validate_passphrase(passphrase: &str, field_name: &str) -> MajikKeyResult<()> {
        if passphrase.is_empty() {
            return Err(MajikKeyError::msg(format!(
                "{field_name} must be a non-empty string"
            )));
        }
        if passphrase.chars().count() > MAX_PASSPHRASE_CHARS {
            return Err(MajikKeyError::msg(format!(
                "{field_name} exceeds the maximum input length"
            )));
        }
        if passphrase.trim().is_empty() {
            return Err(MajikKeyError::msg(format!(
                "{field_name} cannot be empty or whitespace"
            )));
        }
        Ok(())
    }

    /// Validate an optional account label against the 256-character input bound.
    pub fn validate_label(label: Option<&str>) -> MajikKeyResult<()> {
        if label.is_some_and(|value| value.chars().count() > MAX_LABEL_CHARS) {
            return Err(MajikKeyError::msg("Label exceeds the 256-character limit"));
        }
        Ok(())
    }

    /// Validate a non-empty account identifier within the supported length bound.
    pub fn validate_id(id: &str) -> MajikKeyResult<()> {
        if id.is_empty() {
            return Err(MajikKeyError::msg("ID must be a non-empty string"));
        }
        if id.trim().is_empty() {
            return Err(MajikKeyError::msg("ID cannot be empty or whitespace"));
        }
        if id.chars().count() > MAX_ID_CHARS {
            return Err(MajikKeyError::msg("ID exceeds the 256-character limit"));
        }
        Ok(())
    }

    /// Bound every field before base64 decoding or copying key material.
    /// Registry JSON may omit the legacy public-key mirror; the legacy shape
    /// validator below remains responsible for its required-field rules.
    pub fn validate_json_boundary(json: &MajikKeyJson) -> MajikKeyResult<()> {
        if json
            .keys_version
            .is_some_and(|version| version != KEYS_VERSION)
        {
            return Err(MajikKeyError::msg(format!(
                "Unsupported key registry schema version; this library supports v{KEYS_VERSION}"
            )));
        }

        let bounded = |value: Option<&str>, maximum: usize, field: &str| -> MajikKeyResult<()> {
            if value.is_some_and(|v| v.chars().count() > maximum) {
                return Err(MajikKeyError::msg(format!(
                    "Invalid MajikKey JSON: \"{field}\" exceeds its size limit"
                )));
            }
            Ok(())
        };

        bounded(Some(&json.id), MAX_ID_CHARS, "id")?;
        bounded(Some(&json.label), MAX_LABEL_CHARS, "label")?;
        bounded(
            Some(&json.public_key),
            MAX_PUBLIC_KEY_FIELD_CHARS,
            "publicKey",
        )?;
        bounded(Some(&json.fingerprint), MAX_ID_CHARS, "fingerprint")?;
        bounded(Some(&json.salt), 256, "salt")?;
        bounded(Some(&json.backup), MAX_BACKUP_FIELD_CHARS, "backup")?;
        bounded(Some(&json.timestamp), 64, "timestamp")?;
        bounded(
            json.mnemonic_language.map(|language| language.as_str()),
            32,
            "mnemonicLanguage",
        )?;

        for (value, field) in [
            (json.encrypted_private_key.as_deref(), "encryptedPrivateKey"),
            (
                json.encrypted_ml_kem_secret_key.as_deref(),
                "encryptedMlKemSecretKey",
            ),
            (
                json.encrypted_ed_secret_key.as_deref(),
                "encryptedEdSecretKey",
            ),
            (
                json.encrypted_ml_dsa_secret_key.as_deref(),
                "encryptedMlDsaSecretKey",
            ),
            (
                json.encrypted_btc_secret_key.as_deref(),
                "encryptedBtcSecretKey",
            ),
        ] {
            bounded(value, MAX_ENCRYPTED_FIELD_CHARS, field)?;
        }
        for (value, field) in [
            (json.ml_kem_public_key.as_deref(), "mlKemPublicKey"),
            (json.ed_public_key.as_deref(), "edPublicKey"),
            (json.ml_dsa_public_key.as_deref(), "mlDsaPublicKey"),
            (json.btc_public_key.as_deref(), "btcPublicKey"),
        ] {
            bounded(value, MAX_PUBLIC_KEY_FIELD_CHARS, field)?;
        }

        if let Some(keys) = &json.keys {
            if keys.len() > MAX_REGISTRY_ENTRIES {
                return Err(MajikKeyError::msg(
                    "Invalid MajikKey JSON: key registry exceeds the 64-entry limit",
                ));
            }
            for (index, entry) in keys.iter().enumerate() {
                if entry.id.is_empty()
                    || entry.id.chars().count() > MAX_REGISTRY_ID_CHARS
                    || entry.public_key.is_empty()
                    || entry.public_key.chars().count() > MAX_REGISTRY_KEY_FIELD_CHARS
                    || entry.encrypted_secret_key.as_ref().is_some_and(|value| {
                        value.is_empty() || value.chars().count() > MAX_REGISTRY_KEY_FIELD_CHARS
                    })
                    || entry.derivation.scheme.is_empty()
                    || entry.derivation.scheme.chars().count() > MAX_DERIVATION_FIELD_CHARS
                    || entry.derivation.version == 0
                    || entry
                        .derivation
                        .info
                        .as_ref()
                        .is_some_and(|v| v.chars().count() > 1024)
                    || entry
                        .derivation
                        .path
                        .as_ref()
                        .is_some_and(|v| v.chars().count() > 1024)
                    || entry
                        .derivation
                        .note
                        .as_ref()
                        .is_some_and(|v| v.chars().count() > 1024)
                    || entry
                        .created_at
                        .as_ref()
                        .is_some_and(|v| v.chars().count() > 64)
                    || entry.extra.len() > 32
                {
                    return Err(MajikKeyError::msg(format!(
                        "Invalid MajikKey JSON: keys[{index}] contains invalid or oversized metadata"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Validate a legacy (flat) `MajikKeyJson` — same required fields and messages as TS.
    pub fn validate_json(json: &MajikKeyJson) -> MajikKeyResult<()> {
        Self::validate_json_boundary(json)?;
        let req = |v: &str, f: &str| -> MajikKeyResult<()> {
            if v.is_empty() {
                Err(MajikKeyError::msg(format!(
                    "Invalid JSON: missing or invalid '{f}' field"
                )))
            } else {
                Ok(())
            }
        };
        req(&json.id, "id")?;
        req(&json.public_key, "publicKey")?;
        req(&json.fingerprint, "fingerprint")?;
        req(
            json.encrypted_private_key.as_deref().unwrap_or(""),
            "encryptedPrivateKey",
        )?;
        req(&json.salt, "salt")?;
        req(&json.backup, "backup")?;
        req(&json.timestamp, "timestamp")?;
        Ok(())
    }

    /// Validate an untyped JSON value (field presence/types), then deserialize it.
    pub fn validate_json_value(value: &Value) -> MajikKeyResult<MajikKeyJson> {
        let obj = value
            .as_object()
            .ok_or_else(|| MajikKeyError::msg("Invalid JSON: must be an object"))?;
        for f in ["id", "fingerprint", "salt", "backup", "timestamp"] {
            if obj
                .get(f)
                .and_then(Value::as_str)
                .is_none_or(|s| s.is_empty())
            {
                return Err(MajikKeyError::msg(format!(
                    "Invalid JSON: missing or invalid '{f}' field"
                )));
            }
        }
        if let Some(l) = obj.get("label") {
            if !l.is_string() {
                return Err(MajikKeyError::msg(
                    "Invalid JSON: 'label' must be a string if provided",
                ));
            }
        }
        let parsed: MajikKeyJson = serde_json::from_value(value.clone())?;
        Self::validate_json_boundary(&parsed)?;
        Ok(parsed)
    }

    /// Return `Ok(())` when `condition` is true; otherwise return a message error.
    pub fn assert(condition: bool, message: &str) -> MajikKeyResult<()> {
        if condition {
            Ok(())
        } else {
            Err(MajikKeyError::msg(message))
        }
    }

    /// Validate that a string is not empty or whitespace-only.
    pub fn assert_string(value: &str, field: &str) -> MajikKeyResult<()> {
        Self::assert(
            !value.trim().is_empty(),
            &format!("{field} must be a non-empty string"),
        )
    }
}

#[cfg(test)]
mod security_schema_version_tests {
    use super::*;

    #[test]
    fn explicit_key_registry_schema_versions_fail_closed() {
        let mut json = MajikKeyJson::default();
        assert!(MajikKeyValidator::validate_json_boundary(&json).is_ok());

        for unsupported in [0, 2, u32::MAX] {
            json.keys_version = Some(unsupported);
            assert!(MajikKeyValidator::validate_json_boundary(&json).is_err());
        }

        json.keys_version = Some(KEYS_VERSION);
        assert!(MajikKeyValidator::validate_json_boundary(&json).is_ok());
    }
}
