//! Conversion between MajikKey's legacy JSON-compatible model and the
//! raw-binary MJKKEY v1 CBOR schema.

use serde::Serialize;
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::core::crypto::wordlist::MnemonicLanguage;
use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::types::{KeyDerivation, KeyEntryJson};
use crate::core::types::MajikKeyJson;
use crate::core::utils::{array_to_base64, base64_to_uint8array, utf8_to_base64};

use super::cbor::CborValue;
use super::constants::*;
use super::types::{MJKKEYBackup, MJKKEYDerivation, MJKKEYKeyEntry, MJKKEYPayload};

type CborMap = Vec<(String, CborValue)>;

fn invalid(label: &str, reason: &str) -> MajikKeyError {
    MajikKeyError::msg(format!("{label} {reason}"))
}

fn checked_string(
    value: &str,
    label: &str,
    max_chars: usize,
    allow_empty: bool,
) -> MajikKeyResult<String> {
    if (!allow_empty && value.is_empty()) || value.encode_utf16().count() > max_chars {
        return Err(invalid(label, "must be a valid string"));
    }
    Ok(value.to_string())
}

fn checked_integer(value: u64, label: &str, min: u64, max: u64) -> MajikKeyResult<u32> {
    if value < min || value > max {
        return Err(invalid(label, "must be a supported integer"));
    }
    Ok(value as u32)
}

fn decode_base64(
    value: &str,
    label: &str,
    expected_len: Option<usize>,
    max_len: usize,
) -> MajikKeyResult<Vec<u8>> {
    if value.is_empty() {
        return Err(invalid(label, "must be canonical Base64"));
    }
    let max_encoded = max_len.saturating_add(2) / 3 * 4 + 4;
    if value.len() > max_encoded {
        return Err(invalid(label, "exceeds the maximum supported size"));
    }
    let bytes = base64_to_uint8array(value)
        .map_err(|e| MajikKeyError::with_cause(format!("{label} is not valid Base64"), e))?;
    if array_to_base64(&bytes) != value {
        return Err(invalid(label, "must use canonical padded Base64"));
    }
    if expected_len.is_some_and(|length| bytes.len() != length) {
        return Err(invalid(
            label,
            &format!(
                "must contain exactly {} bytes",
                expected_len.unwrap_or_default()
            ),
        ));
    }
    if bytes.len() > max_len {
        return Err(invalid(label, "exceeds the maximum supported size"));
    }
    Ok(bytes)
}

fn cbor_bytes<'a>(value: &'a CborValue, label: &str) -> MajikKeyResult<&'a [u8]> {
    match value {
        CborValue::Bytes(bytes) => Ok(bytes),
        _ => Err(invalid(label, "must be a CBOR byte string")),
    }
}

fn cbor_text<'a>(value: &'a CborValue, label: &str) -> MajikKeyResult<&'a str> {
    match value {
        CborValue::Text(text) => Ok(text),
        _ => Err(invalid(label, "must be a CBOR text string")),
    }
}

fn cbor_uint(value: &CborValue, label: &str) -> MajikKeyResult<u64> {
    match value {
        CborValue::UInt(number) => Ok(*number),
        _ => Err(invalid(label, "must be an unsigned CBOR integer")),
    }
}

fn cbor_array<'a>(value: &'a CborValue, label: &str) -> MajikKeyResult<&'a [CborValue]> {
    match value {
        CborValue::Array(items) => Ok(items),
        _ => Err(invalid(label, "must be a CBOR array")),
    }
}

fn cbor_map<'a>(value: &'a CborValue, label: &str) -> MajikKeyResult<&'a CborMap> {
    match value {
        CborValue::Map(entries) => Ok(entries),
        _ => Err(invalid(label, "must be a CBOR map")),
    }
}

fn map_get<'a>(map: &'a CborMap, field: &str, label: &str) -> MajikKeyResult<&'a CborValue> {
    map.iter()
        .find(|(key, _)| key == field)
        .map(|(_, value)| value)
        .ok_or_else(|| invalid(&format!("{label}.{field}"), "is required"))
}

fn assert_map_keys(map: &CborMap, label: &str, allowed: &[&str]) -> MajikKeyResult<()> {
    for (key, _) in map {
        if !allowed.contains(&key.as_str()) {
            return Err(invalid(label, "contains an unsupported field"));
        }
    }
    Ok(())
}

fn cbor_optional_text<'a>(
    map: &'a CborMap,
    field: &str,
    label: &str,
) -> MajikKeyResult<Option<&'a str>> {
    map.iter()
        .find(|(key, _)| key == field)
        .map(|(_, value)| cbor_text(value, &format!("{label}.{field}")))
        .transpose()
}

fn json_string<'a>(value: &'a JsonValue, field: &str, label: &str) -> MajikKeyResult<&'a str> {
    value
        .as_str()
        .ok_or_else(|| invalid(&format!("{label}.{field}"), "must be a string"))
}

fn json_integer(
    value: &JsonValue,
    field: &str,
    label: &str,
    min: u8,
    max: u8,
) -> MajikKeyResult<u8> {
    let number = value
        .as_u64()
        .ok_or_else(|| invalid(&format!("{label}.{field}"), "must be an unsigned integer"))?;
    if number < min as u64 || number > max as u64 {
        return Err(invalid(
            &format!("{label}.{field}"),
            "must be a supported integer",
        ));
    }
    Ok(number as u8)
}

fn backup_json_to_cbor(backup_b64: &str) -> MajikKeyResult<MJKKEYBackup> {
    let backup_bytes = decode_base64(backup_b64, "backup", None, 64 * 1024)?;
    let backup_text = String::from_utf8(backup_bytes)
        .map_err(|e| MajikKeyError::with_cause("backup is not valid UTF-8 JSON", e))?;
    let parsed: JsonValue = serde_json::from_str(&backup_text).map_err(|e| {
        MajikKeyError::with_cause("backup is not a valid encoded mnemonic backup", e)
    })?;
    let object = parsed
        .as_object()
        .ok_or_else(|| invalid("backup", "must decode to a JSON object"))?;

    const ALLOWED: &[&str] = &[
        "id",
        "iv",
        "ciphertext",
        "publicKey",
        "fingerprint",
        "backupKdfVersion",
        "backupSaltVersion",
    ];
    for key in object.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            return Err(invalid("backup", "contains an unsupported field"));
        }
    }

    let id = object
        .get("id")
        .filter(|v| !v.is_null())
        .map(|value| {
            let text = value
                .as_str()
                .ok_or_else(|| invalid("backup.id", "must be a Base64 string"))?;
            decode_base64(
                text,
                "backup.id",
                Some(MJKKEY_FINGERPRINT_BYTES),
                MJKKEY_FINGERPRINT_BYTES,
            )
        })
        .transpose()?;

    let iv = decode_base64(
        json_string(
            object
                .get("iv")
                .ok_or_else(|| invalid("backup.iv", "is required"))?,
            "iv",
            "backup",
        )?,
        "backup.iv",
        Some(MJKKEY_BACKUP_IV_BYTES),
        MJKKEY_BACKUP_IV_BYTES,
    )?;
    let ciphertext = decode_base64(
        json_string(
            object
                .get("ciphertext")
                .ok_or_else(|| invalid("backup.ciphertext", "is required"))?,
            "ciphertext",
            "backup",
        )?,
        "backup.ciphertext",
        None,
        64 * 1024,
    )?;
    if ciphertext.len() < 16 {
        return Err(invalid(
            "backup.ciphertext",
            "must include an AES-GCM authentication tag",
        ));
    }

    let public_key = decode_base64(
        json_string(
            object
                .get("publicKey")
                .ok_or_else(|| invalid("backup.publicKey", "is required"))?,
            "publicKey",
            "backup",
        )?,
        "backup.publicKey",
        Some(MJKKEY_X25519_PUBLIC_KEY_BYTES),
        MJKKEY_X25519_PUBLIC_KEY_BYTES,
    )?;
    let fingerprint = decode_base64(
        json_string(
            object
                .get("fingerprint")
                .ok_or_else(|| invalid("backup.fingerprint", "is required"))?,
            "fingerprint",
            "backup",
        )?,
        "backup.fingerprint",
        Some(MJKKEY_FINGERPRINT_BYTES),
        MJKKEY_FINGERPRINT_BYTES,
    )?;

    let backup_kdf_version = match object.get("backupKdfVersion") {
        None | Some(JsonValue::Null) => 1,
        Some(value) => json_integer(value, "backupKdfVersion", "backup", 1, 2)?,
    };
    let backup_salt_version = object
        .get("backupSaltVersion")
        .filter(|value| !value.is_null())
        .map(|value| json_integer(value, "backupSaltVersion", "backup", 1, 2))
        .transpose()?;

    Ok(MJKKEYBackup {
        id,
        iv,
        ciphertext,
        public_key,
        fingerprint,
        backup_kdf_version,
        backup_salt_version,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MJKKEYBackupJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    iv: String,
    ciphertext: String,
    public_key: String,
    fingerprint: String,
    backup_kdf_version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_salt_version: Option<u8>,
}

fn backup_cbor_to_json(backup: &MJKKEYBackup) -> MajikKeyResult<String> {
    // Keep the same field insertion order as the TypeScript adapter and the
    // existing BackupBlob serializer. This preserves the encoded backup string
    // across a MJKKEY round-trip rather than relying on serde_json::Map order.
    let json = MJKKEYBackupJson {
        id: backup.id.as_deref().map(array_to_base64),
        iv: array_to_base64(&backup.iv),
        ciphertext: array_to_base64(&backup.ciphertext),
        public_key: array_to_base64(&backup.public_key),
        fingerprint: array_to_base64(&backup.fingerprint),
        backup_kdf_version: backup.backup_kdf_version,
        backup_salt_version: backup.backup_salt_version,
    };
    let text = serde_json::to_string(&json)?;
    Ok(utf8_to_base64(&text))
}

fn key_entry_json_to_payload(entry: &KeyEntryJson, index: usize) -> MajikKeyResult<MJKKEYKeyEntry> {
    let label = format!("keys[{index}]");
    if !entry.extra.is_empty() {
        return Err(invalid(&label, "contains an unsupported field"));
    }
    if !entry.derivation.extra.is_empty() {
        return Err(invalid(
            &format!("{label}.derivation"),
            "contains an unsupported field",
        ));
    }

    let id = checked_string(
        &entry.id,
        &format!("{label}.id"),
        MAX_MJKKEY_KEY_ID_CHARS,
        false,
    )?;
    let public_key = decode_base64(
        &entry.public_key,
        &format!("{label}.publicKey"),
        None,
        MAX_MJKKEY_PUBLIC_KEY_BYTES,
    )?;
    if public_key.is_empty() {
        return Err(invalid(&format!("{label}.publicKey"), "must not be empty"));
    }

    let encrypted_secret_key = entry
        .encrypted_secret_key
        .as_deref()
        .map(|encoded| {
            let bytes = decode_base64(
                encoded,
                &format!("{label}.encryptedSecretKey"),
                None,
                MAX_MJKKEY_ENCRYPTED_SECRET_BYTES,
            )?;
            if bytes.len() < 28 {
                return Err(invalid(
                    &format!("{label}.encryptedSecretKey"),
                    "is too short",
                ));
            }
            Ok(bytes)
        })
        .transpose()?;

    let derivation = MJKKEYDerivation {
        scheme: checked_string(
            &entry.derivation.scheme,
            &format!("{label}.derivation.scheme"),
            256,
            false,
        )?,
        version: checked_integer(
            entry.derivation.version as u64,
            &format!("{label}.derivation.version"),
            1,
            u32::MAX as u64,
        )?,
        info: entry
            .derivation
            .info
            .as_deref()
            .map(|value| checked_string(value, &format!("{label}.derivation.info"), 1024, true))
            .transpose()?,
        path: entry
            .derivation
            .path
            .as_deref()
            .map(|value| checked_string(value, &format!("{label}.derivation.path"), 1024, true))
            .transpose()?,
        note: entry
            .derivation
            .note
            .as_deref()
            .map(|value| checked_string(value, &format!("{label}.derivation.note"), 1024, true))
            .transpose()?,
    };

    let created_at = entry
        .created_at
        .as_deref()
        .map(|value| checked_string(value, &format!("{label}.createdAt"), 64, false))
        .transpose()?;

    Ok(MJKKEYKeyEntry {
        id,
        public_key,
        encrypted_secret_key,
        derivation,
        created_at,
    })
}

fn key_entry_payload_to_cbor(entry: &MJKKEYKeyEntry) -> CborValue {
    let mut derivation = vec![
        (
            "scheme".into(),
            CborValue::Text(entry.derivation.scheme.clone()),
        ),
        (
            "version".into(),
            CborValue::UInt(entry.derivation.version as u64),
        ),
    ];
    if let Some(value) = &entry.derivation.info {
        derivation.push(("info".into(), CborValue::Text(value.clone())));
    }
    if let Some(value) = &entry.derivation.path {
        derivation.push(("path".into(), CborValue::Text(value.clone())));
    }
    if let Some(value) = &entry.derivation.note {
        derivation.push(("note".into(), CborValue::Text(value.clone())));
    }

    let mut fields = vec![
        ("id".into(), CborValue::Text(entry.id.clone())),
        (
            "publicKey".into(),
            CborValue::Bytes(entry.public_key.clone()),
        ),
        ("derivation".into(), CborValue::Map(derivation)),
    ];
    if let Some(bytes) = &entry.encrypted_secret_key {
        fields.push(("encryptedSecretKey".into(), CborValue::Bytes(bytes.clone())));
    }
    if let Some(created_at) = &entry.created_at {
        fields.push(("createdAt".into(), CborValue::Text(created_at.clone())));
    }
    CborValue::Map(fields)
}

fn key_entry_cbor_to_payload(value: &CborValue, index: usize) -> MajikKeyResult<MJKKEYKeyEntry> {
    let label = format!("keys[{index}]");
    let map = cbor_map(value, &label)?;
    assert_map_keys(
        map,
        &label,
        &[
            "id",
            "publicKey",
            "encryptedSecretKey",
            "derivation",
            "createdAt",
        ],
    )?;

    let id = checked_string(
        cbor_text(map_get(map, "id", &label)?, &format!("{label}.id"))?,
        &format!("{label}.id"),
        MAX_MJKKEY_KEY_ID_CHARS,
        false,
    )?;
    let public_key = cbor_bytes(
        map_get(map, "publicKey", &label)?,
        &format!("{label}.publicKey"),
    )?
    .to_vec();
    if public_key.is_empty() || public_key.len() > MAX_MJKKEY_PUBLIC_KEY_BYTES {
        return Err(invalid(
            &format!("{label}.publicKey"),
            "must be a non-empty bounded CBOR byte string",
        ));
    }

    let encrypted_secret_key = map
        .iter()
        .find(|(key, _)| key == "encryptedSecretKey")
        .map(|(_, value)| {
            let bytes = cbor_bytes(value, &format!("{label}.encryptedSecretKey"))?;
            if bytes.len() < 28 || bytes.len() > MAX_MJKKEY_ENCRYPTED_SECRET_BYTES {
                return Err(invalid(
                    &format!("{label}.encryptedSecretKey"),
                    "must be a valid bounded CBOR byte string",
                ));
            }
            Ok(bytes.to_vec())
        })
        .transpose()?;

    let derivation_map = cbor_map(
        map_get(map, "derivation", &label)?,
        &format!("{label}.derivation"),
    )?;
    assert_map_keys(
        derivation_map,
        &format!("{label}.derivation"),
        &["scheme", "version", "info", "path", "note"],
    )?;
    let derivation_scheme = cbor_text(
        map_get(derivation_map, "scheme", &format!("{label}.derivation"))?,
        &format!("{label}.derivation.scheme"),
    )?;
    let derivation_version = checked_integer(
        cbor_uint(
            map_get(derivation_map, "version", &format!("{label}.derivation"))?,
            &format!("{label}.derivation.version"),
        )?,
        &format!("{label}.derivation.version"),
        1,
        u32::MAX as u64,
    )?;
    let derivation = MJKKEYDerivation {
        scheme: checked_string(
            derivation_scheme,
            &format!("{label}.derivation.scheme"),
            256,
            false,
        )?,
        version: derivation_version,
        info: cbor_optional_text(derivation_map, "info", &format!("{label}.derivation"))?
            .map(|value| checked_string(value, &format!("{label}.derivation.info"), 1024, true))
            .transpose()?,
        path: cbor_optional_text(derivation_map, "path", &format!("{label}.derivation"))?
            .map(|value| checked_string(value, &format!("{label}.derivation.path"), 1024, true))
            .transpose()?,
        note: cbor_optional_text(derivation_map, "note", &format!("{label}.derivation"))?
            .map(|value| checked_string(value, &format!("{label}.derivation.note"), 1024, true))
            .transpose()?,
    };
    let created_at = cbor_optional_text(map, "createdAt", &label)?
        .map(|value| checked_string(value, &format!("{label}.createdAt"), 64, false))
        .transpose()?;

    Ok(MJKKEYKeyEntry {
        id,
        public_key,
        encrypted_secret_key,
        derivation,
        created_at,
    })
}

fn backup_payload_to_cbor(backup: &MJKKEYBackup) -> CborValue {
    let mut fields = vec![
        ("iv".into(), CborValue::Bytes(backup.iv.clone())),
        (
            "ciphertext".into(),
            CborValue::Bytes(backup.ciphertext.clone()),
        ),
        (
            "publicKey".into(),
            CborValue::Bytes(backup.public_key.clone()),
        ),
        (
            "fingerprint".into(),
            CborValue::Bytes(backup.fingerprint.clone()),
        ),
        (
            "backupKdfVersion".into(),
            CborValue::UInt(backup.backup_kdf_version as u64),
        ),
    ];
    if let Some(id) = &backup.id {
        fields.push(("id".into(), CborValue::Bytes(id.clone())));
    }
    if let Some(version) = backup.backup_salt_version {
        fields.push(("backupSaltVersion".into(), CborValue::UInt(version as u64)));
    }
    CborValue::Map(fields)
}

fn backup_cbor_to_payload(value: &CborValue) -> MajikKeyResult<MJKKEYBackup> {
    let map = cbor_map(value, "backup")?;
    assert_map_keys(
        map,
        "backup",
        &[
            "id",
            "iv",
            "ciphertext",
            "publicKey",
            "fingerprint",
            "backupKdfVersion",
            "backupSaltVersion",
        ],
    )?;

    let id = map
        .iter()
        .find(|(key, _)| key == "id")
        .map(|(_, value)| {
            let bytes = cbor_bytes(value, "backup.id")?;
            if bytes.len() != MJKKEY_FINGERPRINT_BYTES {
                return Err(invalid("backup.id", "must contain exactly 32 bytes"));
            }
            Ok(bytes.to_vec())
        })
        .transpose()?;

    let iv = cbor_bytes(map_get(map, "iv", "backup")?, "backup.iv")?.to_vec();
    if iv.len() != MJKKEY_BACKUP_IV_BYTES {
        return Err(invalid("backup.iv", "must be a 12-byte CBOR byte string"));
    }
    let ciphertext =
        cbor_bytes(map_get(map, "ciphertext", "backup")?, "backup.ciphertext")?.to_vec();
    if ciphertext.len() < 16 || ciphertext.len() > 64 * 1024 {
        return Err(invalid(
            "backup.ciphertext",
            "must be a bounded authenticated CBOR byte string",
        ));
    }
    let public_key = cbor_bytes(map_get(map, "publicKey", "backup")?, "backup.publicKey")?.to_vec();
    if public_key.len() != MJKKEY_X25519_PUBLIC_KEY_BYTES {
        return Err(invalid(
            "backup.publicKey",
            "must be a 32-byte CBOR byte string",
        ));
    }
    let fingerprint =
        cbor_bytes(map_get(map, "fingerprint", "backup")?, "backup.fingerprint")?.to_vec();
    if fingerprint.len() != MJKKEY_FINGERPRINT_BYTES {
        return Err(invalid(
            "backup.fingerprint",
            "must be a 32-byte CBOR byte string",
        ));
    }
    let backup_kdf_version = checked_integer(
        cbor_uint(
            map_get(map, "backupKdfVersion", "backup")?,
            "backup.backupKdfVersion",
        )?,
        "backup.backupKdfVersion",
        1,
        2,
    )? as u8;
    let backup_salt_version = map
        .iter()
        .find(|(key, _)| key == "backupSaltVersion")
        .map(|(_, value)| {
            checked_integer(
                cbor_uint(value, "backup.backupSaltVersion")?,
                "backup.backupSaltVersion",
                1,
                2,
            )
            .map(|version| version as u8)
        })
        .transpose()?;

    Ok(MJKKEYBackup {
        id,
        iv,
        ciphertext,
        public_key,
        fingerprint,
        backup_kdf_version,
        backup_salt_version,
    })
}

fn payload_to_cbor(payload: &MJKKEYPayload) -> CborValue {
    CborValue::Map(vec![
        ("version".into(), CborValue::UInt(payload.version as u64)),
        ("id".into(), CborValue::Bytes(payload.id.clone())),
        (
            "fingerprint".into(),
            CborValue::Bytes(payload.fingerprint.clone()),
        ),
        ("label".into(), CborValue::Text(payload.label.clone())),
        ("salt".into(), CborValue::Bytes(payload.salt.clone())),
        ("backup".into(), backup_payload_to_cbor(&payload.backup)),
        (
            "timestamp".into(),
            CborValue::Text(payload.timestamp.clone()),
        ),
        (
            "kdfVersion".into(),
            CborValue::UInt(payload.kdf_version as u64),
        ),
        (
            "mnemonicLanguage".into(),
            CborValue::Text(payload.mnemonic_language.clone()),
        ),
        (
            "keysVersion".into(),
            CborValue::UInt(payload.keys_version as u64),
        ),
        (
            "keys".into(),
            CborValue::Array(payload.keys.iter().map(key_entry_payload_to_cbor).collect()),
        ),
    ])
}

fn cbor_to_payload(value: &CborValue) -> MajikKeyResult<MJKKEYPayload> {
    let map = cbor_map(value, "MJKKEY payload")?;
    assert_map_keys(
        map,
        "MJKKEY payload",
        &[
            "version",
            "id",
            "fingerprint",
            "label",
            "salt",
            "backup",
            "timestamp",
            "kdfVersion",
            "mnemonicLanguage",
            "keysVersion",
            "keys",
        ],
    )?;

    let version = checked_integer(
        cbor_uint(map_get(map, "version", "MJKKEY payload")?, "version")?,
        "version",
        MJKKEY_PAYLOAD_VERSION as u64,
        MJKKEY_PAYLOAD_VERSION as u64,
    )?;
    let id = cbor_bytes(map_get(map, "id", "MJKKEY payload")?, "id")?.to_vec();
    if id.len() != MJKKEY_FINGERPRINT_BYTES {
        return Err(invalid("id", "must be a 32-byte CBOR byte string"));
    }
    let fingerprint = cbor_bytes(
        map_get(map, "fingerprint", "MJKKEY payload")?,
        "fingerprint",
    )?
    .to_vec();
    if fingerprint.len() != MJKKEY_FINGERPRINT_BYTES {
        return Err(invalid("fingerprint", "must be a 32-byte CBOR byte string"));
    }
    let label = checked_string(
        cbor_text(map_get(map, "label", "MJKKEY payload")?, "label")?,
        "label",
        256,
        true,
    )?;
    let salt = cbor_bytes(map_get(map, "salt", "MJKKEY payload")?, "salt")?.to_vec();
    if salt.len() != MJKKEY_SALT_BYTES {
        return Err(invalid("salt", "must be a 32-byte CBOR byte string"));
    }
    let backup = backup_cbor_to_payload(map_get(map, "backup", "MJKKEY payload")?)?;
    let timestamp = checked_string(
        cbor_text(map_get(map, "timestamp", "MJKKEY payload")?, "timestamp")?,
        "timestamp",
        64,
        false,
    )?;
    let kdf_version = checked_integer(
        cbor_uint(map_get(map, "kdfVersion", "MJKKEY payload")?, "kdfVersion")?,
        "kdfVersion",
        1,
        2,
    )? as u8;
    let mnemonic_language = checked_string(
        cbor_text(
            map_get(map, "mnemonicLanguage", "MJKKEY payload")?,
            "mnemonicLanguage",
        )?,
        "mnemonicLanguage",
        16,
        false,
    )?;
    let keys_version = checked_integer(
        cbor_uint(
            map_get(map, "keysVersion", "MJKKEY payload")?,
            "keysVersion",
        )?,
        "keysVersion",
        1,
        1,
    )?;
    let key_values = cbor_array(map_get(map, "keys", "MJKKEY payload")?, "keys")?;
    if key_values.is_empty() {
        return Err(invalid("keys", "must contain at least one key entry"));
    }
    if key_values.len() > MAX_MJKKEY_KEYS {
        return Err(invalid("keys", "contains too many key entries"));
    }
    let mut keys = Vec::with_capacity(key_values.len());
    let mut seen = std::collections::HashSet::new();
    for (index, value) in key_values.iter().enumerate() {
        let entry = key_entry_cbor_to_payload(value, index)?;
        if !seen.insert(entry.id.clone()) {
            return Err(MajikKeyError::msg(format!(
                "Duplicate key entry \"{}\"",
                entry.id
            )));
        }
        keys.push(entry);
    }

    let x25519 = keys
        .iter()
        .find(|entry| entry.id == "classic:x25519")
        .ok_or_else(|| invalid("keys", "has no classic:x25519 entry"))?;
    if x25519.public_key.len() != MJKKEY_X25519_PUBLIC_KEY_BYTES {
        return Err(invalid(
            "keys[classic:x25519].publicKey",
            "must contain exactly 32 bytes",
        ));
    }
    if backup.fingerprint != fingerprint {
        return Err(invalid(
            "backup.fingerprint",
            "does not match MJKKEY fingerprint",
        ));
    }
    if backup.public_key != x25519.public_key {
        return Err(invalid(
            "backup.publicKey",
            "does not match the classic:x25519 key",
        ));
    }

    Ok(MJKKEYPayload {
        version,
        id,
        fingerprint,
        label,
        salt,
        backup,
        timestamp,
        kdf_version,
        mnemonic_language,
        keys_version,
        keys,
    })
}

/// Convert a safe MajikKey JSON snapshot into the CBOR-native payload.
pub(crate) fn majik_key_json_to_cbor(document: &MajikKeyJson) -> MajikKeyResult<CborValue> {
    let entries = document
        .keys
        .as_ref()
        .ok_or_else(|| invalid("MajikKey JSON", "must contain a key registry"))?;
    if entries.is_empty() {
        return Err(invalid(
            "MajikKey JSON.keys",
            "must contain a non-empty key registry",
        ));
    }
    if entries.len() > MAX_MJKKEY_KEYS {
        return Err(invalid(
            "MajikKey JSON.keys",
            "contains too many key entries",
        ));
    }

    // The v1 wire schema has no legacy flattened public-key fields. The
    // historical X25519 encryptedPrivateKey alias is accepted only as a
    // consistency check, just like the TypeScript implementation.
    for (field, present) in [
        ("mlKemPublicKey", document.ml_kem_public_key.is_some()),
        (
            "encryptedMlKemSecretKey",
            document.encrypted_ml_kem_secret_key.is_some(),
        ),
        ("edPublicKey", document.ed_public_key.is_some()),
        (
            "encryptedEdSecretKey",
            document.encrypted_ed_secret_key.is_some(),
        ),
        ("mlDsaPublicKey", document.ml_dsa_public_key.is_some()),
        (
            "encryptedMlDsaSecretKey",
            document.encrypted_ml_dsa_secret_key.is_some(),
        ),
        ("btcPublicKey", document.btc_public_key.is_some()),
        (
            "encryptedBtcSecretKey",
            document.encrypted_btc_secret_key.is_some(),
        ),
    ] {
        if present {
            return Err(invalid(
                "MajikKey JSON",
                &format!("contains unsupported field {field}"),
            ));
        }
    }

    let id = decode_base64(
        &document.id,
        "id",
        Some(MJKKEY_FINGERPRINT_BYTES),
        MJKKEY_FINGERPRINT_BYTES,
    )?;
    let fingerprint = decode_base64(
        &document.fingerprint,
        "fingerprint",
        Some(MJKKEY_FINGERPRINT_BYTES),
        MJKKEY_FINGERPRINT_BYTES,
    )?;
    let salt = decode_base64(
        &document.salt,
        "salt",
        Some(MJKKEY_SALT_BYTES),
        MJKKEY_SALT_BYTES,
    )?;
    let backup = backup_json_to_cbor(&document.backup)?;

    let keys: Vec<MJKKEYKeyEntry> = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| key_entry_json_to_payload(entry, index))
        .collect::<MajikKeyResult<_>>()?;
    let mut seen = std::collections::HashSet::new();
    for entry in &keys {
        if !seen.insert(entry.id.clone()) {
            return Err(MajikKeyError::msg(format!(
                "Duplicate key entry \"{}\"",
                entry.id
            )));
        }
    }

    let x25519 = keys
        .iter()
        .find(|entry| entry.id == "classic:x25519")
        .ok_or_else(|| {
            invalid(
                "MajikKey JSON.keys",
                "must contain a classic:x25519 key entry",
            )
        })?;
    if x25519.public_key.len() != MJKKEY_X25519_PUBLIC_KEY_BYTES {
        return Err(invalid(
            "classic:x25519 public key",
            "must contain exactly 32 bytes",
        ));
    }

    let public_key = decode_base64(
        &document.public_key,
        "publicKey",
        Some(MJKKEY_X25519_PUBLIC_KEY_BYTES),
        MJKKEY_X25519_PUBLIC_KEY_BYTES,
    )?;
    if public_key != x25519.public_key {
        return Err(invalid(
            "publicKey",
            "does not match the classic:x25519 registry entry",
        ));
    }
    if let (Some(flat), Some(registry)) = (
        document.encrypted_private_key.as_deref(),
        x25519.encrypted_secret_key.as_ref(),
    ) {
        let flat_bytes = decode_base64(
            flat,
            "encryptedPrivateKey",
            None,
            MAX_MJKKEY_ENCRYPTED_SECRET_BYTES,
        )?;
        if &flat_bytes != registry {
            return Err(invalid(
                "encryptedPrivateKey",
                "does not match the classic:x25519 registry entry",
            ));
        }
    }

    if backup.fingerprint != fingerprint {
        return Err(invalid(
            "backup.fingerprint",
            "does not match the MajikKey fingerprint",
        ));
    }
    if backup.public_key != x25519.public_key {
        return Err(invalid(
            "backup.publicKey",
            "does not match the classic:x25519 registry entry",
        ));
    }

    let kdf_version = document
        .kdf_version
        .ok_or_else(|| invalid("kdfVersion", "is required"))?;
    if !(1..=2).contains(&kdf_version) {
        return Err(invalid("kdfVersion", "must be 1 or 2"));
    }
    let keys_version = document
        .keys_version
        .ok_or_else(|| invalid("keysVersion", "is required"))?;
    if keys_version != 1 {
        return Err(invalid("keysVersion", "must equal 1"));
    }
    let language = document
        .mnemonic_language
        .ok_or_else(|| invalid("mnemonicLanguage", "is required"))?;

    let payload = MJKKEYPayload {
        version: MJKKEY_PAYLOAD_VERSION,
        id,
        fingerprint,
        label: checked_string(&document.label, "label", 256, true)?,
        salt,
        backup,
        timestamp: checked_string(&document.timestamp, "timestamp", 64, false)?,
        kdf_version,
        mnemonic_language: language.as_str().to_string(),
        keys_version,
        keys,
    };
    Ok(payload_to_cbor(&payload))
}

/// Convert the CBOR payload into the normal MajikKey JSON-compatible model.
pub(crate) fn cbor_to_majik_key_json(value: &CborValue) -> MajikKeyResult<MajikKeyJson> {
    let payload = cbor_to_payload(value)?;
    let x25519 = payload
        .keys
        .iter()
        .find(|entry| entry.id == "classic:x25519")
        .ok_or_else(|| invalid("keys", "has no classic:x25519 entry"))?;

    let keys: Vec<KeyEntryJson> = payload
        .keys
        .iter()
        .map(|entry| {
            let derivation = KeyDerivation {
                scheme: entry.derivation.scheme.clone(),
                version: entry.derivation.version,
                info: entry.derivation.info.clone(),
                path: entry.derivation.path.clone(),
                note: entry.derivation.note.clone(),
                extra: JsonMap::new(),
            };
            KeyEntryJson {
                id: entry.id.clone(),
                public_key: array_to_base64(&entry.public_key),
                encrypted_secret_key: entry.encrypted_secret_key.as_deref().map(array_to_base64),
                derivation,
                created_at: entry.created_at.clone(),
                extra: JsonMap::new(),
            }
        })
        .collect();

    let mnemonic_language = payload.mnemonic_language.parse::<MnemonicLanguage>()?;
    Ok(MajikKeyJson {
        id: array_to_base64(&payload.id),
        label: payload.label,
        public_key: array_to_base64(&x25519.public_key),
        fingerprint: array_to_base64(&payload.fingerprint),
        salt: array_to_base64(&payload.salt),
        backup: backup_cbor_to_json(&payload.backup)?,
        timestamp: payload.timestamp,
        kdf_version: Some(payload.kdf_version),
        mnemonic_language: Some(mnemonic_language),
        keys_version: Some(payload.keys_version),
        keys: Some(keys),
        ..Default::default()
    })
}
