//! Port of `core/backup/validator.ts` — the single source of truth for
//! "is this a structurally valid MnemonicJson". Called by `create`, `from_json`,
//! `from_png` (post-decode) and `from_zip`; never reimplemented at an entry point.

use serde_json::Value;

use crate::core::backup::error::{BackupResult, MajikKeyBackupError as E};
use crate::core::types::MnemonicJson;

const VALID_SEED_WORD_COUNTS: [usize; 5] = [12, 15, 18, 21, 24];
const MAX_BACKUP_ID_CHARS: usize = 64 * 1024;
const MAX_BACKUP_WORD_CHARS: usize = 64;
const MAX_BACKUP_PHRASE_CHARS: usize = 4096;
const MAX_BACKUP_LANGUAGE_CHARS: usize = 32;

/// Validate the allowed fields and bounded structure of a serialized mnemonic backup.
///
/// This checks document shape and limits; it does not verify the BIP-39 checksum.
pub fn validate_mnemonic_json_shape(input: &Value) -> BackupResult<MnemonicJson> {
    let invalid = |r: &str| E::InvalidBackupJson(r.to_string());
    let obj = input
        .as_object()
        .ok_or_else(|| invalid("payload is not an object"))?;
    if obj.len() > 5
        || obj.keys().any(|key| {
            !matches!(
                key.as_str(),
                "id" | "seed" | "phrase" | "language" | "version"
            )
        })
    {
        return Err(invalid("payload contains unknown or excessive fields"));
    }

    match obj.get("id").and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() && s.encode_utf16().count() <= MAX_BACKUP_ID_CHARS => {}
        _ => return Err(invalid("missing, empty or oversized `id`")),
    }
    let seed = match obj.get("seed").and_then(Value::as_array) {
        Some(a) if VALID_SEED_WORD_COUNTS.contains(&a.len()) => a,
        _ => return Err(invalid("`seed` must contain 12, 15, 18, 21 or 24 words")),
    };
    if !seed.iter().all(|word| {
        word.as_str().is_some_and(|value| {
            !value.trim().is_empty()
                && value.encode_utf16().count() <= MAX_BACKUP_WORD_CHARS
                && !value.chars().any(char::is_whitespace)
        })
    }) {
        return Err(invalid(
            "`seed` must be a dense array of bounded, non-empty words",
        ));
    }
    if obj.get("phrase").is_some_and(|value| {
        !value.is_null()
            && value
                .as_str()
                .is_none_or(|phrase| phrase.encode_utf16().count() > MAX_BACKUP_PHRASE_CHARS)
    }) {
        return Err(invalid("`phrase` must be a bounded string when present"));
    }
    if obj.get("language").is_some_and(|value| {
        !value.is_null()
            && value.as_str().is_none_or(|language| {
                language.is_empty() || language.encode_utf16().count() > MAX_BACKUP_LANGUAGE_CHARS
            })
    }) {
        return Err(invalid("`language` must be a bounded string when present"));
    }
    if obj
        .get("version")
        .is_some_and(|value| !value.is_null() && value.as_u64().is_none_or(|version| version == 0))
    {
        return Err(invalid("`version` must be a positive integer when present"));
    }
    serde_json::from_value(input.clone()).map_err(|e| E::InvalidBackupJson(e.to_string()))
}
