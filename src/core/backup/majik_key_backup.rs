//! Port of `core/backup/majik-key-backup.ts`.
//!
//! A validated Majik Key backup payload, and the single place that knows how to
//! read/write it as JSON, a MajikByte PNG, or a `.zip` archive containing both
//! plus a README. Every construction path funnels through the same shape
//! validator, so there is exactly one definition of "valid backup".

use std::io::{Cursor, Read, Write};

use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

use crate::core::backup::error::{BackupResult, MajikKeyBackupError as E};
use crate::core::backup::types::{
    BackupSeed, CreateBackupParams, ToZipOptions, BACKUP_FORMAT_VERSION,
};
use crate::core::backup::utils::{build_readme_text, looks_like_png, to_safe_file_name, PngCodec};
use crate::core::backup::validator::validate_mnemonic_json_shape;
use crate::core::crypto::wordlist::MnemonicLanguage;
use crate::core::types::MnemonicJson;
use crate::core::utils::{base64_to_utf8, format_iso8601, utf8_to_base64};

const BACKUP_JSON_FILENAME: &str = "backup.json";
const BACKUP_PNG_FILENAME: &str = "backup.png";
const README_FILENAME: &str = "IMPORTANT README.txt";
const MAX_BACKUP_JSON_BYTES: usize = 128 * 1024;
const MAX_BACKUP_PNG_BYTES: usize = 8 * 1024 * 1024;
const MAX_BACKUP_ZIP_BYTES: usize = 16 * 1024 * 1024;
const MAX_BACKUP_ZIP_ENTRIES: usize = 32;
const MAX_BACKUP_ENTRY_BYTES: u64 = 8 * 1024 * 1024;
const MAX_BACKUP_TOTAL_UNCOMPRESSED_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BACKUP_COMPRESSION_RATIO: u64 = 100;

fn zip_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn zip_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

/// Validate ZIP end-of-central-directory and central-directory metadata before
/// ZipArchive is allowed to construct entries or allocate their names.
fn validate_zip_directory(bytes: &[u8]) -> BackupResult<()> {
    let invalid = |reason: &str| E::InvalidBackupZip(reason.to_string());
    if bytes.len() < 22 {
        return Err(invalid("archive is truncated"));
    }

    let minimum_offset = bytes.len().saturating_sub(22 + u16::MAX as usize);
    let mut eocd = None;
    for offset in (minimum_offset..=bytes.len() - 22).rev() {
        if zip_u32(bytes, offset) == Some(0x0605_4b50) {
            let comment_length = zip_u16(bytes, offset + 20)
                .ok_or_else(|| invalid("archive has a malformed end-of-central-directory record"))?
                as usize;
            if offset.checked_add(22 + comment_length) == Some(bytes.len()) {
                eocd = Some(offset);
                break;
            }
        }
    }
    let eocd =
        eocd.ok_or_else(|| invalid("archive has no valid end-of-central-directory record"))?;

    let disk_number = zip_u16(bytes, eocd + 4).ok_or_else(|| invalid("malformed ZIP directory"))?;
    let central_disk =
        zip_u16(bytes, eocd + 6).ok_or_else(|| invalid("malformed ZIP directory"))?;
    let disk_entries =
        zip_u16(bytes, eocd + 8).ok_or_else(|| invalid("malformed ZIP directory"))?;
    let entry_count =
        zip_u16(bytes, eocd + 10).ok_or_else(|| invalid("malformed ZIP directory"))?;
    let central_size =
        zip_u32(bytes, eocd + 12).ok_or_else(|| invalid("malformed ZIP directory"))?;
    let central_offset =
        zip_u32(bytes, eocd + 16).ok_or_else(|| invalid("malformed ZIP directory"))?;

    if disk_number != 0
        || central_disk != 0
        || disk_entries != entry_count
        || entry_count == u16::MAX
        || central_size == u32::MAX
        || central_offset == u32::MAX
    {
        return Err(invalid("multi-disk and ZIP64 archives are not supported"));
    }
    if entry_count as usize > MAX_BACKUP_ZIP_ENTRIES {
        return Err(invalid("archive exceeds the 32-entry limit"));
    }

    let central_start = central_offset as usize;
    let central_end = central_start
        .checked_add(central_size as usize)
        .filter(|end| *end <= eocd)
        .ok_or_else(|| invalid("archive central directory is out of bounds"))?;

    let mut offset = central_start;
    let mut total_uncompressed = 0u64;
    let mut names = std::collections::HashSet::with_capacity(entry_count as usize);

    for _ in 0..entry_count {
        let header_end = offset
            .checked_add(46)
            .filter(|end| *end <= central_end)
            .ok_or_else(|| invalid("archive contains a malformed central-directory entry"))?;
        if zip_u32(bytes, offset) != Some(0x0201_4b50) {
            return Err(invalid(
                "archive contains a malformed central-directory entry",
            ));
        }

        let flags = zip_u16(bytes, offset + 8).ok_or_else(|| invalid("malformed ZIP entry"))?;
        let compressed =
            zip_u32(bytes, offset + 20).ok_or_else(|| invalid("malformed ZIP entry"))?;
        let uncompressed =
            zip_u32(bytes, offset + 24).ok_or_else(|| invalid("malformed ZIP entry"))?;
        let name_length =
            zip_u16(bytes, offset + 28).ok_or_else(|| invalid("malformed ZIP entry"))? as usize;
        let extra_length =
            zip_u16(bytes, offset + 30).ok_or_else(|| invalid("malformed ZIP entry"))? as usize;
        let comment_length =
            zip_u16(bytes, offset + 32).ok_or_else(|| invalid("malformed ZIP entry"))? as usize;

        if name_length == 0
            || name_length > 1024
            || compressed == u32::MAX
            || uncompressed == u32::MAX
            || flags & 0x0001 != 0
        {
            return Err(invalid(
                "archive contains an unsupported or oversized entry",
            ));
        }

        let name_start = header_end;
        let name_end = name_start
            .checked_add(name_length)
            .filter(|end| *end <= central_end)
            .ok_or_else(|| invalid("archive contains a malformed entry name"))?;
        let name = std::str::from_utf8(&bytes[name_start..name_end])
            .map_err(|_| invalid("archive contains an invalid UTF-8 entry name"))?;
        if !names.insert(name) {
            return Err(invalid("archive contains duplicate entry names"));
        }

        let next = name_end
            .checked_add(extra_length)
            .and_then(|end| end.checked_add(comment_length))
            .filter(|end| *end <= central_end)
            .ok_or_else(|| invalid("archive central-directory entry is out of bounds"))?;

        let compressed = compressed as u64;
        let uncompressed = uncompressed as u64;
        total_uncompressed = total_uncompressed
            .checked_add(uncompressed)
            .ok_or_else(|| invalid("archive decompressed size overflow"))?;
        if uncompressed > MAX_BACKUP_ENTRY_BYTES
            || total_uncompressed > MAX_BACKUP_TOTAL_UNCOMPRESSED_BYTES
            || (uncompressed > 0
                && (compressed == 0
                    || uncompressed > compressed.saturating_mul(MAX_BACKUP_COMPRESSION_RATIO)))
        {
            return Err(invalid(
                "archive exceeds its decompressed-size or compression-ratio limit",
            ));
        }
        offset = next;
    }

    if offset != central_end {
        return Err(invalid(
            "archive central-directory size does not match its entries",
        ));
    }
    Ok(())
}

fn zeroize_json_strings(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => {
            for value in values {
                zeroize_json_strings(value);
            }
        }
        Value::Object(values) => {
            for value in values.values_mut() {
                zeroize_json_strings(value);
            }
        }
        _ => {}
    }
}

/// Validated portable recovery backup with JSON, MajikByte PNG, and ZIP serializers.
///
/// The contained mnemonic is plaintext. Treat this value and clones of it as
/// credential-bearing secret data; their secret strings are zeroized on drop
/// where the backing types support it.
#[derive(Debug, Clone)]
pub struct MajikKeyBackup {
    data: MnemonicJson,
}

impl MajikKeyBackup {
    // ── Static constructors ──

    /// Builds a fresh backup from a newly generated seed. Pure — no I/O.
    pub fn create(params: CreateBackupParams) -> BackupResult<Self> {
        let seed = match params.seed {
            BackupSeed::Words(w) => w,
            BackupSeed::Phrase(p) => p.split_whitespace().map(str::to_string).collect(),
        };
        let json = MnemonicJson {
            id: params.id,
            seed,
            language: Some(params.language),
            phrase: params.phrase,
            version: Some(BACKUP_FORMAT_VERSION),
        };
        validate_mnemonic_json_shape(&serde_json::to_value(&json).expect("serializable"))?;
        Ok(Self { data: json })
    }

    /// Validates and wraps an already-parsed JSON payload.
    pub fn from_json(input: &Value) -> BackupResult<Self> {
        Ok(Self {
            data: validate_mnemonic_json_shape(input)?,
        })
    }

    /// Parse and validate a mnemonic backup from bounded JSON text.
    ///
    /// The input may contain the plaintext recovery phrase and should be
    /// handled as secret material by the caller.
    pub fn from_json_str(input: &str) -> BackupResult<Self> {
        if input.is_empty() || input.len() > MAX_BACKUP_JSON_BYTES {
            return Err(E::InvalidBackupJson(
                "backup JSON must be non-empty and no larger than 128 KiB".into(),
            ));
        }
        let mut value: Value =
            serde_json::from_str(input).map_err(|e| E::InvalidBackupJson(e.to_string()))?;
        let result = Self::from_json(&value);
        zeroize_json_strings(&mut value);
        result
    }

    /// Decodes a MajikByte PNG backup and validates the embedded payload.
    pub fn from_png(png: &[u8], codec: &dyn PngCodec) -> BackupResult<Self> {
        if png.is_empty() || png.len() > MAX_BACKUP_PNG_BYTES {
            return Err(E::InvalidBackupPng(
                "backup PNG must be non-empty and no larger than 8 MiB".into(),
            ));
        }
        if !codec.is_valid_png(png) {
            return Err(E::InvalidBackupPng("not a recognized MajikByte PNG".into()));
        }
        let encoded = Zeroizing::new(codec.decode(png).map_err(|e| {
            E::InvalidBackupPng(format!("could not decode embedded payload ({e})"))
        })?);
        if encoded.len() > MAX_BACKUP_JSON_BYTES.div_ceil(3) * 4 {
            return Err(E::InvalidBackupPng(
                "embedded backup payload exceeds the 128 KiB JSON limit".into(),
            ));
        }
        let text = Zeroizing::new(
            base64_to_utf8(&encoded).map_err(|e| E::InvalidBackupPng(e.to_string()))?,
        );
        let mut value: Value =
            serde_json::from_str(&text).map_err(|e| E::InvalidBackupPng(e.to_string()))?;
        let result = validate_mnemonic_json_shape(&value);
        zeroize_json_strings(&mut value);
        Ok(Self { data: result? })
    }

    /// Parses a `.zip` backup archive. Classification is by magic bytes, not
    /// filename, so a renamed or oddly-cased file is still found.
    ///
    /// PNG wins when both a valid PNG and a valid JSON backup are present. If both
    /// are present but describe different accounts that's surfaced as
    /// [`E::BackupIntegrityMismatch`], not silently resolved. `codec` is only
    /// needed to read PNG entries; without one they are skipped (JSON still works).
    pub fn from_zip(bytes: &[u8], codec: Option<&dyn PngCodec>) -> BackupResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_BACKUP_ZIP_BYTES {
            return Err(E::InvalidBackupZip(
                "backup archive must be non-empty and no larger than 16 MiB".into(),
            ));
        }
        validate_zip_directory(bytes)?;
        let mut archive = ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| E::InvalidBackupZip(format!("could not open archive ({e})")))?;
        if archive.len() > MAX_BACKUP_ZIP_ENTRIES {
            return Err(E::InvalidBackupZip(format!(
                "archive contains more than {MAX_BACKUP_ZIP_ENTRIES} entries"
            )));
        }

        let mut png_result: Option<MajikKeyBackup> = None;
        let mut png_error: Option<String> = None;
        let mut json_result: Option<MajikKeyBackup> = None;
        let mut total_uncompressed = 0u64;

        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| E::InvalidBackupZip(format!("could not read archive entry ({e})")))?;
            if entry.is_dir() {
                continue;
            }

            let declared_size = entry.size();
            let compressed_size = entry.compressed_size();
            if declared_size > MAX_BACKUP_ENTRY_BYTES {
                return Err(E::InvalidBackupZip(format!(
                    "archive entry exceeds the {} MiB decompressed limit",
                    MAX_BACKUP_ENTRY_BYTES / 1024 / 1024
                )));
            }
            total_uncompressed = total_uncompressed
                .checked_add(declared_size)
                .ok_or_else(|| E::InvalidBackupZip("archive decompressed size overflow".into()))?;
            if total_uncompressed > MAX_BACKUP_TOTAL_UNCOMPRESSED_BYTES {
                return Err(E::InvalidBackupZip(
                    "archive exceeds the total decompressed size limit".into(),
                ));
            }
            if (compressed_size == 0 && declared_size > 0)
                || (compressed_size > 0
                    && declared_size > compressed_size.saturating_mul(MAX_BACKUP_COMPRESSION_RATIO))
            {
                return Err(E::InvalidBackupZip(
                    "archive entry exceeds the allowed compression ratio".into(),
                ));
            }

            // The declared ZIP size is not trusted: enforce the same cap while
            // streaming and keep decoded mnemonic JSON in zeroizing storage.
            let mut data = Zeroizing::new(Vec::with_capacity(declared_size as usize));
            let mut chunk = [0u8; 8192];
            loop {
                let count = entry.read(&mut chunk).map_err(|e| {
                    E::InvalidBackupZip(format!("could not decompress archive entry ({e})"))
                })?;
                if count == 0 {
                    break;
                }
                if data.len().saturating_add(count) > MAX_BACKUP_ENTRY_BYTES as usize {
                    return Err(E::InvalidBackupZip(
                        "archive entry exceeded its decompressed size limit".into(),
                    ));
                }
                data.extend_from_slice(&chunk[..count]);
            }
            if data.len() as u64 != declared_size {
                return Err(E::InvalidBackupZip(
                    "archive entry size did not match its central-directory metadata".into(),
                ));
            }

            if png_result.is_none() && looks_like_png(&data) {
                let r = match codec {
                    Some(c) => Self::from_png(&data, c),
                    None => Err(E::MissingOptionalDependency {
                        pkg: "a PngCodec (MajikByte)".into(),
                        feature: "read PNG backups".into(),
                    }),
                };
                match r {
                    Ok(b) => png_result = Some(b),
                    Err(e) => png_error = png_error.or(Some(e.to_string())),
                }
                continue;
            }

            if json_result.is_none() {
                // Not every non-PNG entry is the backup JSON (e.g. the README) — skip silently.
                if let Ok(text) = std::str::from_utf8(&data) {
                    if let Ok(b) = Self::from_json_str(text) {
                        json_result = Some(b);
                    }
                }
            }
        }

        if let (Some(p), Some(j)) = (&png_result, &json_result) {
            if p.id() != j.id() || p.seed() != j.seed() {
                return Err(E::BackupIntegrityMismatch(
                    "the PNG and JSON backups inside this archive do not describe the same account"
                        .into(),
                ));
            }
        }
        if let Some(p) = png_result {
            return Ok(p);
        }
        if let Some(j) = json_result {
            return Ok(j);
        }
        Err(E::InvalidBackupZip(match png_error {
            Some(e) => format!("a PNG-shaped file was found but is invalid ({e})"),
            None => "no valid backup.png or backup.json found inside the archive".into(),
        }))
    }

    // ── Instance accessors ──

    /// Return a cloned JSON-compatible backup document.
    ///
    /// **Sensitive:** the returned object contains plaintext mnemonic words
    /// and may also contain a plaintext passphrase.
    pub fn to_json(&self) -> MnemonicJson {
        self.data.clone()
    }
    /// Return the encrypted mnemonic-verification backup blob associated with the account.
    pub fn id(&self) -> &str {
        &self.data.id
    }
    /// Return a cloned vector of plaintext BIP-39 words.
    ///
    /// **Sensitive:** protect the returned words like the recovery phrase itself.
    pub fn seed(&self) -> Vec<String> {
        self.data.seed.clone()
    }
    /// Return the plaintext recovery phrase as a space-separated string.
    ///
    /// **Sensitive:** the returned string is a complete recovery credential.
    pub fn seed_phrase(&self) -> String {
        self.data.seed.join(" ")
    }
    /// Return the BIP-39 wordlist language recorded in the backup, if present.
    pub fn language(&self) -> Option<MnemonicLanguage> {
        self.data.language
    }
    /// Return the backup schema version, or `None` for a legacy unversioned payload.
    pub fn format_version(&self) -> Option<u32> {
        self.data.version
    }

    // ── Instance serializers ──

    /// Encode this backup into a MajikByte PNG using the supplied codec.
    ///
    /// The codec is provided by the host because this crate does not bundle a
    /// native MajikByte PNG implementation.
    pub fn to_png(&self, codec: &dyn PngCodec) -> BackupResult<Vec<u8>> {
        codec.encode(&utf8_to_base64(&self.json_string()))
    }

    /// Zip with `backup.json` + README, plus `backup.png` when a `codec` is supplied.
    pub fn to_zip(
        &self,
        codec: Option<&dyn PngCodec>,
        _opts: &ToZipOptions,
    ) -> BackupResult<Vec<u8>> {
        let zerr = |e: &dyn std::fmt::Display| E::InvalidBackupZip(e.to_string());
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .compression_level(Some(9));
            zip.start_file(BACKUP_JSON_FILENAME, opts)
                .map_err(|e| zerr(&e))?;
            zip.write_all(self.json_string().as_bytes())
                .map_err(|e| zerr(&e))?;
            if let Some(c) = codec {
                let png = self.to_png(c)?;
                zip.start_file(BACKUP_PNG_FILENAME, opts)
                    .map_err(|e| zerr(&e))?;
                zip.write_all(&png).map_err(|e| zerr(&e))?;
            }
            zip.start_file(README_FILENAME, opts)
                .map_err(|e| zerr(&e))?;
            zip.write_all(build_readme_text(jiff::Timestamp::now()).as_bytes())
                .map_err(|e| zerr(&e))?;
            zip.finish().map_err(|e| zerr(&e))?;
        }
        Ok(buf.into_inner())
    }

    /// Convenience for a native `save()` dialog default path.
    pub fn suggested_file_name(&self, label: Option<&str>) -> String {
        to_safe_file_name(&format!(
            "{} - {} - SEED KEY - {}",
            label.unwrap_or("Majik Key"),
            self.data.id,
            format_iso8601(jiff::Timestamp::now())
        ))
    }

    fn json_string(&self) -> String {
        serde_json::to_string(&self.data).expect("MnemonicJson serializes")
    }
}
