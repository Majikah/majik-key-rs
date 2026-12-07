//! Port of `core/backup/majik-key-backup.ts`.
//!
//! A validated Majik Key backup payload, and the single place that knows how to
//! read/write it as JSON, a MajikByte PNG, or a `.zip` archive containing both
//! plus a README. Every construction path funnels through the same shape
//! validator, so there is exactly one definition of "valid backup".

use std::io::{Cursor, Read, Write};

use serde_json::Value;
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};
use zeroize::{Zeroize, Zeroizing};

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
const MAX_BACKUP_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
const MAX_BACKUP_ARCHIVE_ENTRIES: usize = 32;
const MAX_BACKUP_ENTRY_BYTES: u64 = 8 * 1024 * 1024;
const MAX_BACKUP_TOTAL_UNCOMPRESSED_BYTES: u64 = 32 * 1024 * 1024;
const MAX_BACKUP_COMPRESSION_RATIO: u64 = 200;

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
        if png.is_empty() || png.len() > MAX_BACKUP_ARCHIVE_BYTES {
            return Err(E::InvalidBackupPng(
                "backup PNG must be non-empty and no larger than 32 MiB".into(),
            ));
        }
        if !codec.is_valid_png(png) {
            return Err(E::InvalidBackupPng("not a recognized MajikByte PNG".into()));
        }
        let encoded = Zeroizing::new(
            codec
                .decode(png)
                .map_err(|e| E::InvalidBackupPng(format!("could not decode embedded payload ({e})")))?,
        );
        if encoded.len() > MAX_BACKUP_JSON_BYTES.div_ceil(3) * 4 {
            return Err(E::InvalidBackupPng(
                "embedded backup payload exceeds the 128 KiB JSON limit".into(),
            ));
        }
        let text = Zeroizing::new(
            base64_to_utf8(&encoded)
                .map_err(|e| E::InvalidBackupPng(e.to_string()))?,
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
        if bytes.is_empty() || bytes.len() > MAX_BACKUP_ARCHIVE_BYTES {
            return Err(E::InvalidBackupZip(
                "backup archive must be non-empty and no larger than 32 MiB".into(),
            ));
        }
        let mut archive = ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| E::InvalidBackupZip(format!("could not open archive ({e})")))?;
        if archive.len() > MAX_BACKUP_ARCHIVE_ENTRIES {
            return Err(E::InvalidBackupZip(format!(
                "archive contains more than {MAX_BACKUP_ARCHIVE_ENTRIES} entries"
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
                    && declared_size
                        > compressed_size.saturating_mul(MAX_BACKUP_COMPRESSION_RATIO))
            {
                return Err(E::InvalidBackupZip("archive entry exceeds the allowed compression ratio".into()));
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

    pub fn to_json(&self) -> MnemonicJson {
        self.data.clone()
    }
    pub fn id(&self) -> &str {
        &self.data.id
    }
    pub fn seed(&self) -> Vec<String> {
        self.data.seed.clone()
    }
    pub fn seed_phrase(&self) -> String {
        self.data.seed.join(" ")
    }
    pub fn language(&self) -> Option<MnemonicLanguage> {
        self.data.language
    }
    pub fn format_version(&self) -> Option<u32> {
        self.data.version
    }

    // ── Instance serializers ──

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
