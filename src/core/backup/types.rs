//! Port of `core/backup/types.ts`.

use crate::core::crypto::wordlist::MnemonicLanguage;

/// Bump this whenever the *shape* of `MnemonicJson` or the zip layout changes in
/// a way that could break parsing of older backups.
pub const BACKUP_FORMAT_VERSION: u32 = 1;

/// Which artifact inside a parsed backup archive supplied the winning payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Identifies which supported file inside a backup archive supplied the parsed payload.
pub enum BackupSource {
    /// The accepted payload was decoded from a MajikByte PNG entry.
    Png,
    /// The accepted payload was read from a JSON entry.
    Json,
}

/// Either the full mnemonic string or a pre-split word array.
#[derive(Debug, Clone)]
/// Recovery-phrase input accepted when constructing a portable backup.
///
/// Both variants carry plaintext mnemonic words and must be handled as secret data.
pub enum BackupSeed {
    /// Complete plaintext recovery phrase; handled as secret material.
    Phrase(String),
    /// Plaintext recovery phrase already split into words.
    Words(Vec<String>),
}

impl From<&str> for BackupSeed {
    fn from(s: &str) -> Self {
        BackupSeed::Phrase(s.to_string())
    }
}
impl From<String> for BackupSeed {
    fn from(s: String) -> Self {
        BackupSeed::Phrase(s)
    }
}
impl From<Vec<String>> for BackupSeed {
    fn from(w: Vec<String>) -> Self {
        BackupSeed::Words(w)
    }
}

/// Input fields used to create a validated mnemonic backup document.
#[derive(Debug, Clone)]
pub struct CreateBackupParams {
    /// Plaintext BIP-39 phrase or pre-split words to store in the backup.
    pub seed: BackupSeed,
    /// Encrypted mnemonic-verification backup blob associated with the account.
    pub id: String,
    /// BIP-39 wordlist language used for the phrase.
    pub language: MnemonicLanguage,
    /// Optional plaintext passphrase carried in the portable backup document.
    pub phrase: Option<String>,
}

#[derive(Debug, Clone, Default)]
/// Optional display metadata for ZIP backup serialization.
pub struct ToZipOptions {
    /// Used only to build the human-facing filename hint; purely cosmetic.
    pub label: Option<String>,
}
