//! CLI intent types — the clap argument structs. `cli.rs` parses argv into these and the
//! operation layer turns them into `MajikKey` calls. Mirrors `types.ts`.

use clap::builder::PossibleValuesParser;
use clap::{Args, Subcommand};

use crate::MnemonicLanguage;

/// Allowed `--language` values, straight from the library's own list.
pub fn language_parser() -> PossibleValuesParser {
    PossibleValuesParser::new(MnemonicLanguage::ALL.map(|l| l.as_str()))
}

/// Where a secret (passphrase) may come from besides the interactive prompt.
#[derive(Args, Debug, Clone, Default)]
pub struct PassphraseSourceArgs {
    /// Read the passphrase from the first line of stdin.
    #[arg(long)]
    pub passphrase_stdin: bool,
}

/// Shared by every command that writes a file.
#[derive(Args, Debug, Clone, Default)]
pub struct WriteArgs {
    /// Output file, or directory. Defaults to the current directory (or the key file itself
    /// for commands that edit a key).
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<String>,

    /// Replace the output file if it already exists.
    #[arg(long)]
    pub overwrite: bool,
}

/// Shared by commands that can emit a Majik Key JSON file.
#[derive(Args, Debug, Clone, Default)]
pub struct SaveFormatArgs {
    /// Save RAW, UNENCRYPTED private keys instead of passphrase-encrypted JSON.
    #[arg(long)]
    pub dangerous: bool,

    /// Required with --dangerous. Acknowledges that the file grants full control of the key.
    #[arg(long)]
    pub i_understand_the_risk: bool,

    /// Skip the typed confirmation for --dangerous (needed when non-interactive).
    #[arg(long)]
    pub yes: bool,

    /// Omit the legacy pre-registry fields from the JSON (not readable by older library versions).
    #[arg(long)]
    pub registry_only: bool,
}

/// Shared by generate / create / import.
#[derive(Args, Debug, Clone, Default)]
pub struct NewKeyArgs {
    #[command(flatten)]
    pub passphrase: PassphraseSourceArgs,

    #[command(flatten)]
    pub write: WriteArgs,

    #[command(flatten)]
    pub format: SaveFormatArgs,

    /// Human-readable name for the key.
    #[arg(short, long)]
    pub label: Option<String>,

    /// Extra keypairs on top of the core four, comma-separated. Short names work:
    /// btc,eth,sol,ml-kem-1024.
    #[arg(short = 'k', long, value_delimiter = ',', action = clap::ArgAction::Append, value_name = "IDS")]
    pub keys: Vec<String>,

    /// Also save the recovery phrase as PLAINTEXT JSON (default: next to the key file).
    #[arg(long, num_args = 0..=1, value_name = "PATH")]
    pub mnemonic_out: Option<Option<String>>,
}

#[derive(Args, Debug, Clone)]
pub struct GenerateArgs {
    #[command(flatten)]
    pub new_key: NewKeyArgs,

    /// Recovery phrase length in words.
    #[arg(short, long, value_parser = ["12", "24"], default_value = "24", value_name = "WORDS")]
    pub size: String,

    /// BIP-39 wordlist language.
    #[arg(long, value_parser = language_parser(), default_value = "en", value_name = "CODE")]
    pub language: String,

    /// Don't ask you to type back words from the phrase.
    #[arg(long)]
    pub skip_confirm: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CreateArgs {
    #[command(flatten)]
    pub new_key: NewKeyArgs,

    /// BIP-39 wordlist language.
    #[arg(long, value_parser = language_parser(), value_name = "CODE")]
    pub language: Option<String>,

    /// Read the phrase from a text file or MnemonicJSON file instead of prompting.
    #[arg(long, value_name = "PATH")]
    pub mnemonic_file: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct ImportArgs {
    /// Mnemonic backup: .json or .zip.
    pub backup: String,

    #[command(flatten)]
    pub new_key: NewKeyArgs,

    /// Override the wordlist language stored in the backup.
    #[arg(long, value_parser = language_parser(), value_name = "CODE")]
    pub language: Option<String>,

    /// Output format when restoring a native MJKKEY account.
    #[arg(long = "format", value_parser = ["mjkkey", "json"], default_value = "mjkkey")]
    pub account_format: String,
}

#[derive(Args, Debug, Clone)]
pub struct InfoArgs {
    /// Key file (normal or dangerous JSON).
    pub key: String,
}

#[derive(Args, Debug, Clone)]
pub struct KeysArgs {
    /// Key file. Not needed with --supported.
    pub key: Option<String>,

    /// List every algorithm this version can enable.
    #[arg(long)]
    pub supported: bool,

    /// Print full public keys instead of shortened ones.
    #[arg(long)]
    pub full: bool,
}

#[derive(Args, Debug, Clone)]
pub struct VerifyArgs {
    pub key: String,

    #[command(flatten)]
    pub passphrase: PassphraseSourceArgs,
}

#[derive(Args, Debug, Clone)]
pub struct LabelArgs {
    pub key: String,

    /// New label. Omit to just show the current one.
    pub label: Option<String>,

    #[command(flatten)]
    pub write: WriteArgs,
}

#[derive(Args, Debug, Clone)]
pub struct PassphraseArgs {
    pub key: String,

    #[command(flatten)]
    pub write: WriteArgs,
}

#[derive(Args, Debug, Clone)]
pub struct MigrateArgs {
    pub key: String,

    #[command(flatten)]
    pub write: WriteArgs,

    #[command(flatten)]
    pub passphrase: PassphraseSourceArgs,
}

#[derive(Args, Debug, Clone)]
pub struct AddKeysArgs {
    pub key: String,

    /// Extra keypairs to add, comma-separated. Short names work: btc,eth,sol,ml-kem-1024.
    #[arg(short = 'k', long, required = true, value_delimiter = ',', action = clap::ArgAction::Append, value_name = "IDS")]
    pub keys: Vec<String>,

    /// Read the phrase from a text file or MnemonicJSON file instead of prompting.
    #[arg(long, value_name = "PATH")]
    pub mnemonic_file: Option<String>,

    #[command(flatten)]
    pub write: WriteArgs,
}

#[derive(Args, Debug, Clone)]
pub struct ExportArgs {
    pub key: String,

    /// Account serialization format.
    #[arg(long = "format", value_parser = ["json", "mjkkey"], default_value = "json")]
    pub account_format: String,

    /// Export the PUBLIC contact JSON (safe to share) instead of the key file.
    #[arg(long)]
    pub contact: bool,

    /// Print to stdout instead of writing a file.
    #[arg(long)]
    pub stdout: bool,

    #[command(flatten)]
    pub write: WriteArgs,

    #[command(flatten)]
    pub passphrase: PassphraseSourceArgs,

    #[command(flatten)]
    pub format: SaveFormatArgs,
}

#[derive(Args, Debug, Clone)]
pub struct BackupArgs {
    pub key: String,

    /// Backup file format. (PNG needs a MajikByte codec, which has no Rust port yet.)
    #[arg(short, long, value_parser = ["json", "zip"], default_value = "json")]
    pub format: String,

    /// Read the phrase from a text file or MnemonicJSON file instead of prompting.
    #[arg(long, value_name = "PATH")]
    pub mnemonic_file: Option<String>,

    #[command(flatten)]
    pub write: WriteArgs,
}

#[derive(Args, Debug, Clone)]
pub struct KeyFileArgs {
    /// Account file in JSON or MJKKEY format.
    pub key: String,
}

#[derive(Args, Debug, Clone)]
pub struct SessionArgs {
    /// Account file to open in the interactive session.
    pub key: String,
}

#[derive(Args, Debug, Clone)]
pub struct KeypairExportArgs {
    /// Account containing the stored keypair.
    pub key: String,

    /// Stored key namespace, e.g. pq:ml-dsa-87.
    pub id: String,

    /// Standalone keypair encoding.
    #[arg(short, long, value_parser = ["json", "base64", "cbor"], default_value = "cbor")]
    pub format: String,

    #[command(flatten)]
    pub write: WriteArgs,

    /// Write the raw standalone keypair artifact to stdout.
    #[arg(long)]
    pub stdout: bool,

    #[command(flatten)]
    pub passphrase: PassphraseSourceArgs,

    /// Explicitly acknowledge that the exported private key is unencrypted.
    #[arg(long)]
    pub i_understand_the_risk: bool,

    /// Skip the typed fingerprint confirmation after acknowledging the risk.
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args, Debug, Clone)]
pub struct KeypairImportArgs {
    /// Destination account.
    pub key: String,

    /// Standalone keypair JSON or CBOR file.
    pub keypair: String,

    /// Input encoding. Defaults to CBOR for .cbor files, JSON otherwise.
    #[arg(long, value_parser = ["json", "cbor"])]
    pub format: Option<String>,

    /// Account recovery phrase file (plain text or MnemonicJSON); otherwise hidden prompt/env.
    #[arg(long, value_name = "PATH")]
    pub mnemonic_file: Option<String>,

    #[command(flatten)]
    pub write: WriteArgs,

    #[command(flatten)]
    pub passphrase: PassphraseSourceArgs,
}

#[derive(Args, Debug, Clone)]
pub struct KeypairFileArgs {
    /// Standalone keypair JSON or CBOR file.
    pub keypair: String,

    /// Input encoding. Defaults to CBOR for .cbor files, JSON otherwise.
    #[arg(long, value_parser = ["json", "cbor"])]
    pub format: Option<String>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum KeypairCommands {
    /// Export one stored keypair as plaintext JSON, Base64 JSON, or CBOR.
    Export(KeypairExportArgs),

    /// Import a validated standalone keypair into an account.
    Import(KeypairImportArgs),

    /// Parse a standalone keypair and display non-secret metadata.
    Inspect(KeypairFileArgs),

    /// Parse and cryptographically validate a standalone keypair.
    #[command(visible_alias = "parse")]
    Validate(KeypairFileArgs),
}

#[derive(Args, Debug, Clone)]
pub struct KeypairArgs {
    #[command(subcommand)]
    pub command: KeypairCommands,
}
