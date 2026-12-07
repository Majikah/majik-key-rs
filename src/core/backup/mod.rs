//! Portable mnemonic backup validation and file-format adapters.
//!
//! JSON and ZIP are implemented natively. MajikByte PNG support is injected by the host
//! through [`PngCodec`] because this crate does not bundle the image container codec.
pub mod error;
pub mod majik_key_backup;
pub mod types;
pub mod utils;
pub mod validator;

pub use error::*;
pub use majik_key_backup::MajikKeyBackup;
pub use types::{
    BackupSeed, BackupSource, CreateBackupParams, ToZipOptions, BACKUP_FORMAT_VERSION,
};
pub use utils::*;
