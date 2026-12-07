//! Port of `core/crypto/constants.ts`.

use serde::{Deserialize, Deserializer, Serialize};

// ── Salts ─────────────────────────────────────────────────────────────────────
// Current names (MajikKey). Used for everything written by this version.
/// Current account-vault salt label used by newly written accounts.
pub const MAJIK_SALT: &str = "MajikKeySalt";
/// Current mnemonic-backup salt label used by newly written backups.
pub const MAJIK_MNEMONIC_SALT: &str = "MajikKeyMnemonicSalt";

/// Pre-0.8 salts ("MajikMessage…"). READ-ONLY: kept so backups and data
/// written by older versions still decrypt. Never use for new writes.
pub const LEGACY_MAJIK_SALT: &str = "MajikMessageSalt";
/// See [`LEGACY_MAJIK_SALT`]. Existing mnemonic backups were encrypted with this salt.
pub const LEGACY_MAJIK_MNEMONIC_SALT: &str = "MajikMessageMnemonicSalt";

/// Mnemonic-backup salt generations. The backup blob records which one it used
/// (`backupSaltVersion`); blobs without the field are generation 1.
pub struct BackupSaltVersion;
impl BackupSaltVersion {
    /// → [`LEGACY_MAJIK_MNEMONIC_SALT`] (every backup written before 0.8)
    pub const LEGACY: u8 = 1;
    /// → [`MAJIK_MNEMONIC_SALT`] (written by 0.8+)
    pub const CURRENT: u8 = 2;
}

/// Which generation NEW backups are written with. Readers handle both.
///
/// ⚠️ Older library versions (and the 0.0.1 Rust port) can only read
/// generation 1. Set this to [`BackupSaltVersion::LEGACY`] to keep newly
/// created backups readable by them.
pub const BACKUP_SALT_WRITE_VERSION: u8 = BackupSaltVersion::CURRENT;

/// Resolve an explicitly versioned backup salt. Only an omitted field is legacy;
/// unknown explicit versions must never be reinterpreted as an older format.
pub fn try_backup_salt_for(v: Option<u8>) -> Result<&'static str, &'static str> {
    match v.unwrap_or(BackupSaltVersion::LEGACY) {
        BackupSaltVersion::LEGACY => Ok(LEGACY_MAJIK_MNEMONIC_SALT),
        BackupSaltVersion::CURRENT => Ok(MAJIK_MNEMONIC_SALT),
        _ => Err("Unsupported backup salt version"),
    }
}

/// Compatibility wrapper for older callers. New security-sensitive code must
/// use `try_backup_salt_for` and handle unsupported explicit versions.
#[deprecated(note = "use try_backup_salt_for to reject unsupported explicit versions")]
pub fn backup_salt_for(v: Option<u8>) -> &'static str {
    try_backup_salt_for(v).unwrap_or(LEGACY_MAJIK_MNEMONIC_SALT)
}

/// ⚠️ FROZEN. Part of the legacy-v1 ML-DSA-87 derivation
/// (`sha256(seed || this)`). Changing it changes every existing user's ML-DSA key.
/// It intentionally still says "Majik…" and must NOT be renamed.
pub const MAJIK_SIGNATURE_SEED: &str = "MajikSignatureSeedDSA";

/// KDF version identifiers, stored alongside every encrypted blob so the
/// correct derivation function is always used on decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(into = "u8")]
#[repr(u8)]
pub enum KdfVersion {
    /// legacy — read-only support for existing accounts
    Pbkdf2 = 1,
    /// current — all new accounts and re-encryptions
    Argon2id = 2,
}

impl KdfVersion {
    /// Parse a persisted KDF version, rejecting unknown values.
    pub fn try_from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            1 => Ok(KdfVersion::Pbkdf2),
            2 => Ok(KdfVersion::Argon2id),
            _ => Err("Unsupported KDF version"),
        }
    }

    /// Legacy compatibility conversion. Security-sensitive parsing must use
    /// `try_from_u8` so unknown values cannot silently select PBKDF2.
    #[deprecated(note = "use try_from_u8 to reject unsupported versions")]
    pub fn from_u8(v: u8) -> Self {
        Self::try_from_u8(v).unwrap_or(KdfVersion::Pbkdf2)
    }
}

impl From<u8> for KdfVersion {
    fn from(v: u8) -> Self {
        Self::try_from_u8(v).unwrap_or(KdfVersion::Pbkdf2)
    }
}

impl<'de> Deserialize<'de> for KdfVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let version = u8::deserialize(deserializer)?;
        Self::try_from_u8(version).map_err(serde::de::Error::custom)
    }
}

impl From<KdfVersion> for u8 {
    fn from(v: KdfVersion) -> u8 {
        v as u8
    }
}

/// Immutable Argon2id profile parameters. The values below are compatibility
/// commitments: changing any field requires a new persisted KDF profile/version
/// and migration vectors. Keep each purpose-specific profile separate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// memory in KiB
    pub mem_cost_kib: u32,
    /// time cost (passes)
    pub time_cost: u32,
    /// parallelism (lanes)
    pub parallelism: u32,
    /// output length in bytes (256-bit AES key)
    pub output_len: usize,
}

/// Vault passphrase profile v2: Argon2id, m=64 MiB, t=3, p=4, output=32 bytes.
pub const ARGON2_PASSPHRASE_PARAMS: Argon2Params = Argon2Params {
    mem_cost_kib: 65536, // 64 MB
    time_cost: 3,
    parallelism: 4,
    output_len: 32,
};

/// Mnemonic-backup profile v2: Argon2id, m=64 MiB, t=3, p=2, output=32 bytes.
pub const ARGON2_MNEMONIC_PARAMS: Argon2Params = Argon2Params {
    mem_cost_kib: 65536,
    time_cost: 3,
    parallelism: 2,
    output_len: 32,
};

/// PBKDF2-SHA256 iteration counts for the legacy (KDF v1) derivations.
pub const PBKDF2_PASSPHRASE_ITERATIONS: u32 = 250_000;
/// PBKDF2-HMAC-SHA-256 iterations for legacy mnemonic-backup encryption.
pub const PBKDF2_MNEMONIC_ITERATIONS: u32 = 200_000;

/// Per-account random salt length.
pub const SALT_SIZE: usize = 32;
/// Schema version of the `keys` array in `MajikKeyJson`.
pub const KEYS_VERSION: u32 = 1;

#[cfg(test)]
mod security_version_tests {
    use super::*;

    #[test]
    fn kdf_version_dispatch_is_fail_closed() {
        assert_eq!(KdfVersion::try_from_u8(1), Ok(KdfVersion::Pbkdf2));
        assert_eq!(KdfVersion::try_from_u8(2), Ok(KdfVersion::Argon2id));
        for unsupported in [0, 3, 255] {
            assert!(KdfVersion::try_from_u8(unsupported).is_err());
        }
    }

    #[test]
    fn backup_salt_dispatch_is_fail_closed_and_preserves_legacy_omission() {
        assert_eq!(try_backup_salt_for(None), Ok(LEGACY_MAJIK_MNEMONIC_SALT));
        assert_eq!(
            try_backup_salt_for(Some(BackupSaltVersion::LEGACY)),
            Ok(LEGACY_MAJIK_MNEMONIC_SALT)
        );
        assert_eq!(
            try_backup_salt_for(Some(BackupSaltVersion::CURRENT)),
            Ok(MAJIK_MNEMONIC_SALT)
        );
        assert!(try_backup_salt_for(Some(3)).is_err());
        assert!(try_backup_salt_for(Some(255)).is_err());
    }

    #[test]
    fn serde_kdf_version_deserialization_rejects_unknown_values() {
        assert_eq!(
            serde_json::from_str::<KdfVersion>("1").expect("legacy version"),
            KdfVersion::Pbkdf2
        );
        assert_eq!(
            serde_json::from_str::<KdfVersion>("2").expect("current version"),
            KdfVersion::Argon2id
        );
        for unsupported in ["0", "3", "255"] {
            assert!(serde_json::from_str::<KdfVersion>(unsupported).is_err());
        }
    }

    #[test]
    fn compatibility_conversions_remain_available_but_strict_helpers_fail_closed() {
        assert_eq!(KdfVersion::try_from_u8(1), Ok(KdfVersion::Pbkdf2));
        assert_eq!(KdfVersion::try_from_u8(2), Ok(KdfVersion::Argon2id));
        assert!(KdfVersion::try_from_u8(99).is_err());
        assert!(try_backup_salt_for(Some(99)).is_err());

        #[allow(deprecated)]
        {
            assert_eq!(KdfVersion::from_u8(99), KdfVersion::Pbkdf2);
            assert_eq!(KdfVersion::from(99u8), KdfVersion::Pbkdf2);
            assert_eq!(backup_salt_for(Some(99)), LEGACY_MAJIK_MNEMONIC_SALT);
        }
    }

    #[test]
    fn kdf_profiles_are_purpose_specific_and_stable() {
        assert_eq!(
            ARGON2_PASSPHRASE_PARAMS,
            Argon2Params {
                mem_cost_kib: 65_536,
                time_cost: 3,
                parallelism: 4,
                output_len: 32,
            }
        );
        assert_eq!(
            ARGON2_MNEMONIC_PARAMS,
            Argon2Params {
                mem_cost_kib: 65_536,
                time_cost: 3,
                parallelism: 2,
                output_len: 32,
            }
        );
        assert_eq!(PBKDF2_PASSPHRASE_ITERATIONS, 250_000);
        assert_eq!(PBKDF2_MNEMONIC_ITERATIONS, 200_000);
    }
}
