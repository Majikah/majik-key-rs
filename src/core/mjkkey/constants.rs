//! MJKKEY v1 container constants, aligned with the TypeScript implementation.

pub const MJKKEY_MAGIC: &[u8; 6] = b"MJKKEY";
/// Length of the fixed ASCII `MJKKEY` container signature in bytes.
pub const MJKKEY_MAGIC_LENGTH: usize = MJKKEY_MAGIC.len();
/// Supported outer binary-container version.
pub const MJKKEY_CONTAINER_VERSION: u8 = 0x01;
/// Current logical CBOR payload schema version.
pub const MJKKEY_PAYLOAD_VERSION: u32 = 1;
/// Reserved header byte; v1 requires every bit to remain zero.
pub const MJKKEY_RESERVED_FLAGS: u8 = 0x00;

/// [magic(6)][container-version(1)][reserved-flags(1)][payload-length(4, BE)][CBOR]
pub const MJKKEY_HEADER_LENGTH: usize = 12;

/// Media type assigned to complete MJKKEY account files.
pub const MJKKEY_MEDIA_TYPE: &str = "application/vnd.majikah.mjkkey";
/// Canonical file extension for a complete MJKKEY account file.
pub const MJKKEY_FILE_EXTENSION: &str = ".mjkkey";

/// Maximum encoded CBOR payload size, excluding the fixed header (16 MiB).
pub const MAX_MJKKEY_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Maximum complete container size, including its 12-byte header.
pub const MAX_MJKKEY_FILE_BYTES: usize = MJKKEY_HEADER_LENGTH + MAX_MJKKEY_PAYLOAD_BYTES;

/// Maximum number of stored key entries accepted by the v1 reader.
pub const MAX_MJKKEY_KEYS: usize = 64;
/// Maximum character count for a namespaced key identifier.
pub const MAX_MJKKEY_KEY_ID_CHARS: usize = 128;
/// Maximum public-key byte-string length accepted by the v1 reader.
pub const MAX_MJKKEY_PUBLIC_KEY_BYTES: usize = 16 * 1024;
/// Maximum encrypted-secret byte-string length accepted by the v1 reader.
pub const MAX_MJKKEY_ENCRYPTED_SECRET_BYTES: usize = 16 * 1024;
/// Maximum nested container depth accepted by the deterministic CBOR codec.
pub const MAX_MJKKEY_CBOR_DEPTH: usize = 32;
/// Maximum number of CBOR data items accepted by the deterministic codec.
pub const MAX_MJKKEY_CBOR_ITEMS: usize = 100_000;

/// Required byte length of a SHA-256 account fingerprint.
pub const MJKKEY_FINGERPRINT_BYTES: usize = 32;
/// Required byte length of the account KDF salt.
pub const MJKKEY_SALT_BYTES: usize = 32;
/// Required byte length of the account's X25519 public key.
pub const MJKKEY_X25519_PUBLIC_KEY_BYTES: usize = 32;
/// Required AES-GCM IV length for the embedded mnemonic-verification backup.
pub const MJKKEY_BACKUP_IV_BYTES: usize = 12;
