//! MJKKEY v1 container constants, aligned with the TypeScript implementation.

pub const MJKKEY_MAGIC: &[u8; 6] = b"MJKKEY";
pub const MJKKEY_MAGIC_LENGTH: usize = MJKKEY_MAGIC.len();
pub const MJKKEY_CONTAINER_VERSION: u8 = 0x01;
pub const MJKKEY_PAYLOAD_VERSION: u32 = 1;
pub const MJKKEY_RESERVED_FLAGS: u8 = 0x00;

/// [magic(6)][container-version(1)][reserved-flags(1)][payload-length(4, BE)][CBOR]
pub const MJKKEY_HEADER_LENGTH: usize = 12;

pub const MJKKEY_MEDIA_TYPE: &str = "application/vnd.majikah.mjkkey";
pub const MJKKEY_FILE_EXTENSION: &str = ".mjkkey";

pub const MAX_MJKKEY_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MJKKEY_FILE_BYTES: usize = MJKKEY_HEADER_LENGTH + MAX_MJKKEY_PAYLOAD_BYTES;

pub const MAX_MJKKEY_KEYS: usize = 64;
pub const MAX_MJKKEY_KEY_ID_CHARS: usize = 128;
pub const MAX_MJKKEY_PUBLIC_KEY_BYTES: usize = 16 * 1024;
pub const MAX_MJKKEY_ENCRYPTED_SECRET_BYTES: usize = 16 * 1024;
pub const MAX_MJKKEY_CBOR_DEPTH: usize = 32;
pub const MAX_MJKKEY_CBOR_ITEMS: usize = 100_000;

pub const MJKKEY_FINGERPRINT_BYTES: usize = 32;
pub const MJKKEY_SALT_BYTES: usize = 32;
pub const MJKKEY_X25519_PUBLIC_KEY_BYTES: usize = 32;
pub const MJKKEY_BACKUP_IV_BYTES: usize = 12;
