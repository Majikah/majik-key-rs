//! Portable .mjkkey account container, aligned with the TypeScript MJKKEY v1 codec.

mod cbor;
mod cbor_wire;
pub mod constants;
pub mod types;

pub use constants::*;
pub use types::*;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::types::MajikKeyJson;

use cbor::{decode_cbor, encode_cbor, CborValue};
use cbor_wire::{cbor_to_majik_key_json, majik_key_json_to_cbor};

/// A validated, portable .mjkkey binary artifact.
///
/// Parsing validates the container and account structure only. It never
/// decrypts the encrypted key blobs or unlocks a MajikKey.
#[derive(Debug, Clone)]
pub struct MajikKeyMJKKEY {
    document: MajikKeyJson,
}

impl MajikKeyMJKKEY {
    /// Construct a validated MJKKEY artifact from the regular account JSON model.
    pub fn from_json(document: &MajikKeyJson) -> MajikKeyResult<Self> {
        let payload = majik_key_json_to_cbor(document)?;
        let encoded = encode_cbor(&payload)?;
        let decoded = decode_cbor(&encoded)?;
        let normalized = cbor_to_majik_key_json(&decoded)?;
        Ok(Self {
            document: normalized,
        })
    }

    /// Decode a CBOR payload without the outer 12-byte MJKKEY header.
    pub fn from_cbor(input: &[u8]) -> MajikKeyResult<Self> {
        let decoded = decode_cbor(input)?;
        let document = cbor_to_majik_key_json(&decoded)?;
        Ok(Self { document })
    }

    /// Parse a complete MJKKEY binary container.
    pub fn from_bytes(input: &[u8]) -> MajikKeyResult<Self> {
        if input.len() < MJKKEY_HEADER_LENGTH {
            return Err(MajikKeyError::msg(
                "MJKKEY container is shorter than its fixed header",
            ));
        }
        if input.len() > MAX_MJKKEY_FILE_BYTES {
            return Err(MajikKeyError::msg(
                "MJKKEY file exceeds the maximum supported size",
            ));
        }
        if &input[..MJKKEY_MAGIC_LENGTH] != MJKKEY_MAGIC {
            return Err(MajikKeyError::msg("Invalid MJKKEY magic bytes"));
        }

        let version = input[MJKKEY_MAGIC_LENGTH];
        if version != MJKKEY_CONTAINER_VERSION {
            return Err(MajikKeyError::msg(format!(
                "Unsupported MJKKEY container version: {version}"
            )));
        }
        let flags = input[MJKKEY_MAGIC_LENGTH + 1];
        if flags != MJKKEY_RESERVED_FLAGS {
            return Err(MajikKeyError::msg(
                "MJKKEY reserved header byte must be zero",
            ));
        }

        let length_bytes: [u8; 4] = input[8..12]
            .try_into()
            .map_err(|_| MajikKeyError::msg("Malformed MJKKEY payload length"))?;
        let payload_len = u32::from_be_bytes(length_bytes) as usize;
        if payload_len == 0 {
            return Err(MajikKeyError::msg("MJKKEY CBOR payload must not be empty"));
        }
        if payload_len > MAX_MJKKEY_PAYLOAD_BYTES {
            return Err(MajikKeyError::msg(
                "MJKKEY CBOR payload exceeds the maximum supported size",
            ));
        }
        let expected_len = MJKKEY_HEADER_LENGTH + payload_len;
        if input.len() != expected_len {
            return Err(MajikKeyError::msg(format!(
                "MJKKEY payload length mismatch: header declares {payload_len} bytes, container contains {}",
                input.len().saturating_sub(MJKKEY_HEADER_LENGTH)
            )));
        }

        Self::from_cbor(&input[MJKKEY_HEADER_LENGTH..])
    }

    /// Return a detached MajikKey JSON-compatible snapshot.
    pub fn to_json(&self) -> MajikKeyJson {
        self.document.clone()
    }

    /// Encode only the deterministic CBOR payload.
    pub fn to_cbor(&self) -> MajikKeyResult<Vec<u8>> {
        let payload = majik_key_json_to_cbor(&self.document)?;
        encode_cbor(&payload)
    }

    /// Encode the complete 12-byte-header .mjkkey artifact.
    pub fn to_bytes(&self) -> MajikKeyResult<Vec<u8>> {
        let payload = self.to_cbor()?;
        if payload.is_empty() || payload.len() > MAX_MJKKEY_PAYLOAD_BYTES {
            return Err(MajikKeyError::msg(
                "MJKKEY CBOR payload exceeds the maximum supported size",
            ));
        }

        let payload_len = u32::try_from(payload.len())
            .map_err(|_| MajikKeyError::msg("MJKKEY payload length exceeds uint32"))?;
        let mut output = Vec::with_capacity(MJKKEY_HEADER_LENGTH + payload.len());
        output.extend_from_slice(MJKKEY_MAGIC);
        output.push(MJKKEY_CONTAINER_VERSION);
        output.push(MJKKEY_RESERVED_FLAGS);
        output.extend_from_slice(&payload_len.to_be_bytes());
        output.extend_from_slice(&payload);
        Ok(output)
    }

    pub fn media_type() -> &'static str {
        MJKKEY_MEDIA_TYPE
    }

    pub fn file_extension() -> &'static str {
        MJKKEY_FILE_EXTENSION
    }
}
