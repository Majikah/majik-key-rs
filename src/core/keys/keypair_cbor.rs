//! Strict deterministic CBOR codec for portable standalone keypairs.
//!
//! The map layout is shared with the TypeScript port:
//! { "id": text, "public": bytes, "private": bytes }.
//! The two-key form without "id" is accepted on import for namespace inference.

use std::collections::BTreeSet;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::types::SecretBytes;

pub(crate) const MAX_KEYPAIR_CBOR_BYTES: usize = 256 * 1024;
const MAX_KEYPAIR_MATERIAL_BYTES: usize = 64 * 1024;
const MAX_KEYPAIR_ID_BYTES: usize = 128;

pub(crate) struct DecodedKeypairCbor {
    pub id: Option<String>,
    pub public: Vec<u8>,
    pub private: SecretBytes,
}

fn push_len(out: &mut Vec<u8>, major: u8, len: usize) -> MajikKeyResult<()> {
    if len > u32::MAX as usize {
        return Err(MajikKeyError::msg(
            "Standalone keypair CBOR value is too large",
        ));
    }
    if len < 24 {
        out.push((major << 5) | len as u8);
    } else if len <= u8::MAX as usize {
        out.push((major << 5) | 24);
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push((major << 5) | 25);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push((major << 5) | 26);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    Ok(())
}

fn push_text(out: &mut Vec<u8>, value: &str) -> MajikKeyResult<()> {
    push_len(out, 3, value.len())?;
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn push_bytes(out: &mut Vec<u8>, value: &[u8]) -> MajikKeyResult<()> {
    push_len(out, 2, value.len())?;
    out.extend_from_slice(value);
    Ok(())
}

/// Encode a deterministic three-entry keypair CBOR map.
/// The returned buffer contains plaintext private key material.
pub(crate) fn encode(id: &str, public: &[u8], private: &[u8]) -> MajikKeyResult<SecretBytes> {
    if id.len() > MAX_KEYPAIR_ID_BYTES
        || public.is_empty()
        || public.len() > MAX_KEYPAIR_MATERIAL_BYTES
        || private.is_empty()
        || private.len() > MAX_KEYPAIR_MATERIAL_BYTES
    {
        return Err(MajikKeyError::msg(
            "Standalone keypair CBOR fields exceed their supported size limits",
        ));
    }
    let mut out = Vec::with_capacity(id.len() + public.len() + private.len() + 32);
    push_len(&mut out, 5, 3)?;
    // Canonical CBOR ordering by encoded key length, then bytewise.
    push_text(&mut out, "id")?;
    push_text(&mut out, id)?;
    push_text(&mut out, "public")?;
    push_bytes(&mut out, public)?;
    push_text(&mut out, "private")?;
    push_bytes(&mut out, private)?;
    Ok(zeroize::Zeroizing::new(out))
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    fn read_exact(&mut self, len: usize) -> MajikKeyResult<&'a [u8]> {
        if len > self.remaining() {
            return Err(MajikKeyError::msg("Truncated standalone keypair CBOR"));
        }
        let start = self.offset;
        self.offset += len;
        Ok(&self.bytes[start..self.offset])
    }

    fn read_byte(&mut self) -> MajikKeyResult<u8> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_len(&mut self, expected_major: u8) -> MajikKeyResult<usize> {
        let first = self.read_byte()?;
        let major = first >> 5;
        let additional = first & 0x1f;
        if major != expected_major {
            return Err(MajikKeyError::msg(
                "Invalid standalone keypair CBOR value type",
            ));
        }

        let len = match additional {
            n @ 0..=23 => n as usize,
            24 => {
                let n = self.read_byte()? as usize;
                if n < 24 {
                    return Err(MajikKeyError::msg(
                        "Non-canonical standalone keypair CBOR length",
                    ));
                }
                n
            }
            25 => {
                let b: [u8; 2] = self.read_exact(2)?.try_into().expect("length checked");
                let n = u16::from_be_bytes(b) as usize;
                if n <= u8::MAX as usize {
                    return Err(MajikKeyError::msg(
                        "Non-canonical standalone keypair CBOR length",
                    ));
                }
                n
            }
            26 => {
                let b: [u8; 4] = self.read_exact(4)?.try_into().expect("length checked");
                let n = u32::from_be_bytes(b) as usize;
                if n <= u16::MAX as usize {
                    return Err(MajikKeyError::msg(
                        "Non-canonical standalone keypair CBOR length",
                    ));
                }
                n
            }
            _ => {
                return Err(MajikKeyError::msg(
                    "Unsupported standalone keypair CBOR length encoding",
                ))
            }
        };
        Ok(len)
    }

    fn read_text(&mut self) -> MajikKeyResult<String> {
        let len = self.read_len(3)?;
        if len > MAX_KEYPAIR_ID_BYTES {
            return Err(MajikKeyError::msg(
                "Standalone keypair CBOR id exceeds the 128-byte limit",
            ));
        }
        let bytes = self.read_exact(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| MajikKeyError::msg("Invalid UTF-8 in standalone keypair CBOR"))
    }

    fn read_bytes(&mut self) -> MajikKeyResult<Vec<u8>> {
        let len = self.read_len(2)?;
        if len == 0 || len > MAX_KEYPAIR_MATERIAL_BYTES {
            return Err(MajikKeyError::msg(
                "Standalone keypair CBOR material must be non-empty and no larger than 64 KiB",
            ));
        }
        Ok(self.read_exact(len)?.to_vec())
    }
}

pub(crate) fn decode(bytes: &[u8]) -> MajikKeyResult<DecodedKeypairCbor> {
    if bytes.is_empty() || bytes.len() > MAX_KEYPAIR_CBOR_BYTES {
        return Err(MajikKeyError::msg(
            "Standalone keypair CBOR must be non-empty and no larger than 256 KiB",
        ));
    }

    let mut reader = Reader::new(bytes);
    let count = reader.read_len(5)?;
    if count != 2 && count != 3 {
        return Err(MajikKeyError::msg(
            "Standalone keypair CBOR must contain public, private and optional id",
        ));
    }

    let mut seen = BTreeSet::new();
    let mut id = None;
    let mut public = None;
    let mut private = None;

    for _ in 0..count {
        let name = reader.read_text()?;
        if !seen.insert(name.clone()) {
            return Err(MajikKeyError::msg(format!(
                "Duplicate \"{name}\" field in standalone keypair CBOR"
            )));
        }
        match name.as_str() {
            "id" => id = Some(reader.read_text()?),
            "public" => public = Some(reader.read_bytes()?),
            "private" => private = Some(zeroize::Zeroizing::new(reader.read_bytes()?)),
            _ => {
                return Err(MajikKeyError::msg(format!(
                    "Unknown \"{name}\" field in standalone keypair CBOR"
                )))
            }
        }
    }

    if reader.remaining() != 0 {
        return Err(MajikKeyError::msg(
            "Trailing data after standalone keypair CBOR",
        ));
    }

    let public = public.ok_or_else(|| {
        MajikKeyError::msg("Standalone keypair CBOR is missing public key material")
    })?;
    let private = private.ok_or_else(|| {
        MajikKeyError::msg("Standalone keypair CBOR is missing private key material")
    })?;
    Ok(DecodedKeypairCbor {
        id,
        public,
        private,
    })
}
