//! Small restricted deterministic-CBOR codec for the MJKKEY v1 profile.
//!
//! The implementation intentionally supports only the CBOR types admitted by
//! MJKKEY. Map keys are text strings and are sorted by deterministic encoded
//! key length, then bytewise lexicographic order.

use crate::core::error::{MajikKeyError, MajikKeyResult};
use super::constants::{
    MAX_MJKKEY_CBOR_DEPTH, MAX_MJKKEY_CBOR_ITEMS, MAX_MJKKEY_PAYLOAD_BYTES,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CborValue {
    Null,
    Bool(bool),
    UInt(u64),
    NInt(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(String, CborValue)>),
}

fn push_argument(out: &mut Vec<u8>, major: u8, value: u64) -> MajikKeyResult<()> {
    if value > u32::MAX as u64 {
        return Err(MajikKeyError::msg(
            "MJKKEY CBOR length or integer is out of range",
        ));
    }
    let prefix = major << 5;
    if value < 24 {
        out.push(prefix | value as u8);
    } else if value <= 0xff {
        out.push(prefix | 24);
        out.push(value as u8);
    } else if value <= 0xffff {
        out.push(prefix | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else {
        out.push(prefix | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    }
    Ok(())
}

fn encoded_text_key(key: &str) -> MajikKeyResult<Vec<u8>> {
    let bytes = key.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + 5);
    push_argument(&mut out, 3, bytes.len() as u64)?;
    out.extend_from_slice(bytes);
    Ok(out)
}

fn encode_value(
    value: &CborValue,
    out: &mut Vec<u8>,
    state: &mut usize,
    depth: usize,
) -> MajikKeyResult<()> {
    *state += 1;
    if *state > MAX_MJKKEY_CBOR_ITEMS {
        return Err(MajikKeyError::msg(
            "MJKKEY CBOR exceeds the maximum item count",
        ));
    }
    if depth > MAX_MJKKEY_CBOR_DEPTH {
        return Err(MajikKeyError::msg(
            "MJKKEY CBOR exceeds the maximum nesting depth",
        ));
    }

    match value {
        CborValue::Null => out.push(0xf6),
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::UInt(number) => push_argument(out, 0, *number)?,
        CborValue::NInt(number) => {
            if *number >= 0 {
                return Err(MajikKeyError::msg(
                    "MJKKEY negative CBOR integer must be less than zero",
                ));
            }
            let encoded = (-1_i128 - (*number as i128)) as u64;
            push_argument(out, 1, encoded)?;
        }
        CborValue::Bytes(bytes) => {
            push_argument(out, 2, bytes.len() as u64)?;
            out.extend_from_slice(bytes);
        }
        CborValue::Text(text) => {
            push_argument(out, 3, text.len() as u64)?;
            out.extend_from_slice(text.as_bytes());
        }
        CborValue::Array(items) => {
            if items.len() > MAX_MJKKEY_CBOR_ITEMS {
                return Err(MajikKeyError::msg(
                    "MJKKEY CBOR arrays must be bounded standard arrays",
                ));
            }
            push_argument(out, 4, items.len() as u64)?;
            for item in items {
                encode_value(item, out, state, depth + 1)?;
            }
        }
        CborValue::Map(entries) => {
            if entries.len() > MAX_MJKKEY_CBOR_ITEMS / 2 {
                return Err(MajikKeyError::msg(
                    "MJKKEY CBOR map exceeds the maximum item count",
                ));
            }

            let mut ordered = Vec::with_capacity(entries.len());
            for (key, value) in entries {
                if key == "__proto__" || key == "prototype" {
                    return Err(MajikKeyError::msg(
                        "MJKKEY CBOR map contains a forbidden property name",
                    ));
                }
                ordered.push((encoded_text_key(key)?, key, value));
            }
            ordered.sort_by(|left, right| {
                left.0
                    .len()
                    .cmp(&right.0.len())
                    .then_with(|| left.0.cmp(&right.0))
            });
            for pair in ordered.windows(2) {
                if pair[0].1 == pair[1].1 {
                    return Err(MajikKeyError::msg(
                        "MJKKEY CBOR map contains a duplicate key",
                    ));
                }
            }

            push_argument(out, 5, ordered.len() as u64)?;
            for (encoded_key, _key, value) in ordered {
                *state += 1; // A text map key is one CBOR item.
                if *state > MAX_MJKKEY_CBOR_ITEMS {
                    return Err(MajikKeyError::msg(
                        "MJKKEY CBOR exceeds the maximum item count",
                    ));
                }
                out.extend_from_slice(&encoded_key);
                encode_value(value, out, state, depth + 1)?;
            }
        }
    }

    if out.len() > MAX_MJKKEY_PAYLOAD_BYTES {
        return Err(MajikKeyError::msg(
            "MJKKEY CBOR payload exceeds the maximum supported size",
        ));
    }
    Ok(())
}

/// Encode one deterministic CBOR data item.
pub(crate) fn encode_cbor(value: &CborValue) -> MajikKeyResult<Vec<u8>> {
    let mut output = Vec::new();
    let mut items = 0usize;
    encode_value(value, &mut output, &mut items, 0)?;
    if output.is_empty() || output.len() > MAX_MJKKEY_PAYLOAD_BYTES {
        return Err(MajikKeyError::msg(
            "MJKKEY CBOR payload exceeds the maximum supported size",
        ));
    }
    Ok(output)
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
    items: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            offset: 0,
            items: 0,
        }
    }

    fn read_byte(&mut self) -> MajikKeyResult<u8> {
        let byte = self
            .bytes
            .get(self.offset)
            .copied()
            .ok_or_else(|| MajikKeyError::msg("Malformed MJKKEY CBOR: truncated input"))?;
        self.offset += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, length: usize) -> MajikKeyResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| MajikKeyError::msg("Malformed MJKKEY CBOR: length overflow"))?;
        if end > self.bytes.len() {
            return Err(MajikKeyError::msg(
                "Malformed MJKKEY CBOR: declared length exceeds input",
            ));
        }
        let value = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn read_argument(&mut self, additional: u8) -> MajikKeyResult<u64> {
        let value = match additional {
            0..=23 => additional as u64,
            24 => {
                let value = self.read_byte()? as u64;
                if value < 24 {
                    return Err(MajikKeyError::msg(
                        "MJKKEY CBOR payload is not deterministically encoded",
                    ));
                }
                value
            }
            25 => {
                let bytes: [u8; 2] = self
                    .read_exact(2)?
                    .try_into()
                    .map_err(|_| MajikKeyError::msg("Malformed MJKKEY CBOR argument"))?;
                let value = u16::from_be_bytes(bytes) as u64;
                if value <= 0xff {
                    return Err(MajikKeyError::msg(
                        "MJKKEY CBOR payload is not deterministically encoded",
                    ));
                }
                value
            }
            26 => {
                let bytes: [u8; 4] = self
                    .read_exact(4)?
                    .try_into()
                    .map_err(|_| MajikKeyError::msg("Malformed MJKKEY CBOR argument"))?;
                let value = u32::from_be_bytes(bytes) as u64;
                if value <= 0xffff {
                    return Err(MajikKeyError::msg(
                        "MJKKEY CBOR payload is not deterministically encoded",
                    ));
                }
                value
            }
            27 => {
                let bytes: [u8; 8] = self
                    .read_exact(8)?
                    .try_into()
                    .map_err(|_| MajikKeyError::msg("Malformed MJKKEY CBOR argument"))?;
                let value = u64::from_be_bytes(bytes);
                if value <= u32::MAX as u64 || value > 9_007_199_254_740_991 {
                    return Err(MajikKeyError::msg(
                        "MJKKEY CBOR integer exceeds the supported deterministic range",
                    ));
                }
                value
            }
            28..=31 => {
                return Err(MajikKeyError::msg(
                    "MJKKEY CBOR indefinite or reserved lengths are forbidden",
                ))
            }
            _ => unreachable!(),
        };
        if value > u32::MAX as u64 {
            return Err(MajikKeyError::msg(
                "MJKKEY CBOR length or integer is out of range",
            ));
        }
        Ok(value)
    }

    fn read_text(&mut self, length: usize) -> MajikKeyResult<String> {
        let bytes = self.read_exact(length)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|e| MajikKeyError::with_cause("Malformed MJKKEY CBOR: invalid UTF-8 text", e))
    }

    fn read_item(&mut self, depth: usize) -> MajikKeyResult<CborValue> {
        self.items += 1;
        if self.items > MAX_MJKKEY_CBOR_ITEMS {
            return Err(MajikKeyError::msg(
                "MJKKEY CBOR exceeds the maximum item count",
            ));
        }
        if depth > MAX_MJKKEY_CBOR_DEPTH {
            return Err(MajikKeyError::msg(
                "MJKKEY CBOR exceeds the maximum nesting depth",
            ));
        }

        let initial = self.read_byte()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;

        if major == 7 {
            return match additional {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                _ => Err(MajikKeyError::msg(
                    "MJKKEY CBOR simple values and floats are not supported",
                )),
            };
        }
        if major == 6 {
            return Err(MajikKeyError::msg(
                "MJKKEY CBOR semantic tags are not supported",
            ));
        }

        let length = self.read_argument(additional)? as usize;
        match major {
            0 => Ok(CborValue::UInt(length as u64)),
            1 => Ok(CborValue::NInt(-1 - length as i64)),
            2 => Ok(CborValue::Bytes(self.read_exact(length)?.to_vec())),
            3 => Ok(CborValue::Text(self.read_text(length)?)),
            4 => {
                if length > MAX_MJKKEY_CBOR_ITEMS {
                    return Err(MajikKeyError::msg(
                        "MJKKEY CBOR array exceeds the maximum item count",
                    ));
                }
                let mut items = Vec::with_capacity(length);
                for _ in 0..length {
                    items.push(self.read_item(depth + 1)?);
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                if length > MAX_MJKKEY_CBOR_ITEMS / 2 {
                    return Err(MajikKeyError::msg(
                        "MJKKEY CBOR map exceeds the maximum item count",
                    ));
                }
                let mut entries: Vec<(String, CborValue)> = Vec::with_capacity(length);
                for _ in 0..length {
                    let key = match self.read_item(depth + 1)? {
                        CborValue::Text(value) => value,
                        _ => {
                            return Err(MajikKeyError::msg(
                                "MJKKEY CBOR map keys must be safe text strings",
                            ))
                        }
                    };
                    if key == "__proto__" || key == "prototype" {
                        return Err(MajikKeyError::msg(
                            "MJKKEY CBOR map contains a forbidden property name",
                        ));
                    }
                    if entries.iter().any(|(existing, _)| existing == &key) {
                        return Err(MajikKeyError::msg(
                            "MJKKEY CBOR map contains a duplicate key",
                        ));
                    }
                    let value = self.read_item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(CborValue::Map(entries))
            }
            _ => Err(MajikKeyError::msg(
                "MJKKEY CBOR contains an unsupported major type",
            )),
        }
    }
}

/// Decode exactly one deterministic CBOR item and reject non-canonical forms.
pub(crate) fn decode_cbor(input: &[u8]) -> MajikKeyResult<CborValue> {
    if input.is_empty() {
        return Err(MajikKeyError::msg("MJKKEY CBOR input must not be empty"));
    }
    if input.len() > MAX_MJKKEY_PAYLOAD_BYTES {
        return Err(MajikKeyError::msg(
            "MJKKEY CBOR input exceeds the maximum supported size",
        ));
    }

    let mut reader = Reader::new(input);
    let value = reader.read_item(0)?;
    if reader.offset != input.len() {
        return Err(MajikKeyError::msg(
            "Malformed MJKKEY CBOR: trailing data after the top-level item",
        ));
    }

    let canonical = encode_cbor(&value)?;
    if canonical != input {
        return Err(MajikKeyError::msg(
            "MJKKEY CBOR payload is not deterministically encoded",
        ));
    }
    Ok(value)
}
