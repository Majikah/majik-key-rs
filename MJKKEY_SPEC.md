# Majik Key Binary Format (MJKKEY) Specification

**Specification version:** 1.0  
**Container version:** 1  
**CBOR payload version:** 1  
**File extension:** .mjkkey  
**Registered media type:** application/vnd.majikah.mjkkey  
**Encoding:** Deterministic CBOR with native byte strings  
**Status:** Initial format specification

## 1. Purpose and design goals

MJKKEY is a portable, self-contained binary container for a MajikKey account. It stores the account's existing public-key registry, passphrase-encrypted private-key blobs, key-derivation metadata, and encrypted mnemonic-verification backup.

MJKKEY is designed to minimize storage and transport overhead while retaining the account's existing encryption and recovery behavior.

The format MUST:

- Encode its payload as one deterministic CBOR data item.
- Represent cryptographic binary material as native CBOR byte strings.
- Avoid Base64 and hexadecimal text representations for all binary fields in the file.
- Preserve the existing AES-256-GCM encrypted-at-rest private-key blobs.
- Never contain decrypted private-key material or a plaintext mnemonic.
- Produce a locked account after parsing.
- Lock the source MajikKey before any export serialization begins.

MJKKEY does not derive keys, encrypt account keys, rotate credentials, authenticate an account owner, or establish trust in an imported account. Those operations remain responsibilities of MajikKey and its caller.

## 2. Terminology

- **Container version** selects the outer binary framing.
- **Payload version** selects the CBOR account schema.
- **Key entry** is one stored, namespaced keypair in the MajikKey registry.
- **Encrypted secret** is the existing AES-256-GCM ciphertext stored by MajikKey.
- **Locked account** is an account whose in-memory private-key buffers have been purged by MajikKey.lock().

Container and payload versions are independent. MJKKEY v1 uses container version 1 and payload version 1.

## 3. Binary container

A complete MJKKEY file contains a fixed 12-byte header followed by exactly one CBOR payload.

### 3.1 Header layout

| Offset | Length | Type | Description |
|---:|---:|---|---|
| 0 | 6 | Raw bytes | ASCII magic identifier MJKKEY |
| 6 | 1 | uint8 | Container version, 0x01 |
| 7 | 1 | uint8 | Reserved flags; MUST be 0x00 |
| 8 | 4 | uint32, big-endian | CBOR payload length in bytes |
| 12 | N | Raw bytes | One deterministic CBOR payload |

The magic bytes are:

~~~text
4D 4A 4B 4B 45 59
~~~

The payload-length field excludes the 12-byte header. A file MUST contain exactly the declared number of payload bytes. Truncated payloads and trailing bytes MUST be rejected.

### 3.2 Version handling

| Container version | Encoding | Read | Write |
|---|---|---|---|
| 0x01 | Deterministic CBOR | Yes | Yes |

Readers MUST reject unknown container versions. Readers MUST NOT infer a version from the file extension or attempt a fallback decoder.

### 3.3 Size limits

- Maximum CBOR payload: 16 MiB.
- Maximum complete file: 16 MiB + 12 bytes.
- Maximum stored key entries: 64.
- Maximum key identifier length: 128 UTF-16 code units.
- Maximum public-key byte string: 16 KiB.
- Maximum encrypted-secret byte string: 16 KiB.
- Maximum CBOR nesting depth: 32.
- Maximum decoded CBOR item count: 100,000.

Implementations MUST enforce limits before allocating or traversing unbounded attacker-controlled structures.

## 4. CBOR encoding rules

MJKKEY v1 uses a restricted deterministic CBOR profile:

- Definite-length maps, arrays, byte strings, and text strings only.
- Map keys MUST be text strings.
- Map keys MUST be unique.
- Map keys MUST use deterministic ordering: shorter encoded key first, then bytewise lexicographic order of the complete encoded key.
- Integers MUST use the shortest valid CBOR encoding.
- Byte strings MUST be used for binary and cryptographic values.
- Text strings MUST contain valid UTF-8.
- Only unsigned/signed integers, text strings, byte strings, arrays, maps, booleans and null are supported.
- Semantic tags, floating-point values, undefined, indefinite-length items, reserved additional-information values, and non-text map keys are forbidden.
- The payload MUST contain exactly one top-level CBOR data item.

Readers MUST reject duplicate map keys, non-minimal integer/length encodings, non-deterministic map ordering, invalid UTF-8, unsupported CBOR types, cyclic or oversized object structures, and trailing CBOR items.

The CBOR map structure is intentionally independent of any JavaScript-specific object-record extensions.

## 5. Payload schema

The payload is one CBOR map with the following required fields:

| Field | CBOR type | Required | Description |
|---|---|---:|---|
| version | unsigned integer | Yes | Payload schema version; MUST equal 1 |
| id | byte string | Yes | 32-byte account identifier |
| fingerprint | byte string | Yes | 32-byte SHA-256 identity fingerprint |
| label | text string | Yes | User-editable account label; may be empty |
| salt | byte string | Yes | 32-byte passphrase KDF salt |
| backup | map | Yes | Encrypted mnemonic-verification backup |
| timestamp | text string | Yes | Account creation timestamp, ISO 8601 |
| kdfVersion | unsigned integer | Yes | Account KDF version: 1 = legacy PBKDF2, 2 = Argon2id |
| mnemonicLanguage | text string | Yes | BIP-39 mnemonic language identifier |
| keysVersion | unsigned integer | Yes | MajikKey key-registry schema version; v1 requires 1 |
| keys | array | Yes | Stored namespaced key entries |

The id and fingerprint fields are raw bytes, not Base64 text. The logical MajikKey API may continue to expose its existing Base64-compatible JSON model; conversion happens only at the MJKKEY boundary.

### 5.1 Key entries

Each item in keys is a CBOR map:

| Field | CBOR type | Required | Description |
|---|---|---:|---|
| id | text string | Yes | Namespaced Majik Key identifier |
| publicKey | byte string | Yes | Raw public key bytes |
| encryptedSecretKey | byte string | No | Existing AES-256-GCM encrypted secret blob |
| derivation | map | Yes | Key derivation metadata |
| createdAt | text string | No | Key-entry creation timestamp |

The derivation map contains:

| Field | CBOR type | Required | Description |
|---|---|---:|---|
| scheme | text string | Yes | Derivation scheme identifier |
| version | unsigned integer | Yes | Derivation recipe version |
| info | text string | No | HKDF context or recipe information |
| path | text string | No | Derivation path, when applicable |
| note | text string | No | Human-readable derivation note |

Key entries MUST have unique identifiers. The registry MUST contain classic:x25519 with a 32-byte public key. Implementations MUST preserve the registered key identifiers and their derivation metadata.

The encryptedSecretKey value is the complete existing MajikKey AES-GCM blob:

~~~text
[12-byte IV] || [ciphertext and 16-byte authentication tag]
~~~

MJKKEY does not alter the encryption algorithm, KDF parameters, IV placement, ciphertext, or passphrase semantics.

An absent encryptedSecretKey represents an entry that has public material only. It MUST remain absent rather than being encoded as null or an empty byte string.

### 5.2 Mnemonic-verification backup

The backup field is a CBOR map:

| Field | CBOR type | Required | Description |
|---|---|---:|---|
| id | byte string | No | 32-byte backup account identifier |
| iv | byte string | Yes | 12-byte AES-GCM IV |
| ciphertext | byte string | Yes | Encrypted mnemonic-verification payload, including its authentication tag |
| publicKey | byte string | Yes | 32-byte X25519 public key |
| fingerprint | byte string | Yes | 32-byte SHA-256 identity fingerprint |
| backupKdfVersion | unsigned integer | Yes | Backup KDF version, 1 or 2 |
| backupSaltVersion | unsigned integer | No | Mnemonic-backup salt generation, 1 or 2 |

The nested backup is stored as native CBOR fields. The Base64-encoded JSON representation used internally by current MajikKey releases MUST NOT be embedded unchanged in an MJKKEY file.

On import, the CBOR backup map is converted back into the existing internal backup representation so the established mnemonic recovery API remains usable.

The backup fingerprint MUST match the root fingerprint. The backup public key MUST match the classic:x25519 registry public key.

## 6. Binary representation requirements

All cryptographic and binary fields MUST be encoded as CBOR byte strings. This includes:

- Account id and fingerprint.
- Passphrase KDF salt.
- Every key entry publicKey.
- Every key entry encryptedSecretKey.
- Mnemonic backup id, when present.
- Mnemonic backup IV, ciphertext, public key, and fingerprint.

Implementations MUST NOT encode those values as Base64 strings, hexadecimal strings, integer arrays, or UTF-8 binary text.

Human-readable metadata remains CBOR text. Numeric fields remain CBOR integers.

MJKKEY does not compress the payload. Its space savings come from storing binary values directly, eliminating Base64 expansion, avoiding JSON syntax, and omitting redundant legacy flat key fields.

## 7. Export security requirements

MJKKEY is an encrypted-at-rest account format, not a dangerous/raw private-key export.

The following are mandatory:

1. MajikKey.toMJKKEY() MUST call MajikKey.lock() before obtaining or serializing account data.
2. MajikKey.toMJKKEYBytes() MUST enforce the same lock-before-serialization behavior.
3. Export MUST NOT call unlock().
4. Export MUST NOT serialize raw private keys, mnemonic words, passphrases, derived KDF keys, or decrypted backup plaintext.
5. The source MajikKey MUST remain locked after export.
6. If export fails after the lock operation, the source MUST remain locked.
7. Existing encryptedSecretKey blobs MUST be copied as ciphertext without decrypting or resealing them.

MajikKey.lock() zeroizes the live in-memory private-key buffers. Therefore, an export operation intentionally changes an unlocked source account into a locked account.

Import MUST reconstruct a locked MajikKey. Parsing a file MUST NOT attempt passphrase derivation or decrypt any key.

## 8. Decoding and validation

A conforming reader MUST perform the following steps:

1. Require at least the 12-byte header.
2. Validate the six-byte MJKKEY magic.
3. Require container version 0x01.
4. Require the reserved flags byte to equal zero.
5. Read the payload length as an unsigned big-endian uint32.
6. Reject zero-length and oversized payloads.
7. Require the complete file length to equal header length plus the declared payload length.
8. Decode exactly one deterministic CBOR item.
9. Validate the payload version and required fields.
10. Validate byte-string lengths, key count, key identifiers, duplicate entries, and derivation metadata.
11. Validate that classic:x25519 exists and has a 32-byte public key.
12. Validate the backup fingerprint and public key against the account identity.
13. Reconstruct the existing MajikKey JSON-compatible structure and delegate account validation to MajikKey.fromJSON().

A successful parse establishes structural validity only. It does not prove the account's provenance, owner identity, passphrase correctness, or trustworthiness. The caller MUST explicitly unlock the returned account before accessing secret-key operations.

## 9. TypeScript API

The public API is:

~~~ts
const file: Blob = key.toMJKKEY();
const bytes: Uint8Array = key.toMJKKEYBytes();

const imported: MajikKey = await MajikKey.fromMJKKEY(file);
~~~

Export methods synchronously return the complete binary artifact in a Blob or Uint8Array. Both methods lock the source account before serialization.

MajikKey.fromMJKKEY() accepts:

- Blob
- File
- Uint8Array
- ArrayBuffer

The parser returns a Promise because Blob and File inputs require asynchronous byte reading. Every returned MajikKey instance is locked.

The standalone MajikKeyMJKKEY codec exposes the following lower-level operations:

- fromJSON(document): construct a validated artifact from a MajikKey JSON-compatible snapshot.
- fromCBOR(bytes): decode a payload without the outer header.
- fromBytes(bytes): decode the complete binary container.
- from(input): asynchronously decode a Blob, File or binary input.
- toJSON(): return a detached JSON-compatible account snapshot.
- toCBOR(): encode only the CBOR payload.
- toBytes(): encode the complete MJKKEY container.
- toBlob(): return a Blob with the registered media type.

## 10. Compatibility and versioning

MJKKEY v1 stores the MajikKey registry schema version separately from the MJKKEY payload version.

The container version describes the outer framing and payload encoding. The payload version describes the MJKKEY root-map schema. The keysVersion value describes the MajikKey key-registry schema.

Readers MUST reject unsupported container, payload, and key-registry schema versions. They MUST NOT guess at a newer schema or silently reinterpret binary fields.

MJKKEY does not replace MajikKey.toJSON(), fromJSON(), dangerous JSON export, mnemonic backup, or individual keypair CBOR. Those existing APIs remain separate compatibility and interoperability surfaces.

Future incompatible wire changes require a new container or payload version. A future version MUST define its own binary field mappings and validation rules.

## 11. Security considerations

MJKKEY files contain encrypted private key material and account-recovery ciphertext. They are sensitive artifacts and MUST be protected from unauthorized access.

The file format does not provide an additional encryption layer around the account. Anyone with the file still needs the account passphrase to decrypt the private keys, but the file should nevertheless be stored and transmitted securely.

Applications MUST NOT treat the presence of a public key, valid header, valid CBOR payload, or matching fingerprint as proof of identity or authorization.

Applications MUST avoid logging complete MJKKEY file contents, encrypted key blobs, backup ciphertext, or passphrase material.

The account's existing KDF and AES-GCM configuration remains authoritative. MJKKEY does not lower KDF costs or bypass authentication.

## 12. MIME type and file extension

| Property | Value |
|---|---|
| Format name | MJKKEY |
| Extension | .mjkkey |
| Media type | application/vnd.majikah.mjkkey |
| Magic | ASCII MJKKEY |
| Header length | 12 bytes |
| Container version | 1 |
| Payload encoding | Deterministic CBOR |
| Maximum payload | 16 MiB |

The media type is emitted by MajikKeyMJKKEY.toBlob() and MajikKey.toMJKKEY().

## 13. Reference framing example

For a file containing a 1-byte CBOR payload, the outer header is:

~~~text
4D 4A 4B 4B 45 59   ; MJKKEY magic
01                  ; container version
00                  ; reserved flags
00 00 00 01         ; payload length = 1
F6                  ; CBOR null (framing example only, not a valid account)
~~~

The example illustrates only the header framing. A valid MJKKEY payload MUST be a complete account map satisfying every requirement in this specification.
