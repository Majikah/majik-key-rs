# Cryptographic Agility — Rust Port

This document records the cryptographic compatibility contracts of majik-key-rs. The TypeScript implementation is the interoperability reference; changes to algorithms, parameters, serialized metadata, or byte formats must be coordinated with Majikah/majik-key.

## Frozen profiles

| Purpose | Version | Primitive | Parameters / compatibility |
|---|---:|---|---|
| Vault | 1 | PBKDF2-HMAC-SHA-256 | 250,000 iterations; legacy read-only |
| Vault | 2 | Argon2id | 64 MiB memory, 3 iterations, 4 lanes, 32-byte output |
| Mnemonic backup | 1 | PBKDF2-HMAC-SHA-256 | 200,000 iterations; legacy backup read |
| Mnemonic backup | 2 | Argon2id | 64 MiB memory, 3 iterations, 2 lanes, 32-byte output |

KDF identifiers are strict. An omitted legacy KDF field uses the format's documented default; an explicit unknown value is rejected. It must never silently map to PBKDF2 or another older profile.

KDF parameter changes require a new profile/version identifier, migration/read compatibility, TypeScript and Rust updates, and shared known-answer vectors. Never change an existing profile in place.

## Existing encrypted data formats

- Per-key vault blobs retain the established wire format: 12-byte AES-256-GCM nonce followed by ciphertext and the 16-byte authentication tag.
- The current format does not use associated authenticated data (AAD). This PR intentionally does not alter that format; a future AAD-bound envelope requires a new explicit version, compatibility readers, coordinated TypeScript/Rust changes, and shared test vectors.
- Mnemonic backup salt generations remain versioned: missing/1 denotes the legacy salt; 2 denotes the current salt. Unknown explicit versions fail closed.
- The key-registry schema is currently version 1. Unknown, zero, or unsupported explicit schema versions are rejected. Legacy documents without a registry version keep their documented legacy interpretation.

## Rust-specific implementation choices

- Core source forbids unsafe Rust. The optional Unix CLI uses a small, isolated unsafe terminal API to disable echo while reading secrets; this code is outside the cryptographic core.
- Store internals are private and secret access is primarily via immutable borrows. Where secret ownership crosses an API boundary, use Zeroizing owned buffers. Do not copy JavaScript's private-field/typed-array implementation literally.
- Unlock, dangerous-secret attachment, and reseal validate managed keypair correspondence before committing state. Staging is used so validation/decryption failures leave the store unchanged or locked.
- Unsupported registry namespaces are retained as bounded opaque records; re-encryption is refused while opaque encrypted records exist because this version cannot safely reinterpret them.
- Falcon is a deliberate interoperability exception: the Rust port can preserve and decrypt TypeScript-created Falcon records but cannot validate their Round-3 public/private relationship or derive/add Falcon records. A successful Falcon decrypt is not evidence of keypair consistency.

## Agility requirements for future work

1. Preserve the current TypeScript/Rust known-answer vectors and add vectors for every new algorithm/profile before enabling writes.
2. Use explicit, fail-closed version dispatch for KDFs, registry schemas, backups, and future encryption envelopes.
3. Keep legacy readers only for documented formats; all new writes use the current profile.
4. Never silently reinterpret an unknown algorithm, derivation scheme, KDF identifier, salt generation, or ciphertext envelope.
5. Coordinate format changes across both repositories rather than introducing a Rust-only wire-format migration.
