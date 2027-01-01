# Cryptographic agility and compatibility contract

This document defines the compatibility rules for the Rust Majik Key crate. It is aligned with the TypeScript implementation in [Majikah/majik-key](https://github.com/Majikah/majik-key), but Rust-specific memory and ownership guarantees are described separately. It complements [SECURITY.md](./SECURITY.md); it does not define a wire protocol for Majik Signature, Majik Message, or another consumer.

## Permanent identifiers and derivation recipes

A `KeyId` is a permanent identifier for one algorithm and role. Never reuse an ID for a different algorithm, standardized successor, parameter set, or semantic purpose. Algorithm names preserve provenance: Round-3 Falcon is not FN-DSA, and a future FIPS 206 implementation must use its own ID and registry definition.

A derivation record is also an immutable recipe. Changes to seed expansion, domain-separation strings, HKDF inputs, paths, parameter sets, or output interpretation require a new derivation version and known-answer vectors. Do not change an existing user's mnemonic-to-key output as a side effect of adding another algorithm.

For known IDs, imports validate the derivation scheme, version, info, and path against this crate's registry. Human-readable notes and unknown extension fields are not cryptographic recipe identifiers. IDs unknown to this version are retained as opaque records for forward-compatible round trips; this crate does not claim to validate or operate on their key material.

## Independent version boundaries

The persisted formats have separate version boundaries. Do not infer one version from another.

| Boundary | Governs | Reader requirement |
|---|---|---|
| Account KDF version | Vault-key derivation | Accept supported explicit values only; an absent legacy field follows its documented legacy default |
| Backup KDF version | Mnemonic-backup decryption | Reject unsupported explicit values; retain only documented missing-version behavior |
| Backup salt version | Mnemonic-backup salt selection | Missing means legacy generation 1; accept generations 1 and 2 only |
| Key derivation scheme/version | Algorithm-specific key generation | Keep existing recipes immutable; use a new version for a changed recipe |
| `keysVersion` | JSON key-registry schema | Reject unsupported explicit schema versions |
| MJKKEY container version | Outer binary framing | Reject unsupported versions and malformed lengths |
| MJKKEY payload version | CBOR payload schema | Reject unsupported versions; never guess a decoder |

Unknown explicit version values must not silently select PBKDF2, a legacy salt, or a guessed decoder.

## KDF profiles are compatibility commitments

A KDF version identifies a complete derivation profile in its purpose-specific context, not merely the primitive name. The following parameters are frozen for the current persisted formats:

| Profile | Primitive and parameters | Status |
|---|---|---|
| Legacy passphrase | PBKDF2-HMAC-SHA-256, 250,000 iterations | Read-only compatibility |
| Legacy mnemonic backup | PBKDF2-HMAC-SHA-256, 200,000 iterations, legacy mnemonic salt | Read-only compatibility |
| Vault passphrase v2 | Argon2id v1.3, 64 MiB, 3 passes, 4 lanes, 32-byte output | Current |
| Mnemonic backup v2 | Argon2id v1.3, 64 MiB, 3 passes, 2 lanes, 32-byte output, current backup salt generation | Current |

The purpose-specific Argon2id parameter records are deliberately separate and guarded by regression tests. Never change memory cost, time cost, parallelism, output length, primitive version, or salt construction in place. A parameter change requires a new explicit persisted profile/version, a legacy reader, a migration plan, and known-answer vectors consumed by both language implementations.

The explicit compatibility helpers that retain historical fallback behavior (`KdfVersion::from_u8` and `backup_salt_for`) are deprecated. The legacy `From<u8>` trait conversion remains for source compatibility and retains its historical fallback, so it must not be used for untrusted serialized metadata. Security-sensitive parsing in this crate uses `try_from_u8` and `try_backup_salt_for`.

## Account identity and keypair integrity

The account fingerprint is the SHA-256 digest of the registered X25519 public key. Imports reject a fingerprint that does not identify that key. When a duplicated top-level `publicKey` field is present, it must match the registry's X25519 public key. A record's `id` remains a separate record identifier and is not forced to equal the cryptographic fingerprint.

Before decrypted supported key material is committed to an unlocked store, the crate validates its relationship to the associated public key using the native algorithm operation (for example public-key derivation, KEM encapsulation/decapsulation, or a sign/verify challenge). Secret attachment follows the same validate-before-commit rule. Failed validation leaves the store locked and does not partially attach a batch of secrets.

A future or Rust-unimplemented key entry is not interpreted as an implemented algorithm. It remains opaque and round-trippable; consumers must not mistake preservation for cryptographic validation or support.

## Secret lifetime and runtime behavior

Owned secret buffers use `zeroize::Zeroizing` where the library controls their lifetime. Unlock, secret attachment, and related state transitions stage owned material before committing it. This reduces accidental retention and makes failure paths predictable.

Zeroization is best-effort, not forensic erasure. Rust cannot guarantee removal of compiler-created copies, registers, upstream cryptographic-library temporaries, allocator remnants, swap, or snapshots. Callers must still protect process memory, avoid logging secrets, and drop their own exported secret copies promptly. See the limitations in [SECURITY.md](./SECURITY.md).

## Encryption envelope and protocol boundaries

The existing account blob format remains `IV(12) || AES-256-GCM ciphertext` and continues to use the legacy empty-AAD behavior. This PR does not silently change the interpretation of existing ciphertext.

Authenticating account identity, key ID, derivation metadata, and KDF profile as AES-GCM AAD requires a separately versioned envelope implemented in both TypeScript and Rust. That migration must ship with legacy readers and shared cross-language vectors for both old and new formats. Do not add AAD to only one implementation or reinterpret existing blobs.

The X25519 primitive rejects an all-zero shared-secret result. A consuming protocol must still apply a reviewed KDF and bind the derived key to its complete transcript, participants, roles, algorithm negotiation, and intended purpose. The presence of classical and post-quantum keys in one account does not itself create a hybrid protocol. Hybrid combiners and downgrade protection belong to a precisely specified, reviewed consuming protocol; do not concatenate or XOR raw secrets ad hoc.

## Cross-language release gate

Rust and TypeScript changes to key IDs, derivation recipes, KDF profiles, backup compatibility, or serialized formats must be accompanied by the same machine-readable known-answer and adversarial fixtures. At minimum, vectors should cover:

- mnemonic and seed-to-key outputs for every implemented stable key ID;
- every derivation scheme/version and purpose-specific KDF profile;
- legacy and current backup KDF/salt combinations, including unsupported versions;
- regular JSON, dangerous JSON, registry metadata, and MJKKEY import/export;
- public/private substitution, malformed lengths, ciphertext tampering, and unknown opaque entries.

A change to a cross-language invariant is not complete until both implementations consume the same vectors. Rust-only changes must not alter the shared persisted bytes or derivation outputs.

## Repository and release controls

The CI and release workflows pin third-party GitHub Actions to immutable commit revisions. CI runs formatting, strict Clippy, the full workspace test suite with all features and the lockfile, and documentation generation.

Repository branch protection, required status checks, force-push restrictions, release/tag permissions, and independent cryptographic review are administrative controls outside the source changes in this pull request. They must be configured and verified by a repository administrator; a successful CI run is not a substitute for those controls or for an independent audit.


## Rust-specific implementation notes

- The cryptographic core is compiled with unsafe Rust forbidden. Unsafe terminal-mode handling is isolated in the optional Unix CLI and is not used by key derivation, key validation, or vault storage.
- Store internals are private and expose read-only borrows. Secret values crossing ownership boundaries use `Zeroizing` owned buffers; JavaScript private fields and typed-array defensive copies are not mechanically reproduced.
- The Rust port preserves TypeScript-created Round-3 Falcon records as opaque data only. It does not decrypt or expose Falcon private keys, cannot validate their public/private correspondence, and blocks resealing when encrypted opaque records are present. TypeScript remains the compatible Falcon reader/writer until Rust gains matching validation.
- The locked dependency graph requires Rust 1.89; CI tests this MSRV as well as current stable.
- Mnemonic-backup import binds authenticated plaintext and public metadata to the mnemonic-derived X25519 identity and rejects contradictory PBKDF2/current-salt metadata. Existing account ciphertext framing and legacy empty-AAD behavior remain unchanged.


## Rust opaque-key compatibility boundary

The Rust port preserves bounded, canonically encoded records for unknown,
reserved, and not-yet-implemented namespaces without interpreting their
cryptographic contents. In particular, TypeScript-created Round-3 Falcon
records remain opaque in Rust: they are not decrypted, exposed as usable key
slots, or treated as having passed keypair correspondence validation. Any
encrypted opaque record prevents Rust passphrase rotation/resealing, so a
downgrade or cross-language round trip cannot silently destroy material that
this implementation cannot validate and re-encrypt safely. The TypeScript
implementation remains the compatible Falcon reader/writer until Rust gains
the same validated key-format support.


## Generic ordered keypair bundles (MJKC v1)

MJKC v1 is a transport container for an ordered set of independently stored
keypairs. It is not an algorithm family, a registry entry, or a cryptographic
combiner. Components retain their own registered algorithms and purposes.

The Rust API accepts 2–64 requested IDs, removes duplicates by first
occurrence, and requires 2–16 distinct keys to be present as stored,
implemented, stable/experimental, non-wallet entries on an unlocked account.
Derived wallet views and native RFC 10073 composite KeyId entries cannot be
nested. The detached MajikCompositeKeypair owns zeroizing private material
and emits separate public/private MJKC v1 encodings.

This distinction is intentional:

- A native RFC 10073 composite KeyId is one registered algorithm profile,
  with protocol-defined composite public/private component semantics and its
  own account-store derivation.
- MJKC wraps several separately registered keypairs in one ordered
  length-delimited file representation. It does not combine their operations,
  secrets, or security properties.

MJKC private output contains plaintext secrets. It is not PKCS#8, SPKI,
OneAsymmetricKey, CMS, PAdES, or an X.509 object. No signature, KEM,
key-agreement, transcript-binding, or downgrade-protection combiner is
implemented by this container. See docs/MJKC_V1.md.
