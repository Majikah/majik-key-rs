# Majik Key Rust API Reference

This page maps the public API re-exported from src/lib.rs. Rustdoc comments and the compiler-checked public types remain authoritative for exact signatures and generic bounds. Generated crate documentation is available from [docs.rs](https://docs.rs/majik-key) after a release is published.

For working Rust examples, see the [Installation and Developer Guide](./INSTALLATION_GUIDE.md). For the TypeScript package, see [Majikah/majik-key](https://github.com/Majikah/majik-key).

## Crate and feature model

| Item | Description |
|---|---|
| Crate | majik-key |
| Library path | majik_key |
| Rust edition | 2021 |
| Minimum supported Rust | 1.89 |
| Default features | None |
| Optional feature | cli builds the majik-key and mjkkey binaries and their CLI dependencies |

The library API is synchronous. Applications using an async runtime should move expensive operations such as Argon2id derivation, account creation, unlock, and migration to an appropriate blocking worker.

## MajikKey

MajikKey is the account object. It stores public registry entries and passphrase-encrypted private-key material. The recovery mnemonic is used during derivation and is not retained as the account's live seed.

### Construction and import

| API | Description |
|---|---|
| MajikKey::generate_mnemonic(strength, language) | Generate a BIP-39 phrase. Strength 128 produces 12 words; strength 256 produces 24 words. |
| MajikKey::validate_mnemonic(mnemonic) | Validate a mnemonic using the account's supported BIP-39 rules. |
| MajikKey::create(mnemonic, passphrase, label, options) | Derive a new account with the four core keys plus requested additional keys. New accounts use Argon2id and are returned unlocked. |
| MajikKey::from_json(&document) | Validate safe account JSON. The returned account is locked. Legacy flat account JSON is supported where documented. |
| MajikKey::from_json_str(json) | Parse and validate JSON text into a locked account. |
| MajikKey::from_mjkkey(bytes) | Import a complete MJKKEY v1 artifact. The returned account is locked. |
| MajikKey::from_dangerous_json(&document) | Reconstruct an account from a dangerous document containing raw private material. Treat the input as plaintext secrets. |
| MajikKey::from_mnemonic_json(&document, passphrase, label, options) | Re-create an account from a plaintext mnemonic transport document. Returns unlocked. |
| MajikKey::from_mnemonic_json_str(json, passphrase, label, options) | Parse and import a plaintext mnemonic transport document. |
| MajikKey::import_from_mnemonic_backup(backup, mnemonic, passphrase, label, options) | Verify an encrypted mnemonic backup and derive a fresh account. |

MajikKeyCreateOptions controls the mnemonic language and additional KeyId values. The four core keys are always derived; keys is additive. MnemonicLanguage supports English, French, Spanish, Italian, Japanese, Korean, Czech, Portuguese, Simplified Chinese, and Traditional Chinese. The default language is English.

### State and metadata

| Getter / method | Description |
|---|---|
| id(), fingerprint() | Account identifier and SHA-256 fingerprint anchored to the X25519 public key. |
| public_key(), public_key_base64() | X25519 public-key material in raw wrapper and Base64 form. |
| label(), timestamp(), mnemonic_language() | Non-secret account metadata. |
| backup() | Encrypted mnemonic-verification backup associated with the account. |
| kdf_version(), is_argon2id(), is_fully_upgraded() | Account KDF and migration state. |
| is_locked(), is_unlocked() | Current in-memory secret state. |
| is_core_complete() | Whether the required core key set is present. |
| metadata() | A lightweight account summary without decrypted private keys. |
| update_label(new_label) | Update the non-secret display label. |
| update_passphrase(current, replacement) | Re-encrypt stored private-key blobs using a fresh salt and Argon2id. |
| migrate(passphrase) | Migrate a legacy PBKDF2 account to Argon2id without changing its passphrase. |

### Registry and key access

| API | Description |
|---|---|
| has_key(id), has_keys(ids) | Check for a stored key or derived view. |
| missing_keys(ids) | Return missing IDs; None selects the required core keys. |
| available_keys(family) | List available IDs, optionally filtered by KeyFamily. |
| list_keys() | Return non-secret KeyInfo metadata for available entries. |
| supported_keys() | Return identifiers this Rust crate can currently enable. |
| get_public_key(id) | Return detached public-key bytes; public reads work while locked. |
| get_private_key(id) | Return an owned SecretBytes copy. Requires an unlocked account. |
| get_keypair(id) | Return a borrowed MajikKeypair<'_> handle associated with the account. |
| compose_keypair(ids) | Create a detached, ordered MJKC v1 bundle from eligible stored keypairs. |

A MajikKeypair<'_> account handle borrows the account. Its public key is available while locked; private access requires the account to be unlocked. Rust's borrow checker prevents mutable account operations such as lock() while the borrowed handle is alive.

get_private_key() returns a zeroizing owned copy, not a reference into the account store. Caller-created copies and exports remain the caller's responsibility.

### Add keys and manage the lock

| API | Description |
|---|---|
| add_keys(ids, mnemonic, passphrase) | Derive missing keys only after validating the original mnemonic and vault passphrase. Requires an Argon2id account. |
| add_keypair(input, mnemonic, passphrase) | Add a standalone pair only after checking its complete key material against the account's mnemonic-derived output and authorizing the vault update. |
| lock() | Wipe store-owned decrypted secret buffers and lock the account. |
| unlock(passphrase) | Atomically decrypt and validate all supported stored private-key entries. Failure leaves the account locked. |
| verify(passphrase) | Verify the passphrase without unlocking or retaining decrypted key material. |
| with_auto_lock(operation) | Run a closure against an already-unlocked account, then lock it again, including when the closure panics. |

Do not return plaintext secret buffers or objects retaining secret access from a scoped auto-lock closure.

### Serialization and identity projections

| API | Description / security |
|---|---|
| to_json(), to_json_with(options) | Return safe account JSON containing encrypted private-key blobs. Legacy flat fields are included by default. |
| to_json_string(pretty) | Serialize the safe account JSON model. |
| to_mjkkey(), to_mjkkey_bytes() | Return complete MJKKEY binary bytes. Both methods lock the source account before serialization. |
| to_dangerous_json() | **Dangerous:** export raw, unencrypted private-key material. Requires an unlocked account. |
| to_mnemonic_json(mnemonic, passphrase) | **Sensitive:** create a plaintext mnemonic transport object; the optional passphrase is plaintext too. |
| export_mnemonic_backup(mnemonic) | Create the encrypted mnemonic-verification backup for an unlocked account. |
| to_contact(meta) | Create a public Majik Contact projection. |
| to_key_identity() | Legacy in-memory identity projection. Prefer registry accessors. |
| to_serialized_identity() | Create a compact identity projection for integrations. |
| to_majik_message_identity(user, options) | Create a Majik Message identity projection. |

Safe JSON and MJKKEY files are encrypted-at-rest account artifacts, but they are still sensitive. Dangerous JSON, mnemonic documents, and standalone private-key exports are plaintext credential-bearing values.

## Registry API

The following registry types and helpers are re-exported by the crate:

- KeyId: permanent namespaced algorithm identifiers. A known ID may still be reserved, unsupported, or unimplemented.
- KeyFamily: Classic, Pq, and Web3.
- CORE_KEYS: X25519, Ed25519, ML-KEM-768, and ML-DSA-87.
- KEY_ALGORITHMS: registry definitions for known identifiers.
- algorithm(id): obtain the registry definition for a known KeyId.
- get_algorithm(wire_id): look up by namespaced wire string.
- known_key_ids(family): list known IDs, including reserved and unsupported entries.
- enableable_key_ids(): list implemented stable and experimental IDs.
- resolve_requested_keys(ids): validate and normalize requested stored keys.
- KeyPurpose, KeyStatus, KeyKind, and KeyDerivation: registry metadata types.

Use MajikKey::supported_keys() or enableable_key_ids() at runtime rather than assuming every KeyId can be generated by this Rust version.

## MajikKeypair and standalone keypairs

MajikKeypair<'a> represents either a borrowed account-backed handle or an owned standalone import.

- Metadata: id, algorithm(), family(), purpose(), status(), kind(), and is_unlocked().
- Material access: public(), public_base64(), and private().
- Exports: to_json(), to_json_base64(), and to_cbor().
- Imports: from_json(), from_json_ref(), from_json_str(), from_json_value(), and from_cbor().

Standalone keypair JSON/Base64/CBOR exports contain plaintext private material. Imported standalone keypairs own private bytes in zeroizing storage. An imported pair passed to add_keypair() must match the destination account's original mnemonic derivation.

## MajikCompositeKeypair and MJKC

MajikKey::compose_keypair(&[KeyId]) creates a detached MJKC v1 bundle of independent keypairs. The bundle exposes:

- id(): descriptive identifier derived from ordered component IDs.
- algorithms(): ordered component identifiers.
- purposes() and purpose(): component purpose metadata.
- public() and private(): MJKC v1 public or private byte encoding.
- get_component(id): detached component material.
- destroy(), dispose(), and is_destroyed(): private-material lifecycle controls.

The private bundle contains plaintext private-key material. Destroy the bundle and wipe any caller-owned private copies after use. See [MJKC v1](./docs/MJKC_V1.md).

MJKC is not a signature/KEM combiner and is distinct from native RFC 10073 composite KeyId values.

## MajikKeyMJKKEY

The standalone codec validates and encodes the encrypted-at-rest .mjkkey account format:

- from_json(document): construct a validated artifact from the account JSON model.
- from_cbor(bytes): decode a deterministic CBOR payload without its outer header.
- from_bytes(bytes): decode and validate a complete MJKKEY container.
- to_json(): return a detached safe account snapshot.
- to_cbor(): encode only the payload.
- to_bytes(): encode the complete binary container.
- media_type() and file_extension(): return registered format metadata.

Parsing validates the container and account structure. It does not decrypt keys or unlock the resulting account. See [MJKKEY_SPEC.md](./MJKKEY_SPEC.md).

## MajikKeyBackup

The backup module creates and validates mnemonic recovery documents and can serialize JSON, MajikByte PNG, and ZIP forms.

- Constructors: create(params), from_json(value), from_json_str(text), from_png(bytes, codec), and from_zip(bytes, codec).
- Accessors: to_json(), id(), seed(), seed_phrase(), language(), and format_version().
- Serializers: to_png(codec), to_zip(codec, options), and suggested_file_name(label).

The recovery phrase inside these documents is plaintext. The crate exposes the PngCodec adapter interface rather than bundling a MajikByte PNG implementation. ZIP JSON backup support does not require a PNG codec.

## Experimental Web3 APIs

Web3 helpers are re-exported from the crate and available through the account API:

| Area | Examples |
|---|---|
| Bitcoin | has_bitcoin_keypair(), get_bitcoin_keypair_material(), get_bitcoin_wif(), derive_standard_bitcoin_from_mnemonic() |
| Ethereum | has_ethereum(), get_ethereum_address(), get_ethereum_keypair_material(), get_ethereum_private_key_hex() |
| Solana | has_solana_keypair(), get_solana_keypair_material(), get_solana_address() |

These APIs are experimental wallet/key-material integrations, not a wallet security certification. Private-material getters require appropriate unlocked state. See the README's [Experimental Web3 Support](./README.md#experimental-web3-support) section.

## Public types and errors

Important account types include MajikKeyCreateOptions, MajikKeyToJsonOptions, MajikKeyJson, MajikKeyDangerousJson, MajikKeyMetadata, MnemonicJson, MajikKeyIdentity, and SerializedIdentity.

Registry and keypair types include KeyAlgorithmDefinition, KeyInfo, KeyEntryJson, MajikKeypairJson, MajikKeypairBase64Json, MajikKeypairJsonInput, and MajikKeypairBytesInput.

Backup types include BackupSource, BackupSeed, CreateBackupParams, ToZipOptions, PngCodec, and BACKUP_FORMAT_VERSION.

Fallible operations return MajikKeyResult<T>, whose error type is MajikKeyError. Match on its variants when callers need programmatic handling; use Display for a concise user-facing message.

For exact parameter types, ownership, lifetimes, and overloads, consult the compiler-checked public declarations and Rustdoc.
