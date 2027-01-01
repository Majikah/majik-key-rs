# Installation and Developer Guide (Rust)

This guide covers the Rust crate, optional command-line interface, and common account workflows. Examples use the synchronous Rust API. Keep application-specific passphrase retrieval, encrypted file storage, and signing operations in your own secure integration layer.

## 1. Install the crate

Add Majik Key to your application's Cargo.toml after the desired release is available on crates.io:

~~~toml
[dependencies]
majik-key = "1.6"
~~~

For local development against a checkout, use a path dependency instead:

~~~toml
[dependencies]
majik-key = { path = "../majik-key-rs" }
~~~

The library has no default features. The optional CLI is not compiled unless you enable the cli feature.

## 2. Install or run the CLI (optional)

Install the published crate with its CLI feature:

~~~bash
cargo install majik-key --features cli
~~~

Or install from a repository checkout:

~~~bash
cargo install --path . --features cli
~~~

The binaries are named majik-key and mjkkey. Both invoke the same command-line interface. For commands, flags, automation, exit codes, and operational guidance, see [CLI_README.md](./CLI_README.md).

To run from a checkout without installing:

~~~bash
cargo run --features cli --bin majik-key -- --help
~~~

## 3. Generate a recovery phrase

A BIP-39 mnemonic is the root recovery credential from which account keys are derived. Anyone who obtains it can recreate the same account identity. Generate it locally and store it offline.

~~~rust
use majik_key::{MajikKey, MnemonicLanguage};

let mnemonic = MajikKey::generate_mnemonic(256, MnemonicLanguage::En)?;
// 256 bits of entropy produces a 24-word phrase.
assert!(MajikKey::validate_mnemonic(&mnemonic));
~~~

The crate supports English, French, Spanish, Italian, Japanese, Korean, Czech, Portuguese, Simplified Chinese, and Traditional Chinese. Use the same language when validating or restoring a phrase.

Do not log, print, or commit the mnemonic. The example deliberately omits output of the generated phrase.

## 4. Create an account

The passphrase encrypts stored private-key material. New accounts use Argon2id and are returned unlocked. The four core keypairs are always included: X25519, Ed25519, ML-KEM-768, and ML-DSA-87.

~~~rust
use majik_key::{
    KeyId, MajikKey, MajikKeyCreateOptions, MnemonicLanguage,
};

let mnemonic = MajikKey::generate_mnemonic(256, MnemonicLanguage::En)?;
let passphrase = obtain_passphrase_from_your_secret_manager();

let options = MajikKeyCreateOptions {
    keys: vec![KeyId::MlDsa65, KeyId::SlhDsaSha2_128s],
    ..Default::default()
};

let mut account = MajikKey::create(
    &mnemonic,
    &passphrase,
    Some("Application identity"),
    &options,
)?;

let fingerprint = account.fingerprint().to_owned();
let public_key = account.get_public_key(KeyId::MlDsa87)?;
account.lock();
# Ok::<(), majik_key::MajikKeyError>(())
~~~

obtain_passphrase_from_your_secret_manager() is an application placeholder. Do not hard-code a production passphrase. The keys option is additive; it does not replace the core set. Use MajikKey::supported_keys() to discover IDs the installed Rust version can actually derive.

## 5. Inspect keys and public material

Public-key operations and registry metadata are available while the account is locked:

~~~rust
use majik_key::{KeyFamily, KeyId};

let has_signing_key = account.has_key(KeyId::MlDsa87);
let missing_core = account.missing_keys(None);
let pq_keys = account.available_keys(Some(KeyFamily::Pq));
let inventory = account.list_keys();
let public = account.get_public_key(KeyId::MlDsa87)?;
# let _ = (has_signing_key, missing_core, pq_keys, inventory, public);
~~~

Do not assume every known KeyId is enabled. Reserved, unsupported, and unimplemented identifiers are present for registry compatibility but cannot necessarily be generated.

## 6. Unlock, use a secret, and lock

Private-key access requires an unlocked account. get_private_key() returns an owned SecretBytes value backed by zeroizing storage.

~~~rust
account.unlock(&passphrase)?;
let private_key = account.get_private_key(KeyId::MlDsa87)?;

// Pass &private_key directly to the cryptographic operation that needs it.
// Avoid converting it to an ordinary long-lived Vec or String.

drop(private_key);
account.lock();
~~~

A borrowed MajikKeypair handle is also available through get_keypair(). The handle borrows its account; the borrow checker prevents locking or mutating that account while the handle remains alive.

### Scoped automatic locking

with_auto_lock() requires an already-unlocked account and locks it again after the closure completes, including when the closure panics.

~~~rust
account.unlock(&passphrase)?;

let operation_result = account.with_auto_lock(|unlocked| {
    let private_key = unlocked.get_private_key(KeyId::MlDsa87)?;
    perform_your_signing_operation(message, &private_key)
})?;
~~~

perform_your_signing_operation represents an application-provided operation returning a value compatible with your chosen closure result. Do not return secret bytes or an object that retains secret access from the closure.

## 7. Save and restore safe account JSON

Regular account JSON contains encrypted private-key blobs, not decrypted private keys. It can be stored as an encrypted-at-rest account artifact, but should still be protected as sensitive data.

~~~rust
let json = account.to_json_string(true)?;
store_in_private_application_storage(&json)?;

let restored = MajikKey::from_json_str(&json)?;
// Imports are locked. Call restored.unlock(&passphrase) for private operations.
~~~

to_json() / to_json_string() retain legacy flat compatibility fields by default. Use to_json_with() and MajikKeyToJsonOptions { legacy: false } when a registry-only JSON representation is appropriate.

## 8. Export and import a native .mjkkey file

MJKKEY v1 is the portable binary account container. Its payload is deterministic CBOR and its encrypted private-key blobs are preserved as ciphertext.

~~~rust
let file_bytes = account.to_mjkkey()?;
// The source account is now locked, even if encoding failed.

let restored = MajikKey::from_mjkkey(&file_bytes)?;
// Parsing is structural only. The restored account remains locked.
~~~

See [MJKKEY_SPEC.md](./MJKKEY_SPEC.md) for framing, field mapping, limits, validation, and versioning.

## 9. Encrypted mnemonic-verification backup

An account's embedded mnemonic-verification backup is encrypted. An unlocked account can export a refreshed backup using its original mnemonic:

~~~rust
account.unlock(&passphrase)?;
let encrypted_backup = account.export_mnemonic_backup(&mnemonic)?;

let recovered = MajikKey::import_from_mnemonic_backup(
    &encrypted_backup,
    &mnemonic,
    &replacement_passphrase,
    Some("Recovered identity"),
    &MajikKeyCreateOptions::default(),
)?;
~~~

The import path verifies the backup and re-derives a fresh account under the replacement passphrase. It does not import plaintext private keys from the backup document.

## 10. JSON, PNG, and ZIP recovery documents

MajikKeyBackup creates and validates portable mnemonic backup documents. The contained mnemonic is plaintext and must be protected as a recovery credential.

- JSON is supported directly through from_json(), from_json_str(), and to_json().
- ZIP can contain a JSON backup and an informational README; PNG entries are included/read only when the host supplies a PngCodec.
- MajikByte PNG support is provided through the PngCodec trait. The Rust crate does not bundle a PNG codec.

Treat seed(), seed_phrase(), and to_json() as plaintext secret exports. Do not log them or persist them unencrypted.

## 11. Plaintext mnemonic transport documents

to_mnemonic_json() and from_mnemonic_json() are transport/recovery APIs, not safe encrypted account serialization. The object contains the recovery words and may include a plaintext passphrase. Use them only in a controlled, protected transfer flow.

## 12. Export and import standalone keypairs

MajikKeypair can represent a borrowed account-backed handle or an owned standalone pair. Standalone JSON, Base64 JSON, and CBOR exports include plaintext private material. Keep them out of logs, ordinary application state, issue reports, and unencrypted files.

An account accepts a standalone keypair through add_keypair() only after the supplied mnemonic reproduces the destination account identity and the complete imported keypair. The current passphrase authorizes the vault update. This operation requires an Argon2id account.

## 13. Add algorithms to an existing account

The account does not retain its original mnemonic. Adding keys therefore requires the original recovery phrase and current passphrase:

~~~rust
let added = account.add_keys(
    &[KeyId::MlDsa65, KeyId::SlhDsaSha2_128s],
    &mnemonic,
    &passphrase,
)?;
# let _ = added;
~~~

The operation checks mnemonic provenance and vault authorization before committing the new encrypted key entries. Migrate a legacy PBKDF2 account with migrate() before adding keys.

## 14. Change a passphrase or migrate a legacy account

~~~rust
account.update_passphrase(&current_passphrase, &new_passphrase)?;
account.migrate(&current_passphrase)?;
~~~

Passphrase rotation re-encrypts the supported stored secrets under a fresh salt and Argon2id. Migration upgrades legacy PBKDF2 protection without changing the passphrase. Both operations preserve atomic reseal behavior.

## 15. Dangerous JSON for controlled integrations

to_dangerous_json() exports raw unencrypted private-key material and requires an unlocked account. This is not a normal backup or storage format. Use it only when a trusted integration explicitly requires raw keys and you have a protected transfer and cleanup path.

Do not put dangerous JSON in application logs, telemetry, source control, support tickets, issue comments, or unencrypted storage.

## 16. Experimental Web3 key material

The crate exposes experimental Bitcoin, Ethereum, and Solana helpers. They are not enabled as wallet keys by default, and their availability depends on the registry entry and account contents. Consult the [README Web3 section](./README.md#experimental-web3-support) and API reference before using them with real assets.

## Security checklist

- [ ] Generate and validate mnemonics locally; store recovery phrases offline.
- [ ] Obtain passphrases from a protected secret manager or user input.
- [ ] Keep encrypted account files separate from the passphrase and mnemonic.
- [ ] Lock accounts as soon as secret operations complete.
- [ ] Keep secret bytes in SecretBytes / zeroizing storage where possible.
- [ ] Treat dangerous JSON, mnemonic documents, standalone keypair exports, private MJKC bundles, and backup seed accessors as plaintext credentials.
- [ ] Check supported_keys() and registry maturity before enabling algorithms.
- [ ] Review [SECURITY.md](./SECURITY.md) and algorithm-specific caveats before production use.
