# RFC 10073 Composite ML-DSA Key Material

Majik Key provides three dedicated native composite signing-key identities aligned with [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html). Each composite identifier represents one logical algorithm-level keypair stored as one registry entry. It is not a reference to, or wrapper around, the account's standalone component keys.

## Supported composite identities

| Key ID | RFC 10073 algorithm | OID | Public-key encoding | Internal private material |
|---|---|---|---|---|
| pq:composite-ml-dsa-44-ed25519 | id-MLDSA44-Ed25519-SHA512 | 1.3.6.1.5.5.7.6.39 | 1,312-byte ML-DSA-44 public key || 32-byte Ed25519 public key; 1,344 bytes | 32-byte ML-DSA seed || 32-byte Ed25519 seed; 64 bytes |
| pq:composite-ml-dsa-65-ed25519 | id-MLDSA65-Ed25519-SHA512 | 1.3.6.1.5.5.7.6.48 | 1,952-byte ML-DSA-65 public key || 32-byte Ed25519 public key; 1,984 bytes | 32-byte ML-DSA seed || 32-byte Ed25519 seed; 64 bytes |
| pq:composite-ml-dsa-65-ecdsa-p256 | id-MLDSA65-ECDSA-P256-SHA512 | 1.3.6.1.5.5.7.6.45 | 1,952-byte ML-DSA-65 public key || 65-byte uncompressed P-256 point; 2,017 bytes | 32-byte ML-DSA seed || 32-byte P-256 scalar; 64 bytes |

The public component order is ML-DSA first, followed by the classical component. The private layouts shown are internal Majik Key account-store representations, not external private-key encodings.

## Independent component derivation and non-reuse

Each profile has its own permanent KeyId and domain-separated derivation labels. Component seeds are independently expanded from the BIP-39 account seed. The material is distinct from:

- Standalone pq:ml-dsa-44, pq:ml-dsa-65, and classic:ed25519 entries.
- The same mathematical component used in another composite profile.
- Any other native composite profile's component keys.

A composite is stored as one registry slot. Creating pq:composite-ml-dsa-65-ed25519 does not create or reuse the account's standalone ML-DSA-65 or Ed25519 slots. Selecting standalone component IDs separately creates separate standalone keypairs; it does not create a native composite.

## Create or add a composite key

New accounts can request one or more native composite identifiers:

~~~rust
use majik_key::{
    KeyId, MajikKey, MajikKeyCreateOptions, MnemonicLanguage,
};

let mnemonic = MajikKey::generate_mnemonic(256, MnemonicLanguage::En)?;
let options = MajikKeyCreateOptions {
    keys: vec![
        KeyId::CompositeMlDsa65EcdsaP256,
        KeyId::CompositeMlDsa65Ed25519,
    ],
    ..Default::default()
};

let mut account = MajikKey::create(
    &mnemonic,
    "obtain-this-from-a-secret-manager",
    Some("Composite signing identity"),
    &options,
)?;

let public_key = account.get_public_key(KeyId::CompositeMlDsa65EcdsaP256)?;
# let _ = public_key;
# Ok::<(), majik_key::MajikKeyError>(())
~~~

An existing Argon2id account can add a composite identifier with the original recovery phrase and current vault passphrase:

~~~rust
account.add_keys(
    &[KeyId::CompositeMlDsa65EcdsaP256],
    &mnemonic,
    &passphrase,
)?;
~~~

Use has_key(), available_keys(), or list_keys() to inspect the account registry. The composite appears as one stored entry.

## Account-store representation is not PKCS#8

The 64-byte private layout is an internal Majik Key account-store representation:

- Ed25519 profiles: ML-DSA seed || Ed25519 seed.
- P-256 profile: ML-DSA seed || raw P-256 scalar.

It is not a DER PrivateKeyInfo or OneAsymmetricKey, and must not be copied into PKCS#8 unchanged. Likewise, the public byte concatenation is not automatically a complete external SubjectPublicKeyInfo or certificate representation. A protocol adapter must construct the exact RFC 10073 structures required by its target protocol.

Majik Key manages deterministic key derivation and account custody. It does not by itself issue X.509 certificates, generate CSRs, or implement CMS/PAdES.

## Private-material handling in Rust

Rust's SecretBytes alias uses Zeroizing<Vec<u8>>. Account-owned decrypted secrets and returned secret copies are wiped when their zeroizing buffers are dropped, subject to the limits of the compiler, allocator, operating system, and runtime environment.

- Temporary component seed and derivation buffers must remain in zeroizing storage.
- get_private_key(id) returns an owned zeroizing copy and requires an unlocked account.
- A MajikKeypair<'_> handle borrows its account. Rust prevents the account from being mutably locked while that handle remains alive.
- lock() wipes store-owned decrypted secret buffers. It cannot erase caller-created copies.
- Standalone keypair JSON, Base64 JSON, CBOR, and private MJKC output are plaintext private-key exports.

Prefer short-lived private copies, pass them by reference to the operation that needs them, and drop them promptly. Do not return secret bytes or secret-retaining values from a scoped operation that is intended to lock the account afterward.

MajikKey::with_auto_lock() requires an already-unlocked account and locks it after the closure completes, including during panic unwinding. Its return value is controlled by the caller; returning private material defeats the intended scope boundary.

## Validation boundary

A valid account entry establishes structural and keypair correspondence under this crate's validator. It does not establish that a particular CSR, X.509 certificate, CMS implementation, PAdES profile, signature provider, or third-party validator supports the composite algorithm.

The consuming PKI/signature layer must independently implement and test the corresponding RFC 10073 and related encoding/verification rules. Do not describe the presence of a composite KeyId as proof of complete end-to-end protocol interoperability.
