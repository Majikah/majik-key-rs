# Classical algorithms and keypair composition

## Purpose

Majik Key's classic namespace provides deterministic keypairs for conventional signing and key-agreement integrations. Every algorithm has a permanent namespaced KeyId and an explicit registry entry. New derivation contexts must not change existing account outputs.

This guide describes the Rust 1.6.0 implementation. Registry maturity can differ from the TypeScript implementation where the Rust provider or review status differs. See [1.6.0 key algorithm profiles](./KEY_ALGORITHM_PROFILES_1.6.0.md) for deterministic byte layouts and cross-language vectors.

## Classical algorithm registry

| Key ID | Standard / curve | Purpose | Rust registry maturity |
|---|---|---|---|
| classic:x25519 | RFC 7748 | Key agreement | Stable; core |
| classic:ed25519 | RFC 8032 | Signature | Stable; core |
| classic:ed448 | RFC 8032 | Signature | Experimental |
| classic:x448 | RFC 7748 | Key agreement | Experimental |
| classic:ecdsa-p256 | FIPS 186-5 / secp256r1 | Signature | Stable |
| classic:ecdsa-p384 | FIPS 186-5 / secp384r1 | Signature | Stable |
| classic:ecdsa-p521 | FIPS 186-5 / secp521r1 | Signature | Stable |
| classic:ecdsa-secp256k1 | SEC 2 | Signature | Experimental |
| classic:ecdsa-brainpool-p256r1 | RFC 5639 | Signature | Experimental |
| classic:ecdsa-brainpool-p384r1 | RFC 5639 | Signature | Experimental |
| classic:ecdsa-brainpool-p512r1 | RFC 5639 | Signature | Experimental |
| classic:rsa-2048 | RFC 8017, exponent 65537 | Signature | Experimental |
| classic:rsa-3072 | RFC 8017, exponent 65537 | Signature | Experimental |
| classic:rsa-4096 | RFC 8017, exponent 65537 | Signature | Experimental |

DSA/DSS, RSA below 2048 bits, SHA-1/MD5 signature profiles, and obsolete curves are not offered for new key generation.

## Deterministic derivation

The BIP-39 seed is expanded through algorithm-specific, domain-separated derivation contexts. Existing X25519 and Ed25519 recipes are compatibility contracts and must not be silently altered. New algorithms use distinct contexts based on their permanent KeyId.

The Rust implementation uses three main deterministic profile approaches:

- NIST ECDSA P-256, P-384, and P-521 use the C2SP deterministic key-generation procedure based on HMAC_DRBG-SHA-256, including curve-specific personalization and valid scalar selection.
- Ed448, X448, secp256k1, and Brainpool profiles use their registered seeded-key-generation contexts and pinned Rust providers.
- RSA profiles use deterministic HMAC_DRBG-SHA-256 candidate generation, two primes, public exponent 65537, and strict PKCS#1 DER material. RSA remains experimental; the big-integer and prime-generation path is variable-time and computationally expensive.

The exact info strings, fixed seed sizes, output encodings, and scalar-selection rules are frozen in the [profile matrix](./KEY_ALGORITHM_PROFILES_1.6.0.md). Do not replace rejection sampling with modulo reduction or substitute random key generation for a deterministic profile.

A deterministic key derived from a mnemonic cannot contain more entropy than the mnemonic and its derivation inputs. Choose a recovery phrase with sufficient entropy for the intended use.

## X.509 and PKI integration notes

The registry provides key material and purpose metadata. It does not issue certificates, generate CSRs, or automatically encode SubjectPublicKeyInfo. Consumers must apply the standard AlgorithmIdentifier and public-key/private-key encodings required by the target PKI protocol.

- NIST ECDSA public keys are stored as uncompressed SEC1 points; account private material is a fixed-width scalar.
- RSA account public/private material uses PKCS#1 DER. An X.509 layer must wrap it using the required standards-defined structures.
- X448 is for key agreement and cannot sign a certificate request.
- An algorithm's presence in the key registry does not imply that a separate signing, certificate, CMS, or PAdES implementation supports it.

No profile in this guide is a claim of FIPS 140 validation or independent cryptographic certification.

## Compose independent keypairs

MajikKey::compose_keypair() packages multiple independent, already stored keypairs into an ordered MJKC v1 container. It is a transport container; it does not create a new persistent KeyId.

~~~rust
use majik_key::{KeyId, MajikKey, MajikKeyCreateOptions, MnemonicLanguage};

let mnemonic = MajikKey::generate_mnemonic(256, MnemonicLanguage::En)?;
let options = MajikKeyCreateOptions {
    keys: vec![KeyId::MlDsa65, KeyId::SlhDsaSha2_128s],
    ..Default::default()
};
let mut account = MajikKey::create(
    &mnemonic,
    "use-a-secret-manager-in-production",
    Some("Signing identity"),
    &options,
)?;

let mut bundle = account.compose_keypair(&[
    KeyId::MlDsa65,
    KeyId::SlhDsaSha2_128s,
    KeyId::MlDsa65, // duplicate is removed after its first occurrence
])?;

assert_eq!(
    bundle.algorithms(),
    &[KeyId::MlDsa65, KeyId::SlhDsaSha2_128s]
);

let public_bundle = bundle.public()?;
let private_bundle = bundle.private()?; // SecretBytes; plaintext private material

// Use private_bundle only in the consuming protocol, then drop or explicitly wipe it.
drop(private_bundle);
bundle.destroy();
account.lock();
# Ok::<(), majik_key::MajikKeyError>(())
~~~

The passphrase in the example is a placeholder only. Obtain production passphrases from a secure input or secret-management system.

### Composition rules

- The API accepts 2–64 requested IDs and removes duplicates by first occurrence.
- Two through sixteen distinct components are required after de-duplication.
- Every component must be present, stored, implemented, and stable or experimental.
- The account must be unlocked to compose the bundle.
- Wallet-purpose entries, derived-only views, missing IDs, unsupported IDs, and native RFC 10073 composite IDs are rejected.
- The caller's order is preserved in both the bundle metadata and encoded component records.
- public() returns the public MJKC encoding. private() returns a zeroizing SecretBytes buffer containing plaintext private material.
- The resulting MajikCompositeKeypair is detached from the source account. Locking the account does not invalidate the bundle. Call destroy() / dispose() when finished.

See [MJKC v1](./MJKC_V1.md) for the exact binary format, limits, and security considerations.

### Native composite KeyIds are different

The registry also contains native RFC 10073 identities, including ML-DSA-44 + Ed25519, ML-DSA-65 + Ed25519, and ML-DSA-65 + ECDSA P-256. Each native composite is one independently derived and stored algorithm. It is not a generic MJKC bundle of the account's standalone component keys.

A native composite cannot be nested inside a generic MJKC bundle. See [RFC 10073 Composite ML-DSA Key Material](./composite-ml-dsa-65-ed25519.md).

### Cryptographic boundary

A generic MJKC container does not combine signatures, derive a joint public key, combine KEM outputs, bind a transcript, authenticate algorithm negotiation, or provide downgrade protection. The consuming protocol must specify which algorithms are executed, in what order, how results are verified, and how selection is authenticated.

MJKC is not DER, PEM, PKCS#8, OneAsymmetricKey, SubjectPublicKeyInfo, CMS, PAdES, or an X.509 certificate structure.

## Other registry boundaries

The Rust registry contains some identifiers that cannot currently be enabled:

- Falcon 512/1024 Round 3 identifiers are retained for compatibility, but the Rust crate does not implement their deterministic key generation. Existing entries are opaque; they are not usable Rust Falcon keypairs.
- FN-DSA identifiers are reserved and are distinct from Falcon Round 3.
- HQC identifiers are reserved.
- LMS is not supported by this implementation.

Use MajikKey::supported_keys() when choosing algorithms at runtime.
