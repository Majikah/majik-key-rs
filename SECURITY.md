# Security Policy

Majik Key handles private key material for the Majikah ecosystem. We take reports of security issues seriously and appreciate the work of anyone who takes the time to responsibly disclose one.

This document covers how to report a vulnerability, what's in and out of scope, and an honest summary of the library's current security architecture and known limitations.

---

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report privately by emailing:

**business@majikah.solutions**

Please include, as applicable:

- A description of the vulnerability and its potential impact
- Steps to reproduce, or a minimal proof-of-concept
- The affected version(s) or commit hash
- Whether you believe the issue is in Majik Key itself, or in one of its dependencies

We will acknowledge receipt of your report as soon as we're able, and aim to keep you updated as we investigate. Response and remediation times depend on severity and complexity, so we can't commit to a fixed SLA here — if you need a specific timeline commitment for coordinated disclosure, say so in your initial report and we'll do our best to accommodate it.

We ask that you give us a reasonable opportunity to investigate and address a report before any public disclosure. We don't currently operate a paid bug bounty program.

---

## Supported Versions

Majik Key is under active development. Until a formal LTS/support policy is published, please assume that **only the latest published release of the `majik-key` crate on crates.io** receives security fixes, and update accordingly. If you're running an older version and are unsure whether a known issue affects you, ask via the contact above.

---

## Scope

**In scope:**
- This Rust crate (majik-key): key derivation, encryption/decryption logic, KDF implementation, serialization formats, CLI secret handling, and the public API surface.
- Misuse-resistant design issues — e.g. an API that makes it easy to accidentally leak key material.

**Out of scope (but still worth reporting responsibly if found):**
- Vulnerabilities wholly contained in upstream Rust dependencies (for example `bip39`, `ed25519-dalek`, `curve25519-dalek`, `aes-gcm`, `argon2`, `pbkdf2`, `hkdf`, `sha2`, `ml-kem`, `fips204`, `fips205`, `bip32`, `k256`, `sha3`, `ripemd`, `bech32`, `bs58`, `zeroize`, `serde`, and `zip`) — please report these to the upstream maintainers as well. We still welcome reports when an upstream issue creates a concrete vulnerability in Majik Key's integration or use of that dependency.
- Vulnerabilities in downstream applications that use the crate outside the documented contract.
- Issues that require an already-compromised runtime (e.g. a malicious browser extension with full page access, or a rooted/jailbroken device with a compromised OS) to exploit. We're still interested in hearing about these, but they're a different risk class than a flaw in this library's own logic.
- Social engineering, or vulnerabilities in downstream applications that misuse the API in ways the documentation explicitly warns against (see "Known Limitations" below).

---

## Security Architecture Summary

For full detail, see the [README](./README.md). Short version, for anyone triaging a report:

- **Encryption at rest, not hashing.** The four core private keys (X25519, Ed25519, ML-KEM-768, and ML-DSA-87), plus any opt-in stored algorithms such as Bitcoin and Ethereum, are persisted as **AES-256-GCM ciphertext**. The vault key is derived from the account passphrase with **Argon2id** (64 MiB memory / 3 passes / 4 lanes). Bitcoin and Ethereum are not created by default; Solana is a derived view from Ed25519 and does not add a separate stored secret.
- **Purpose-specific KDF profiles.** Vault encryption uses Argon2id v1.3 with 64 MiB / 3 passes / 4 lanes. Mnemonic-backup encryption uses a separate Argon2id v1.3 profile with 64 MiB / 3 passes / 2 lanes. The profile parameters and legacy PBKDF2 parameters are compatibility commitments covered by shared cross-language vectors.
- **Legacy KDF (v1).** Older accounts encrypted with PBKDF2-SHA256 can still be unlocked for backward compatibility. New accounts, and any account whose passphrase is changed, are always encrypted under Argon2id (v2). If you're auditing an account, check `kdfVersion`/`isArgon2id` before assuming the stronger KDF is in use.
- **Post-quantum posture.** ML-KEM-768 (FIPS-203) and ML-DSA-87 (FIPS-204) are included alongside their classical counterparts (X25519, Ed25519) on every new account. This is a defense-in-depth posture against future quantum attacks on the classical primitives, not a claim that the classical primitives are currently broken.
- **Portable account formats.** Registry JSON and MJKKEY v1 preserve the existing encrypted-at-rest secret blobs. MJKKEY's fixed header and deterministic CBOR are framing/serialization, not encryption or sender authentication. A structurally valid `.mjkkey` file does not prove who created it or establish account ownership.
- **Standalone keypair exports are plaintext.** JSON byte-array, Base64 JSON, and standalone CBOR keypair exports contain unencrypted private-key material. CBOR encoding is not encryption.
- **No network calls during key generation or derivation.** Everything is computed locally, verifiable directly in source.
- **One Ed25519 keypair, two related roles.** The account's X25519 identity/encryption key is derived by converting the same Ed25519 keypair used for message signing (via the `ed2curve` conversion), not generated independently. The resulting roles are cryptographically related, not independent or domain-separated. Treat compromise of the Ed25519 seed as compromise of both roles.

---

## Rust-Specific Security Invariants

The CLI is optional and is compiled only with the `cli` Cargo feature. Core cryptographic operations do not require Tokio, a network service, or a CLI runtime. The crate declares Rust 1.89 as its minimum supported Rust version.

- The cryptographic core is compiled with the Rust forbid(unsafe_code) module attribute; unsafe terminal-mode handling is confined to the optional CLI layer and is not used by key derivation or vault storage.
- The key store owns its slots and exposes read-only borrows. Secret exports use owned `Zeroizing` buffers where ownership must cross the API boundary; borrowed `MajikKeypair<'_>` handles are tied to the account's lifetime so it cannot be mutated or locked while the handle is alive.
- Decrypted known keypairs are checked against their stored public keys before unlock, attachment, and reseal are committed. Unknown or unsupported registry entries are retained as bounded opaque data and prevent operations that would require re-encrypting data this version cannot interpret.
- Falcon compatibility boundary: this Rust port preserves TypeScript-created Round-3 Falcon entries as bounded opaque records. Because it cannot validate the compatible Falcon key format, it does not admit Falcon as a usable slot, decrypt or export Falcon secret material, derive or add Falcon keypairs, or claim pair-integrity validation. An account containing an encrypted opaque Falcon entry cannot be resealed or passphrase-rotated in Rust; use the TypeScript implementation (which validates Falcon keypairs) or a future Rust release with compatible validation.
- MJKKEY export locks the source account before serialization and carries only the account's existing encrypted secret blobs. MJKKEY import validates framing, deterministic CBOR, schema, and input bounds but does not authenticate the file's sender. `MajikKey::from_mjkkey()` returns a locked account.
- Standalone keypair JSON/Base64 JSON/CBOR exports are distinct from MJKKEY account files: they contain plaintext private-key bytes and must be protected as secrets.

## Known Limitations & Honest Caveats

We'd rather you read this here than discover it the hard way:

- **Zeroization is best-effort, not forensic erasure.** The Rust crate uses `zeroize`-backed secret buffers (`Zeroizing`) and `lock()` drops store-owned decrypted buffers so their zeroization runs. This cannot guarantee removal of compiler-created copies, registers, allocator remnants, temporary buffers inside upstream cryptographic crates, swap, crash dumps, snapshots, or copies made by callers. Treat `lock()` as a way to reduce the lifetime of secrets in memory, not as a defense against an attacker who already controls the process or host. Drop caller-owned secret exports promptly and avoid copying them into ordinary `Vec<u8>` or `String` values.
- **`MajikKey::to_mnemonic_json()` is a plaintext export, not a safe-storage format.** The returned `MnemonicJson` embeds the raw recovery words and, when supplied, the passphrase in plaintext. It exists as a transport convenience, not an at-rest format. Storing it unencrypted is equivalent to storing the mnemonic itself unencrypted. The same warning applies to `MajikKeyBackup` and any `BackupSeed` values containing a phrase.
- **`MajikKey::to_dangerous_json()` / `from_dangerous_json()` skip encryption entirely by design.** No KDF, no AES-GCM — the export contains raw private-key bytes and reconstruction returns an unlocked account. This exists for one narrow, intentional use case: injecting a pre-unlocked signing key into a trusted server process from a secrets manager at boot. It is not intended for anything that touches a client, a database, a log, or the network. Misuse of this API is a design trade-off we've made deliberately, not a bug — but we're glad to hear feedback on it.
- **Web3 support is explicitly experimental.** Bitcoin and Ethereum keys are opt-in stored keypairs; Solana is derived on demand from the Ed25519 key. Review the derivation paths and threat model independently before using any of these methods for production custody of valuable assets. This code has had less scrutiny than the core identity/signing/encryption paths.
- **This library has not undergone a public, independent third-party security audit as of this writing.** If that changes, this section will be updated with a link to the report. Until then, treat the cryptographic design as reviewed by the maintainers and the open-source community, not as formally audited.
- **Passphrase strength is the caller's responsibility.** Argon2id makes brute-forcing a weak passphrase slower, not impossible. This library validates passphrase presence/format but cannot enforce entropy — choose (or require your users to choose) a strong, unique passphrase.
- **A lost mnemonic is unrecoverable, by design.** There is no backdoor, master key, or recovery mechanism. This is the intended security model for a self-custodial identity library, but it means user error (losing the mnemonic) has the same practical outcome as a successful attack (permanent loss of access).

---

## Coordinated Disclosure

We follow standard coordinated disclosure practice: we ask for the opportunity to investigate and ship a fix before any details are made public, and we're happy to credit reporters (by name, handle, or anonymously — your choice) in release notes once a fix ships, unless you'd prefer not to be mentioned at all.

Thank you for helping keep Majik Key and the Majikah ecosystem safe.

---

**Contact:** [business@majikah.solutions](mailto:business@majikah.solutions)