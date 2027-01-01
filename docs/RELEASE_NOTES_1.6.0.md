# Majik Key Rust 1.6.0 — release notes

**Status:** release candidate preparation; not yet published to crates.io.

## Highlights

- Added all TypeScript 1.6.0 key identifiers to the Rust registry and implemented the corresponding supported classical and native RFC 10073 profiles.
- Added bounded HKDF derivation with explicit caller-provided context while preserving the existing derivation recipe.
- Added ordered MJKC v1 bundles for independent stored keypairs through MajikKey::compose_keypair().
- Added Rust standalone keypair byte-array JSON, Base64 JSON, and CBOR round-trip coverage for all twelve newly implemented classical and three native composite profiles.
- Extended account lifecycle coverage through JSON and MJKKEY v1 with the expanded classical and native composite key registry.

## Compatibility

- Existing account JSON and MJKKEY v1 schema versions remain unchanged.
- Existing key derivation labels and the original four-key account baseline remain unchanged.
- Native RFC 10073 composite KeyId profiles remain distinct from generic MJKC bundles.
- Rust MSRV remains 1.89.

## Security and maturity notes

- RSA generation and validation use variable-time big-integer operations and remain experimental.
- Ed448/X448 and selected curve providers remain experimental where indicated by the Rust registry and are not claimed to be independently audited.
- No FIPS 140 validation, independent cryptographic audit, X.509 certificate/CSR issuance, CMS/PAdES, or composite signature/KEM combiner is claimed.
- MJKC private exports are plaintext credentials. Rust bundle-owned buffers and private exports use zeroizing storage; caller-owned copies remain the caller's responsibility.

## Cross-language verification

- TypeScript 1.6.0 account JSON and MJKKEY v1 imported in Rust; all fifteen new classical/native-composite profiles were present, and MJKC public bytes plus private-encoding digest matched in [Rust CI run #53134880281](https://github.com/Majikah/majik-key-rs/actions/runs/53134880281).
- Rust-generated account JSON and MJKKEY v1 imported in TypeScript 1.6.0; MJKC public bytes and private-encoding digest matched in all three interoperability tests in [TypeScript run #53135035799](https://github.com/Majikah/majik-key/actions/runs/53135035799). The reverse-direction test harness was temporary and was not merged into the TypeScript repository.
- `tests/fixtures/ts-mjkc-v1.json` pins the TypeScript encoder's MJKC v1 layout with synthetic octets; actual generated account fixtures cover the cross-language public/private MJKC encoding path.

## Packaging and remaining hardening

The crate archive file list was checked with `cargo package --list --locked` in [audit run #53136219676](https://github.com/Majikah/majik-key-rs/actions/runs/53136219676). Development-only workflow, upgrade-tracking, contributor/funding, and temporary exporter files are excluded; public security, license, API, CLI, and algorithm-profile documentation remain packaged.

Dedicated low-level scratch-buffer wipe-observation tests and additional stale-handle/general adversarial account-import cases remain follow-up hardening. Their absence is not represented as a completed test or an independent cryptographic audit. This 1.6.0 source is prepared but has not been published to crates.io. The detailed implementation checklist remains in the source repository and is not included in the crate archive.
