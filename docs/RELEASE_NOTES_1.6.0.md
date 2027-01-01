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

## Remaining cross-language release gates

The MJKC v1 public/private wire encodings now have a pinned TypeScript-reference golden vector in `tests/fixtures/ts-mjkc-v1.json`; it verifies the encoder contract with synthetic component octets. Before publishing the crate, complete and verify TypeScript↔Rust account JSON and MJKKEY v1 compatibility fixtures in both directions for accounts containing the new classical and native composite entries. Review final package contents, CI evidence, CLI behavior, and release permissions. The detailed implementation checklist remains in the source repository and is not included in the published crate archive.
