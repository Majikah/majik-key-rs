# Repository instructions for coding agents

These instructions apply to automated coding agents and human contributors working in the Rust Majik Key repository. Read this file before changing code, tests, build configuration, or documentation.

## Project boundaries

- This repository is the Rust implementation of the Majik Key account and key-registry model. The TypeScript reference implementation lives at [Majikah/majik-key](https://github.com/Majikah/majik-key).
- Read the README, API reference, installation guide, security policy, cryptographic agility guide, and MJKKEY specification before changing their respective areas.
- Keep mnemonic processing, key derivation, vault encryption, serialization, and recovery local. Do not introduce network calls into cryptographic or account-lifecycle paths.
- Preserve the crate's synchronous API and Rust ownership model. Do not copy TypeScript async patterns or JavaScript-specific lifecycle assumptions.
- Do not change public behavior, derivation recipes, identifiers, persisted formats, default features, or dependencies unless the task explicitly requires it.
- An identifier's presence in KeyId does not mean it can be generated. Check registry status and implementation metadata, or call MajikKey::supported_keys().

## Repository layout

| Path | Responsibility |
|---|---|
| src/lib.rs | Public crate root and re-exports |
| src/majik_key.rs | Account lifecycle and high-level MajikKey API |
| src/core/keys/ | Key IDs, registry, derivation, key stores, keypair handles, and MJKC |
| src/core/mjkkey/ | MJKKEY v1 CBOR and binary-container codec |
| src/core/crypto/ | Mnemonic, KDF, encryption, and cryptographic provider primitives |
| src/core/backup/ | Mnemonic backup structures and JSON/PNG/ZIP adapters |
| src/core/web3/ | Experimental Bitcoin, Ethereum, and Solana integrations |
| src/cli.rs, src/cli_core/ | Optional CLI implementation (requires the cli feature) |
| tests/ | Integration and compatibility tests |
| tests/fixtures/ | Cross-language fixtures, vectors, and deterministic test artifacts |
| docs/ | Protocol, algorithm, release, and implementation documentation |

The crate's minimum supported Rust version is 1.89. The default feature set is empty; CLI-only dependencies and binaries must remain behind the cli feature.

## Cryptographic compatibility

- Released KeyId wire strings are permanent. Never repurpose an identifier for another algorithm, parameter set, role, or standardized successor.
- Existing mnemonic-to-key derivation recipes, domain-separation strings, HKDF labels, KDF profiles, account salt behavior, and known-answer vectors are compatibility contracts.
- A changed derivation or output interpretation requires a new derivation version or identifier, deterministic vectors, and an explicit migration/compatibility plan.
- Keep the Rust implementation byte-compatible with the TypeScript reference for shared algorithms and serialized formats. Add or update cross-language fixtures before changing a shared contract.
- Check the Rust registry's implemented, status, purpose, derivation, and kind metadata. Falcon Round 3 is not FN-DSA/FIPS 206; the Rust port currently retains Falcon records opaquely but does not derive them. FN-DSA and HQC remain reserved; LMS is unsupported.
- Native RFC 10073 composite key IDs are individual stored algorithms. Generic MJKC bundles are ordered containers of independent keypairs. Do not conflate the two.
- Never invent a hybrid signature or KEM combiner by concatenating or XORing key material. A consuming protocol must specify and authenticate its own construction.

## Secret handling and account lifecycle

- Never log, print, snapshot, or commit mnemonics, passphrases, plaintext private keys, dangerous JSON, plaintext mnemonic documents, or private MJKC exports.
- Treat regular account JSON and MJKKEY files as sensitive encrypted-at-rest account artifacts. Treat MajikKeyDangerousJson, MnemonicJson, standalone keypair exports, and private MJKC bytes as plaintext secrets.
- Use SecretBytes / Zeroizing<T> for owned secret buffers. Avoid converting secret values into ordinary long-lived Vec<u8> or String values.
- Preserve atomic unlock and reseal behavior. Validate decrypted private material against the registered public material before exposing or committing it.
- Preserve defensive copies, bounded input handling, canonical encodings, duplicate checks, opaque-entry behavior, and lock-state invariants.
- MajikKey::to_mjkkey() locks the source account before serialization. Keep that behavior.
- A borrowed MajikKeypair<'_> handle holds an immutable borrow of its account. Do not work around the borrow checker to mutate or lock the account while such a handle is alive.
- Rust zeroization reduces secret lifetime but is not a claim of forensic erasure of registers, compiler temporaries, allocator remnants, swap, snapshots, or caller-created copies.

## Engineering workflow

Use the repository's existing module boundaries, error types, dependency versions, and naming conventions. Prefer small, focused changes and reuse existing core helpers.

Before requesting review, run the applicable focused tests and the full CI-equivalent checks:

~~~bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --locked
cargo doc --workspace --no-deps
~~~

The MSRV gate also runs the locked all-features test suite with Rust 1.89.0. Do not claim a check passed unless it was run and its exit status was observed.

- Add regression tests for behavior, security, parser, lifecycle, and compatibility changes.
- Add deterministic known-answer tests when changing derivation or key encodings.
- Keep test-only values and fixtures under tests/; never repurpose them as production credentials.
- Do not add or modify CI workflows, release automation, or dependencies unless explicitly requested.
- Keep public Rustdoc comments current. Update API_REFERENCE.md and the relevant guide whenever the public API or its security behavior changes.
- Keep links in docs/README.md, the root README, and the affected specifications consistent.

## Review priorities

1. Mnemonic provenance, account identity, and fingerprint binding.
2. Public/private keypair correspondence and atomic unlock/import/reseal.
3. Secret ownership, zeroizing buffers, account locking, and borrowed handles.
4. KDF, salt, derivation, and serialization-version compatibility.
5. Malformed, oversized, non-canonical, duplicate, opaque, or future-version input handling.
6. TypeScript interoperability and regression-vector coverage.
