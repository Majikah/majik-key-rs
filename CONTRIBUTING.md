# Contributing to Majik Key (Rust)

Contributions should preserve deterministic identity derivation, encrypted-at-rest key handling, Rust ownership boundaries, cross-language compatibility, and the documented security limits.

## Before changing code

1. Read [README.md](./README.md) for the project, supported-key matrix, and Rust API examples.
2. Read [AGENTS.md](./AGENTS.md) for repository instructions and compatibility invariants.
3. Read [SECURITY.md](./SECURITY.md) before changing cryptography, storage, parsing, imports, exports, or secret lifecycle code.
4. Read [CRYPTO_AGILITY.md](./CRYPTO_AGILITY.md) before changing key identifiers, derivation recipes, KDF profiles, or serialized account formats.
5. Read [MJKKEY_SPEC.md](./MJKKEY_SPEC.md) and [docs/MJKC_V1.md](./docs/MJKC_V1.md) before changing either binary container.
6. Read the relevant algorithm and release notes in [docs/](./docs/README.md) before changing supported profiles.

## Local setup

Requirements: Rust 1.89 or newer, Cargo, and Git.

~~~bash
git clone https://github.com/Majikah/majik-key-rs.git
cd majik-key-rs
cargo test --workspace --all-features --locked
~~~

Create a focused feature branch before making changes. The default feature set intentionally excludes the CLI; use --features cli when testing CLI-specific behavior.

## Checks

Run focused tests while developing, then run the same checks as CI before requesting review:

~~~bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --locked
cargo doc --workspace --no-deps
~~~

The MSRV job runs cargo test --workspace --all-features --locked on Rust 1.89.0. Do not report a check as passing unless you ran it and observed its exit status.

## Compatibility and test expectations

- Changes to mnemonic derivation, HKDF info values, algorithm parameterization, or key encodings require deterministic known-answer tests.
- Changes shared with TypeScript require fixtures produced by or verified against the TypeScript reference. Do not change a shared wire or derivation contract in only one implementation.
- Changes to account JSON, MJKKEY, or MJKC require version/format tests, malformed-input tests, and cross-language compatibility coverage where applicable.
- Changes to lock/unlock, passphrase migration, import, or reseal paths require tests for atomic failure behavior and secret lifecycle.
- New parsers and external-input boundaries must retain bounded allocation and strict structural validation.
- Keep unsupported and opaque entries forward-compatible without claiming the Rust crate can use their cryptographic material.
- Do not invent benchmark or constant-time claims. Document algorithm-specific limitations, provider maturity, and variable-time behavior where relevant.

## Contribution expectations

- Keep pull requests focused and explain the reason for the change and its user-visible or compatibility effect.
- Add regression tests for corrected defects and behavior changes.
- Update Rustdoc comments for public API changes and update API_REFERENCE.md plus affected guides.
- Preserve MSRV 1.89 and the empty default feature set.
- Keep optional CLI dependencies behind the cli feature.
- Do not add CI workflows, release automation, or dependencies unless explicitly requested.
- Do not include secrets or private production credentials in tests, commits, issue comments, or pull requests.

## Pull request checklist

- [ ] Scope is focused and the compatibility impact is described.
- [ ] Relevant tests and the full CI-equivalent commands pass.
- [ ] Deterministic vectors and TypeScript interoperability tests are updated where required.
- [ ] Public Rustdoc, API reference, installation, security, and protocol docs are updated where applicable.
- [ ] No secret material, production credentials, or unrelated development artifacts are included.
- [ ] Any intentional deviation from the TypeScript implementation is documented and tested.

## Vulnerability reports

Do not open a public issue for a security vulnerability. Follow the private reporting instructions in [SECURITY.md](./SECURITY.md).
