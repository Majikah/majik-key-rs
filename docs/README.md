# Documentation

This directory contains protocol specifications, algorithm profile notes, release information, and implementation tracking for the Rust Majik Key crate.

## Developer documentation

| Document | Purpose |
|---|---|
| [Repository instructions](../AGENTS.md) | Rules and compatibility invariants for agents and contributors |
| [API reference](../API_REFERENCE.md) | Human-readable map of the public Rust API |
| [Installation and developer guide](../INSTALLATION_GUIDE.md) | Cargo setup, crate usage, account lifecycle, and safe export examples |
| [Contributing](../CONTRIBUTING.md) | Local workflow, CI-equivalent checks, and PR expectations |
| [CLI guide](../CLI_README.md) | Optional CLI commands, flags, and operational guidance |
| [Security policy](../SECURITY.md) | Vulnerability reporting, security architecture, and limitations |
| [Cryptographic agility](../CRYPTO_AGILITY.md) | Permanent identifiers, derivation, KDF, and compatibility contracts |

## Format and algorithm documentation

| Document | Purpose |
|---|---|
| [MJKKEY specification](../MJKKEY_SPEC.md) | Encrypted account binary container and CBOR payload |
| [MJKC v1](./MJKC_V1.md) | Ordered bundle format for independent keypairs |
| [Classical algorithms and composition](./classical-key-algorithms-and-composition.md) | Classical profile registry and composition boundaries |
| [RFC 10073 composite key material](./composite-ml-dsa-65-ed25519.md) | Native ML-DSA composite identities and internal key material |
| [1.6.0 algorithm profiles](./KEY_ALGORITHM_PROFILES_1.6.0.md) | Deterministic byte layouts and cross-language known-answer coverage |

## Release and implementation notes

| Document | Purpose |
|---|---|
| [1.6.0 release notes](./RELEASE_NOTES_1.6.0.md) | Release scope and validation notes |
| [Third-party notices](./THIRD_PARTY_NOTICES.md) | Dependency and implementation attribution |
| [1.4.0 to 1.6.0 upgrade plan](./UPGRADE_PLAN_1.4.0_TO_1.6.0.md) | Historical implementation tracking; repository-only and excluded from the published crate archive |

The root [README](../README.md) is the public project overview. For exact signatures, types, lifetimes, and current compiler-checked behavior, use Rustdoc as well as the human-readable API reference.
