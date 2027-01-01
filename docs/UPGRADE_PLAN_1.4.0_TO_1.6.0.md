# Rust parity upgrade plan: TypeScript 1.4.0 → 1.6.0

**Status:** implementation checklist; no parity feature is considered complete until its code, cross-language vectors, tests, and documentation are merged.

## 1. Objective

Bring `Majikah/majik-key-rs` from 1.4.0 to feature and contract parity with the TypeScript `@majikah/majik-key` 1.6.0 implementation in one consolidated, reviewable PR.

The TypeScript implementation is the behavioural and serialization reference. Rust should preserve equivalent algorithms, namespaced identifiers, registry status, derivation outputs, account storage bytes, validation rules, and portable encodings while exposing idiomatic Rust APIs and using Rust ownership / `zeroize` for secret lifecycle management.

**Parity does not mean copying TypeScript implementation details blindly.** Where the language APIs differ, the Rust API may be idiomatic, but its observable cryptographic and wire-format contracts must match.

## 2. Verified source baseline and change history

| Repository | Reference | Verified state |
|---|---|---|
| TypeScript | [PR #10](https://github.com/Majikah/majik-key/pull/10) | Merged 2026-12-25. Documentation and crypto-agility matrix for 1.4.0; no runtime, derivation, dependency, export, or cryptographic-format change. |
| TypeScript | [PR #11](https://github.com/Majikah/majik-key/pull/11) | Merged 2026-12-28. Adds three dedicated RFC 10073 composite ML-DSA key profiles and releases 1.5.0. |
| TypeScript | [PR #12](https://github.com/Majikah/majik-key/pull/12) | Merged 2026-12-29. Adds classical PKI algorithms and the ordered MJKC keypair composition API; advances TypeScript to 1.6.0. |
| TypeScript | `main:package.json` | Version is 1.6.0. This is the target state for this work. |
| Rust | [PR #9](https://github.com/Majikah/majik-key-rs/pull/9) | Latest merged alignment pass; title records alignment with TypeScript 1.4.0. |
| Rust | `master:Cargo.toml` | Version is 1.6.0 after merged PR #12 (2027-01-01). Current default branch is `master`. |

Earlier TypeScript hardening and Rust parity work are part of the 1.4.0 baseline. This upgrade must preserve them; it must not replay or regress prior security, CLI, serialization, or Contact V2 work.

### Source references

- [TypeScript PR #10 — documentation and crypto agility](https://github.com/Majikah/majik-key/pull/10)
- [TypeScript PR #11 — RFC 10073 composite keys](https://github.com/Majikah/majik-key/pull/11)
- [TypeScript PR #12 — classical algorithms and composition](https://github.com/Majikah/majik-key/pull/12)
- [Composite profile specification in the TypeScript repository](https://github.com/Majikah/majik-key/blob/main/docs/composite-ml-dsa-65-ed25519.md)
- [Classical algorithms and composition design in the TypeScript repository](https://github.com/Majikah/majik-key/blob/main/docs/classical-key-algorithms-and-composition.md)

## 3. Compatibility invariants

These are release-blocking constraints, not optional cleanup:

- [x] Keep every existing `KeyId` string permanent. Do not rename, reorder by changing its serialized value, or repurpose an existing identifier.
- [x] Preserve the canonical registry order used by TypeScript. Rust's `KeyId::ALL` and ordered registry views must remain deterministic.
- [x] Do not change the existing core-key set or any frozen legacy-v1 derivation recipe.
- [x] Do not change the existing HKDF salt, ordinary registered-key info strings, KDF parameters, mnemonic derivation, or existing key encodings.
- [x] Keep existing JSON, encrypted account-entry, MJKKEY v1, standalone keypair JSON/Base64/CBOR, and backup formats backward compatible.
- [ ] Continue preserving unknown future account-entry fields and unknown future key IDs as opaque compatibility data where the current Rust model already supports that behaviour. An unknown ID must not become usable merely because it can be round-tripped.
- [x] Keep newly added keys optional. The four core keys remain the existing mandatory account baseline.
- [x] Do not silently enable reserved or unsupported algorithms.
- [ ] Preserve atomic lock/unlock, key ownership, passphrase verification, provenance checks, malformed-input bounds, and zeroization guarantees from the 1.4.0 baseline.
- [x] Do not claim FIPS 140 validation, certification, or provider interoperability that the Rust implementation has not independently established; README, release notes, and security boundaries make no such claim.

No account-file format version bump is expected: the new keys are additional registry entries stored through the existing account-entry mechanism. MJKKEY v1 framing remains unchanged.

## 4. Target architecture

Keep the current Rust module boundaries unless implementation evidence requires a focused extraction:

| Concern | Existing Rust extension point | Required result |
|---|---|---|
| Permanent identifiers and canonical order | `src/core/keys/key_id.rs` | All TypeScript 1.6.0 IDs represented with stable Rust enum variants and exact serialized strings. |
| Derivation context | `src/core/keys/hkdf_recipe.rs` | A validated explicit-info HKDF helper, while retaining the existing KeyId-based helper as a compatibility wrapper. |
| Algorithm derivation | `src/core/keys/key_impls.rs` plus focused modules | Deterministic keypair derivation for all newly implemented IDs. |
| Registry metadata | `src/core/keys/registry.rs` | Matching family, purpose, standard, status, implemented flag, derivation metadata, and notes. |
| Imported pair validation | `src/core/keys/keypair_validator.rs` | Strict registry-aware public/private correspondence and size validation for new algorithms. |
| Account lifecycle and public API | `src/majik_key.rs` | New key selection, lookup, validation, and composition behaviour integrated without weakening account invariants. |
| Secret storage | `src/core/keys/key_store.rs` | Existing account vault model; new secret representations sealed and wiped using current ownership boundaries. |
| Public API exports | `src/lib.rs` and module declarations | Deliberate exports for new public types and methods; no accidental internal-module exposure. |

Prefer dedicated, cohesive modules for the more involved additions (for example, classical curve derivation, RSA key generation / DER material, RFC 10073 profiles, and MJKC composition). Keep shared byte handling, validation, limits, and encoders centralized. Do not create one monolithic file or duplicate curve / DER / length-delimited encoding logic.

## 5. Implementation checklist

### Implementation PR progress

**Consolidated completion PR:** [#12](https://github.com/Majikah/majik-key-rs/pull/12)  
**Branch:** `feat/rust-1.6.0-finalize-d-f`  
**Merged A–C baseline:** `77e28baaa8d218dc31b2430ae5811928e8367737`

Phases A–C were merged in PR #11. Phases D–F were merged in PR #12 on 2027-01-01 (merge commit `c37ab95a7edba780349dbbd75c0663201911f93a`). The 1.6.0 implementation and package-preparation checklist is complete. Final stable and Rust 1.89 MSRV CI passed on the merged PR head in [run #53136480008](https://github.com/Majikah/majik-key-rs/actions/runs/53136480008); crate archive contents passed [audit #53136219676](https://github.com/Majikah/majik-key-rs/actions/runs/53136219676).

The implementation for Phases A–C is complete and has passed cross-language keypair verification:

- **Phase A:** all 46 TypeScript 1.6.0 `KeyId` identifiers are represented in canonical order and have registry definitions. The explicit-info HKDF-SHA-512 helper is bounded to the TypeScript validation rules; the original `derive_seed_hkdf` recipe remains frozen and unchanged.
- **Phase B:** all three RFC 10073 native profiles are implemented. The two Ed25519 profiles and ML-DSA-65 + P-256 use the exact TypeScript component labels, component order, private layouts, and P-256 valid-scalar attempt sequence. Each component is independently validated and the composites do not reuse standalone slots.
- **Phase C:** all twelve TypeScript 1.6.0 classical identifiers have derivation and keypair validation implementations. NIST ECDSA follows the TypeScript C2SP profile; Ed448, X448, secp256k1, Brainpool, and RSA use the matching TypeScript seeded-keygen or deterministic-RSA profiles. Registry enablement is tested against the supported implementation set.
- **Cross-language known-answer coverage:** `tests/fixtures/ts-v1.6.0-derived-keypairs.sha256.json` records SHA-256 digests and exact lengths for the public and private bytes of all twelve classical IDs and all three native composites. The fixture was generated by building TypeScript commit [`a3d04663525894e6a5195815e996ccaac206366f`](https://github.com/Majikah/majik-key/commit/a3d04663525894e6a5195815e996ccaac206366f) with a fixed 64-byte seed. The Rust test compares every digest and length.
- **Account lifecycle:** a new account-level test adds the implemented classical and composite keys while the account is locked, verifies component separation and expected encodings, exports/imports account JSON, unlocks and compares every stored secret, then locks and confirms private access is blocked.
- **RSA validation:** strict PKCS#1 DER bounds, canonical length/integer checks, modulus and CRT consistency, and a TypeScript PKCS#8-derived RSA-2048 known-answer vector are covered. Additional malformed DER rejection cases are included.
- **CI:** run #53126945994 passed `cargo fmt --all -- --check`, Clippy with `-D warnings`, the complete stable test suite, rustdoc, and the Rust 1.89 MSRV test suite.
- The Rust MSRV remains 1.89. New cryptographic dependencies and the generated `Cargo.lock` are committed. Temporary workflow/script files used to generate the TypeScript fixture have been removed.

**Security boundaries:** RSA remains experimental because its big-integer generation and validation are variable-time. Ed448/X448 are marked experimental in the Rust registry because the selected provider is not independently audited. Brainpool P-512 uses an attributed in-tree curve adaptation; third-party licensing details are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). No FIPS 140 validation or independent cryptographic audit is claimed. See [KEY_ALGORITHM_PROFILES_1.6.0.md](KEY_ALGORITHM_PROFILES_1.6.0.md) for exact encodings and profile limitations.

Phases A–F are complete and merged. The Rust 1.6.0 registry, derivation, native composites, classical algorithms, ordered MJKC v1 composition, validators, lifecycle/serialization coverage, two-way TypeScript↔Rust account JSON and MJKKEY v1 interoperability, public documentation, Cargo metadata, and package contents are implemented and verified. Dedicated scratch-buffer wipe-observation tests, additional stale-handle/general adversarial import coverage, and a few 1.4.0 compatibility invariants remain explicitly tracked above; they are not represented as completed. The crate has not been published to crates.io.

### Phase A — registry and derivation foundation

- [x] Extend `KeyId` with all exact identifiers listed in Phases B and C; retain the TypeScript canonical order.
- [x] Add `derive_seed_hkdf_with_info(seed64, info, length)` with the same validation bounds as the TypeScript helper: exactly 64 seed bytes, non-empty info no longer than 512 UTF-16 code units, and output length 1–1024 bytes.
- [x] Keep `derive_seed_hkdf(seed64, id, length)` as a wrapper around the frozen `majik/v1/<KeyId>` context so existing call sites and old vectors remain unchanged.
- [x] Add registry definitions for all 46 known identifiers; only the implemented subset is enableable, and the registry-order/enablement compatibility tests pass.
- [x] Ensure derivation metadata records the exact scheme, version, and info label used by the implemented profiles.
- [x] Add/run regression coverage proving the existing TypeScript 1.4 baseline vectors and frozen derivations remain unchanged.

### Phase B — native RFC 10073 composite ML-DSA identities (TypeScript PR #11)

Add three dedicated stored `KeyId` values:

| Rust variant | Exact serialized ID | RFC 10073 algorithm | OID |
|---|---|---|---|
| `CompositeMlDsa44Ed25519` | `pq:composite-ml-dsa-44-ed25519` | `id-MLDSA44-Ed25519-SHA512` | `1.3.6.1.5.5.7.6.39` |
| `CompositeMlDsa65Ed25519` | `pq:composite-ml-dsa-65-ed25519` | `id-MLDSA65-Ed25519-SHA512` | `1.3.6.1.5.5.7.6.48` |
| `CompositeMlDsa65EcdsaP256` | `pq:composite-ml-dsa-65-ecdsa-p256` | `id-MLDSA65-ECDSA-P256-SHA512` | `1.3.6.1.5.5.7.6.45` |

- [x] Implement all three profiles as independent registered keypairs, not aliases over standalone account slots.
- [x] Derive every component with the exact TypeScript labels. ML-DSA-65 + P-256 uses the full composite ID and the `ecdsa-p256/<attempt>` label.
- [x] Match the P-256 valid-scalar selection sequence and the TypeScript upper bound: attempts `0` through `255`, in order. Do not replace this with modulo reduction.
- [x] Match TypeScript public component order: ML-DSA bytes first, followed by Ed25519 or an uncompressed SEC1 P-256 point.
- [x] Match the 64-byte internal private representations: ML-DSA seed followed by Ed25519 seed or raw P-256 scalar.
- [x] Match expected public/private lengths: ML-DSA-44 + Ed25519 1,344/64 bytes; ML-DSA-65 + Ed25519 1,984/64 bytes; ML-DSA-65 + P-256 2,017/64 bytes.
- [x] Add registry metadata, deterministic TypeScript-derived keypair digests, validator adapters, standalone keypair import checks, account add/lock/unlock/JSON-restore tests, and component non-reuse tests.
- [ ] Add dedicated wipe-observation tests for algorithm-specific temporary secret buffers. Source paths use zeroizing storage and explicit temporary-key wiping, but the dedicated test is not yet present.
- [x] Verify all three profiles do not reuse their standalone component slots or each other's component material.
- [x] Document that these are internal account-store representations, not RFC 10073 PKCS#8 / OneAsymmetricKey serialization, a CMS/PAdES implementation, or proof of third-party X.509 support.

### Phase C — classical PKI and key-agreement algorithms (TypeScript PR #12)

The registry retains the TypeScript maturity classifications. The Rust registry
keeps Ed448/X448 experimental because the selected provider is not independently
audited; all RSA and Brainpool profiles remain experimental.

| Exact ID | Purpose | TypeScript status | Rust registry status |
|---|---|---|---|
| `classic:ed448` | Signature | Stable | Experimental |
| `classic:x448` | Key agreement | Stable | Experimental |
| `classic:ecdsa-p256` | Signature | Stable | Stable |
| `classic:ecdsa-p384` | Signature | Stable | Stable |
| `classic:ecdsa-p521` | Signature | Stable | Stable |
| `classic:ecdsa-secp256k1` | Signature | Experimental | Experimental |
| `classic:ecdsa-brainpool-p256r1` | Signature | Experimental | Experimental |
| `classic:ecdsa-brainpool-p384r1` | Signature | Experimental | Experimental |
| `classic:ecdsa-brainpool-p512r1` | Signature | Experimental | Experimental |
| `classic:rsa-2048` | Signature | Experimental | Experimental |
| `classic:rsa-3072` | Signature | Experimental | Experimental |
| `classic:rsa-4096` | Signature | Experimental | Experimental |

- [x] Review maintained Rust providers, source/API fit, licenses, and declared MSRV before selecting dependencies. Keep the crate's Rust MSRV at 1.89. This review is not an independent cryptographic audit.
- [x] Preserve deterministic TypeScript outputs. The TypeScript 1.6.0 digest fixture verifies public and private byte output for all twelve profiles.
- [x] Ed448, X448, secp256k1, and Brainpool use the TypeScript-compatible seeded-keygen context, `majik/v1/<KeyId>/noble-seeded-keygen-v1`, with the corresponding seed lengths and public representations.
- [x] NIST ECDSA P-256 / P-384 / P-521 use the TypeScript C2SP deterministic-keygen profile: HKDF info `majik/v1/<KeyId>/deterministic-ecdsa-c2sp-v1`, matching HMAC_DRBG-SHA-256 request schedule and personalization, bit truncation, scalar-range rules, and P-256 retry behaviour.
- [x] Match TypeScript uncompressed SEC1 public-point encodings and exact NIST secret lengths; C2SP PKCS#8 scalar fixtures independently verify the three NIST outputs.
- [x] RSA-2048 / 3072 / 4096 use the TypeScript deterministic-RSA profile: HKDF info `majik/v1/<KeyId>/deterministic-rsa-c2sp-v1`, matching HMAC_DRBG-SHA-256 personalization and candidate sequence, two-prime generation, exponent 65537, and PKCS#1 DER public/private material. All three sizes match TypeScript keypair digests.
- [x] Implement strict RSA DER parsing and structural/pair validation. Bound DER sizes and reject malformed, non-canonical, inconsistent, wrong-size, truncated, trailing, and unsupported material.
- [x] Keep RSA experimental and document CPU cost and variable-time/security limitations. Do not claim constant-time RSA generation or FIPS 140 validation.
- [x] Mark registry entries `implemented: true` only after derivation, account lifecycle, validation, and TypeScript vector checks are complete.
- [x] Add deterministic derivation, lengths, encoding, imported-pair validation, and TypeScript keypair-digest tests for every classical algorithm.
- [x] Add equivalent coverage for ML-DSA-65 + P-256 in Phase B.

The upgrade does not add DSA/DSS, RSA below 2048 bits, SHA-1 / MD5
profiles, obsolete curves, or a new Falcon / FN-DSA alias.

### Phase D — ordered MJKC keypair composition

Implemented in PR #12 as a generic container for independent stored keypairs.

- [x] Require the source account to be unlocked before copying private material.
- [x] Accept 2–64 requested IDs; remove duplicates by first occurrence; require 2–16 distinct resulting components.
- [x] Require each component to be present as a stored keypair on the account; reject missing and derived-only views.
- [x] Reject wallet-purpose keys and native RFC 10073 composite IDs.
- [x] Allow signature, key-agreement, and KEM components, including mixed-purpose bundles.
- [x] Preserve first-occurrence ordering in component metadata and encoded output.
- [x] Expose a descriptive cmp: identifier, ordered algorithms, unique ordered purposes, and a composition-specific single-or-mixed purpose type without changing persisted KeyPurpose.
- [x] Own detached private component copies in zeroizing Rust storage; avoid Clone for secret-bearing bundle types.
- [x] Provide detached component access with zeroizing private copies, explicit destroy/dispose, and Drop cleanup.
- [x] Implement the exact MJKC v1 8-byte header and length-prefixed component record format.
- [x] Enforce the 16-component, 64 KiB-per-component, and 2 MiB-per-bundle limits with checked length arithmetic.
- [x] Test byte layout, component ordering, duplicate de-duplication, mixed purpose metadata, missing/derived/wallet/native-composite rejection, locked-account rejection, detached lifetime after account lock, and destroy behavior.
- [x] Document MJKC as a transport container for independent keypairs, not a signature/KEM combiner, permanent KeyId, RFC 10073 key, PKCS#8, SPKI, CMS, or X.509 object.
- [x] Check in and consume a pinned TypeScript 1.6.0 `encodeBundle()` reference vector for MJKC v1. Rust compares its public/private encodings byte-for-byte using synthetic component octets; this validates the container wire format, not cryptographic key material.
### Phase E — validators, account lifecycle, and cross-language parity

The algorithm-specific validators and keypair derivation vectors from Phases A–C remain complete. PR #12 extends Rust portability and account-level regression coverage.

- [x] Extend the registry-aware validator for all twelve classical identifiers and all three native composite profiles; enforce exact lengths and public/private correspondence.
- [x] Validate each component of all three native composite keypairs independently and verify their composed public layouts.
- [x] Validate RSA public/private correspondence from strict PKCS#1 DER material, including modulus size, exponent, primes, and CRT relationships.
- [x] Confirm account creation and add_keys use the same implementation registry and derivation labels for the new profiles.
- [x] Exercise all twelve classical and all three native composite profiles through the account add/lock/unlock lifecycle, JSON export/restore, MJKKEY v1 export/import, and secret equality checks.
- [x] Confirm all fifteen new profiles round-trip through Rust standalone byte-array JSON, Base64 JSON, and CBOR serialization/import paths.
- [x] Add TypeScript 1.6.0-generated keypair fixtures for all twelve classical IDs and all three native composite IDs, comparing both public and private byte digests and exact lengths.
- [x] Keep RSA DER parser boundary tests for malformed, oversized, truncated, non-canonical, wrong-tag, and trailing-data inputs.
- [ ] Add dedicated wipe-observation tests for algorithm-specific temporary scratch buffers and additional stale-handle/lock edge cases. MJKC ownership/destroy behavior is covered, but this item is broader than the bundle.
- [x] Import TypeScript 1.6.0-generated account JSON and MJKKEY v1 fixtures in Rust, verify all fifteen newly implemented profiles, and compare public MJKC bytes plus a digest of the private MJKC encoding. Both importer tests passed in [Rust CI run #53134880281](https://github.com/Majikah/majik-key-rs/actions/runs/53134880281).
- [x] Import Rust-generated account JSON and MJKKEY v1 fixtures in TypeScript 1.6.0, and compare Rust/TypeScript MJKC public bytes plus private-encoding digest. All three TypeScript interoperability tests passed in [run #53135035799](https://github.com/Majikah/majik-key/actions/runs/53135035799) (the temporary harness was not merged).
- [ ] Extend general adversarial coverage for unsupported account entries, duplicate IDs, and remaining account import/restore boundaries.
### Phase F — documentation and 1.6.0 release preparation

Source, documentation, and crate-package preparation are implemented and merged in PR #12. Two-way TypeScript↔Rust interoperability and the crate archive file list are verified. The source package is version 1.6.0 but has not been published to crates.io.

- [x] Update the README algorithm matrix, installation version, quick-start key selection, registry explanation, and API overview for 1.6.0 and MJKC.
- [x] Add public rustdoc/JSDoc-equivalent API documentation for the new Rust MJKC public types, enum, methods, parameters, return values, errors, and secret-handling behavior.
- [x] Add focused Rust design documentation for MJKC and retain the detailed RFC 10073 component derivation profiles in KEY_ALGORITHM_PROFILES_1.6.0.md.
- [x] Update CRYPTO_AGILITY.md to distinguish stable, experimental, reserved, and unsupported algorithms from generic MJKC packaging.
- [x] Document classical public/private encodings and PKCS#1 / external X.509 wrapping boundaries without implying certificate, CSR, CMS, or PAdES support.
- [x] Update the new MJKC API example to wipe caller-owned private bundle exports.
- [x] Update Cargo.toml package version, description, and keywords to 1.6.0; update the root package version in Cargo.lock. No dependency versions changed.
- [x] Verify the crate archive file list with `cargo package --list --locked`; repository-only `.github` workflows, contributor/funding metadata, the upgrade tracker, and temporary exporters are excluded. Public `SECURITY.md`, specifications, API docs, license, CLI docs, source, and test fixtures remain included (audit [run #53136219676](https://github.com/Majikah/majik-key-rs/actions/runs/53136219676)).
- [x] Keep the existing CI workflow unchanged.

## 6. Test and release gates

The existing Rust workflow already runs these checks. All must pass on the final PR head:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --locked
cargo doc --workspace --no-deps
```

The existing MSRV job must also pass:

```bash
cargo +1.89.0 test --workspace --all-features --locked
```

Additional release checks:

- [x] All legacy and current shared vectors pass unchanged on the verified Rust CI and MSRV test suites (run [#53132364233](https://github.com/Majikah/majik-key-rs/actions/runs/53132364233)).
- [x] New TypeScript 1.6.0 keypair public/private digests and exact lengths match for all twelve classical IDs and all three native composite profiles.
- [x] Pin a TypeScript 1.6.0 `encodeBundle()` reference vector for MJKC v1 and compare Rust public/private encodings byte-for-byte using synthetic component octets. This verifies the container wire contract, not cryptographic key material.
- [x] Two-way TypeScript 1.6.0 ↔ Rust account JSON and MJKKEY v1 interoperability; MJKC public encodings and private-encoding digests also match (Rust run [#53134880281](https://github.com/Majikah/majik-key-rs/actions/runs/53134880281), TypeScript run [#53135035799](https://github.com/Majikah/majik-key/actions/runs/53135035799)).
- [x] CLI `keys --supported --json` lists all 15 newly implemented classical/native-composite profiles and excludes unimplemented Falcon and reserved FN-DSA; existing CLI generation/import tests exercise selecting `pq:ml-kem-512` by alias.
- [x] Public rustdoc builds without broken links on the current implementation head.
- [x] `Cargo.toml`, `Cargo.lock`, README install examples, and release notes consistently identify 1.6.0.
- [x] Final post-cleanup CI on the exact merged PR head passed stable formatting, strict Clippy, the full locked test suite, rustdoc, and Rust 1.89 MSRV tests in [run #53136480008](https://github.com/Majikah/majik-key-rs/actions/runs/53136480008).

## 7. Explicit non-goals

This PR brings key generation, custody, validation, and portable keypair-container parity to 1.6.0. It does **not** implement:

- RFC 10073 composite signing or verification operations.
- Generic multi-signature, hybrid KEM, key-agreement, transcript-binding, or downgrade-protection combiners.
- PKCS#8 / OneAsymmetricKey export for native RFC 10073 private material.
- X.509 certificate / CSR generation, CMS, PAdES, or third-party PKI integration.
- New account JSON or MJKKEY format versions.
- New algorithms outside the TypeScript 1.6.0 registry.

Those belong in their respective protocol / signature / X.509 layers and require their own standards and interoperability work.

## 8. Completion rule

PR #12 is merged on 2027-01-01 as `c37ab95a7edba780349dbbd75c0663201911f93a`. Phases A–F for Rust 1.6.0 are complete; the final merged-head CI and package-content audit passed. Two-way TypeScript↔Rust account JSON/MJKKEY v1 compatibility and MJKC encoding were verified by generated fixtures. Dedicated low-level scratch-buffer wipe-observation tests, additional stale-handle/general adversarial account-import cases, and the unchecked 1.4.0 forward-compatibility invariants above remain follow-up hardening/compatibility work. They are not represented as complete and no independent cryptographic audit is claimed. The Cargo package is prepared as 1.6.0 but has not been published to crates.io.
