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
| Rust | `master:Cargo.toml` | Version is 1.4.0. Current default branch is `master`. |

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
- [ ] Do not claim FIPS 140 validation, certification, or provider interoperability that the Rust implementation has not independently established.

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

**Current implementation PR:** [#11](https://github.com/Majikah/majik-key-rs/pull/11)  
**Verified head:** `6eff2b8e390178db6bc0ce0b4ea3f731291c76c7`

The following implementation slice is committed and verified:

- **Phase A:** all 46 TypeScript 1.6.0 `KeyId` identifiers are represented in canonical order, and all 46 have registry definitions. The bounded explicit-info HKDF-SHA-512 helper is implemented; the existing `derive_seed_hkdf` wrapper retains the frozen `majik/v1/<KeyId>` context.
- **Phase B:** the ML-DSA-44 + Ed25519 and ML-DSA-65 + Ed25519 native profiles have independent component HKDF labels, TypeScript-compatible public component order, a 64-byte internal private representation, and pair validation. The ML-DSA-65 + P-256 profile is registered but remains disabled.
- **Phase C:** all 12 TypeScript 1.6.0 classical identifiers have matching registry status metadata. Deterministic secp256k1 seeded-keygen is implemented with the Noble scalar mapping, the TypeScript HKDF context, raw 32-byte scalar storage, uncompressed SEC1 public output, and pair validation. The other 11 classical IDs remain registered but disabled pending compatible Rust derivation and validation.
- **Tests:** regression coverage includes HKDF context/bounds, canonical registry compatibility, composite key lengths and component isolation, pair import validation, and deterministic secp256k1 output.
- **CI:** GitHub Actions run [#53104776100](https://github.com/Majikah/majik-key-rs/actions/runs/53104776100) passed `cargo fmt --check`, Clippy with warnings denied, the full stable test suite, rustdoc, and the Rust 1.89 MSRV test suite. Socket security checks also passed.
- No dependency, lockfile, MSRV, account format, or CI workflow changes were required for this implementation slice.

**Still outstanding for full Phases A–C:** the ML-DSA-65 + P-256 composite profile; Ed448, X448, NIST ECDSA, Brainpool, and RSA derivation/validation; and TypeScript-generated byte-for-byte known-answer vectors for every newly enabled algorithm. Phase D MJKC composition, full cross-language account fixtures, and 1.6.0 release preparation also remain open.

The successful CI run validates the currently implemented slice only. It does not make registered-but-disabled identifiers usable or establish the remaining algorithm parity requirements.

### Phase A — registry and derivation foundation

- [x] Extend `KeyId` with all exact identifiers listed in Phases B and C; retain the TypeScript canonical order.
- [x] Add `derive_seed_hkdf_with_info(seed64, info, length)` with the same validation bounds as the TypeScript helper: exactly 64 seed bytes, non-empty info no longer than 512 UTF-16 code units, and output length 1–1024 bytes.
- [x] Keep `derive_seed_hkdf(seed64, id, length)` as a wrapper around the frozen `majik/v1/<KeyId>` context so existing call sites and old vectors remain unchanged.
- [x] Add registry definitions for all 46 known identifiers; only the implemented subset is enableable, and the registry-order/enablement compatibility tests pass.
- [x] Ensure derivation metadata records the exact scheme, version, and info label used by the implemented profiles.
- [x] Add/run regression coverage proving the existing TypeScript 1.4 baseline vectors and frozen derivations remain unchanged.

### Phase B — native RFC 10073 composite ML-DSA identities (TypeScript PR #11)

Add three dedicated stored `KeyId` values:

| Rust variant (proposed) | Exact serialized ID | RFC 10073 algorithm | OID |
|---|---|---|---|
| `CompositeMlDsa44Ed25519` | `pq:composite-ml-dsa-44-ed25519` | `id-MLDSA44-Ed25519-SHA512` | `1.3.6.1.5.5.7.6.39` |
| `CompositeMlDsa65Ed25519` | `pq:composite-ml-dsa-65-ed25519` | `id-MLDSA65-Ed25519-SHA512` | `1.3.6.1.5.5.7.6.48` |
| `CompositeMlDsa65EcdsaP256` | `pq:composite-ml-dsa-65-ecdsa-p256` | `id-MLDSA65-ECDSA-P256-SHA512` | `1.3.6.1.5.5.7.6.45` |

- [x] Implement the ML-DSA-44 + Ed25519 and ML-DSA-65 + Ed25519 profiles as independent registered keypairs, not aliases over standalone account slots.
- [ ] Implement the ML-DSA-65 + ECDSA P-256 profile as an independent registered keypair.
- [x] Derive the ML-DSA-44 + Ed25519 and ML-DSA-65 + Ed25519 components independently with their exact TypeScript labels.
- [ ] Derive the ML-DSA-65 + P-256 components with the exact TypeScript labels and rejection-sampling behaviour:
  - ML-DSA-44 component: `majik/v1/pq:composite-ml-dsa-44-ed25519/component/ml-dsa-44`
  - ML-DSA-65 + Ed25519: `.../component/ml-dsa-65` and `.../component/ed25519`, under the full profile ID.
  - ML-DSA-65 + P-256: `.../component/ml-dsa-65` and `.../component/ecdsa-p256/<attempt>`, under the full profile ID.
- [ ] Match the P-256 rejection-sampling sequence and upper attempt bound in TypeScript exactly; do not replace it with modulo reduction.
- [x] Match TypeScript public component order for the two Ed25519 composite profiles: ML-DSA public bytes first, followed by Ed25519 public bytes.
- [ ] Match the TypeScript public component order for ML-DSA-65 + P-256, including an uncompressed SEC1 P-256 point.
- [x] Match the 64-byte internal private representation for both Ed25519 composite profiles: ML-DSA seed followed by Ed25519 seed.
- [ ] Match the 64-byte internal private representation for ML-DSA-65 + P-256.
- [ ] Expected public / private lengths:
  - ML-DSA-44 + Ed25519: 1,344 / 64 bytes.
  - ML-DSA-65 + Ed25519: 1,984 / 64 bytes.
  - ML-DSA-65 + P-256: 2,017 / 64 bytes.
- [ ] Add registry metadata, deterministic derivation vectors, validator adapters, keypair round-trip tests, account create/add/lock/unlock tests, non-reuse tests, and secret-cleanup tests.
- [x] Verify that the two implemented Ed25519 composite keys do not reuse their standalone component slots or each other's component seeds.
- [ ] Verify the same isolation for ML-DSA-65 + P-256.
- [ ] Document the crucial boundary: this is internal account-store material and is **not** itself RFC 10073 PKCS#8 / OneAsymmetricKey serialization, a CMS/PAdES implementation, or proof of third-party X.509 support.

### Phase C — classical PKI and key-agreement algorithms (TypeScript PR #12)

Add the following permanent identifiers and preserve the TypeScript maturity classifications:

| Exact ID | Purpose | TypeScript status |
|---|---|---|
| `classic:ed448` | Signature | Stable |
| `classic:x448` | Key agreement | Stable |
| `classic:ecdsa-p256` | Signature | Stable |
| `classic:ecdsa-p384` | Signature | Stable |
| `classic:ecdsa-p521` | Signature | Stable |
| `classic:ecdsa-secp256k1` | Signature | Experimental |
| `classic:ecdsa-brainpool-p256r1` | Signature | Experimental |
| `classic:ecdsa-brainpool-p384r1` | Signature | Experimental |
| `classic:ecdsa-brainpool-p512r1` | Signature | Experimental |
| `classic:rsa-2048` | Signature | Experimental |
| `classic:rsa-3072` | Signature | Experimental |
| `classic:rsa-4096` | Signature | Experimental |

- [ ] Audit maintained Rust implementations for every curve and RSA operation before selecting dependencies. Keep the current Rust MSRV (1.89) unless a justified, explicit decision is made to change it.
- [ ] Preserve deterministic TypeScript outputs. A random key-generation API that produces valid but different key bytes is not parity.
- [ ] Ed448, X448, secp256k1, and Brainpool use their TypeScript-compatible seeded-keygen context, `majik/v1/<KeyId>/noble-seeded-keygen-v1`, with the exact per-algorithm seed length and public-key representation.
- [ ] NIST ECDSA P-256 / P-384 / P-521 use the TypeScript C2SP deterministic-keygen profile: HKDF info `majik/v1/<KeyId>/deterministic-ecdsa-c2sp-v1`, the matching HMAC_DRBG-SHA-256 schedule and per-curve personalization, bit truncation, scalar-range rules, and P-256 retry behaviour.
- [ ] Match the TypeScript uncompressed SEC1 public-point format and exact secret lengths for each NIST curve.
- [ ] RSA-2048 / 3072 / 4096 use the TypeScript deterministic RSA profile: HKDF info `majik/v1/<KeyId>/deterministic-rsa-c2sp-v1`, matching HMAC_DRBG-SHA-256 candidate generation and personalization, two-prime generation, exponent 65537, and PKCS#1 DER public/private account material.
- [ ] Implement strict RSA DER parsing and structural / pair validation. Bound DER sizes and reject malformed, non-canonical, inconsistent, wrong-size, or unsupported key material.
- [ ] Keep RSA experimental and document its CPU cost and timing/security limitations. Do not claim constant-time RSA generation or FIPS 140 validation.
- [ ] Mark a registry item `implemented: true` only after derivation, store lifecycle, validation, and vectors are complete. Do not expose a partially supported algorithm as usable.
- [x] Add tests for the implemented secp256k1 and two Ed25519 composite identifiers, including deterministic output, lengths, encodings, and imported-key validation.
- [ ] Add equivalent tests for the remaining classical algorithms and ML-DSA-65 + P-256.

The upgrade must not add DSA/DSS, RSA below 2048 bits, SHA-1 / MD5 profiles, obsolete curves, or a new Falcon / FN-DSA alias.

### Phase D — ordered MJKC keypair composition (TypeScript PR #12)

Add an owned Rust counterpart to TypeScript's `MajikCompositeKeypair` and a synchronous `MajikKey::compose_keypair(&[KeyId])`-style account method.

- [ ] Require the source account to be unlocked.
- [ ] Accept the same input bounds as TypeScript: 2–64 requested IDs; remove duplicates by first occurrence; require 2–16 distinct resulting components.
- [ ] Require each component to be present as a stored keypair on that account. Reject missing keys, derived-only views, wallet-purpose keys, and native RFC 10073 `COMPOSITE_*` keys.
- [ ] Allow signature, key-agreement, and KEM components, including mixed-purpose bundles.
- [ ] Preserve first-occurrence ordering in the component list and encoded bundle.
- [ ] Expose a descriptive `cmp:` identifier, ordered component algorithms, unique component purposes, and a single-or-`mixed` purpose value. Do not add `mixed` to the persisted registry `KeyPurpose` enum if that would alter its account/registry serialization contract; use a composition-specific type.
- [ ] Own detached private component copies in zeroizing Rust storage. Do not borrow secrets from the account after the composition operation.
- [ ] Avoid deriving `Clone` for secret-bearing bundle types. Provide explicit component access that returns zeroizing private copies.
- [ ] Provide an explicit destroy/dispose operation where useful, and ensure `Drop` wipes retained secret buffers. Returned private encodings / component copies must also use the crate's zeroizing secret-byte type.
- [ ] Implement the exact MJKC v1 encoding:
  - 4-byte ASCII magic: `MJKC`.
  - 1-byte version: `0x01`.
  - 1-byte kind: `0x01` public or `0x02` private.
  - 2-byte big-endian component count.
  - For each component in order: 2-byte big-endian UTF-8 ID length, ID bytes, 4-byte big-endian material length, then key bytes.
- [ ] Enforce the TypeScript limits: 16 distinct components, 64 KiB per component, and 2 MiB per encoded bundle.
- [ ] Ensure public and private bundles are encoded independently and that no encoding can exceed the validated size limits.
- [ ] Add fixed encoding vectors, round-trip and ordering tests, duplicate tests, purpose tests, wallet / derived / native-composite rejection tests, size and truncation tests, and destroy / Drop lifecycle tests.
- [ ] Document that MJKC is a versioned container for independent keypairs. It is not a signature combiner, KEM combiner, permanent `KeyId`, RFC 10073 composite key, PKCS#8, SPKI, CMS, or X.509 object.

### Phase E — validators, account lifecycle, and cross-language parity

- [x] Extend the registry-aware validator for both implemented Ed25519 composite profiles and secp256k1; enforce exact lengths and public/private correspondence.
- [ ] Extend it for the remaining classical identifiers and ML-DSA-65 + P-256 as those implementations land.
- [x] Validate each component of the two implemented native composite keypairs independently and verify their composed public layouts.
- [ ] Add the equivalent ML-DSA-65 + P-256 validation.
- [ ] Validate RSA public/private correspondence from strict PKCS#1 DER material, including modulus size, exponent, primes, and CRT relationships.
- [ ] Confirm account create and `add_keys` use the same implementation registry and derivation labels.
- [ ] Confirm add/restore/unlock/lock/relock paths seal, validate, and zeroize new key material atomically.
- [ ] Confirm stale account-backed keypair handles stop exposing secrets after account lock.
- [ ] Confirm standalone JSON/Base64/CBOR import and export recognises the new identifiers without changing existing wire fields.
- [ ] Confirm unknown future IDs still round-trip as opaque data and remain unavailable to this release.
- [ ] Add cross-language fixtures generated from the TypeScript 1.6.0 source for every new key. Test exact byte equality, not only valid-curve membership.
- [ ] Test TypeScript → Rust and Rust → TypeScript account JSON and MJKKEY v1 compatibility for accounts containing classical and native composite entries.
- [ ] Test malformed, oversized, truncated, non-canonical, mismatched, duplicate, and unsupported inputs adversarially.

### Phase F — documentation and 1.6.0 release preparation

- [ ] Update the README algorithm matrix, quick-start key-selection examples, registry explanations, and Rust API overview.
- [ ] Update / consolidate the Rust API reference and rustdoc for every new public type, enum variant, method, parameter, return value, error, and secret-handling requirement.
- [ ] Add focused Rust design documentation for RFC 10073 component derivation and MJKC composition. Link these from the README rather than duplicating long specifications.
- [ ] Update the crypto-agility documentation with stable / experimental / reserved / unsupported status and the distinction between native composite keys and generic bundles.
- [ ] Document the classical key encodings and the PKCS#1-to-X.509 wrapping boundary. Do not imply this crate itself creates certificates, CSRs, or CMS/PAdES signatures.
- [ ] Review examples so they wipe caller-owned private copies and explain that plaintext standalone and MJKC private exports are secrets.
- [ ] Update `Cargo.toml` package version, description, and relevant keywords to 1.6.0 scope; regenerate `Cargo.lock` through Cargo rather than manually editing it.
- [ ] Confirm docs.rs / crate package contents include all intended public documentation and no development-only artifacts.
- [ ] Keep the current CI workflow unless a demonstrated test/build requirement makes a change necessary.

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

- [ ] All legacy and current shared vectors pass unchanged.
- [ ] New TypeScript 1.6.0 key derivation vectors match byte-for-byte.
- [ ] New MJKC v1 test vectors match byte-for-byte in both languages.
- [ ] Rust-generated account JSON and MJKKEY v1 can be opened and unlocked by TypeScript 1.6.0, and vice versa.
- [ ] The CLI can enumerate and select newly implemented registry entries without enabling reserved / unsupported entries.
- [x] Public rustdoc builds without broken links on the current implementation head.
- [ ] `Cargo.toml`, `Cargo.lock`, README badges / install examples, and release notes consistently identify 1.6.0.
- [x] CI is green on current implementation head `6eff2b8e390178db6bc0ce0b4ea3f731291c76c7`: stable fmt, Clippy, tests, rustdoc, and Rust 1.89 MSRV tests all passed.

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

Keep this PR in draft while any implementation checklist item or release gate remains incomplete. Update this document as implementation decisions are made, including dependency choices and any justified Rust-specific API differences. The PR is ready for review only when every in-scope feature is implemented, all cross-language vectors and CI gates pass, and the documentation accurately describes the delivered behaviour.
