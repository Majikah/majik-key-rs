# Rust 1.6.0 key algorithm profiles

This document records the deterministic account-store representations implemented
by the Rust 1.6.0 crate and compares their registry maturity with the TypeScript 1.6.0 reference. Derivation labels, seed lengths, public encodings,
and stored private bytes are compatibility contracts: changing one requires a
versioned migration and new cross-language vectors.

## Classical key profiles

| Key ID | Deterministic profile | Public material | Stored private material | TypeScript / Rust registry maturity |
|---|---|---:|---:|---|
| `classic:ed448` | Noble seeded-keygen | 57-byte Ed448 public key | 57-byte Ed448 seed | Stable / Experimental |
| `classic:x448` | Noble seeded-keygen | 56-byte X448 public key | 56-byte X448 scalar | Stable / Experimental |
| `classic:ecdsa-p256` | C2SP HMAC_DRBG-SHA-256 | 65-byte uncompressed SEC1 point | 32-byte scalar | Stable / Stable |
| `classic:ecdsa-p384` | C2SP HMAC_DRBG-SHA-256 | 97-byte uncompressed SEC1 point | 48-byte scalar | Stable / Stable |
| `classic:ecdsa-p521` | C2SP HMAC_DRBG-SHA-256 | 133-byte uncompressed SEC1 point | 66-byte scalar | Stable / Stable |
| `classic:ecdsa-secp256k1` | Noble seeded-keygen | 65-byte uncompressed SEC1 point | 32-byte scalar | Experimental / Experimental |
| `classic:ecdsa-brainpool-p256r1` | Noble seeded-keygen | 65-byte uncompressed SEC1 point | 32-byte scalar | Experimental / Experimental |
| `classic:ecdsa-brainpool-p384r1` | Noble seeded-keygen | 97-byte uncompressed SEC1 point | 48-byte scalar | Experimental / Experimental |
| `classic:ecdsa-brainpool-p512r1` | Noble seeded-keygen | 129-byte uncompressed SEC1 point | 64-byte scalar | Experimental / Experimental |
| `classic:rsa-2048` | C2SP deterministic RSA | PKCS#1 public DER | PKCS#1 private DER | Experimental / Experimental |
| `classic:rsa-3072` | C2SP deterministic RSA | PKCS#1 public DER | PKCS#1 private DER | Experimental / Experimental |
| `classic:rsa-4096` | C2SP deterministic RSA | PKCS#1 public DER | PKCS#1 private DER | Experimental / Experimental |

Noble seeded-keygen profiles expand from the BIP-39 seed using the exact
HKDF-SHA-512 info value:

`majik/v1/<KeyId>/noble-seeded-keygen-v1`

The seed length passed to each curve implementation is frozen in the Rust
implementation. Weierstrass profiles use the same seeded scalar mapping as the
TypeScript implementation; this is not interchangeable with generic random key
generation.

NIST ECDSA uses the C2SP deterministic-keygen context:

`majik/v1/<KeyId>/deterministic-ecdsa-c2sp-v1`

The implementation follows the TypeScript HMAC_DRBG-SHA-256 request schedule,
per-curve personalization string, candidate bit truncation, scalar-range rules,
and P-256 retry behaviour. It stores raw fixed-width scalars and emits
uncompressed SEC1 points.

RSA uses the TypeScript deterministic-RSA context:

`majik/v1/<KeyId>/deterministic-rsa-c2sp-v1`

The expanded 32-byte seed initializes HMAC_DRBG-SHA-256 with the
`det RSA key gen` personalization plus the two-byte big-endian modulus size.
Generation uses two primes and public exponent 65537. Public and private
account material use strict PKCS#1 DER encodings. DER parsing rejects
non-canonical lengths/integers, truncation, trailing data, wrong modulus sizes,
and values exceeding the 64 KiB bound.

RSA is intentionally experimental. Its big-integer arithmetic and prime
generation are variable-time; this implementation does not claim constant-time
RSA, FIPS 140 validation, or independent cryptographic certification. RSA
creation and pair validation have substantially higher CPU cost than the
curve-based profiles.

## Native RFC 10073 composite key profiles

These identifiers represent one native composite keypair in the account
registry. Public component order is ML-DSA first, followed by the classical
component.

| Key ID | RFC 10073 algorithm | Public layout | Stored private layout |
|---|---|---|---|
| `pq:composite-ml-dsa-44-ed25519` | ML-DSA-44 + Ed25519, OID `1.3.6.1.5.5.7.6.39` | 1,312-byte ML-DSA-44 public key || 32-byte Ed25519 public key; 1,344 bytes | 32-byte ML-DSA seed || 32-byte Ed25519 seed; 64 bytes |
| `pq:composite-ml-dsa-65-ed25519` | ML-DSA-65 + Ed25519, OID `1.3.6.1.5.5.7.6.48` | 1,952-byte ML-DSA-65 public key || 32-byte Ed25519 public key; 1,984 bytes | 32-byte ML-DSA seed || 32-byte Ed25519 seed; 64 bytes |
| `pq:composite-ml-dsa-65-ecdsa-p256` | ML-DSA-65 + ECDSA P-256, OID `1.3.6.1.5.5.7.6.45` | 1,952-byte ML-DSA-65 public key || 65-byte uncompressed P-256 point; 2,017 bytes | 32-byte ML-DSA seed || 32-byte raw P-256 scalar; 64 bytes |

Each component is independently domain-separated under the full composite
`KeyId`. For ML-DSA-65 + P-256, the component info values are:

- `majik/v1/pq:composite-ml-dsa-65-ecdsa-p256/component/ml-dsa-65`
- `majik/v1/pq:composite-ml-dsa-65-ecdsa-p256/component/ecdsa-p256/<attempt>`

P-256 scalar selection checks attempts `0` through `255` in order and
selects the first valid scalar, matching the TypeScript rejection-sampling
behaviour. It must not be replaced with modulo reduction.

### Account storage is not PKCS#8 or SPKI

The 64-byte private layouts above are internal Majik Key account-store
representations. In particular, the composite P-256 profile stores a raw
32-byte scalar, not an ASN.1 EC private-key object.

These buffers are **not** PKCS#8 `PrivateKeyInfo`/`OneAsymmetricKey`, SPKI,
or a complete external RFC 10073 serialization. Do not embed them unchanged
inside external certificate or signature containers. A consumer implementing
RFC 10073 export must encode the composite and each component using the exact
structures required by that target protocol.

A native composite `KeyId` is also distinct from Phase D's generic MJKC
container of independently stored keypairs. This library's account-store
profiles do not themselves combine signatures, combine KEM secrets, issue
X.509 certificates or CSRs, or implement CMS/PAdES.

## Cross-language verification

The integration test
`all_new_algorithms_match_typescript_1_6_0_keypair_vectors` compares SHA-256
digests and exact lengths for both public and private key bytes for all twelve
classical IDs and all three native composite IDs.

The expected digests were generated by building the TypeScript reference at
commit
[`a3d04663525894e6a5195815e996ccaac206366f`](https://github.com/Majikah/majik-key/commit/a3d04663525894e6a5195815e996ccaac206366f)
with the fixed 64-byte test seed. The fixture is
`tests/fixtures/ts-v1.6.0-derived-keypairs.sha256.json`.

## Security and implementation maturity

Registry maturity preserves the TypeScript 1.6.0 stable/experimental
classification. Experimental status is not a security audit. In particular:

- The Ed448/X448 provider and the curve providers are not represented as
  independently audited or certified by this Rust port.
- Brainpool P-512 uses an in-tree adaptation with attribution and license
  details in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- RSA uses variable-time big-integer operations and must remain experimental.
- No profile in this document is represented as FIPS 140 validated.

Review dependency notices and limitations before enabling experimental
profiles in production deployments.


## Generic MJKC v1 bundles

The generic MJKC v1 container is documented separately in
[MJKC_V1.md](MJKC_V1.md). It preserves an ordered list of independent stored
keypairs and must not be confused with the three native RFC 10073 profiles
above. MJKC does not combine signatures or KEM/key-agreement secrets and
does not provide an external PKCS#8/SPKI, certificate, CMS, or PAdES encoding.
