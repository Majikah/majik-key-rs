# MJKC v1 — ordered keypair bundle

**Status:** implemented in the Rust 1.6.0 development branch  
**Magic:** ASCII MJKC  
**Container version:** 0x01  
**Encoding:** fixed-width, big-endian length prefixes followed by raw bytes

MJKC is a portable container for multiple independently registered Majik Key keypairs. It preserves component order. It is not a cryptographic combiner and does not create a new persistent KeyId.

## Purpose and boundaries

MJKC lets an application transport multiple independent keypairs as one byte sequence. It does not define a multi-signature procedure, combine KEM outputs or key-agreement secrets, authenticate a transcript, negotiate algorithms, or provide downgrade resistance.

MJKC is distinct from the native RFC 10073 profiles:
- pq:composite-ml-dsa-44-ed25519
- pq:composite-ml-dsa-65-ed25519
- pq:composite-ml-dsa-65-ecdsa-p256

Those profiles are individual registered algorithms with their own derivation and account-store representations. A native composite key cannot be nested inside MJKC.

MJKC is not PKCS#8, OneAsymmetricKey, SPKI, X.509, CMS, or PAdES. It does not wrap component private material in external ASN.1 structures.

## Binary format

### Header

Every public or private bundle begins with this exact 8-byte header:

| Offset | Length | Type | Meaning |
|---:|---:|---|---|
| 0 | 4 | bytes | ASCII magic MJKC |
| 4 | 1 | uint8 | Version 0x01 |
| 5 | 1 | uint8 | Kind: 0x01 public, 0x02 private |
| 6 | 2 | uint16, big-endian | Component count |

The component count is between 2 and 16 inclusive.

### Component records

The header is followed by exactly count records in caller-selected order:

| Field | Length | Type | Meaning |
|---|---:|---|---|
| idLength | 2 bytes | uint16, big-endian | UTF-8 KeyId length |
| id | idLength bytes | UTF-8 | Exact permanent namespaced KeyId |
| materialLength | 4 bytes | uint32, big-endian | Component byte length |
| material | materialLength bytes | bytes | Raw public or private key bytes |

The same registered KeyId appears in the public and private record at the same position. Public and private bundle encodings are generated independently. There is no implicit sorting: first-occurrence order is preserved.

### Limits

| Limit | Value |
|---|---:|
| Requested IDs accepted by compose_keypair | 2–64 |
| Distinct components after first-occurrence de-duplication | 2–16 |
| Maximum public or private component material | 64 KiB |
| Maximum total encoded bundle | 2 MiB |

All length calculations use checked arithmetic before output allocation. The encoder rejects empty and oversized material and refuses an output exceeding the total bundle limit.

## Component eligibility and account state

MajikKey::compose_keypair(&[KeyId]):
1. Accepts 2–64 requested identifiers.
2. Removes duplicate identifiers by first occurrence.
3. Requires 2–16 distinct resulting identifiers.
4. Requires every ID to represent a present, stored, implemented, stable or experimental algorithm.
5. Rejects missing keys, derived-only views, wallet-purpose entries, and native RFC 10073 composite IDs.
6. Requires the account to be unlocked before reading private material.
7. Copies public and private bytes into detached owned storage.

The resulting bundle remains usable when the source account is locked. It does not borrow the account or keep a live handle to it.

## Rust API

~~~rust
use majik_key::{KeyId, MajikKey};
use zeroize::Zeroize;

let mut bundle = account.compose_keypair(&[
    KeyId::MlDsa65,
    KeyId::MlKem768,
    KeyId::MlDsa65,
])?;

assert_eq!(bundle.algorithms(), &[KeyId::MlDsa65, KeyId::MlKem768]);
assert_eq!(bundle.purpose().as_str(), "mixed");

let public = bundle.public()?;
let mut private = bundle.private()?;

// After consuming the private bytes:
private.zeroize();

bundle.destroy();
assert!(bundle.is_destroyed());
# Ok::<(), majik_key::MajikKeyError>(())
~~~

MajikCompositeKeypair exposes:
- id(): deterministic descriptive cmp: identifier derived from ordered component IDs.
- algorithms(): ordered component IDs.
- purposes(): unique non-wallet purposes in first-occurrence order.
- purpose(): the single purpose or the composition-specific Mixed value.
- public(): MJKC v1 public byte encoding.
- private(): MJKC v1 private byte encoding in SecretBytes zeroizing storage.
- get_component(id): detached public bytes and a zeroizing private copy.
- destroy() / dispose(): wipe owned component buffers and disable future byte access.
- is_destroyed(): lifecycle state.

The bundle is intentionally not Clone. Its owned private component buffers are zeroized when destroyed or dropped. Caller-owned copies must also be wiped or dropped; Rust cannot guarantee forensic erasure of compiler-created copies, registers, allocator remnants, swap, or process snapshots.

## Compatibility and testing

The MJKC v1 header and record layout mirror the TypeScript reference implementation. `tests/fixtures/ts-mjkc-v1.json` pins the public and private encodings byte-for-byte against the `encodeBundle()` routine in the TypeScript 1.6.0 source revision recorded in the fixture. It uses deliberately synthetic component octets: the vector verifies container framing, UTF-8 identifiers, big-endian lengths, order, and component boundaries, not cryptographic key validity. Rust unit tests also pin purpose handling and destroy behavior. Account integration tests verify composition order, duplicate handling, eligibility boundaries, and survival after account locking.

The Rust 1.6.0 keypair known-answer fixture independently covers exact key material for the twelve classical and three native composite profiles. Two-way TypeScript↔Rust account JSON and MJKKEY v1 fixtures for expanded classical/native-composite accounts remain release gates; matching keypair KATs and the MJKC wire vector do not by themselves prove those account-container paths.

## Security considerations

The private encoding contains plaintext private-key material. Do not log it, place it in ordinary application state, send it over an unauthenticated channel, or persist it without an appropriate encryption layer. The public encoding is not proof of identity, key ownership, or trust.

MJKC does not make a group of keys as strong as its strongest member. Consumers must define and review their own protocol semantics, algorithm policy, transcript binding, downgrade handling, and verification requirements outside this container format.
