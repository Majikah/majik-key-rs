//! Port of `core/keys/key-store.ts` — the single in-memory + at-rest container
//! for every key on a MajikKey account.
//!
//! Responsibilities
//!  - one slot per [`KeyId`]: public key, encrypted secret (`IV ‖ AES-GCM`), and
//!    — only while unlocked — the raw secret (`Zeroizing`, wiped on drop/lock)
//!  - atomic unlock / lock / re-encrypt (no half-states)
//!  - (de)serialize to the new `keys` entries AND to the legacy flat JSON fields
//!  - round-trip entries from NEWER library versions untouched (opaque
//!    pass-through) so a downgrade-then-save never drops keys
//!
//! It never runs a KDF itself: callers hand in already-derived AES keys
//! ([`VaultKeys`]), so the "one Argon2id run per operation" guarantee stays in
//! `MajikKey`.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::core::crypto::crypto_provider::{
    aes_gcm_decrypt, aes_gcm_encrypt, generate_random_bytes, IV_LENGTH,
};
use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::key_id::KeyId;
use crate::core::keys::key_impls::DerivedKeypair;
use crate::core::keys::keypair_validator::{validate_keypair, validate_public_key};
use crate::core::keys::registry::{algorithm, known_key_ids};
use crate::core::keys::types::{KeyDerivation, KeyEntryJson, KeyKind, KeyStatus};
use crate::core::types::{MajikKeyJson, SecretBytes};
use crate::core::utils::{array_to_base64, base64_to_uint8array, now_iso8601};

const MAX_KEY_MATERIAL_BYTES: usize = 64 * 1024;
const MIN_GCM_BLOB_BYTES: usize = IV_LENGTH + 16;

/// Validate key correspondence for a namespace whose implementation is
/// available in this port. Unsupported formats remain opaque and never reach
/// this function.
fn validate_pair(id: KeyId, public: &[u8], private: &[u8]) -> MajikKeyResult<()> {
    validate_keypair(Some(id.as_str()), public, private).map(|_| ())
}

fn decode_canonical_base64(value: &str, label: &str, max_bytes: usize) -> MajikKeyResult<Vec<u8>> {
    let max_chars = max_bytes.saturating_add(2) / 3 * 4;
    // Match the JSON registry's encoded-field ceiling as well as the decoded
    // byte ceiling; callers may also use this helper directly.
    if value.is_empty() || value.len() > max_chars || value.len() > 64 * 1024 {
        return Err(MajikKeyError::msg(format!(
            "Invalid or oversized base64 data for {label}"
        )));
    }
    let decoded = base64_to_uint8array(value)?;
    if decoded.is_empty() || decoded.len() > max_bytes || array_to_base64(&decoded) != value {
        return Err(MajikKeyError::msg(format!(
            "Non-canonical or oversized base64 data for {label}"
        )));
    }
    Ok(decoded)
}

fn same_derivation(actual: &KeyDerivation, expected: &KeyDerivation) -> bool {
    actual.scheme == expected.scheme
        && actual.version == expected.version
        && actual.info == expected.info
        && actual.path == expected.path
        && actual.note == expected.note
        && actual.extra.is_empty()
}

fn validate_json_extension(
    value: &serde_json::Value,
    depth: usize,
    items: &mut usize,
    text_bytes: &mut usize,
) -> MajikKeyResult<()> {
    *items += 1;
    if *items > 4096 || depth > 16 {
        return Err(MajikKeyError::msg(
            "Opaque key metadata exceeds structural limits",
        ));
    }
    match value {
        serde_json::Value::String(value) => {
            *text_bytes = text_bytes.saturating_add(value.len());
            if value.len() > 64 * 1024 || *text_bytes > 256 * 1024 {
                return Err(MajikKeyError::msg(
                    "Opaque key metadata exceeds text limits",
                ));
            }
        }
        serde_json::Value::Array(values) => {
            if values.len() > 1024 {
                return Err(MajikKeyError::msg(
                    "Opaque key metadata array exceeds its item limit",
                ));
            }
            for value in values {
                validate_json_extension(value, depth + 1, items, text_bytes)?;
            }
        }
        serde_json::Value::Object(values) => {
            if values.len() > 32 {
                return Err(MajikKeyError::msg(
                    "Opaque key metadata object exceeds its field limit",
                ));
            }
            for (key, value) in values {
                if key.is_empty() || key.len() > 256 {
                    return Err(MajikKeyError::msg(
                        "Opaque key metadata contains an invalid property name",
                    ));
                }
                *text_bytes = text_bytes.saturating_add(key.len());
                validate_json_extension(value, depth + 1, items, text_bytes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_entry_extensions(entry: &KeyEntryJson) -> MajikKeyResult<()> {
    if entry.extra.len() > 32 || entry.derivation.extra.len() > 32 {
        return Err(MajikKeyError::msg(
            "Key entry contains too many extension fields",
        ));
    }
    let mut items = 0;
    let mut text_bytes = 0;
    for value in entry.extra.values().chain(entry.derivation.extra.values()) {
        validate_json_extension(value, 0, &mut items, &mut text_bytes)?;
    }
    Ok(())
}

/// One stored registry slot containing public bytes, encrypted secret bytes, and metadata.
///
/// `secret_key` is populated only while the owning store is unlocked and uses
/// zeroizing storage; it is absent from serialized JSON.
pub struct KeySlot {
    /// Namespaced algorithm identifier for this slot.
    pub id: KeyId,
    /// Raw public-key bytes. These are not secret and are available while locked.
    pub public_key: Vec<u8>,
    /// `IV(12) ‖ AES-256-GCM ciphertext`. Absent for public-only entries.
    pub encrypted_secret_key: Option<Vec<u8>>,
    /// Raw secret. Present ONLY while the store is unlocked.
    pub secret_key: Option<SecretBytes>,
    /// Frozen derivation metadata persisted with the registry entry.
    pub derivation: KeyDerivation,
    /// Optional ISO 8601 creation timestamp.
    pub created_at: Option<String>,
}

/// Supplies the AES key for each slot. Legacy (KDF v1) accounts keep their
/// X25519 blob under PBKDF2 while every other blob is Argon2id, so two keys may
/// be in play. (TS: the `KeyResolver` callback.)
pub struct VaultKeys<'a> {
    x25519: &'a [u8; 32],
    rest: Option<&'a [u8; 32]>,
}

impl<'a> VaultKeys<'a> {
    /// One key for everything (Argon2id accounts).
    pub fn uniform(key: &'a [u8; 32]) -> Self {
        Self {
            x25519: key,
            rest: Some(key),
        }
    }
    /// Legacy accounts: `x25519` for `classic:x25519`, `rest` (if any non-X25519 blob exists) for the others.
    pub fn split(x25519: &'a [u8; 32], rest: Option<&'a [u8; 32]>) -> Self {
        Self { x25519, rest }
    }
    /// Select the vault key associated with a stored key ID.
    ///
    /// X25519 always uses the primary key; other IDs require the secondary key
    /// in split legacy mode.
    pub fn key_for(&self, id: KeyId) -> MajikKeyResult<&'a [u8; 32]> {
        if id == KeyId::X25519 {
            Ok(self.x25519)
        } else {
            self.rest
                .ok_or_else(|| MajikKeyError::msg(format!("No vault key available for \"{id}\"")))
        }
    }
}

/// The flat, pre-registry JSON fields (a subset of `MajikKeyJson`).
#[derive(Debug, Clone, Default)]
/// Projection of the pre-registry flat compatibility fields in account JSON.
pub struct LegacyKeyJson {
    /// Base64-encoded X25519 public key.
    pub public_key: String,
    /// Base64-encoded AES-256-GCM encrypted X25519 private key.
    pub encrypted_private_key: Option<String>,
    /// Base64-encoded ML-KEM-768 public key.
    pub ml_kem_public_key: Option<String>,
    /// Base64-encoded encrypted ML-KEM-768 secret key.
    pub encrypted_ml_kem_secret_key: Option<String>,
    /// Base64-encoded Ed25519 public key.
    pub ed_public_key: Option<String>,
    /// Base64-encoded encrypted Ed25519 secret key.
    pub encrypted_ed_secret_key: Option<String>,
    /// Base64-encoded ML-DSA-87 public key.
    pub ml_dsa_public_key: Option<String>,
    /// Base64-encoded encrypted ML-DSA-87 secret key.
    pub encrypted_ml_dsa_secret_key: Option<String>,
    /// Base64-encoded experimental Bitcoin public key.
    pub btc_public_key: Option<String>,
    /// Base64-encoded experimental encrypted Bitcoin private key.
    pub encrypted_btc_secret_key: Option<String>,
}

impl LegacyKeyJson {
    /// Copy the legacy flat fields from a parsed account JSON value.
    pub fn from_majik_json(j: &MajikKeyJson) -> Self {
        Self {
            public_key: j.public_key.clone(),
            encrypted_private_key: j.encrypted_private_key.clone(),
            ml_kem_public_key: j.ml_kem_public_key.clone(),
            encrypted_ml_kem_secret_key: j.encrypted_ml_kem_secret_key.clone(),
            ed_public_key: j.ed_public_key.clone(),
            encrypted_ed_secret_key: j.encrypted_ed_secret_key.clone(),
            ml_dsa_public_key: j.ml_dsa_public_key.clone(),
            encrypted_ml_dsa_secret_key: j.encrypted_ml_dsa_secret_key.clone(),
            btc_public_key: j.btc_public_key.clone(),
            encrypted_btc_secret_key: j.encrypted_btc_secret_key.clone(),
        }
    }

    /// `(public, encrypted)` for one of the five pre-registry keys.
    fn pair(&self, id: KeyId) -> (Option<&String>, Option<&String>) {
        match id {
            KeyId::X25519 => (
                (!self.public_key.is_empty()).then_some(&self.public_key),
                self.encrypted_private_key.as_ref(),
            ),
            KeyId::MlKem768 => (
                self.ml_kem_public_key.as_ref(),
                self.encrypted_ml_kem_secret_key.as_ref(),
            ),
            KeyId::Ed25519 => (
                self.ed_public_key.as_ref(),
                self.encrypted_ed_secret_key.as_ref(),
            ),
            KeyId::MlDsa87 => (
                self.ml_dsa_public_key.as_ref(),
                self.encrypted_ml_dsa_secret_key.as_ref(),
            ),
            KeyId::Btc => (
                self.btc_public_key.as_ref(),
                self.encrypted_btc_secret_key.as_ref(),
            ),
            _ => (None, None),
        }
    }

    fn set(&mut self, id: KeyId, public: String, encrypted: Option<String>) {
        match id {
            KeyId::X25519 => {
                self.public_key = public;
                self.encrypted_private_key = encrypted;
            }
            KeyId::MlKem768 => {
                self.ml_kem_public_key = Some(public);
                self.encrypted_ml_kem_secret_key = encrypted;
            }
            KeyId::Ed25519 => {
                self.ed_public_key = Some(public);
                self.encrypted_ed_secret_key = encrypted;
            }
            KeyId::MlDsa87 => {
                self.ml_dsa_public_key = Some(public);
                self.encrypted_ml_dsa_secret_key = encrypted;
            }
            KeyId::Btc => {
                self.btc_public_key = Some(public);
                self.encrypted_btc_secret_key = encrypted;
            }
            _ => {}
        }
    }
}

/// Canonical order of the five pre-registry keys (matches TS `LEGACY_FIELDS`).
const LEGACY_IDS: [KeyId; 5] = [
    KeyId::X25519,
    KeyId::MlKem768,
    KeyId::Ed25519,
    KeyId::MlDsa87,
    KeyId::Btc,
];

/// In-memory owner of account key slots and their unlocked secret buffers.
///
/// The store retains opaque future registry entries for round-trip compatibility;
/// passphrase rotation is refused when an unknown encrypted secret cannot be validated.
#[derive(Default)]
pub struct KeyStore {
    slots: BTreeMap<KeyId, KeySlot>,
    /// Entries whose id this library version doesn't know. Preserved verbatim.
    opaque: Vec<KeyEntryJson>,
    unlocked: bool,
}

impl KeyStore {
    // ── crypto primitives (same on-disk format as every blob since v1) ───────

    /// `IV(12) ‖ AES-256-GCM(plaintext)` with a fresh random IV.
    pub fn seal(aes_key: &[u8; 32], plaintext: &[u8]) -> MajikKeyResult<Vec<u8>> {
        let iv = generate_random_bytes(IV_LENGTH);
        let ct = aes_gcm_encrypt(aes_key, &iv, plaintext)?;
        let mut out = Vec::with_capacity(IV_LENGTH + ct.len());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Authenticate and decrypt an `IV || AES-256-GCM ciphertext` blob.
    ///
    /// Returns zeroizing plaintext bytes and reports authentication failures as
    /// `DecryptionFailed` with the supplied field label.
    pub fn open(aes_key: &[u8; 32], blob: &[u8], label: &str) -> MajikKeyResult<SecretBytes> {
        if blob.len() < MIN_GCM_BLOB_BYTES
            || blob.len() > MAX_KEY_MATERIAL_BYTES + MIN_GCM_BLOB_BYTES
        {
            return Err(MajikKeyError::DecryptionFailed(label.to_string()));
        }
        let (iv, ct) = blob.split_at(IV_LENGTH);
        aes_gcm_decrypt(aes_key, iv, ct)
            .ok_or_else(|| MajikKeyError::DecryptionFailed(label.to_string()))
    }

    // ── construction ─────────────────────────────────────────────────────────

    /// Fresh derivation (create / import_from_mnemonic_backup): seals every secret, returns UNLOCKED.
    pub fn from_derived(
        derived: &BTreeMap<KeyId, DerivedKeypair>,
        aes_key: &[u8; 32],
    ) -> MajikKeyResult<Self> {
        let mut store = KeyStore::default();
        for (&id, kp) in derived {
            let definition = algorithm(id);
            if definition.kind != KeyKind::Stored
                || !definition.implemented
                || matches!(
                    definition.status,
                    KeyStatus::Reserved | KeyStatus::Unsupported
                )
            {
                return Err(MajikKeyError::msg(format!(
                    "Key namespace \"{id}\" cannot be stored by this Rust version"
                )));
            }
            validate_pair(id, &kp.public_key, &kp.secret_key)?;
            store.slots.insert(
                id,
                KeySlot {
                    id,
                    public_key: kp.public_key.clone(),
                    secret_key: Some(Zeroizing::new(kp.secret_key.to_vec())),
                    encrypted_secret_key: Some(Self::seal(aes_key, &kp.secret_key)?),
                    derivation: algorithm(id).derivation.clone(),
                    created_at: Some(now_iso8601()),
                },
            );
        }
        store.unlocked = true;
        Ok(store)
    }

    /// From the new `keys` JSON field. Unknown ids are preserved opaquely.
    pub fn from_entries(entries: &[KeyEntryJson]) -> MajikKeyResult<Self> {
        if entries.len() > 64 {
            return Err(MajikKeyError::msg(
                "Invalid key registry: expected at most 64 entries",
            ));
        }
        let mut store = KeyStore::default();
        let mut seen = std::collections::HashSet::new();
        for e in entries {
            if e.id.is_empty() || e.public_key.is_empty() || e.id.len() > 128 {
                return Err(MajikKeyError::msg("Invalid key entry in keys"));
            }
            if !seen.insert(e.id.clone()) {
                return Err(MajikKeyError::msg(format!("Duplicate key entry {}", e.id)));
            }
            validate_entry_extensions(e)?;

            // Validate common metadata, encodings, and ciphertext framing
            // BEFORE deciding whether this version can interpret the namespace.
            // Opaque preservation is not a bypass for malformed serialized data.
            if e.derivation.scheme.is_empty()
                || e.derivation.scheme.len() > 128
                || e.derivation.version == 0
                || e.derivation.info.as_ref().is_some_and(|v| v.len() > 1024)
                || e.derivation.path.as_ref().is_some_and(|v| v.len() > 1024)
                || e.derivation.note.as_ref().is_some_and(|v| v.len() > 1024)
                || e.created_at.as_ref().is_some_and(|v| v.len() > 64)
            {
                return Err(MajikKeyError::msg(
                    "Key entry contains invalid or oversized derivation/timestamp metadata",
                ));
            }
            let public_key = decode_canonical_base64(
                &e.public_key,
                "key entry public key",
                MAX_KEY_MATERIAL_BYTES,
            )?;
            let encrypted_secret_key = e
                .encrypted_secret_key
                .as_deref()
                .map(|value| {
                    decode_canonical_base64(
                        value,
                        "key entry encrypted secret",
                        MAX_KEY_MATERIAL_BYTES + MIN_GCM_BLOB_BYTES,
                    )
                })
                .transpose()?;
            if encrypted_secret_key
                .as_ref()
                .is_some_and(|blob| blob.len() < MIN_GCM_BLOB_BYTES)
            {
                return Err(MajikKeyError::msg(format!(
                    "Invalid encrypted secret length for key entry {}",
                    e.id
                )));
            }

            let Some(id) = KeyId::parse(&e.id) else {
                // Future namespaces are preserved verbatim only after bounded,
                // canonical public/ciphertext decoding and extension validation.
                store.opaque.push(e.clone());
                continue;
            };

            let definition = algorithm(id);
            let managed = definition.kind == KeyKind::Stored
                && definition.implemented
                && matches!(
                    definition.status,
                    KeyStatus::Stable | KeyStatus::Experimental
                );
            if !managed {
                // Reserved, unsupported, and not-yet-implemented namespaces
                // remain opaque. In particular, Falcon is preserved but never
                // decrypted or represented as pair-validated in this Rust port.
                store.opaque.push(e.clone());
                continue;
            }
            if !e.extra.is_empty() {
                return Err(MajikKeyError::msg(format!(
                    "Known key entry {} contains unrecognized extension fields",
                    id
                )));
            }
            if !same_derivation(&e.derivation, &definition.derivation) {
                return Err(MajikKeyError::msg(format!(
                    "Unsupported derivation metadata for key {}",
                    id
                )));
            }
            validate_public_key(id, &public_key)?;
            store.slots.insert(
                id,
                KeySlot {
                    id,
                    public_key,
                    encrypted_secret_key,
                    secret_key: None,
                    derivation: e.derivation.clone(),
                    created_at: e.created_at.clone(),
                },
            );
        }
        Ok(store)
    }

    /// Tier-1 migration: wrap the flat pre-registry fields. No secrets, no KDF needed.
    pub fn from_legacy_json(j: &LegacyKeyJson) -> MajikKeyResult<Self> {
        let mut store = KeyStore::default();
        for id in LEGACY_IDS {
            let (public, encrypted) = j.pair(id);
            let Some(public) = public else { continue };
            let public_key =
                decode_canonical_base64(public, "legacy public key", MAX_KEY_MATERIAL_BYTES)?;
            validate_public_key(id, &public_key)?;
            let encrypted_secret_key = encrypted
                .map(|value| {
                    decode_canonical_base64(
                        value,
                        "legacy encrypted secret key",
                        MAX_KEY_MATERIAL_BYTES + MIN_GCM_BLOB_BYTES,
                    )
                })
                .transpose()?;
            if encrypted_secret_key
                .as_ref()
                .is_some_and(|blob| blob.len() < MIN_GCM_BLOB_BYTES)
            {
                return Err(MajikKeyError::msg(format!(
                    "Invalid legacy encrypted secret length for key {}",
                    id
                )));
            }
            store.slots.insert(
                id,
                KeySlot {
                    id,
                    public_key,
                    encrypted_secret_key,
                    secret_key: None,
                    derivation: algorithm(id).derivation.clone(),
                    created_at: None,
                },
            );
        }
        if !store.slots.contains_key(&KeyId::X25519) {
            return Err(MajikKeyError::msg(
                "Legacy key JSON is missing the X25519 public key",
            ));
        }
        Ok(store)
    }

    // ── queries ──────────────────────────────────────────────────────────────

    /// Whether decrypted secret buffers are currently retained by the store.
    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }
    /// Check whether a concrete stored slot exists for `id`.
    pub fn has(&self, id: KeyId) -> bool {
        self.slots.contains_key(&id)
    }
    /// Check whether every requested ID has a concrete stored slot.
    pub fn has_all(&self, ids: &[KeyId]) -> bool {
        ids.iter().all(|i| self.has(*i))
    }
    /// Return requested IDs that do not have concrete stored slots.
    pub fn missing(&self, ids: &[KeyId]) -> Vec<KeyId> {
        ids.iter().copied().filter(|i| !self.has(*i)).collect()
    }
    /// Stored ids in canonical registry order.
    pub fn ids(&self) -> Vec<KeyId> {
        known_key_ids(None)
            .into_iter()
            .filter(|id| self.slots.contains_key(id))
            .collect()
    }
    /// Whether a preserved unknown registry entry contains an encrypted secret blob.
    pub fn has_opaque_secrets(&self) -> bool {
        self.opaque.iter().any(|e| e.encrypted_secret_key.is_some())
    }
    /// Borrow a stored slot without exposing mutable access to its buffers.
    pub fn slot(&self, id: KeyId) -> Option<&KeySlot> {
        self.slots.get(&id)
    }

    /// Borrow public-key bytes for a concrete stored slot, even while locked.
    pub fn get_public_key(&self, id: KeyId) -> MajikKeyResult<&[u8]> {
        self.slots
            .get(&id)
            .map(|s| s.public_key.as_slice())
            .ok_or_else(|| MajikKeyError::KeyNotFound(id.to_string()))
    }

    /// Borrow secret bytes from an unlocked slot.
    ///
    /// Prefer the account API's owned `SecretBytes` copy when independent ownership is needed.
    pub fn get_secret_key(&self, id: KeyId) -> MajikKeyResult<&[u8]> {
        let s = self
            .slots
            .get(&id)
            .ok_or_else(|| MajikKeyError::KeyNotFound(id.to_string()))?;
        match (&s.secret_key, self.unlocked) {
            (Some(sk), true) => Ok(sk.as_slice()),
            _ => Err(MajikKeyError::Locked),
        }
    }

    /// Non-failing: the raw secret if the store is unlocked and the slot has one.
    pub fn peek_secret_key(&self, id: KeyId) -> Option<&[u8]> {
        if !self.unlocked {
            return None;
        }
        self.slots
            .get(&id)?
            .secret_key
            .as_deref()
            .map(|v| v.as_slice())
    }

    /// Install raw secrets onto existing slots and mark the store unlocked
    /// (`from_dangerous_json`). Every id must already have a slot.
    pub fn attach_secrets(&mut self, secrets: BTreeMap<KeyId, SecretBytes>) -> MajikKeyResult<()> {
        let mut staged: BTreeMap<KeyId, SecretBytes> = BTreeMap::new();
        for (id, secret) in secrets {
            let slot = self.slots.get(&id).ok_or_else(|| {
                MajikKeyError::msg(format!("Secret supplied for unknown key \"{id}\""))
            })?;
            validate_pair(id, &slot.public_key, &secret)?;
            staged.insert(id, secret);
        }
        let expected: Vec<KeyId> = self
            .slots
            .values()
            .filter(|slot| slot.encrypted_secret_key.is_some())
            .map(|slot| slot.id)
            .collect();
        if expected.iter().any(|id| !staged.contains_key(id)) {
            return Err(MajikKeyError::msg(
                "Secret import must provide every encrypted key in the registry",
            ));
        }
        if !self.slots.contains_key(&KeyId::X25519) || !staged.contains_key(&KeyId::X25519) {
            return Err(MajikKeyError::msg(
                "Secret import must include the X25519 identity key",
            ));
        }

        for (id, secret) in staged {
            self.slots.get_mut(&id).expect("validated slot").secret_key = Some(secret);
        }
        self.unlocked = true;
        Ok(())
    }

    /// Raw secrets of every slot (only while unlocked). Used by `to_dangerous_json`.
    pub fn export_secrets(&self) -> MajikKeyResult<Vec<(KeyId, &[u8])>> {
        if !self.unlocked {
            return Err(MajikKeyError::Locked);
        }
        Ok(self
            .ids()
            .into_iter()
            .filter_map(|id| {
                self.slots
                    .get(&id)?
                    .secret_key
                    .as_ref()
                    .map(|s| (id, s.as_slice()))
            })
            .collect())
    }

    // ── lock / unlock (atomic) ───────────────────────────────────────────────

    /// Decrypt every secret into temporaries; commit only if ALL succeed.
    /// (A failure drops — and thereby zeroizes — everything staged so far.)
    pub fn unlock(&mut self, keys: &VaultKeys<'_>) -> MajikKeyResult<()> {
        let x25519 = self
            .slots
            .get(&KeyId::X25519)
            .ok_or_else(|| MajikKeyError::msg("Account has no X25519 identity key"))?;
        if x25519.encrypted_secret_key.is_none() {
            return Err(MajikKeyError::msg(
                "Account has no encrypted X25519 secret key",
            ));
        }
        let mut staged: Vec<(KeyId, SecretBytes)> = Vec::new();
        for slot in self.slots.values() {
            let Some(blob) = &slot.encrypted_secret_key else {
                continue;
            };
            let plain = Self::open(
                keys.key_for(slot.id)?,
                blob,
                &format!("{} secret key", slot.id),
            )?;
            if let Err(error) = validate_pair(slot.id, &slot.public_key, &plain) {
                return Err(MajikKeyError::with_cause(
                    format!(
                        "Decrypted secret for \"{}\" does not match its stored public key",
                        slot.id
                    ),
                    error,
                ));
            }
            staged.push((slot.id, plain));
        }
        if !staged.iter().any(|(id, _)| *id == KeyId::X25519) {
            return Err(MajikKeyError::msg(
                "Account has no decryptable X25519 identity key",
            ));
        }
        for (id, secret) in staged {
            self.slots.get_mut(&id).expect("slot exists").secret_key = Some(secret);
        }
        self.unlocked = true;
        Ok(())
    }

    /// Drop every store-owned decrypted secret buffer and mark the store locked.
    pub fn lock(&mut self) {
        for s in self.slots.values_mut() {
            s.secret_key = None; // Zeroizing wipes on drop
        }
        self.unlocked = false;
    }

    // ── passphrase change / KDF migration (decrypt all → seal all → commit) ──

    /// Returns freshly sealed blobs under `new_key`. Mutates nothing.
    pub fn prepare_reseal(
        &self,
        old: &VaultKeys<'_>,
        new_key: &[u8; 32],
    ) -> MajikKeyResult<BTreeMap<KeyId, Vec<u8>>> {
        if self.has_opaque_secrets() {
            return Err(MajikKeyError::msg(
                "This account holds keys from a newer library version. Upgrade the library before changing the passphrase.",
            ));
        }
        if self
            .slots
            .get(&KeyId::X25519)
            .and_then(|s| s.encrypted_secret_key.as_ref())
            .is_none()
        {
            return Err(MajikKeyError::msg(
                "Account has no encrypted X25519 secret key",
            ));
        }
        let mut out = BTreeMap::new();
        for slot in self.slots.values() {
            let Some(blob) = &slot.encrypted_secret_key else {
                continue;
            };
            let plain = Self::open(
                old.key_for(slot.id)?,
                blob,
                &format!("{} secret key", slot.id),
            )?;
            validate_pair(slot.id, &slot.public_key, &plain)?;
            out.insert(slot.id, Self::seal(new_key, &plain)?);
        }
        Ok(out)
    }

    /// Atomically replace all encrypted slot blobs after validating a complete reseal set.
    pub fn commit_reseal(&mut self, blobs: BTreeMap<KeyId, Vec<u8>>) -> MajikKeyResult<()> {
        let expected: std::collections::BTreeSet<KeyId> = self
            .slots
            .values()
            .filter(|slot| slot.encrypted_secret_key.is_some())
            .map(|slot| slot.id)
            .collect();
        let supplied: std::collections::BTreeSet<KeyId> = blobs.keys().copied().collect();
        if expected.is_empty() || supplied != expected {
            return Err(MajikKeyError::msg(
                "Reseal commit must contain every encrypted key exactly once",
            ));
        }
        if !expected.contains(&KeyId::X25519) {
            return Err(MajikKeyError::msg(
                "Reseal commit is missing encrypted X25519 identity key",
            ));
        }
        for (id, blob) in &blobs {
            if blob.len() < MIN_GCM_BLOB_BYTES
                || blob.len() > MAX_KEY_MATERIAL_BYTES + MIN_GCM_BLOB_BYTES
            {
                return Err(MajikKeyError::msg(format!(
                    "Invalid resealed ciphertext for key \"{id}\""
                )));
            }
        }

        for (id, blob) in blobs {
            self.slots
                .get_mut(&id)
                .expect("validated reseal slot")
                .encrypted_secret_key = Some(blob);
        }
        Ok(())
    }

    /// Add one sealed key slot after validating uniqueness.
    pub fn add(&mut self, slot: KeySlot) -> MajikKeyResult<()> {
        self.add_many(vec![slot])
    }

    /// Atomically register a batch of fully staged slots. Checks both existing
    /// slots and duplicates inside the batch before mutating the registry.
    pub fn add_many(&mut self, slots: Vec<KeySlot>) -> MajikKeyResult<()> {
        let mut seen = std::collections::HashSet::with_capacity(slots.len());
        for slot in &slots {
            if self.slots.contains_key(&slot.id) || !seen.insert(slot.id) {
                return Err(MajikKeyError::msg(format!(
                    "\"{}\" already exists on this account",
                    slot.id
                )));
            }
            let definition = algorithm(slot.id);
            if definition.kind != KeyKind::Stored
                || !definition.implemented
                || matches!(
                    definition.status,
                    KeyStatus::Reserved | KeyStatus::Unsupported
                )
            {
                return Err(MajikKeyError::msg(format!(
                    "Key namespace \"{}\" cannot be stored by this Rust version",
                    slot.id
                )));
            }
            if slot.public_key.is_empty() || slot.public_key.len() > MAX_KEY_MATERIAL_BYTES {
                return Err(MajikKeyError::msg(format!(
                    "Invalid public key length for \"{}\"",
                    slot.id
                )));
            }
            validate_public_key(slot.id, &slot.public_key)?;
            if slot.encrypted_secret_key.as_ref().is_none_or(|blob| {
                blob.len() < MIN_GCM_BLOB_BYTES
                    || blob.len() > MAX_KEY_MATERIAL_BYTES + MIN_GCM_BLOB_BYTES
            }) {
                return Err(MajikKeyError::msg(format!(
                    "Invalid encrypted secret for \"{}\"",
                    slot.id
                )));
            }
            if !same_derivation(&slot.derivation, &definition.derivation) {
                return Err(MajikKeyError::msg(format!(
                    "Unsupported derivation metadata for key \"{}\"",
                    slot.id
                )));
            }
            if slot.created_at.as_ref().is_some_and(|v| v.len() > 64) {
                return Err(MajikKeyError::msg(format!(
                    "Invalid creation timestamp for key \"{}\"",
                    slot.id
                )));
            }
            if let Some(secret) = &slot.secret_key {
                validate_pair(slot.id, &slot.public_key, secret)?;
            }
        }
        for slot in slots {
            self.slots.insert(slot.id, slot);
        }
        Ok(())
    }

    // ── serialization ────────────────────────────────────────────────────────

    /// Serialize known slots and preserved opaque entries into registry JSON form.
    pub fn to_entries(&self) -> Vec<KeyEntryJson> {
        let mut out: Vec<KeyEntryJson> = self
            .ids()
            .into_iter()
            .map(|id| {
                let s = &self.slots[&id];
                KeyEntryJson {
                    id: id.to_string(),
                    public_key: array_to_base64(&s.public_key),
                    encrypted_secret_key: s.encrypted_secret_key.as_deref().map(array_to_base64),
                    derivation: s.derivation.clone(),
                    created_at: s.created_at.clone(),
                    extra: Default::default(),
                }
            })
            .collect();
        out.extend(self.opaque.iter().cloned());
        out
    }

    /// Flat pre-registry fields — for `to_json(legacy: true)` so older readers keep working.
    pub fn to_legacy_json(&self) -> LegacyKeyJson {
        let mut out = LegacyKeyJson::default();
        for id in LEGACY_IDS {
            if let Some(s) = self.slots.get(&id) {
                out.set(
                    id,
                    array_to_base64(&s.public_key),
                    s.encrypted_secret_key.as_deref().map(array_to_base64),
                );
            }
        }
        out
    }
}
