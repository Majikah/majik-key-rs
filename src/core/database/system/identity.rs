//! Port of `core/database/system/identity.ts` — `MajikMessageIdentity`, an
//! immutable identity container with an integrity hash.
//!
//! The TS file imports `MajikUser` (`@thezelijah/majik-user`), which has no Rust
//! crate yet, so a minimal stand-in lives here. `SerializedMajikContact` comes
//! from the `majik-contact` crate.

use majik_contact::{SerializedMajikContact, SerializedMajikContactV2};
use serde::{Deserialize, Serialize};

use crate::core::crypto::crypto_provider::sha256;
use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::utils::now_iso8601;

/// Stand-in for `MajikUser` — only what identity creation reads.
#[derive(Debug, Clone)]
/// Minimal user projection consumed when constructing a Majik Message identity.
///
/// This is not a full user/account model; it carries only the user ID and display name
/// needed by the identity format.
pub struct MajikUserRef {
    /// Stable user identifier supplied by the host application's user model.
    pub id: String,
    /// Non-empty display name used as the default identity label.
    pub display_name: String,
}

impl MajikUserRef {
    /// Mirrors `MajikUser.validate()`: returns the list of problems (empty = valid).
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.id.trim().is_empty() {
            errors.push("id is required".to_string());
        }
        if self.display_name.trim().is_empty() {
            errors.push("displayName is required".to_string());
        }
        errors
    }
}

#[derive(Debug, Clone, Default)]
/// Optional label and restriction flag applied when creating a device identity.
pub struct IdentityOptions {
    /// Optional label override; when omitted, the contact label or display name is used.
    pub label: Option<String>,
    /// Whether the generated identity should be marked as restricted.
    pub restricted: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// Serializable representation of an integrity-checked Majik Message identity.
///
/// The `phash` field detects changes to the identity ID, user ID, public key, or ML key;
/// it is an integrity checksum, not a digital signature or proof of remote authenticity.
pub struct MajikMessageIdentityJson {
    /// Majik Contact/account identifier.
    pub id: String,
    /// User identifier associated with this device identity.
    pub user_id: String,
    /// Base64-encoded X25519 public key.
    pub public_key: String,
    /// Base64-encoded ML-KEM public key used by the contact.
    pub ml_key: String,
    /// Integrity hash covering user ID, public key, identity ID, and ML key.
    pub phash: String,
    /// Human-readable identity label.
    pub label: String,
    /// Identity creation time in ISO 8601 form.
    pub timestamp: String,
    /// Whether the identity is marked as restricted.
    pub restricted: bool,
}

#[derive(Debug, Clone)]
/// Immutable device identity associated with a user and a public Majik Contact.
///
/// The core identity fields are private to prevent callers from changing values
/// without regenerating the integrity hash. Only the display label is mutable.
pub struct MajikMessageIdentity {
    id: String,
    user_id: String,
    public_key: String,
    ml_key: String,
    phash: String,
    label: String,
    timestamp: String,
    restricted: bool,
}

fn phash(user_id: &str, public_key: &str, id: &str, ml_key: &str) -> String {
    sha256(&format!("{user_id}:{public_key}:{id}:{ml_key}"))
}

impl MajikMessageIdentity {
    fn new(p: MajikMessageIdentityJson) -> MajikKeyResult<Self> {
        for (v, f) in [
            (&p.id, "id"),
            (&p.user_id, "user_id"),
            (&p.public_key, "public_key"),
            (&p.ml_key, "ml_key"),
            (&p.phash, "phash"),
            (&p.label, "label"),
        ] {
            if v.trim().is_empty() {
                return Err(MajikKeyError::msg(format!(
                    "{f} must be a non-empty string"
                )));
            }
        }
        p.timestamp
            .parse::<jiff::Timestamp>()
            .map_err(|_| MajikKeyError::msg("timestamp must be a valid ISO timestamp"))?;
        let me = Self {
            id: p.id,
            user_id: p.user_id,
            public_key: p.public_key,
            ml_key: p.ml_key,
            phash: p.phash,
            label: p.label,
            timestamp: p.timestamp,
            restricted: p.restricted,
        };
        if !me.validate_integrity() {
            return Err(MajikKeyError::msg("Identity integrity validation failed"));
        }
        Ok(me)
    }

    fn create_from_contact_fields(
        user: &MajikUserRef,
        account_id: &str,
        public_key_base64: &str,
        ml_key: &str,
        meta_label: Option<&str>,
        options: Option<IdentityOptions>,
    ) -> MajikKeyResult<Self> {
        let errors = user.validate();
        if !errors.is_empty() {
            return Err(MajikKeyError::msg(format!(
                "Invalid MajikUser: {}",
                errors.join(", ")
            )));
        }

        let opts = options.unwrap_or_default();
        let label = opts
            .label
            .filter(|label| !label.is_empty())
            .or_else(|| {
                meta_label
                    .map(str::to_owned)
                    .filter(|label| !label.is_empty())
            })
            .unwrap_or_else(|| user.display_name.clone());

        Self::new(MajikMessageIdentityJson {
            id: account_id.to_owned(),
            user_id: user.id.clone(),
            public_key: public_key_base64.to_owned(),
            ml_key: ml_key.to_owned(),
            phash: phash(&user.id, public_key_base64, account_id, ml_key),
            label,
            timestamp: now_iso8601(),
            restricted: opts.restricted,
        })
    }

    /// Create a new immutable identity from a legacy V1 serialized contact.
    ///
    /// Retained for source compatibility with existing consumers. New integrations
    /// should use [`MajikMessageIdentity::create_v2`].
    pub fn create(
        user: &MajikUserRef,
        account: &SerializedMajikContact,
        options: Option<IdentityOptions>,
    ) -> MajikKeyResult<Self> {
        Self::create_from_contact_fields(
            user,
            &account.id,
            &account.public_key_base64,
            &account.ml_key,
            account.meta.as_ref().and_then(|meta| meta.label.as_deref()),
            options,
        )
    }

    /// Create a new immutable identity from a canonical Contact V2 serialized record.
    pub fn create_v2(
        user: &MajikUserRef,
        account: &SerializedMajikContactV2,
        options: Option<IdentityOptions>,
    ) -> MajikKeyResult<Self> {
        Self::create_from_contact_fields(
            user,
            &account.id,
            &account.public_key_base64,
            &account.ml_key,
            account.meta.as_ref().and_then(|meta| meta.label.as_deref()),
            options,
        )
    }

    /// Account/contact identifier encoded into this identity.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// User identifier associated with the identity.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }
    /// Base64-encoded X25519 public key associated with the identity.
    pub fn public_key(&self) -> &str {
        &self.public_key
    }
    /// Integrity hash over the user ID, public key, identity ID, and ML key.
    pub fn phash(&self) -> &str {
        &self.phash
    }
    /// Human-readable display label.
    pub fn label(&self) -> &str {
        &self.label
    }
    /// Identity creation timestamp in ISO 8601 form.
    pub fn timestamp(&self) -> &str {
        &self.timestamp
    }
    /// Whether the identity is marked as restricted.
    pub fn restricted(&self) -> bool {
        self.restricted
    }
    /// Alias for [`MajikMessageIdentity::restricted`].
    pub fn is_restricted(&self) -> bool {
        self.restricted
    }

    /// The only mutable field.
    pub fn set_label(&mut self, label: &str) -> MajikKeyResult<()> {
        if label.trim().is_empty() {
            return Err(MajikKeyError::msg("label must be a non-empty string"));
        }
        self.label = label.to_string();
        Ok(())
    }

    /// Detects tampering of id / public_key / ml_key.
    pub fn validate_integrity(&self) -> bool {
        phash(&self.user_id, &self.public_key, &self.id, &self.ml_key) == self.phash
    }

    /// Check whether the identity hash matches the supplied user ID and public key.
    ///
    /// Returns an error for empty inputs; otherwise returns `false` when the values differ.
    pub fn matches(&self, user_id: &str, public_key: &str) -> MajikKeyResult<bool> {
        if user_id.trim().is_empty() || public_key.trim().is_empty() {
            return Err(MajikKeyError::msg(
                "userId and publicKey must be non-empty strings",
            ));
        }
        Ok(phash(user_id, public_key, &self.id, &self.ml_key) == self.phash)
    }

    /// Export a detached serializable identity snapshot.
    pub fn to_json(&self) -> MajikMessageIdentityJson {
        MajikMessageIdentityJson {
            id: self.id.clone(),
            user_id: self.user_id.clone(),
            public_key: self.public_key.clone(),
            ml_key: self.ml_key.clone(),
            phash: self.phash.clone(),
            label: self.label.clone(),
            timestamp: self.timestamp.clone(),
            restricted: self.restricted,
        }
    }

    /// Reconstruct an identity and validate its timestamp and integrity hash.
    pub fn from_json(json: &MajikMessageIdentityJson) -> MajikKeyResult<Self> {
        Self::new(json.clone())
    }

    /// Parse JSON text and reconstruct an integrity-validated identity.
    pub fn from_json_str(json: &str) -> MajikKeyResult<Self> {
        Self::from_json(&serde_json::from_str(json)?)
    }
}
