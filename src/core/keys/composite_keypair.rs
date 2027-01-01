//! MJKC v1 ordered bundles of independently stored keypairs.
//!
//! MJKC is a portable container format. It does not combine cryptographic
//! operations and is distinct from native RFC 10073 composite KeyId profiles.

use zeroize::{Zeroize, Zeroizing};

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::key_id::KeyId;
use crate::core::keys::registry::algorithm;
use crate::core::keys::types::{KeyKind, KeyPurpose, KeyStatus};
use crate::core::types::SecretBytes;

const MAGIC: &[u8; 4] = b"MJKC";
const VERSION: u8 = 1;
const PUBLIC_KIND: u8 = 1;
const PRIVATE_KIND: u8 = 2;
const HEADER_LENGTH: usize = 8;
const MIN_COMPONENTS: usize = 2;
const MAX_COMPONENTS: usize = 16;
const MAX_COMPONENT_BYTES: usize = 64 * 1024;
const MAX_BUNDLE_BYTES: usize = 2 * 1024 * 1024;

/// Non-wallet purpose exposed by an MJKC bundle.
///
/// Mixed is composition metadata only. It is deliberately not added to the
/// persisted account-registry KeyPurpose enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompositeKeyPurpose {
    /// Every component is intended for key encapsulation.
    Kem,
    /// Every component is intended for key agreement.
    KeyAgreement,
    /// Every component is intended for digital signatures.
    Signature,
    /// Components span more than one non-wallet purpose.
    Mixed,
}

impl CompositeKeyPurpose {
    /// Canonical TypeScript-compatible purpose string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kem => "kem",
            Self::KeyAgreement => "key-agreement",
            Self::Signature => "signature",
            Self::Mixed => "mixed",
        }
    }

    fn from_key_purpose(purpose: KeyPurpose) -> MajikKeyResult<Self> {
        match purpose {
            KeyPurpose::Kem => Ok(Self::Kem),
            KeyPurpose::KeyAgreement => Ok(Self::KeyAgreement),
            KeyPurpose::Signature => Ok(Self::Signature),
            KeyPurpose::Wallet => Err(MajikKeyError::msg(
                "Wallet key views cannot be included in a cryptographic keypair bundle",
            )),
        }
    }
}

/// Detached component material returned by MajikCompositeKeypair::get_component.
///
/// The private bytes are plaintext. The SecretBytes field wipes its owned
/// buffer when dropped; callers should keep it in zeroizing storage.
pub struct CompositeKeyComponent {
    /// Permanent namespaced Majik Key identifier.
    pub id: KeyId,
    /// Public-key bytes for this component.
    pub public_key: Vec<u8>,
    /// Plaintext private-key bytes, held in zeroizing storage.
    pub private_key: SecretBytes,
}

/// Owned, ordered MJKC v1 bundle of independent stored keypairs.
///
/// A bundle is detached from its source account: locking the account does not
/// invalidate the bundle. It is not a signature combiner, KEM combiner, key
/// agreement protocol, or native RFC 10073 composite key. Private bundle
/// exports are plaintext and must be treated as secrets.
pub struct MajikCompositeKeypair {
    id: String,
    algorithms: Vec<KeyId>,
    purposes: Vec<KeyPurpose>,
    purpose: CompositeKeyPurpose,
    components: Vec<CompositeKeyComponent>,
    destroyed: bool,
}

impl MajikCompositeKeypair {
    pub(crate) fn from_components(components: Vec<CompositeKeyComponent>) -> MajikKeyResult<Self> {
        if !(MIN_COMPONENTS..=MAX_COMPONENTS).contains(&components.len()) {
            return Err(MajikKeyError::msg(
                "MJKC requires between 2 and 16 distinct components",
            ));
        }

        let mut algorithms = Vec::with_capacity(components.len());
        let mut purposes = Vec::with_capacity(components.len());
        for component in &components {
            if algorithms.contains(&component.id) {
                return Err(MajikKeyError::msg(
                    "MJKC component identifiers must be unique",
                ));
            }
            if component.public_key.is_empty()
                || component.private_key.is_empty()
                || component.public_key.len() > MAX_COMPONENT_BYTES
                || component.private_key.len() > MAX_COMPONENT_BYTES
            {
                return Err(MajikKeyError::msg(
                    "MJKC component material must be non-empty and no larger than 64 KiB",
                ));
            }

            let definition = algorithm(component.id);
            if definition.kind != KeyKind::Stored
                || !definition.implemented
                || !matches!(
                    definition.status,
                    KeyStatus::Stable | KeyStatus::Experimental
                )
            {
                return Err(MajikKeyError::msg(format!(
                    "Key {} is not an enabled, stored algorithm and cannot be included in an MJKC bundle",
                    component.id
                )));
            }
            if component.id.as_str().contains(":composite-") {
                return Err(MajikKeyError::msg(
                    "Native RFC 10073 composite keys cannot be nested in an MJKC bundle",
                ));
            }
            if definition.purpose == KeyPurpose::Wallet {
                return Err(MajikKeyError::msg(
                    "Wallet key views cannot be included in a cryptographic keypair bundle",
                ));
            }
            if !purposes.contains(&definition.purpose) {
                purposes.push(definition.purpose);
            }
            algorithms.push(component.id);
        }

        let purpose = if purposes.len() == 1 {
            CompositeKeyPurpose::from_key_purpose(purposes[0])?
        } else {
            CompositeKeyPurpose::Mixed
        };
        let id = format!(
            "cmp:{}",
            algorithms
                .iter()
                .map(|key_id| key_id.as_str().replace(':', "-"))
                .collect::<Vec<_>>()
                .join("+")
        );

        let bundle = Self {
            id,
            algorithms,
            purposes,
            purpose,
            components,
            destroyed: false,
        };
        // Validate both independent encodings at construction time so the
        // accessors cannot later discover an oversized bundle.
        bundle.encoded_length(PUBLIC_KIND)?;
        bundle.encoded_length(PRIVATE_KIND)?;
        Ok(bundle)
    }

    /// Descriptive identifier in first-occurrence order, e.g.
    /// cmp:pq-ml-dsa-44+pq-ml-kem-512.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Ordered component algorithm identifiers. Metadata remains available
    /// after destroy.
    pub fn algorithms(&self) -> &[KeyId] {
        &self.algorithms
    }

    /// Unique non-wallet component purposes, preserving first-occurrence order.
    pub fn purposes(&self) -> &[KeyPurpose] {
        &self.purposes
    }

    /// Single purpose or CompositeKeyPurpose::Mixed for a multi-purpose bundle.
    pub fn purpose(&self) -> CompositeKeyPurpose {
        self.purpose
    }

    /// Encode the MJKC v1 public bundle in the original component order.
    pub fn public(&self) -> MajikKeyResult<Vec<u8>> {
        self.ensure_active()?;
        Ok(self.encode_bundle(PUBLIC_KIND)?.to_vec())
    }

    /// Encode the MJKC v1 private bundle in the original component order.
    ///
    /// # Security
    ///
    /// The result is plaintext private-key material. The returned SecretBytes
    /// buffer is zeroized when dropped; do not convert it to an ordinary
    /// long-lived byte vector or persist it unencrypted.
    pub fn private(&self) -> MajikKeyResult<SecretBytes> {
        self.ensure_active()?;
        self.encode_bundle(PRIVATE_KIND)
    }

    /// Return detached component bytes for id.
    ///
    /// The returned private bytes are plaintext and held in zeroizing storage.
    pub fn get_component(&self, id: KeyId) -> MajikKeyResult<CompositeKeyComponent> {
        self.ensure_active()?;
        let component = self
            .components
            .iter()
            .find(|component| component.id == id)
            .ok_or_else(|| {
                MajikKeyError::msg("The requested key is not part of this MJKC bundle")
            })?;
        Ok(CompositeKeyComponent {
            id: component.id,
            public_key: component.public_key.clone(),
            private_key: Zeroizing::new(component.private_key.to_vec()),
        })
    }

    /// Whether destroy has already been called.
    pub fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    /// Zeroize every retained component buffer and prevent further byte access.
    ///
    /// Metadata (id, algorithms, purposes, and purpose) remains readable.
    pub fn destroy(&mut self) {
        if self.destroyed {
            return;
        }
        for component in &mut self.components {
            component.public_key.zeroize();
            component.private_key.zeroize();
        }
        self.destroyed = true;
    }

    /// Alias for destroy.
    pub fn dispose(&mut self) {
        self.destroy();
    }

    fn ensure_active(&self) -> MajikKeyResult<()> {
        if self.destroyed {
            return Err(MajikKeyError::msg("MJKC keypair bundle has been destroyed"));
        }
        Ok(())
    }

    fn encoded_length(&self, kind: u8) -> MajikKeyResult<usize> {
        let mut total = HEADER_LENGTH;
        for component in &self.components {
            let id_len = component.id.as_str().len();
            let material_len = match kind {
                PUBLIC_KIND => component.public_key.len(),
                PRIVATE_KIND => component.private_key.len(),
                _ => return Err(MajikKeyError::msg("Invalid MJKC encoding kind")),
            };
            if id_len == 0
                || id_len > u16::MAX as usize
                || material_len == 0
                || material_len > MAX_COMPONENT_BYTES
            {
                return Err(MajikKeyError::msg(
                    "MJKC component identifier or material length is outside the supported range",
                ));
            }
            total = total
                .checked_add(2)
                .and_then(|length| length.checked_add(id_len))
                .and_then(|length| length.checked_add(4))
                .and_then(|length| length.checked_add(material_len))
                .ok_or_else(|| MajikKeyError::msg("MJKC encoded length overflow"))?;
            if total > MAX_BUNDLE_BYTES {
                return Err(MajikKeyError::msg(
                    "MJKC bundle exceeds the 2 MiB encoding limit",
                ));
            }
        }
        Ok(total)
    }

    fn encode_bundle(&self, kind: u8) -> MajikKeyResult<SecretBytes> {
        let total = self.encoded_length(kind)?;
        let count = u16::try_from(self.components.len())
            .map_err(|_| MajikKeyError::msg("MJKC component count exceeds uint16"))?;
        let mut output = Zeroizing::new(Vec::new());
        output
            .try_reserve_exact(total)
            .map_err(|error| MajikKeyError::with_cause("Unable to allocate MJKC output", error))?;

        output.extend_from_slice(MAGIC);
        output.push(VERSION);
        output.push(kind);
        output.extend_from_slice(&count.to_be_bytes());

        for component in &self.components {
            let id_bytes = component.id.as_str().as_bytes();
            let id_len = u16::try_from(id_bytes.len())
                .map_err(|_| MajikKeyError::msg("MJKC key identifier exceeds uint16"))?;
            let material = match kind {
                PUBLIC_KIND => component.public_key.as_slice(),
                PRIVATE_KIND => component.private_key.as_slice(),
                _ => return Err(MajikKeyError::msg("Invalid MJKC encoding kind")),
            };
            let material_len = u32::try_from(material.len())
                .map_err(|_| MajikKeyError::msg("MJKC component exceeds uint32"))?;

            output.extend_from_slice(&id_len.to_be_bytes());
            output.extend_from_slice(id_bytes);
            output.extend_from_slice(&material_len.to_be_bytes());
            output.extend_from_slice(material);
        }

        if output.len() != total {
            return Err(MajikKeyError::msg(
                "MJKC encoder produced an unexpected output length",
            ));
        }
        Ok(output)
    }
}

impl Drop for MajikCompositeKeypair {
    fn drop(&mut self) {
        self.destroy();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component(id: KeyId, public: &[u8], private: &[u8]) -> CompositeKeyComponent {
        CompositeKeyComponent {
            id,
            public_key: public.to_vec(),
            private_key: Zeroizing::new(private.to_vec()),
        }
    }

    fn expected_bundle(kind: u8, first_material: &[u8], second_material: &[u8]) -> Vec<u8> {
        let mut expected = Vec::from(&b"MJKC"[..]);
        expected.extend_from_slice(&[VERSION, kind, 0, 2]);
        for (id, material) in [
            (KeyId::Ed25519, first_material),
            (KeyId::MlDsa44, second_material),
        ] {
            let id = id.as_str().as_bytes();
            expected.extend_from_slice(&(id.len() as u16).to_be_bytes());
            expected.extend_from_slice(id);
            expected.extend_from_slice(&(material.len() as u32).to_be_bytes());
            expected.extend_from_slice(material);
        }
        expected
    }

    #[test]
    fn public_and_private_encodings_match_the_mjkc_v1_reference_layout() {
        let bundle = MajikCompositeKeypair::from_components(vec![
            component(KeyId::Ed25519, &[1, 2], &[0x11]),
            component(KeyId::MlDsa44, &[0xa0], &[0xb0, 0xb1]),
        ])
        .unwrap();

        assert_eq!(
            bundle.public().unwrap(),
            expected_bundle(PUBLIC_KIND, &[1, 2], &[0xa0])
        );
        assert_eq!(
            bundle.private().unwrap().as_slice(),
            expected_bundle(PRIVATE_KIND, &[0x11], &[0xb0, 0xb1])
        );
        assert_eq!(bundle.id(), "cmp:classic-ed25519+pq-ml-dsa-44");
        assert_eq!(bundle.purpose(), CompositeKeyPurpose::Signature);
    }

    #[test]
    fn destroy_zeroizes_owned_component_buffers_and_is_idempotent() {
        let mut bundle = MajikCompositeKeypair::from_components(vec![
            component(KeyId::Ed25519, &[1, 2], &[0x11, 0x12]),
            component(KeyId::MlDsa44, &[0xa0], &[0xb0, 0xb1]),
        ])
        .unwrap();

        bundle.destroy();
        bundle.destroy();
        assert!(bundle.is_destroyed());
        assert!(bundle
            .components
            .iter()
            .all(|component| component.public_key.is_empty() && component.private_key.is_empty()));
        assert!(bundle.public().is_err());
        assert!(bundle.private().is_err());
        assert!(bundle.get_component(KeyId::Ed25519).is_err());
    }

    #[test]
    fn rejects_component_limits_and_duplicate_identifiers() {
        let duplicate = MajikCompositeKeypair::from_components(vec![
            component(KeyId::Ed25519, &[1], &[2]),
            component(KeyId::Ed25519, &[3], &[4]),
        ]);
        assert!(duplicate.is_err());

        let oversized = MajikCompositeKeypair::from_components(vec![
            component(KeyId::Ed25519, &[1], &[2]),
            component(KeyId::MlDsa44, &vec![3; MAX_COMPONENT_BYTES + 1], &[4]),
        ]);
        assert!(oversized.is_err());
    }

    #[test]
    fn matches_the_typescript_1_6_mjkc_v1_reference_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/ts-mjkc-v1.json"
        ))
        .expect("valid TypeScript MJKC v1 fixture");

        let mut bundle = MajikCompositeKeypair::from_components(vec![
            component(
                KeyId::Ed25519,
                &[0x00, 0x01, 0x7f, 0xff],
                &[0xa0, 0xa1, 0xa2],
            ),
            component(
                KeyId::MlKem512,
                &[0x10, 0x20, 0x30],
                &[0xf0, 0xf1, 0xf2, 0xf3],
            ),
        ])
        .expect("valid synthetic reference components");

        assert_eq!(bundle.id(), fixture["id"].as_str().expect("fixture id"));
        assert_eq!(bundle.algorithms(), &[KeyId::Ed25519, KeyId::MlKem512]);
        assert_eq!(
            bundle.purposes(),
            &[KeyPurpose::Signature, KeyPurpose::Kem]
        );
        assert_eq!(bundle.purpose(), CompositeKeyPurpose::Mixed);

        let public = bundle.public().expect("MJKC public encoding");
        assert_eq!(
            hex::encode(public),
            fixture["public"].as_str().expect("fixture public bytes")
        );

        let mut private = bundle.private().expect("MJKC private encoding");
        assert_eq!(
            hex::encode(private.as_slice()),
            fixture["private"].as_str().expect("fixture private bytes")
        );
        private.zeroize();

        bundle.destroy();
        assert!(bundle.is_destroyed());
    }
}
