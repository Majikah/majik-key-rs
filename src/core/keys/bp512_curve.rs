//! RFC 5639 brainpoolP512r1 curve arithmetic.
//!
//! The curve parameter glue follows the BSD-2-Clause Confium BP512 provider,
//! while using the Apache-2.0/MIT nestler-primeorder + nestler-wnaf backend
//! to support the 513-bit scalar WNAF storage required by this curve.
//! See docs/THIRD_PARTY_NOTICES.md for attribution and license details.

#![allow(deprecated)] // primefield's Montgomery macros still use the legacy bits() spelling.

use elliptic_curve::array::typenum::U64;
use elliptic_curve::bigint::{Odd, U512};

/// RFC 5639 §3.7 order of brainpoolP512r1.
const ORDER_HEX: &str = "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069";

const ORDER: Odd<U512> = Odd::<U512>::from_be_hex(ORDER_HEX);

/// The RFC 5639 brainpoolP512r1 curve.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub(crate) struct BrainpoolP512r1;

impl elliptic_curve::Curve for BrainpoolP512r1 {
    type FieldBytesSize = U64;
    type Uint = U512;
    const ORDER: Odd<U512> = ORDER;
}

impl elliptic_curve::PrimeCurve for BrainpoolP512r1 {}

impl elliptic_curve::point::PointCompression for BrainpoolP512r1 {
    const COMPRESS_POINTS: bool = false;
}

/// RFC 5639 brainpoolP512r1 field elements modulo p.
mod field {
    use super::U512;
    use elliptic_curve::ff::PrimeField;
    use elliptic_curve::ops::BatchInvert;
    use elliptic_curve::subtle::{Choice, ConstantTimeEq, CtOption};

    const MODULUS_HEX: &str = "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3";

    primefield::monty_field_params! {
        name: FieldParams,
        modulus: MODULUS_HEX,
        uint: U512,
        byte_order: primefield::ByteOrder::BigEndian,
        multiplicative_generator: 2,
        doc: "Montgomery parameters for brainpoolP512r1 field"
    }

    primefield::monty_field_element! {
        name: FieldElement,
        params: FieldParams,
        uint: U512,
        doc: "Element in brainpoolP512r1 field modulo p"
    }

    primefield::monty_field_arithmetic! {
        name: FieldElement,
        params: FieldParams,
        uint: U512,
    }

    impl BatchInvert for FieldElement {}

    pub(super) use FieldElement as Element;
}

/// RFC 5639 brainpoolP512r1 scalar field elements modulo q.
mod scalar {
    use super::{BrainpoolP512r1, ORDER, U512};
    use elliptic_curve::ff::PrimeField;
    use elliptic_curve::scalar::{FromUintUnchecked, IsHigh};
    use elliptic_curve::subtle::{Choice, ConstantTimeEq, ConstantTimeGreater, CtOption};

    const MODULUS_HEX: &str = super::ORDER_HEX;

    primefield::monty_field_params! {
        name: ScalarParams,
        modulus: MODULUS_HEX,
        uint: U512,
        byte_order: primefield::ByteOrder::BigEndian,
        multiplicative_generator: 7,
        doc: "Montgomery parameters for brainpoolP512r1 scalar field"
    }

    primefield::monty_field_element! {
        name: Scalar,
        params: ScalarParams,
        uint: U512,
        doc: "brainpoolP512r1 scalar field element"
    }

    primefield::monty_field_arithmetic! {
        name: Scalar,
        params: ScalarParams,
        uint: U512,
    }

    primefield::monty_field_reduce! {
        name: Scalar,
        params: ScalarParams,
        uint: U512,
    }

    elliptic_curve::scalar_impls!(BrainpoolP512r1, Scalar);
    primeorder::wnaf::impl_wnaf_size_for_scalar!(Scalar);

    impl AsRef<Scalar> for Scalar {
        fn as_ref(&self) -> &Scalar {
            self
        }
    }

    impl FromUintUnchecked for Scalar {
        type Uint = U512;

        fn from_uint_unchecked(uint: Self::Uint) -> Self {
            Self::from_uint_unchecked(uint)
        }
    }

    impl IsHigh for Scalar {
        fn is_high(&self) -> Choice {
            const MODULUS_SHR1: U512 = ORDER.as_ref().shr_vartime(1);
            self.to_canonical().ct_gt(&MODULUS_SHR1)
        }
    }

    pub(super) use Scalar as Element;
}

pub(crate) use field::Element as FieldElement;
pub(crate) use scalar::Element as Scalar;

pub(crate) type SecretKey = elliptic_curve::SecretKey<BrainpoolP512r1>;
pub(crate) type AffinePoint = primeorder::AffinePoint<BrainpoolP512r1>;
pub(crate) type ProjectivePoint = primeorder::ProjectivePoint<BrainpoolP512r1>;

impl elliptic_curve::CurveArithmetic for BrainpoolP512r1 {
    type AffinePoint = AffinePoint;
    type ProjectivePoint = ProjectivePoint;
    type Scalar = Scalar;
}

impl elliptic_curve::hazmat::FieldArithmetic for BrainpoolP512r1 {
    type FieldElement = FieldElement;
}

impl elliptic_curve::PrimeCurveArithmetic for BrainpoolP512r1 {
    type CurveGroup = ProjectivePoint;
}

impl primeorder::PrimeCurveParams for BrainpoolP512r1 {
    type PointArithmetic = primeorder::point_arithmetic::EquationAIsGeneric;
    type Backend = primeorder::mul_backend::VariableOnly;

    const EQUATION_A: FieldElement = FieldElement::from_hex_vartime(
        "7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA",
    );
    const EQUATION_B: FieldElement = FieldElement::from_hex_vartime(
        "3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723",
    );
    const GENERATOR: (FieldElement, FieldElement) = (
        FieldElement::from_hex_vartime(
            "81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822",
        ),
        FieldElement::from_hex_vartime(
            "7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892",
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::{BrainpoolP512r1, ProjectivePoint};
    use elliptic_curve::{Group, Curve};
    use elliptic_curve::ops::Reduce;
    use elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
    use elliptic_curve::bigint::U512;

    #[test]
    fn generator_order_and_sec1_encoding_are_valid() {
        use super::Scalar;
        let generator = ProjectivePoint::GENERATOR;
        let order = <Scalar as Reduce<U512>>::reduce(BrainpoolP512r1::ORDER.as_ref());
        assert!(bool::from((generator * order).is_identity()));

        let encoded = generator.to_affine().to_sec1_point(false);
        assert_eq!(encoded.len(), 129);
        let decoded = <super::AffinePoint as FromSec1Point<BrainpoolP512r1>>::from_sec1_point(&encoded)
            .expect("valid uncompressed SEC1 point");
        assert_eq!(decoded, generator.to_affine());
    }
}


/// Derive an uncompressed SEC1 public point with a fixed-iteration
/// conditional-swap-free Montgomery ladder. This avoids calling the backend's
/// variable-time wNAF scalar multiplication for secret key material.
pub(crate) fn public_key_from_scalar(scalar_bytes: &[u8]) -> Option<Vec<u8>> {
    use elliptic_curve::subtle::{Choice, ConditionallySelectable};
    use elliptic_curve::{CurveGroup, Group};
    use elliptic_curve::sec1::ToSec1Point;

    let _validated = SecretKey::from_slice(scalar_bytes).ok()?;
    if scalar_bytes.len() != 64 {
        return None;
    }

    let mut r0 = ProjectivePoint::IDENTITY;
    let mut r1 = ProjectivePoint::generator();

    for byte in scalar_bytes {
        for bit in (0..8).rev() {
            let choice = Choice::from((byte >> bit) & 1);
            let sum = r0 + r1;
            let doubled_r0 = r0.double();
            let doubled_r1 = r1.double();

            r0 = ProjectivePoint::conditional_select(&doubled_r0, &sum, choice);
            r1 = ProjectivePoint::conditional_select(&sum, &doubled_r1, choice);
        }
    }

    Some(r0.to_affine().to_sec1_point(false).as_bytes().to_vec())
}

#[cfg(test)]
mod secret_scalar_multiplication_tests {
    use super::public_key_from_scalar;

    #[test]
    fn fixed_iteration_ladder_matches_reference_scalar_two_point() {
        let mut scalar = [0u8; 64];
        scalar[63] = 2;
        let public = public_key_from_scalar(&scalar).expect("valid scalar");
        assert_eq!(
            hex::encode(public),
            concat!(
                "04",
                "9f4945f680edf9800a63285758f399b3d18d8141b8a18064a30d3035f4cb6581",
                "957877f3a8f0f72597116e702915a4f4f698f404089a4cc5080447def02f4850",
                "6d6b4b188b699c5649826b716292f29d149ce1238d3f1e0f5a2c366b03e5d1b2",
                "fdf99bb1709c700fa5c3b602b0960cbf63a42e4181fd929ce269ad21be592e71"
            )
        );
    }
}
