//! C2SP deterministic RSA-2048/3072/4096 generation and strict PKCS#1
//! validation.
//!
//! Prime candidates are produced by the shared HMAC_DRBG-SHA-256 stream with
//! the TypeScript personalization string. The primality tester uses the
//! operating-system RNG for Miller-Rabin bases, matching the TypeScript
//! implementation. Big-integer operations are variable-time: RSA is therefore
//! experimental and is not a constant-time or FIPS 140 validated provider.

use num_bigint_dig::{BigInt, BigUint};
use num_traits::{One, Signed, Zero};
use zeroize::Zeroizing;

use crate::core::error::{MajikKeyError, MajikKeyResult};
use crate::core::keys::c2sp::HmacDrbgSha256;
use crate::core::keys::hkdf_recipe::derive_seed_hkdf_with_info;
use crate::core::keys::key_id::KeyId;

const RSA_PUBLIC_EXPONENT: u64 = 65_537;
const MAX_DER_BYTES: usize = 64 * 1024;
const MAX_RANDOM_BASE_ATTEMPTS: usize = 128;

type SecretBigUint = Zeroizing<BigUint>;

struct RsaPrivateComponents {
    modulus: BigUint,
    public_exponent: BigUint,
    private_exponent: SecretBigUint,
    prime1: SecretBigUint,
    prime2: SecretBigUint,
    exponent1: SecretBigUint,
    exponent2: SecretBigUint,
    coefficient: SecretBigUint,
}

fn rsa_bits(id: KeyId) -> MajikKeyResult<usize> {
    match id {
        KeyId::Rsa2048 => Ok(2048),
        KeyId::Rsa3072 => Ok(3072),
        KeyId::Rsa4096 => Ok(4096),
        _ => Err(MajikKeyError::msg("KeyId is not an RSA profile")),
    }
}

fn small_primes() -> Vec<u64> {
    let limit = 1619usize;
    let mut composite = vec![false; limit + 1];
    let mut primes = Vec::new();
    for value in (3..=limit).step_by(2) {
        if composite[value] {
            continue;
        }
        primes.push(value as u64);
        if value * value <= limit {
            for multiple in (value * value..=limit).step_by(value * 2) {
                composite[multiple] = true;
            }
        }
    }
    primes
}

fn gcd(mut left: BigUint, mut right: BigUint) -> BigUint {
    while !right.is_zero() {
        let remainder = &left % &right;
        left = right;
        right = remainder;
    }
    left
}

fn mod_inverse(value: &BigUint, modulus: &BigUint) -> Option<BigUint> {
    if modulus.is_zero() || value.is_zero() {
        return None;
    }

    let modulus_signed = BigInt::from(modulus.clone());
    let mut old_r = modulus_signed.clone();
    let mut current_r = BigInt::from(value.clone());
    let mut old_t = BigInt::zero();
    let mut current_t = BigInt::one();

    while !current_r.is_zero() {
        let quotient = &old_r / &current_r;
        let next_r = &old_r - (&quotient * &current_r);
        old_r = current_r;
        current_r = next_r;

        let next_t = &old_t - (&quotient * &current_t);
        old_t = current_t;
        current_t = next_t;
    }

    if old_r != BigInt::one() {
        return None;
    }
    let mut normalized = old_t % &modulus_signed;
    if normalized.is_negative() {
        normalized += &modulus_signed;
    }
    normalized.to_biguint()
}

fn random_miller_rabin_base(
    candidate_bits: usize,
    candidate_minus_one: &BigUint,
) -> MajikKeyResult<BigUint> {
    let length = candidate_bits.div_ceil(8);
    let excess_bits = length * 8 - candidate_bits;

    for _ in 0..MAX_RANDOM_BASE_ATTEMPTS {
        let mut bytes = Zeroizing::new(vec![0u8; length]);
        getrandom::fill(&mut bytes)
            .map_err(|_| MajikKeyError::crypto("Unable to obtain RSA primality randomness"))?;
        if excess_bits > 0 {
            bytes[0] &= 0xff >> excess_bits;
        }
        let base = BigUint::from_bytes_be(&bytes);
        if base > BigUint::one() && &base < candidate_minus_one {
            return Ok(base);
        }
    }

    Err(MajikKeyError::crypto(
        "RSA Miller-Rabin base sampling exceeded its retry bound",
    ))
}

fn probable_prime(candidate: &BigUint, rounds: usize) -> MajikKeyResult<bool> {
    if candidate < &BigUint::from(3u8) || (candidate % BigUint::from(2u8)).is_zero() {
        return Ok(false);
    }

    let primes = small_primes();
    for small in primes {
        let prime = BigUint::from(small);
        if candidate == &prime {
            return Ok(true);
        }
        if (candidate % &prime).is_zero() {
            return Ok(false);
        }
    }

    let candidate_minus_one = candidate - BigUint::one();
    let mut odd_part = candidate_minus_one.clone();
    let mut powers_of_two = 0usize;
    while (&odd_part % BigUint::from(2u8)).is_zero() {
        odd_part >>= 1usize;
        powers_of_two += 1;
    }

    let candidate_bits = candidate.bits();
    for _ in 0..rounds {
        let base = random_miller_rabin_base(candidate_bits, &candidate_minus_one)?;
        let mut value = base.modpow(&odd_part, candidate);
        if value.is_one() || value == candidate_minus_one {
            continue;
        }

        let mut reached_minus_one = false;
        for _ in 1..powers_of_two {
            value = (&value * &value) % candidate;
            if value == candidate_minus_one {
                reached_minus_one = true;
                break;
            }
            if value.is_one() {
                break;
            }
        }
        if !reached_minus_one {
            return Ok(false);
        }
    }
    Ok(true)
}

fn generate_prime(
    drbg: &mut HmacDrbgSha256,
    bits: usize,
    max_candidates: usize,
) -> MajikKeyResult<SecretBigUint> {
    if bits == 0 || bits % 8 != 0 || bits > 2048 {
        return Err(MajikKeyError::msg("RSA prime bit length is unsupported"));
    }
    let length = bits / 8;

    for _ in 0..max_candidates {
        let mut bytes = drbg.generate(length)?;
        bytes[0] |= 0xc0;
        bytes[length - 1] |= 0x07;
        let candidate = Zeroizing::new(BigUint::from_bytes_be(&bytes));
        if probable_prime(&candidate, 5)? {
            return Ok(candidate);
        }
    }

    Err(MajikKeyError::crypto(
        "Deterministic RSA prime generation exceeded its candidate limit",
    ))
}

fn absolute_difference(left: &BigUint, right: &BigUint) -> BigUint {
    if left >= right {
        left - right
    } else {
        right - left
    }
}

fn validate_generated_rsa(components: &RsaPrivateComponents, bits: usize) -> bool {
    let prime1_minus_one = &*components.prime1 - BigUint::one();
    let prime2_minus_one = &*components.prime2 - BigUint::one();
    let common = gcd(prime1_minus_one.clone(), prime2_minus_one.clone());
    let lambda = (&prime1_minus_one / &common) * &prime2_minus_one;
    let expected_difference = BigUint::one() << (bits / 2 - 100);

    components.modulus.bits() == bits
        && components.public_exponent == BigUint::from(RSA_PUBLIC_EXPONENT)
        && &*components.prime1 * &*components.prime2 == components.modulus
        && (&components.public_exponent * &*components.private_exponent) % &lambda == BigUint::one()
        && *components.exponent1 == &*components.private_exponent % &prime1_minus_one
        && *components.exponent2 == &*components.private_exponent % &prime2_minus_one
        && (&*components.coefficient * &*components.prime2) % &*components.prime1 == BigUint::one()
        && *components.private_exponent > (BigUint::one() << (bits / 2))
        && absolute_difference(&components.prime1, &components.prime2) > expected_difference
}

fn encode_length(length: usize) -> MajikKeyResult<Vec<u8>> {
    if length > MAX_DER_BYTES {
        return Err(MajikKeyError::msg(
            "RSA DER output exceeds the 64 KiB bound",
        ));
    }
    if length < 0x80 {
        return Ok(vec![length as u8]);
    }

    let mut remaining = length;
    let mut encoded = Vec::new();
    while remaining > 0 {
        encoded.push((remaining & 0xff) as u8);
        remaining >>= 8;
    }
    encoded.reverse();
    if encoded.len() > 4 {
        return Err(MajikKeyError::msg("RSA DER length is too large"));
    }
    let mut output = Vec::with_capacity(encoded.len() + 1);
    output.push(0x80 | encoded.len() as u8);
    output.extend_from_slice(&encoded);
    Ok(output)
}

fn encode_tlv(tag: u8, value: &[u8]) -> MajikKeyResult<Vec<u8>> {
    let length = encode_length(value.len())?;
    let mut output = Vec::with_capacity(1 + length.len() + value.len());
    output.push(tag);
    output.extend_from_slice(&length);
    output.extend_from_slice(value);
    Ok(output)
}

fn encode_public_integer(value: &BigUint) -> MajikKeyResult<Vec<u8>> {
    let raw = value.to_bytes_be();
    let mut bytes = Zeroizing::new(raw);
    if bytes.is_empty() {
        bytes.push(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    encode_tlv(0x02, &bytes)
}

fn encode_secret_integer(value: &BigUint) -> MajikKeyResult<Zeroizing<Vec<u8>>> {
    let raw = value.to_bytes_be();
    let mut bytes = Zeroizing::new(raw);
    if bytes.is_empty() {
        bytes.push(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    Ok(Zeroizing::new(encode_tlv(0x02, &bytes)?))
}

fn encode_public_key(modulus: &BigUint, exponent: &BigUint) -> MajikKeyResult<Vec<u8>> {
    let n = encode_public_integer(modulus)?;
    let e = encode_public_integer(exponent)?;
    let mut content = Vec::with_capacity(n.len() + e.len());
    content.extend_from_slice(&n);
    content.extend_from_slice(&e);
    encode_tlv(0x30, &content)
}

fn encode_private_key(components: &RsaPrivateComponents) -> MajikKeyResult<Zeroizing<Vec<u8>>> {
    let version = Zeroizing::new(encode_secret_integer(&BigUint::zero())?);
    let fields = [
        encode_secret_integer(&components.modulus)?,
        encode_secret_integer(&components.public_exponent)?,
        encode_secret_integer(&components.private_exponent)?,
        encode_secret_integer(&components.prime1)?,
        encode_secret_integer(&components.prime2)?,
        encode_secret_integer(&components.exponent1)?,
        encode_secret_integer(&components.exponent2)?,
        encode_secret_integer(&components.coefficient)?,
    ];

    let mut content = Zeroizing::new(Vec::new());
    content.extend_from_slice(&version);
    for field in &fields {
        content.extend_from_slice(field);
    }
    Ok(Zeroizing::new(encode_tlv(0x30, &content)?))
}

/// Generate deterministic PKCS#1 RSA DER from a 128–512 bit C2SP seed.
pub(crate) fn derive_deterministic_rsa_keypair(
    seed: &[u8],
    bits: usize,
) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    if !matches!(bits, 2048 | 3072 | 4096) {
        return Err(MajikKeyError::msg(
            "Only RSA-2048, RSA-3072, and RSA-4096 are supported",
        ));
    }
    if !(16..=64).contains(&seed.len()) {
        return Err(MajikKeyError::msg(
            "RSA derivation seed must contain 16 to 64 bytes",
        ));
    }

    let mut personalization = Zeroizing::new(b"det RSA key gen".to_vec());
    personalization.push((bits >> 8) as u8);
    personalization.push(bits as u8);
    let mut drbg = HmacDrbgSha256::new(seed, &personalization)?;

    for _ in 0..32 {
        let half_bits = bits / 2;
        let prime1 = generate_prime(&mut drbg, half_bits, 5 * bits)?;
        let prime2 = generate_prime(&mut drbg, half_bits, 10 * bits)?;
        if prime1 == prime2 {
            continue;
        }

        let prime1_minus_one = &*prime1 - BigUint::one();
        let prime2_minus_one = &*prime2 - BigUint::one();
        let common = gcd(prime1_minus_one.clone(), prime2_minus_one.clone());
        if common >= (BigUint::one() << 32usize) {
            continue;
        }

        let lambda = (&prime1_minus_one / &common) * &prime2_minus_one;
        let public_exponent = BigUint::from(RSA_PUBLIC_EXPONENT);
        let Some(private_exponent) = mod_inverse(&public_exponent, &lambda) else {
            continue;
        };
        let Some(coefficient) = mod_inverse(&prime2, &prime1) else {
            return Err(MajikKeyError::crypto(
                "Unable to derive RSA CRT coefficient",
            ));
        };

        let components = RsaPrivateComponents {
            modulus: &*prime1 * &*prime2,
            public_exponent,
            private_exponent: Zeroizing::new(private_exponent),
            prime1,
            prime2,
            exponent1: Zeroizing::new(BigUint::zero()),
            exponent2: Zeroizing::new(BigUint::zero()),
            coefficient: Zeroizing::new(coefficient),
        };
        let mut components = components;
        *components.exponent1 = &*components.private_exponent % &prime1_minus_one;
        *components.exponent2 = &*components.private_exponent % &prime2_minus_one;

        if !validate_generated_rsa(&components, bits) {
            return Err(MajikKeyError::crypto(
                "Generated RSA key failed its FIPS 186-5 consistency checks",
            ));
        }

        let public_key = encode_public_key(&components.modulus, &components.public_exponent)?;
        let private_key = encode_private_key(&components)?;
        return Ok((public_key, private_key));
    }

    Err(MajikKeyError::crypto(
        "Deterministic RSA generation exceeded its restart limit",
    ))
}

fn read_der_element(
    bytes: &[u8],
    offset: usize,
    expected_tag: u8,
    limit: usize,
) -> MajikKeyResult<(&[u8], usize)> {
    if offset >= limit || offset + 2 > limit || bytes[offset] != expected_tag {
        return Err(MajikKeyError::msg(
            "Unexpected DER tag or truncated RSA value",
        ));
    }
    let mut cursor = offset + 1;
    let first_length = bytes[cursor];
    cursor += 1;

    let length = if first_length & 0x80 == 0 {
        first_length as usize
    } else {
        let count = (first_length & 0x7f) as usize;
        if count == 0 || count > 4 || cursor + count > limit || bytes[cursor] == 0 {
            return Err(MajikKeyError::msg("Invalid or non-canonical DER length"));
        }
        let mut value = 0usize;
        for _ in 0..count {
            value = value
                .checked_mul(256)
                .and_then(|number| number.checked_add(bytes[cursor] as usize))
                .ok_or_else(|| MajikKeyError::msg("DER length overflow"))?;
            cursor += 1;
        }
        if value < 0x80 {
            return Err(MajikKeyError::msg("Non-canonical DER long-form length"));
        }
        value
    };

    let end = cursor
        .checked_add(length)
        .ok_or_else(|| MajikKeyError::msg("DER length overflow"))?;
    if end > limit || end > bytes.len() {
        return Err(MajikKeyError::msg("Truncated DER value"));
    }
    Ok((&bytes[cursor..end], end))
}

fn parse_positive_integer(
    bytes: &[u8],
    offset: usize,
    limit: usize,
) -> MajikKeyResult<(BigUint, usize)> {
    let (value, next) = read_der_element(bytes, offset, 0x02, limit)?;
    if value.is_empty() || value[0] & 0x80 != 0 {
        return Err(MajikKeyError::msg("RSA DER INTEGER must be positive"));
    }
    if value.len() > 1 && value[0] == 0 && value[1] & 0x80 == 0 {
        return Err(MajikKeyError::msg("Non-canonical RSA DER INTEGER"));
    }
    Ok((BigUint::from_bytes_be(value), next))
}

fn parse_integer_sequence(bytes: &[u8], expected_count: usize) -> MajikKeyResult<Vec<BigUint>> {
    if bytes.is_empty() || bytes.len() > MAX_DER_BYTES {
        return Err(MajikKeyError::msg(
            "RSA DER input is empty or exceeds the 64 KiB bound",
        ));
    }
    let (sequence, sequence_end) = read_der_element(bytes, 0, 0x30, bytes.len())?;
    if sequence_end != bytes.len() {
        return Err(MajikKeyError::msg("Trailing data after RSA DER SEQUENCE"));
    }

    let mut values = Vec::with_capacity(expected_count);
    let mut cursor = 0;
    while cursor < sequence.len() {
        let (value, next) = parse_positive_integer(sequence, cursor, sequence.len())?;
        values.push(value);
        cursor = next;
        if values.len() > expected_count {
            return Err(MajikKeyError::msg("Unexpected RSA DER field count"));
        }
    }
    if cursor != sequence.len() || values.len() != expected_count {
        return Err(MajikKeyError::msg("Unexpected RSA DER field count"));
    }
    Ok(values)
}

fn parse_private_key(bytes: &[u8]) -> MajikKeyResult<RsaPrivateComponents> {
    let mut values = parse_integer_sequence(bytes, 9)?.into_iter();
    let version = values.next().expect("fixed RSA DER field count");
    if !version.is_zero() {
        return Err(MajikKeyError::msg(
            "Only two-prime PKCS#1 RSA keys are supported",
        ));
    }

    Ok(RsaPrivateComponents {
        modulus: values.next().expect("fixed RSA DER field count"),
        public_exponent: values.next().expect("fixed RSA DER field count"),
        private_exponent: Zeroizing::new(values.next().expect("fixed RSA DER field count")),
        prime1: Zeroizing::new(values.next().expect("fixed RSA DER field count")),
        prime2: Zeroizing::new(values.next().expect("fixed RSA DER field count")),
        exponent1: Zeroizing::new(values.next().expect("fixed RSA DER field count")),
        exponent2: Zeroizing::new(values.next().expect("fixed RSA DER field count")),
        coefficient: Zeroizing::new(values.next().expect("fixed RSA DER field count")),
    })
}

/// Validate the public PKCS#1 RSA DER encoding and expected modulus size.
pub(crate) fn validate_rsa_public_key(bytes: &[u8], expected_bits: usize) -> bool {
    let Ok(values) = parse_integer_sequence(bytes, 2) else {
        return false;
    };
    let modulus = &values[0];
    let exponent = &values[1];
    modulus.bits() == expected_bits
        && exponent == &BigUint::from(RSA_PUBLIC_EXPONENT)
        && (modulus % BigUint::from(2u8)) == BigUint::one()
}

/// Validate the strict PKCS#1 public/private RSA relationship.
pub(crate) fn validate_rsa_keypair(
    public_bytes: &[u8],
    private_bytes: &[u8],
    expected_bits: usize,
) -> bool {
    if !matches!(expected_bits, 2048 | 3072 | 4096) {
        return false;
    }
    let Ok(public_values) = parse_integer_sequence(public_bytes, 2) else {
        return false;
    };
    let Ok(components) = parse_private_key(private_bytes) else {
        return false;
    };

    let modulus = &components.modulus;
    let exponent = &components.public_exponent;
    let half_bits = expected_bits / 2;
    if modulus.bits() != expected_bits
        || exponent != &BigUint::from(RSA_PUBLIC_EXPONENT)
        || components.prime1.bits() != half_bits
        || components.prime2.bits() != half_bits
        || &*components.prime1 * &*components.prime2 != *modulus
        || *components.private_exponent <= (BigUint::one() << half_bits)
        || absolute_difference(&components.prime1, &components.prime2)
            <= (BigUint::one() << (half_bits - 100))
    {
        return false;
    }

    let prime1_minus_one = &*components.prime1 - BigUint::one();
    let prime2_minus_one = &*components.prime2 - BigUint::one();
    let common = gcd(prime1_minus_one.clone(), prime2_minus_one.clone());
    let lambda = (&prime1_minus_one / &common) * &prime2_minus_one;
    if common >= (BigUint::one() << 32usize)
        || (&components.public_exponent * &*components.private_exponent) % &lambda != BigUint::one()
        || *components.exponent1 != &*components.private_exponent % &prime1_minus_one
        || *components.exponent2 != &*components.private_exponent % &prime2_minus_one
        || (&*components.coefficient * &*components.prime2) % &*components.prime1 != BigUint::one()
    {
        return false;
    }

    if !probable_prime(&components.prime1, 64).unwrap_or(false)
        || !probable_prime(&components.prime2, 64).unwrap_or(false)
    {
        return false;
    }

    let derived_public = encode_public_key(modulus, exponent);
    let Ok(derived_public) = derived_public else {
        return false;
    };
    public_values.len() == 2
        && public_values[0] == *modulus
        && public_values[1] == *exponent
        && derived_public.len() == public_bytes.len()
        && derived_public
            .iter()
            .zip(public_bytes)
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
}

/// Derive one of the registered RSA profiles from the BIP-39 seed.
pub(crate) fn derive_rsa_keypair(
    seed64: &[u8],
    id: KeyId,
) -> MajikKeyResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    if seed64.len() != 64 {
        return Err(MajikKeyError::msg(format!(
            "Expected the 64-byte BIP-39 seed, got {} bytes",
            seed64.len()
        )));
    }
    let bits = rsa_bits(id)?;
    let info = format!("majik/v1/{}/deterministic-rsa-c2sp-v1", id.as_str());
    let seed = Zeroizing::new(derive_seed_hkdf_with_info(seed64, &info, 32)?);
    derive_deterministic_rsa_keypair(&seed, bits)
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use serde_json::Value;

    use super::*;

    fn extract_pkcs1_private_key(pkcs8: &[u8]) -> Vec<u8> {
        let (sequence, end) = read_der_element(pkcs8, 0, 0x30, pkcs8.len()).unwrap();
        assert_eq!(end, pkcs8.len());
        let (_, version_end) = read_der_element(sequence, 0, 0x02, sequence.len()).unwrap();
        let (_, algorithm_end) =
            read_der_element(sequence, version_end, 0x30, sequence.len()).unwrap();
        let (private_key, octet_end) =
            read_der_element(sequence, algorithm_end, 0x04, sequence.len()).unwrap();
        assert_eq!(octet_end, sequence.len());
        private_key.to_vec()
    }

    #[test]
    fn rsa_der_parser_rejects_noncanonical_truncated_and_oversized_inputs() {
        let indefinite_length = [0x30, 0x80];
        assert!(read_der_element(&indefinite_length, 0, 0x30, indefinite_length.len()).is_err());

        let noncanonical_long_length = [0x30, 0x81, 0x01, 0x00];
        assert!(
            read_der_element(
                &noncanonical_long_length,
                0,
                0x30,
                noncanonical_long_length.len()
            )
            .is_err()
        );

        let truncated_length = [0x30, 0x82, 0x01];
        assert!(read_der_element(&truncated_length, 0, 0x30, truncated_length.len()).is_err());

        let wrong_tag = [0x31, 0x00];
        assert!(read_der_element(&wrong_tag, 0, 0x30, wrong_tag.len()).is_err());

        let trailing_data = [0x30, 0x00, 0x00];
        assert!(parse_integer_sequence(&trailing_data, 0).is_err());

        let negative_integer = [0x30, 0x03, 0x02, 0x01, 0x80];
        assert!(parse_integer_sequence(&negative_integer, 1).is_err());

        let noncanonical_integer = [0x30, 0x04, 0x02, 0x02, 0x00, 0x01];
        assert!(parse_integer_sequence(&noncanonical_integer, 1).is_err());

        let oversized = vec![0u8; MAX_DER_BYTES + 1];
        assert!(parse_integer_sequence(&oversized, 2).is_err());
    }

    #[test]
    fn c2sp_rsa_2048_matches_typescript_pkcs8_known_answer_vector() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/classical-rsa-c2sp.vectors.json"
        ))
        .unwrap();
        let seed = STANDARD.decode(fixture["seed"].as_str().unwrap()).unwrap();
        let pkcs8 = STANDARD
            .decode(fixture["privateKeyPkcs8"].as_str().unwrap())
            .unwrap();
        let expected_pkcs1 = extract_pkcs1_private_key(&pkcs8);

        let (public, private) = derive_deterministic_rsa_keypair(&seed, 2048).unwrap();
        assert_eq!(private.as_slice(), expected_pkcs1.as_slice());
        assert!(validate_rsa_public_key(&public, 2048));
        assert!(validate_rsa_keypair(&public, &private, 2048));
    }
}
