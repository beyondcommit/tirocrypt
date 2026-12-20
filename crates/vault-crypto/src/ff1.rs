//! AES-256 FF1, SP 800-38G algorithms 7 and 8. Bounded numerals keep
//! d <= 16, so the expansion step needs only the first PRF block.
use aes_gcm::aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes256,
};
use vault_core::{
    AlgorithmParams, CipherAlgorithm, CipherEngine, CipherInput, CipherOutput, CipherUsage,
    CiphertextMetadata, CoreError, SecretBytes,
};
use zeroize::{Zeroize, Zeroizing};

const DECIMAL: &[u8] = b"0123456789";

fn invalid() -> CoreError {
    CoreError::InvalidInput("invalid FF1 format, length or checksum".into())
}

pub fn alphabet(format: &str) -> Result<&[u8], CoreError> {
    match format {
        "decimal" | "pan" | "ssn" | "iban" => Ok(DECIMAL),
        _ => {
            let chars = format
                .strip_prefix("custom:")
                .ok_or_else(invalid)?
                .as_bytes();
            if !(2..=93).contains(&chars.len())
                || chars
                    .iter()
                    .enumerate()
                    .any(|(i, c)| !c.is_ascii_graphic() || *c == b':' || chars[..i].contains(c))
            {
                return Err(invalid());
            }
            Ok(chars)
        }
    }
}

fn numeral(input: &[u8], alphabet: &[u8]) -> Result<u128, CoreError> {
    input.iter().try_fold(0u128, |n, c| {
        let digit = alphabet.iter().position(|x| x == c).ok_or_else(invalid)?;
        Ok(n * alphabet.len() as u128 + digit as u128)
    })
}

fn ff1(
    key: &[u8],
    chars: &[u8],
    tweak: &[u8],
    text: &mut [u8],
    decrypt: bool,
) -> Result<(), CoreError> {
    let n = text.len();
    let u = n / 2;
    let v = n - u;
    let radix = chars.len() as u128;
    let moduli = [
        radix.checked_pow(u as u32).ok_or_else(invalid)?,
        radix.checked_pow(v as u32).ok_or_else(invalid)?,
    ];
    if moduli[1] > (1u128 << 96) || moduli[0].saturating_mul(moduli[1]) < 1_000_000 {
        return Err(invalid());
    }
    let b = (128 - (moduli[1] - 1).leading_zeros() as usize).div_ceil(8);
    let d = 4 * b.div_ceil(4) + 4;
    let mut a = numeral(&text[..u], chars)?;
    let mut z = numeral(&text[u..], chars)?;
    let aes = Aes256::new_from_slice(key)
        .map_err(|_| CoreError::CryptoError("invalid FF1 key".into()))?;
    let mut p = [
        1,
        2,
        1,
        0,
        0,
        radix as u8,
        10,
        u as u8,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    p[8..12].copy_from_slice(&(n as u32).to_be_bytes());
    p[12..].copy_from_slice(&(tweak.len() as u32).to_be_bytes());
    aes.encrypt_block((&mut p).into());
    let len = (tweak.len() + 1 + b).next_multiple_of(16);
    let mut q = Zeroizing::new(vec![0u8; len]);
    q[..tweak.len()].copy_from_slice(tweak);
    for round in 0..10 {
        let i = if decrypt { 9 - round } else { round };
        let modulus = moduli[i % 2];
        q[len - b - 1] = i as u8;
        q[len - b..].copy_from_slice(&(if decrypt { a } else { z }).to_be_bytes()[16 - b..]);
        let mut r = p;
        for block in q.as_chunks::<16>().0 {
            for (byte, other) in r.iter_mut().zip(block) {
                *byte ^= other;
            }
            aes.encrypt_block((&mut r).into());
        }
        let y = (u128::from_be_bytes(r) >> (8 * (16 - d))) % modulus;
        r.zeroize();
        if decrypt {
            (a, z) = ((z + modulus - y) % modulus, a);
        } else {
            (a, z) = (z, (a + y) % modulus);
        }
    }
    let (left, right) = text.split_at_mut(u);
    for (part, value) in [(left, &mut a), (right, &mut z)] {
        for c in part.iter_mut().rev() {
            *c = chars[(*value % radix) as usize];
            *value /= radix;
        }
    }
    Ok(())
}

fn luhn(digits: &[u8]) -> u8 {
    let sum: u16 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, c)| {
            let d = u16::from(c - b'0') * if i % 2 == 0 { 2 } else { 1 };
            if d > 9 {
                d - 9
            } else {
                d
            }
        })
        .sum();
    b'0' + ((10 - sum % 10) % 10) as u8
}

fn iban_check(value: &[u8]) -> [u8; 2] {
    let mut rem = 0u16;
    for &c in value[4..].iter().chain(&value[..2]) {
        rem = if c.is_ascii_digit() {
            rem * 10 + u16::from(c - b'0')
        } else {
            rem * 100 + u16::from(c - b'A' + 10)
        } % 97;
    }
    let check = (98 - rem * 100 % 97) as u8;
    [b'0' + check / 10, b'0' + check % 10]
}

fn transform(input: &CipherInput<'_>, decrypt: bool) -> Result<Vec<u8>, CoreError> {
    let AlgorithmParams::Ff1 { format } = input.params else {
        return Err(invalid());
    };
    let chars = alphabet(format)?;
    let tweak = input.aad_or_tweak.ok_or(CoreError::AadRequired)?;
    if !(8..=64).contains(&tweak.len()) {
        return Err(CoreError::InvalidInput(
            "FF1 requires an 8 to 64 byte tweak".into(),
        ));
    }
    if input.usage != CipherUsage::Direct
        || (decrypt && input.explicit_version != Some(input.version))
        || !(2..=64).contains(&input.payload.len())
    {
        return Err(invalid());
    }
    let data = input.payload;
    let n = data.len();
    let positions: Vec<usize> = match format.as_str() {
        "pan" => {
            if !(12..=19).contains(&n)
                || !data.iter().all(u8::is_ascii_digit)
                || data[n - 1] != luhn(&data[..n - 1])
            {
                return Err(invalid());
            }
            (0..n - 1).collect()
        }
        "ssn" => {
            if n == 9 {
                (0..9).collect()
            } else if n == 11 && data[3] == b'-' && data[6] == b'-' {
                (0..11).filter(|&i| i != 3 && i != 6).collect()
            } else {
                return Err(invalid());
            }
        }
        "iban" => {
            if !(15..=34).contains(&n)
                || !data[..2].iter().all(u8::is_ascii_uppercase)
                || !data[4..]
                    .iter()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                || data[2..4] != iban_check(data)
            {
                return Err(invalid());
            }
            (4..n).filter(|&i| data[i].is_ascii_digit()).collect()
        }
        _ => (0..n).collect(),
    };
    let mut digits = Zeroizing::new(positions.iter().map(|&i| data[i]).collect::<Vec<u8>>());
    ff1(input.dek.as_bytes(), chars, tweak, &mut digits, decrypt)?;
    let mut result = data.to_vec();
    for (&i, &digit) in positions.iter().zip(digits.iter()) {
        result[i] = digit;
    }
    match format.as_str() {
        "pan" => result[n - 1] = luhn(&result[..n - 1]),
        "iban" => {
            let check = iban_check(&result);
            result[2..4].copy_from_slice(&check);
        }
        _ => {}
    }
    Ok(result)
}

pub struct Ff1Engine;
impl CipherEngine for Ff1Engine {
    fn algorithm(&self) -> CipherAlgorithm {
        CipherAlgorithm::FpeFf1
    }
    fn inspect_ciphertext(&self, _: &[u8]) -> Result<Option<CiphertextMetadata>, CoreError> {
        Ok(None)
    }
    fn encrypt(&self, input: &CipherInput<'_>) -> Result<CipherOutput, CoreError> {
        Ok(CipherOutput {
            bytes: transform(input, false)?,
            key_version: input.version,
        })
    }
    fn decrypt(&self, input: &CipherInput<'_>) -> Result<SecretBytes, CoreError> {
        transform(input, true).map(SecretBytes::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn template_roundtrips_and_limits() {
        let dek = SecretBytes::from_slice(&[42; 32]);
        for (format, value, invalid) in [
            ("decimal", "012345", "01234"),
            ("pan", "4111111111111111", "4111111111111112"),
            ("ssn", "123-45-6789", "123-45-678x"),
            ("iban", "GB82WEST12345698765432", "GB83WEST12345698765432"),
            ("custom:abcdefghij", "abcfedghj", "abcfedghk"),
        ] {
            let params = AlgorithmParams::Ff1 {
                format: format.into(),
            };
            let mut input = CipherInput {
                namespace_id: uuid::Uuid::nil(),
                key_spec_id: uuid::Uuid::nil(),
                version: 1,
                dek: &dek,
                payload: value.as_bytes(),
                aad_or_tweak: Some(b"tenant01"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            };
            let token = transform(&input, false).unwrap();
            assert_eq!(token.len(), value.len());
            assert_ne!(token, value.as_bytes());
            input.payload = &token;
            assert!(transform(&input, true).is_err());
            input.explicit_version = Some(1);
            assert_eq!(transform(&input, true).unwrap(), value.as_bytes());
            input.payload = invalid.as_bytes();
            assert!(transform(&input, false).is_err());
            input.payload = value.as_bytes();
            for tweak in [None, Some(&b"short"[..]), Some(&[0; 65][..])] {
                input.aad_or_tweak = tweak;
                assert!(transform(&input, false).is_err());
            }
        }
        for format in ["custom:aab", "custom:a:b", "unknown"] {
            assert!(alphabet(format).is_err());
        }
    }

    #[test]
    fn nist_ff1_aes256_samples_7_to_9() {
        let key = crate::decode_hex_32(
            "2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94",
        )
        .unwrap();
        for (chars, tweak, plain, expected) in [
            (DECIMAL, "", "0123456789", "6657667009"),
            (DECIMAL, "9876543210", "0123456789", "1001623463"),
            (
                b"0123456789abcdefghijklmnopqrstuvwxyz",
                "7777pqrs777",
                "0123456789abcdefghi",
                "xs8a0azh2avyalyzuwd",
            ),
        ] {
            let mut data = plain.as_bytes().to_vec();
            ff1(&key, chars, tweak.as_bytes(), &mut data, false).unwrap();
            assert_eq!(data, expected.as_bytes());
            ff1(&key, chars, tweak.as_bytes(), &mut data, true).unwrap();
            assert_eq!(data, plain.as_bytes());
        }
    }
}
