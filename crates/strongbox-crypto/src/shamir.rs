//! Shamir's Secret Sharing over GF(2^8).

use rand_core::{OsRng, RngCore};
use strongbox_core::{CoreError, SecretBytes};
use zeroize::{Zeroize, Zeroizing};

use crate::gf256;

/// Splits `secret` into `shares` shares with reconstruction threshold `threshold`.
///
/// Each returned share uses wire format `[share_id: u8 (1..=shares)][payload: secret.len()]`.
pub fn split_secret(
    secret: &SecretBytes,
    threshold: u8,
    shares: u8,
) -> Result<Vec<SecretBytes>, CoreError> {
    if secret.is_empty() {
        return Err(CoreError::InvalidInput("secret must not be empty".into()));
    }
    if threshold == 0 {
        return Err(CoreError::InvalidInput(
            "threshold must be at least 1".into(),
        ));
    }
    if shares == 0 {
        return Err(CoreError::InvalidInput("shares must be at least 1".into()));
    }
    if threshold > shares {
        return Err(CoreError::InvalidInput(
            "threshold must not exceed shares".into(),
        ));
    }

    let share_count = usize::from(shares);
    let share_len = 1 + secret.len();
    let mut buffers: Vec<Vec<u8>> = (1..=shares)
        .map(|id| {
            let mut buf = vec![0u8; share_len];
            buf[0] = id;
            buf
        })
        .collect();

    let mut coeffs = Zeroizing::new(vec![0u8; usize::from(threshold)]);
    for (byte_idx, &secret_byte) in secret.as_bytes().iter().enumerate() {
        coeffs[0] = secret_byte;
        if threshold > 1 {
            OsRng.fill_bytes(&mut coeffs[1..]);
        }

        for (share_idx, buf) in buffers.iter_mut().enumerate().take(share_count) {
            let x = (share_idx + 1) as u8;
            let mut y = 0u8;
            for &coeff in coeffs.iter().rev() {
                y = gf256::add(gf256::mul(y, x), coeff);
            }
            buf[1 + byte_idx] = y;
        }
        coeffs.as_mut_slice().zeroize();
    }

    Ok(buffers.into_iter().map(SecretBytes::new).collect())
}

/// Reconstructs a secret from at least `threshold` distinct valid shares.
pub fn reconstruct_secret(
    shares: &[SecretBytes],
    threshold: u8,
) -> Result<SecretBytes, CoreError> {
    if threshold == 0 {
        return Err(CoreError::InvalidInput(
            "threshold must be at least 1".into(),
        ));
    }
    if shares.len() < usize::from(threshold) {
        return Err(CoreError::InvalidShare);
    }

    let first_len = shares[0].len();
    if first_len < 2 {
        return Err(CoreError::InvalidShare);
    }

    for (i, share) in shares.iter().enumerate() {
        let bytes = share.as_bytes();
        if bytes.len() != first_len || bytes[0] == 0 {
            return Err(CoreError::InvalidShare);
        }
        for other in &shares[(i + 1)..] {
            if other.is_empty() || other.as_bytes()[0] == bytes[0] {
                return Err(CoreError::InvalidShare);
            }
        }
    }

    let k = shares.len();
    let payload_len = first_len - 1;
    let mut lagrange_coeffs = Zeroizing::new(vec![0u8; k]);
    for i in 0..k {
        let xi = shares[i].as_bytes()[0];
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, other) in shares.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = other.as_bytes()[0];
            num = gf256::mul(num, xj);
            den = gf256::mul(den, gf256::add(xj, xi));
        }
        lagrange_coeffs[i] = gf256::mul(num, gf256::inv(den));
    }

    let mut secret = vec![0u8; payload_len];
    for (byte_idx, out) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (share, &coeff) in shares.iter().zip(lagrange_coeffs.iter()) {
            acc = gf256::add(acc, gf256::mul(share.as_bytes()[1 + byte_idx], coeff));
        }
        *out = acc;
    }

    Ok(SecretBytes::new(secret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn split_and_reconstruct_3_of_5_all_subsets() {
        let secret = SecretBytes::from_slice(&(0u8..32).collect::<Vec<_>>());
        let shares = split_secret(&secret, 3, 5).expect("split should succeed");
        assert_eq!(shares.len(), 5);
        for (i, share) in shares.iter().enumerate() {
            assert_eq!(share.len(), 1 + secret.len());
            assert_eq!(share.as_bytes()[0], (i + 1) as u8);
        }

        // All C(5, 3) = 10 subsets must reconstruct the exact secret.
        let mut count = 0;
        for i in 0..5 {
            for j in (i + 1)..5 {
                for k in (j + 1)..5 {
                    let subset = [shares[i].clone(), shares[j].clone(), shares[k].clone()];
                    let recovered =
                        reconstruct_secret(&subset, 3).expect("reconstruct should succeed");
                    assert_eq!(recovered, secret, "subset ({i},{j},{k}) failed");
                    count += 1;
                }
            }
        }
        assert_eq!(count, 10);

        // Passing more than threshold valid shares also reconstructs the exact secret.
        let recovered_all = reconstruct_secret(&shares, 3).expect("all 5 shares should work");
        assert_eq!(recovered_all, secret);
    }

    #[test]
    fn reconstruct_below_threshold_fails() {
        let secret = SecretBytes::from_slice(&[0x42; 32]);
        let shares = split_secret(&secret, 3, 5).unwrap();
        assert!(reconstruct_secret(&shares[..2], 3).is_err());
        assert!(reconstruct_secret(&shares[..1], 3).is_err());
        assert!(reconstruct_secret(&[], 3).is_err());
    }

    #[test]
    fn reconstruct_rejects_duplicate_share_id() {
        let secret = SecretBytes::from_slice(&[0xAB; 32]);
        let shares = split_secret(&secret, 3, 5).unwrap();
        let dup = [shares[0].clone(), shares[0].clone(), shares[1].clone()];
        assert!(reconstruct_secret(&dup, 3).is_err());
    }

    #[test]
    fn reconstruct_rejects_zero_share_id_and_mismatched_lengths() {
        let secret = SecretBytes::from_slice(&[0xCD; 16]);
        let shares = split_secret(&secret, 2, 3).unwrap();

        let mut zero_id = shares[0].as_bytes().to_vec();
        zero_id[0] = 0;
        assert!(reconstruct_secret(&[SecretBytes::new(zero_id), shares[1].clone()], 2).is_err());

        let mut shorter = shares[1].as_bytes().to_vec();
        shorter.pop();
        assert!(reconstruct_secret(&[shares[0].clone(), SecretBytes::new(shorter)], 2).is_err());

        // Single-byte share has no payload.
        assert!(reconstruct_secret(&[SecretBytes::from_slice(&[1])], 1).is_err());
    }

    #[test]
    fn reconstruct_invalid_threshold_rejected() {
        let secret = SecretBytes::from_slice(&[0x11; 32]);
        assert!(split_secret(&secret, 0, 5).is_err());
        assert!(split_secret(&secret, 6, 5).is_err());
        assert!(split_secret(&secret, 0, 0).is_err());
        assert!(split_secret(&secret, 1, 0).is_err());
        assert!(split_secret(&SecretBytes::new(vec![]), 1, 1).is_err());

        let shares = split_secret(&secret, 1, 1).unwrap();
        assert!(reconstruct_secret(&shares, 0).is_err());
    }

    proptest! {
        #[test]
        fn proptest_roundtrip_random_thresholds_and_lengths(
            (n, t) in (1u8..=10).prop_flat_map(|n| (Just(n), 1u8..=n)),
            secret_bytes in prop::collection::vec(any::<u8>(), 1..=64),
        ) {
            let secret = SecretBytes::new(secret_bytes);
            let shares = split_secret(&secret, t, n).unwrap();
            prop_assert_eq!(shares.len(), usize::from(n));

            let recovered_first = reconstruct_secret(&shares[..usize::from(t)], t).unwrap();
            prop_assert_eq!(&recovered_first, &secret);

            let start = usize::from(n - t);
            let recovered_last = reconstruct_secret(&shares[start..], t).unwrap();
            prop_assert_eq!(&recovered_last, &secret);
        }
    }
}
