//! Constant-time arithmetic in GF(2^8) with irreducible polynomial `0x11b`.

/// Adds (equivalently subtracts) two elements in GF(2^8).
pub fn add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Multiplies two elements in GF(2^8) using branchless Russian-peasant reduction.
pub fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        let mask_b = (b & 1).wrapping_neg();
        product ^= a & mask_b;
        let carry = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (0x1b & carry);
        b >>= 1;
    }
    product
}

/// Computes the multiplicative inverse `a^254` in GF(2^8). Returns `0` for `a == 0`.
pub fn inv(a: u8) -> u8 {
    // Fixed addition chain for 254 = 2 * (120 + 7) = 2 * (2^3 * 15 + 7).
    let a2 = mul(a, a);
    let a3 = mul(a2, a);
    let a6 = mul(a3, a3);
    let a7 = mul(a6, a);
    let a14 = mul(a7, a7);
    let a15 = mul(a14, a);
    let a30 = mul(a15, a15);
    let a60 = mul(a30, a30);
    let a120 = mul(a60, a60);
    let a127 = mul(a120, a7);
    mul(a127, a127)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additive_identities_and_self_inverse() {
        for a in 0u8..=255 {
            assert_eq!(add(a, 0), a);
            assert_eq!(add(0, a), a);
            assert_eq!(add(a, a), 0);
        }
    }

    #[test]
    fn multiplicative_identity_and_zero() {
        for a in 0u8..=255 {
            assert_eq!(mul(a, 0), 0);
            assert_eq!(mul(0, a), 0);
            assert_eq!(mul(a, 1), a);
            assert_eq!(mul(1, a), a);
        }
        // Reduction sanity check: x^7 * x = x^8 = x^4 + x^3 + x + 1 (0x1b).
        assert_eq!(mul(0x80, 0x02), 0x1b);
        // Classic AES field example: 0x57 * 0x83 = 0xc1.
        assert_eq!(mul(0x57, 0x83), 0xc1);
    }

    #[test]
    fn multiplicative_inverse_for_all_nonzero() {
        assert_eq!(inv(0), 0);
        for a in 1u8..=255 {
            assert_eq!(mul(a, inv(a)), 1, "a={a:#x}");
            assert_eq!(mul(inv(a), a), 1, "a={a:#x}");
        }
    }

    #[test]
    fn commutativity_and_distributivity() {
        let samples = [0u8, 1, 2, 3, 0x1b, 0x53, 0x57, 0x7f, 0x80, 0x83, 0xaa, 0xfe, 0xff];
        for &a in &samples {
            for &b in &samples {
                assert_eq!(mul(a, b), mul(b, a));
                for &c in &samples {
                    assert_eq!(mul(a, add(b, c)), add(mul(a, b), mul(a, c)));
                }
            }
        }
    }
}
