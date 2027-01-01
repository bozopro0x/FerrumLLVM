#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod arx256;
pub mod duplex;
pub mod keccak400;
pub mod shares;
pub mod vault_seed;

#[cfg(feature = "std")]
pub fn os_csprng_fill(out: &mut [u8]) -> Result<(), getrandom::Error> {
    getrandom::getrandom(out)
}

#[cfg(test)]
mod tests {
    use super::duplex::{ferrum_aead_open, ferrum_aead_seal, ferrum_digest256};
    use super::shares::SplitKey3;
    use super::vault_seed::runtime_epoch_anchor;
    use zeroize::Zeroize;

    #[test]
    fn aead_roundtrip_and_tamper_rejection() {
        let key = [0x4Au8; 32];
        let nonce = [0x1Cu8; 16];
        let aad = b"FERRUM-AEAD-HDR-V1";
        let msg = b"FerrumLLVM Protected Payload";
        let seed = 0x5577_99BB_1133_FFEEu64;

        let (ct, tag) = ferrum_aead_seal(&key, &nonce, aad, msg, seed, 42);
        assert_ne!(ct.as_slice(), msg);

        let pt = ferrum_aead_open(&key, &nonce, aad, &ct, &tag, seed, 42)
            .expect("valid ciphertext must decrypt");
        assert_eq!(pt.as_slice(), msg);

        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert!(ferrum_aead_open(&key, &nonce, aad, &bad_ct, &tag, seed, 42).is_none());

        assert!(ferrum_aead_open(&key, &nonce, b"TAMPER-AAD", &ct, &tag, seed, 42).is_none());

        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        assert!(ferrum_aead_open(&key, &nonce, aad, &ct, &bad_tag, seed, 42).is_none());
    }

    #[test]
    fn digest_avalanche_and_domain_separation() {
        let seed = 0x8899_AABB_CCDD_EEFFu64;
        let d1 = ferrum_digest256(b"Ferrum-Test-Message-0", seed, 10);
        let d2 = ferrum_digest256(b"Ferrum-Test-Message-1", seed, 10);
        let d3 = ferrum_digest256(b"Ferrum-Test-Message-0", seed, 11);

        let diff_bits = d1
            .iter()
            .zip(d2.iter())
            .map(|(a, b)| (a ^ b).count_ones())
            .sum::<u32>();
        assert!(diff_bits >= 90, "poor avalanche: {diff_bits} bits");
        assert_ne!(d1, d3);
    }

    #[test]
    fn split_key_epoch_refresh_preserves_secret() {
        let mut orig = [0u8; 32];
        for (i, b) in orig.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(5);
        }
        let mut split = SplitKey3::from_secret(&orig, 0x1020_3040_5060_7080);
        split.refresh_epoch(0x9988_7766_5544_3322);
        let mut recovered = [0u8; 32];
        split.reconstruct_into(&mut recovered);
        assert_eq!(orig, recovered);
        recovered.zeroize();
    }

    #[test]
    fn runtime_anchor_deterministic_for_seed() {
        let a = runtime_epoch_anchor(0x1357_2468_ABCD_EF01);
        let b = runtime_epoch_anchor(0x1357_2468_ABCD_EF01);
        assert_eq!(a, b);
    }
}
