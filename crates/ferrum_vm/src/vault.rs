use ferrum_krypt::duplex::{ferrum_aead_open, ferrum_aead_seal};
use ferrum_krypt::shares::SplitKey3;
use ferrum_krypt::vault_seed::sip_domain_u64;
use zeroize::Zeroize;

pub struct FerrumVault {
    key_shares: SplitKey3,
    epoch: u64,
    domain_seed: u64,
    nonce: [u8; 16],
    ciphertext: Vec<u8>,
    tag: [u8; 16],
}

impl FerrumVault {
    pub fn seal(plaintext: &[u8], root_key: &[u8; 32], domain_seed: u64) -> Self {
        let mut nonce = [0u8; 16];
        let _ = ferrum_krypt::os_csprng_fill(&mut nonce);
        let key_shares = SplitKey3::from_secret(root_key, domain_seed ^ 1);
        let aad = 1u64.to_le_bytes();
        let (ciphertext, tag) =
            ferrum_aead_seal(root_key, &nonce, &aad, plaintext, domain_seed, 99);
        Self {
            key_shares,
            epoch: 1,
            domain_seed,
            nonce,
            ciphertext,
            tag,
        }
    }

    pub fn open_and_rotate<F, R>(&mut self, mut f: F) -> Option<R>
    where
        F: FnMut(&[u8]) -> R,
    {
        let mut key = [0u8; 32];
        self.key_shares.reconstruct_into(&mut key);
        let aad = self.epoch.to_le_bytes();
        let mut plain = ferrum_aead_open(
            &key,
            &self.nonce,
            &aad,
            &self.ciphertext,
            &self.tag,
            self.domain_seed,
            99,
        )?;
        let out = f(&plain);

        let next_epoch = self.epoch.wrapping_add(1);
        let next_seed = sip_domain_u64(self.domain_seed, next_epoch, 0x99);
        self.key_shares.refresh_epoch(next_seed);
        let mut next_nonce = self.nonce;
        for (i, b) in next_epoch.to_le_bytes().iter().enumerate() {
            next_nonce[i] ^= *b;
        }
        let next_aad = next_epoch.to_le_bytes();
        let (next_ct, next_tag) =
            ferrum_aead_seal(&key, &next_nonce, &next_aad, &plain, self.domain_seed, 99);

        key.zeroize();
        plain.zeroize();
        self.ciphertext.zeroize();
        self.ciphertext = next_ct;
        self.tag = next_tag;
        self.nonce = next_nonce;
        self.epoch = next_epoch;

        Some(out)
    }
}

impl Drop for FerrumVault {
    fn drop(&mut self) {
        self.ciphertext.zeroize();
        self.tag.zeroize();
        self.nonce.zeroize();
    }
}
