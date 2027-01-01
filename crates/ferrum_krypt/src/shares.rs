use zeroize::Zeroize;

use crate::vault_seed::sip_domain_u64;

#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SplitKey3 {
    s_xor: [u8; 32],
    s_add: [u8; 32],
    s_rot: [u8; 32],
}

impl SplitKey3 {
    pub fn from_raw_parts(s_xor: [u8; 32], s_add: [u8; 32], s_rot: [u8; 32]) -> Self {
        Self {
            s_xor,
            s_add,
            s_rot,
        }
    }

    pub fn raw_parts(&self) -> (&[u8; 32], &[u8; 32], &[u8; 32]) {
        (&self.s_xor, &self.s_add, &self.s_rot)
    }

    pub fn from_secret(secret: &[u8; 32], epoch_seed: u64) -> Self {
        let mut s_xor = [0u8; 32];
        let mut s_add = [0u8; 32];
        let mut s_rot = [0u8; 32];
        for i in 0..32 {
            let m1 = (sip_domain_u64(epoch_seed, i as u64, 0x31) >> 17) as u8;
            let m2 = (sip_domain_u64(epoch_seed, i as u64, 0x73) >> 29) as u8;
            let r = (i as u32 & 5) + 1;
            s_rot[i] = m1;
            s_add[i] = m2;
            s_xor[i] = secret[i].rotate_left(r).wrapping_add(m2) ^ m1;
        }
        Self {
            s_xor,
            s_add,
            s_rot,
        }
    }

    pub fn reconstruct_into(&self, out: &mut [u8; 32]) {
        for (i, slot) in out.iter_mut().enumerate() {
            let r = (i as u32 & 5) + 1;
            let mixed = (self.s_xor[i] ^ self.s_rot[i]).wrapping_sub(self.s_add[i]);
            *slot = mixed.rotate_right(r);
        }
    }

    pub fn refresh_epoch(&mut self, next_seed: u64) {
        let mut cur = [0u8; 32];
        self.reconstruct_into(&mut cur);
        let refreshed = Self::from_secret(&cur, next_seed);
        cur.zeroize();
        *self = refreshed;
    }
}
