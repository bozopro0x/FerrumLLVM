use zeroize::Zeroize;

use crate::vault_seed::sip_domain_u64;

#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct ThreeplaneArx {
    state: [u64; 4],
    sched: [u64; 5],
    tweak: [u64; 3],
    round_bias: u64,
}

impl ThreeplaneArx {
    pub fn new(key: &[u8; 32], nonce: &[u8; 16], domain_seed: u64, channel_id: u32) -> Self {
        let mut sched = [0u64; 5];
        for i in 0..4 {
            sched[i] = u64::from_le_bytes(key[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        let parity_iv = sip_domain_u64(domain_seed, channel_id as u64, 0x5446_3235u64);
        sched[4] = parity_iv ^ sched[0] ^ sched[1] ^ sched[2] ^ sched[3];

        let t0 = u64::from_le_bytes(nonce[0..8].try_into().unwrap());
        let t1 = u64::from_le_bytes(nonce[8..16].try_into().unwrap());
        let tweak = [t0, t1, t0 ^ t1];

        let mut st = [
            sched[0] ^ t0 ^ sip_domain_u64(domain_seed, 1, channel_id as u64),
            sched[1] ^ t1,
            sched[2] ^ parity_iv.rotate_left(19),
            sched[3] ^ (t0 ^ t1),
        ];

        let round_bias = sip_domain_u64(domain_seed, channel_id as u64 ^ 0xAA55_7733u64, 9);
        let mut inst = Self {
            state: st,
            sched,
            tweak,
            round_bias,
        };
        st.zeroize();
        inst.permute(24);
        inst
    }

    #[inline(never)]
    pub fn permute(&mut self, rounds: usize) {
        const R: [[u32; 2]; 8] = [
            [14, 16],
            [52, 57],
            [23, 40],
            [5, 37],
            [25, 33],
            [46, 12],
            [58, 22],
            [32, 32],
        ];
        let mut s = 0usize;
        for d in 0..rounds {
            if (d & 3) == 0 {
                self.state[0] = self.state[0].wrapping_add(self.sched[s % 5]);
                self.state[1] = self.state[1]
                    .wrapping_add(self.sched[(s + 1) % 5].wrapping_add(self.tweak[s % 3]));
                self.state[2] = self.state[2]
                    .wrapping_add(self.sched[(s + 2) % 5].wrapping_add(self.tweak[(s + 1) % 3]));
                self.state[3] = self.state[3].wrapping_add(
                    self.sched[(s + 3) % 5]
                        .wrapping_add(s as u64)
                        .wrapping_add(self.round_bias >> (s & 31)),
                );
                s += 1;
            }
            let r_pair = R[d & 7];
            self.state[0] = self.state[0].wrapping_add(self.state[1]);
            self.state[1] = self.state[1].rotate_left(r_pair[0]) ^ self.state[0];
            self.state[2] = self.state[2].wrapping_add(self.state[3]);
            self.state[3] = self.state[3].rotate_left(r_pair[1]) ^ self.state[2];
            self.state.swap(1, 3);
        }
        self.state[0] = self.state[0].wrapping_add(self.sched[s % 5]);
        self.state[1] = self.state[1].wrapping_add(self.sched[(s + 1) % 5]);
        self.state[2] = self.state[2].wrapping_add(self.sched[(s + 2) % 5]);
        self.state[3] = self.state[3].wrapping_add(self.sched[(s + 3) % 5].wrapping_add(s as u64));
    }

    #[inline(always)]
    pub fn absorb_word(&mut self, idx: usize, word: u64) {
        self.state[idx & 3] ^= word;
    }

    #[inline(always)]
    pub fn squeeze_words(&self) -> [u64; 2] {
        [self.state[0] ^ self.state[2], self.state[1] ^ self.state[3]]
    }

    #[inline(always)]
    pub fn ratchet(&mut self) {
        self.state[0] ^= self.round_bias;
        self.state[1] = self.state[1].rotate_left(19);
        self.permute(16);
    }
}
