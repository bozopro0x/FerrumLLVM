use zeroize::Zeroize;

use crate::vault_seed::sip_domain_u64;

#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct Keccak400Plane {
    lanes: [u16; 25],
    iota: [u16; 20],
}

impl Keccak400Plane {
    pub fn new(key: &[u8; 32], nonce: &[u8; 16], domain_seed: u64, channel_id: u32) -> Self {
        let mut iota = [0u16; 20];
        for (idx, slot) in iota.iter_mut().enumerate() {
            let w = sip_domain_u64(
                domain_seed ^ 0x4B34_3030_494F_5441u64,
                channel_id as u64,
                idx as u64,
            );
            *slot = ((w ^ (w >> 16) ^ (w >> 32)) as u16) | 0x0001u16;
        }
        let mut lanes = [0u16; 25];
        for i in 0..16 {
            lanes[i] = u16::from_le_bytes([key[i * 2], key[i * 2 + 1]]);
        }
        for i in 0..8 {
            lanes[16 + i] = u16::from_le_bytes([nonce[i * 2], nonce[i * 2 + 1]]);
        }
        let tail = sip_domain_u64(domain_seed, 0x3F12_98A4u64, channel_id as u64);
        lanes[24] = (tail as u16) ^ ((tail >> 16) as u16);

        let mut inst = Self { lanes, iota };
        inst.permute(20);
        for i in 0..8 {
            inst.lanes[16 + i] ^= u16::from_le_bytes([key[i * 2], key[i * 2 + 1]]);
        }
        inst
    }

    #[inline(never)]
    pub fn permute(&mut self, rounds: usize) {
        let start = 20usize.saturating_sub(rounds);
        for r in start..20 {
            let mut c = [0u16; 5];
            let mut d = [0u16; 5];
            for (x, slot) in c.iter_mut().enumerate() {
                *slot = self.lanes[x]
                    ^ self.lanes[x + 5]
                    ^ self.lanes[x + 10]
                    ^ self.lanes[x + 15]
                    ^ self.lanes[x + 20];
            }
            for x in 0..5 {
                d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            }
            for y in 0..5 {
                for (x, dx) in d.iter().enumerate() {
                    self.lanes[x + 5 * y] ^= *dx;
                }
            }

            let mut x = 1usize;
            let mut y = 0usize;
            let mut cur = self.lanes[x + 5 * y];
            for t in 0..24u32 {
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                let next_idx = nx + 5 * ny;
                let tmp = self.lanes[next_idx];
                let rot = (((t + 1) * (t + 2)) / 2) & 15;
                self.lanes[next_idx] = cur.rotate_left(rot);
                cur = tmp;
                x = nx;
                y = ny;
            }

            for y in 0..5 {
                let base = 5 * y;
                let row = [
                    self.lanes[base],
                    self.lanes[base + 1],
                    self.lanes[base + 2],
                    self.lanes[base + 3],
                    self.lanes[base + 4],
                ];
                for x in 0..5 {
                    self.lanes[base + x] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
                }
            }

            self.lanes[0] ^= self.iota[r];
        }
    }

    #[inline(always)]
    pub fn absorb_word(&mut self, idx: usize, word: u64) {
        let base = (idx & 1) * 4;
        let bytes = word.to_le_bytes();
        for k in 0..4 {
            self.lanes[base + k] ^= u16::from_le_bytes([bytes[k * 2], bytes[k * 2 + 1]]);
        }
    }

    #[inline(always)]
    pub fn squeeze_words(&self) -> [u64; 2] {
        let mut out = [0u64; 2];
        for (w, out_word) in out.iter_mut().enumerate() {
            let mut bytes = [0u8; 8];
            for k in 0..4 {
                let b = self.lanes[w * 4 + k].to_le_bytes();
                bytes[k * 2] = b[0];
                bytes[k * 2 + 1] = b[1];
            }
            *out_word = u64::from_le_bytes(bytes);
        }
        out
    }

    #[inline(always)]
    pub fn ratchet(&mut self) {
        for i in 0..8 {
            self.lanes[i] = 0;
        }
        self.permute(20);
    }
}
