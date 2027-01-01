use zeroize::Zeroize;

use crate::arx256::ThreeplaneArx;
use crate::keccak400::Keccak400Plane;
use crate::vault_seed::{ct_eq_16, sip_domain_u64};

#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct KryptDuplex {
    lane_a: ThreeplaneArx,
    lane_b: Keccak400Plane,
}

impl KryptDuplex {
    pub fn new(key: &[u8; 32], nonce: &[u8; 16], domain_seed: u64, channel_id: u32) -> Self {
        Self {
            lane_a: ThreeplaneArx::new(key, nonce, domain_seed, channel_id),
            lane_b: Keccak400Plane::new(key, nonce, domain_seed, channel_id),
        }
    }

    #[inline(always)]
    fn squeeze_16(&self) -> [u8; 16] {
        let a = self.lane_a.squeeze_words();
        let b = self.lane_b.squeeze_words();
        let w0 = (a[0] ^ b[0]).wrapping_add(a[1].rotate_left(13) ^ b[1].rotate_right(7));
        let w1 = (a[1] ^ b[1]).wrapping_add(b[0].rotate_left(29) ^ a[0].rotate_right(11));
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out
    }

    #[inline(always)]
    fn step(&mut self) {
        self.lane_a.permute(12);
        self.lane_b.permute(12);
    }

    #[inline(always)]
    fn absorb_block16(&mut self, block: &[u8; 16], domain_pad: u64) {
        let w0 = u64::from_le_bytes(block[0..8].try_into().unwrap()) ^ domain_pad;
        let w1 = u64::from_le_bytes(block[8..16].try_into().unwrap());
        self.lane_a.absorb_word(0, w0);
        self.lane_a.absorb_word(1, w1);
        self.lane_b.absorb_word(0, w0);
        self.lane_b.absorb_word(1, w1);
        self.step();
    }

    pub fn absorb_aad(&mut self, aad: &[u8]) {
        if aad.is_empty() {
            return;
        }
        for (idx, chunk) in aad.chunks(16).enumerate() {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            if chunk.len() < 16 {
                blk[chunk.len()] = 0x80;
            }
            let dom = ((idx as u64) << 8) ^ (chunk.len() as u64) ^ 0xA4D0_0001u64;
            self.absorb_block16(&blk, dom);
        }
    }

    pub fn encrypt_in_place(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_mut(16) {
            let ks = self.squeeze_16();
            let mut absorbed = [0u8; 16];
            for (c, k) in chunk.iter_mut().zip(ks.iter()) {
                *c ^= *k;
            }
            absorbed[..chunk.len()].copy_from_slice(chunk);
            if chunk.len() < 16 {
                absorbed[chunk.len()] = 0x80;
            }
            self.absorb_block16(&absorbed, (chunk.len() as u64) ^ 0xC1F0_0002u64);
        }
    }

    pub fn decrypt_in_place(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_mut(16) {
            let ks = self.squeeze_16();
            let mut absorbed = [0u8; 16];
            absorbed[..chunk.len()].copy_from_slice(chunk);
            for (c, k) in chunk.iter_mut().zip(ks.iter()) {
                *c ^= *k;
            }
            if chunk.len() < 16 {
                absorbed[chunk.len()] = 0x80;
            }
            self.absorb_block16(&absorbed, (chunk.len() as u64) ^ 0xC1F0_0002u64);
        }
    }

    pub fn finalize_tag(mut self, total_aad_len: usize, total_ct_len: usize) -> [u8; 16] {
        let mut fin = [0u8; 16];
        fin[0..8].copy_from_slice(&(total_aad_len as u64).to_le_bytes());
        fin[8..16].copy_from_slice(&(total_ct_len as u64).to_le_bytes());
        self.absorb_block16(&fin, 0xF1EA_7799u64);
        self.lane_a.ratchet();
        self.lane_b.ratchet();
        self.squeeze_16()
    }
}

pub fn ferrum_digest256(data: &[u8], domain_seed: u64, channel_id: u32) -> [u8; 32] {
    let k_word0 = sip_domain_u64(domain_seed, channel_id as u64, 0xD16E_5700u64);
    let k_word1 = sip_domain_u64(domain_seed, channel_id as u64, 0xD16E_5701u64);
    let k_word2 = sip_domain_u64(domain_seed, channel_id as u64, 0xD16E_5702u64);
    let k_word3 = sip_domain_u64(domain_seed, channel_id as u64, 0xD16E_5703u64);
    let mut key = [0u8; 32];
    key[0..8].copy_from_slice(&k_word0.to_le_bytes());
    key[8..16].copy_from_slice(&k_word1.to_le_bytes());
    key[16..24].copy_from_slice(&k_word2.to_le_bytes());
    key[24..32].copy_from_slice(&k_word3.to_le_bytes());

    let n0 = sip_domain_u64(domain_seed, 0x4E4F_4E43u64, channel_id as u64);
    let n1 = (data.len() as u64).wrapping_mul(0x9FB2_1C65_1E98_DF25u64);
    let mut nonce = [0u8; 16];
    nonce[0..8].copy_from_slice(&n0.to_le_bytes());
    nonce[8..16].copy_from_slice(&n1.to_le_bytes());

    let mut d = KryptDuplex::new(&key, &nonce, domain_seed, channel_id);
    key.zeroize();
    d.absorb_aad(data);
    let t0 = d.squeeze_16();
    d.lane_a.ratchet();
    d.lane_b.ratchet();
    let t1 = d.finalize_tag(data.len(), 0);
    let mut out = [0u8; 32];
    out[0..16].copy_from_slice(&t0);
    out[16..32].copy_from_slice(&t1);
    out
}

pub fn ferrum_aead_seal(
    key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    plaintext: &[u8],
    domain_seed: u64,
    channel_id: u32,
) -> (Vec<u8>, [u8; 16]) {
    let mut buf = plaintext.to_vec();
    let mut d = KryptDuplex::new(key, nonce, domain_seed, channel_id);
    d.absorb_aad(aad);
    d.encrypt_in_place(&mut buf);
    let tag = d.finalize_tag(aad.len(), buf.len());
    (buf, tag)
}

pub fn ferrum_aead_open(
    key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    domain_seed: u64,
    channel_id: u32,
) -> Option<Vec<u8>> {
    let mut buf = ciphertext.to_vec();
    let mut d = KryptDuplex::new(key, nonce, domain_seed, channel_id);
    d.absorb_aad(aad);
    d.decrypt_in_place(&mut buf);
    let computed = d.finalize_tag(aad.len(), ciphertext.len());
    if ct_eq_16(&computed, tag) {
        Some(buf)
    } else {
        buf.zeroize();
        None
    }
}
