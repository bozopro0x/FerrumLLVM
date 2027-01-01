use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

use ferrum_krypt::vault_seed::{ferrum_sip_round, sip_domain_u64};
use ferrum_macros::ferrum_reorder;

pub const VM_REG_COUNT: usize = 16;

#[inline(always)]
fn mod_inv_odd64(mut a: u64) -> u64 {
    a |= 1;
    let mut x = 1u64;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
    }
    x
}

#[ferrum_reorder]
pub struct ObfRegFile {
    regs: [u64; VM_REG_COUNT],
    mul_masked: [u64; VM_REG_COUNT],
    inv_masked: [u64; VM_REG_COUNT],
    rot_masked: [u8; VM_REG_COUNT],
    epoch_l: u64,
    epoch_r: u64,
    exec_mac: [u64; 4],
}

impl ObfRegFile {
    pub fn new(seed: u64) -> Self {
        let mut bank = Self {
            regs: [0u64; VM_REG_COUNT],
            mul_masked: [0u64; VM_REG_COUNT],
            inv_masked: [0u64; VM_REG_COUNT],
            rot_masked: [0u8; VM_REG_COUNT],
            epoch_l: seed ^ 0x5A19_C3D4_7E8F_102Bu64,
            epoch_r: seed.rotate_left(27) ^ 0x9F01_2837_4655_ABCDu64,
            exec_mac: [
                sip_domain_u64(seed, 0x4D41_4300u64, 0),
                sip_domain_u64(seed, 0x4D41_4300u64, 1),
                sip_domain_u64(seed, 0x4D41_4300u64, 2),
                sip_domain_u64(seed, 0x4D41_4300u64, 3),
            ],
        };
        let ptr_tag = (&bank as *const Self as usize) as u64;
        for r in 0..VM_REG_COUNT {
            let m = sip_domain_u64(seed, r as u64, 0x201) | 1;
            let inv = mod_inv_odd64(m);
            let rot = ((sip_domain_u64(seed, r as u64, 0x202) % 47) + 5) as u8;
            let p_mask = sip_domain_u64(ptr_tag ^ seed, r as u64, 0x203);
            bank.mul_masked[r] = m ^ p_mask;
            bank.inv_masked[r] = inv ^ p_mask.rotate_left(13);
            bank.rot_masked[r] = rot ^ (p_mask as u8);
            bank.write_reg(r, 0);
        }
        bank
    }

    #[inline(always)]
    fn slot_keys(&self, r: usize) -> (u64, u64, u64) {
        let addr = (self as *const Self as usize) as u64;
        let ep = self.epoch_l ^ self.epoch_r ^ addr;
        let pm = sip_domain_u64(addr ^ (self.epoch_l ^ self.epoch_r), r as u64, 0x203);
        let bias = sip_domain_u64(ep, r as u64, 0x305);
        let xor_k = sip_domain_u64(ep.rotate_left(17), r as u64, 0x309);
        (pm, bias, xor_k)
    }

    #[inline(never)]
    pub fn write_reg(&mut self, r: usize, val: u64) {
        let (pm, bias, xor_k) = self.slot_keys(r);
        let mul = self.mul_masked[r] ^ pm;
        let rot = (self.rot_masked[r] ^ (pm as u8)) as u32 & 63;
        self.regs[r] = (val.rotate_left(rot).wrapping_add(bias) ^ xor_k).wrapping_mul(mul);
    }

    #[inline(never)]
    pub fn read_reg(&self, r: usize) -> u64 {
        let (pm, bias, xor_k) = self.slot_keys(r);
        let inv = self.inv_masked[r] ^ pm.rotate_left(13);
        let rot = (self.rot_masked[r] ^ (pm as u8)) as u32 & 63;
        (self.regs[r].wrapping_mul(inv) ^ xor_k)
            .wrapping_sub(bias)
            .rotate_right(rot)
    }

    #[inline(always)]
    pub fn fold_execution(&mut self, op: u8, dst: u8, src: u8, pc: usize) {
        let msg = ((op as u64) << 56) ^ ((dst as u64) << 48) ^ ((src as u64) << 40) ^ (pc as u64);
        self.exec_mac[3] ^= msg;
        ferrum_sip_round(&mut self.exec_mac);
        self.exec_mac[0] ^= msg.rotate_left(19);
    }

    #[inline(always)]
    pub fn fold_poison(&mut self, mask: u64) {
        self.exec_mac[1] ^= mask;
        self.exec_mac[2] = self.exec_mac[2].wrapping_add(mask.rotate_left(29));
        ferrum_sip_round(&mut self.exec_mac);
    }

    pub fn finalize_exec_mac(&self) -> [u8; 32] {
        let mut tmp = self.exec_mac;
        tmp[2] ^= 0xFFu64;
        for _ in 0..4 {
            ferrum_sip_round(&mut tmp);
        }
        let mut out = [0u8; 32];
        for (i, word) in tmp.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

impl Drop for ObfRegFile {
    fn drop(&mut self) {
        for w in &mut self.regs {
            unsafe { ptr::write_volatile(w, 0) };
        }
        for w in &mut self.mul_masked {
            unsafe { ptr::write_volatile(w, 0) };
        }
        for w in &mut self.inv_masked {
            unsafe { ptr::write_volatile(w, 0) };
        }
        for w in &mut self.exec_mac {
            unsafe { ptr::write_volatile(w, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}
