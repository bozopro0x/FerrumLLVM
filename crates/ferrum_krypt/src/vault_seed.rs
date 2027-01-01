use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

#[inline(always)]
pub fn ferrum_sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

#[inline(always)]
pub fn sip_domain_u64(seed: u64, domain: u64, idx: u64) -> u64 {
    let k0 = seed ^ 0x4645_5252_5348_4945u64;
    let k1 = seed.rotate_left(23) ^ 0x4C44_4B52_5950_5431u64;
    let mut v = [
        k0 ^ 0x736F_6D65_7073_6575u64,
        k1 ^ 0x646F_7261_6E64_6F6Du64,
        k0 ^ domain ^ 0x6C79_6765_6E65_7261u64,
        k1 ^ idx ^ 0x7465_6462_7974_6573u64,
    ];
    for _ in 0..4 {
        ferrum_sip_round(&mut v);
    }
    v[2] ^= 0xFFu64;
    for _ in 0..8 {
        ferrum_sip_round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[inline(always)]
pub fn secure_wipe_bytes(slice: &mut [u8]) {
    for b in slice.iter_mut() {
        unsafe { ptr::write_volatile(b, 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(always)]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[inline(always)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[inline(never)]
pub fn runtime_epoch_anchor(build_seed: u64) -> u64 {
    let s0 = sip_domain_u64(build_seed, 0x1029_3847_56AB_CDEFu64, 1);
    let s1 = sip_domain_u64(build_seed, 0xFED1_CBA2_9876_5432u64, 2);
    let p0 = unsafe { ptr::read_volatile(&s0) };
    let p1 = unsafe { ptr::read_volatile(&s1) };
    let addr = (&p0 as *const u64 as usize) as u64;
    let zero_mask = unsafe { ptr::read_volatile(&addr) } ^ addr;
    let masked = (p0 ^ p1) & !zero_mask;
    masked.wrapping_add(p1 ^ p0.rotate_right(11)) ^ s0
}
