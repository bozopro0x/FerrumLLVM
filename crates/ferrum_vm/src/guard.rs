#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
use core::arch::x86_64::_rdtsc;
use core::ptr;

#[inline(never)]
fn guard_anchor_code() -> u64 {
    let x = 0x514E_29A1_7733_88CCu64;
    x.rotate_left(17) ^ 0x1029_3847_5647_3829u64
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
pub fn debug_poison_mask() -> u64 {
    let mut flag: u32 = 0;
    unsafe {
        let peb: *const u8;
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, readonly, preserves_flags));
        if !peb.is_null() {
            let being_debugged = ptr::read_volatile(peb.add(2));
            flag |= (being_debugged & 1) as u32;
            let nt_global_flag = ptr::read_volatile(peb.add(0xBC) as *const u32);
            flag |= nt_global_flag & 0x70;
        }
        let kd_ptr = 0x7FFE_02D4usize as *const u8;
        let kd = ptr::read_volatile(kd_ptr);
        flag |= (kd & 1) as u32;

        let fn_ptr = guard_anchor_code as *const u8;
        let b0 = ptr::read_volatile(fn_ptr);
        let b1 = ptr::read_volatile(fn_ptr.add(1));
        if b0 == 0xCC || (b0 == 0xFF && b1 == 0x25) || b0 == 0xE9 {
            flag |= 0x100;
        }
    }
    let tripped = ((flag != 0) as u64).wrapping_neg();
    tripped & 0xC49F_2281_E73B_5A19u64
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(never)]
pub fn debug_poison_mask() -> u64 {
    let _ = guard_anchor_code();
    0
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[inline(never)]
pub fn jitter_poison_mask(injected_cycles: u64) -> u64 {
    let mut deltas = [0u64; 3];
    for d in &mut deltas {
        let t0 = unsafe { _rdtsc() };
        let mut acc = t0 ^ 0x3175_8294_AE12_FC40u64;
        for r in 0..16u64 {
            acc = acc.wrapping_mul(0x6364_1362_2384_6793u64).rotate_left(19) ^ r;
        }
        unsafe { ptr::read_volatile(&acc) };
        let t1 = unsafe { _rdtsc() };
        *d = t1.wrapping_sub(t0).wrapping_add(injected_cycles);
    }
    deltas.sort_unstable();
    let tripped = ((deltas[1] > 60_000_000u64) as u64).wrapping_neg();
    tripped & 0x7B21_9E43_6A08_DF15u64
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
#[inline(never)]
pub fn jitter_poison_mask(injected_cycles: u64) -> u64 {
    let tripped = ((injected_cycles > 60_000_000u64) as u64).wrapping_neg();
    tripped & 0x7B21_9E43_6A08_DF15u64
}

#[inline(never)]
pub fn collect_env_integrity_mask(injected_cycles: u64) -> u64 {
    debug_poison_mask() ^ jitter_poison_mask(injected_cycles)
}
