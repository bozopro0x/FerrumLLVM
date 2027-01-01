import os
import subprocess
import tempfile


RUST_FIXTURE = r'''
#[no_mangle]
#[inline(never)]
pub extern "C" fn ferrum_branch_gate(a: u64, b: u64) -> u64 {
    let mut acc = a ^ 0x4645_5252_1122_3344u64;
    if (b & 3) == 0 {
        acc = acc.wrapping_add(0x9988_7766u64).rotate_left(9);
    } else if (b & 3) == 1 {
        acc = acc.wrapping_sub(0x1122_3344u64).rotate_right(5);
    } else {
        acc = (acc ^ 0x55AA_66BBu64).wrapping_mul(17);
    }
    if acc > 0x00FF_0000_0000_0000u64 {
        acc ^= 0xDEAD_BEEF_1234_5678u64;
    } else {
        acc = acc.wrapping_add(0xABCD_1234_5678_90EFu64);
    }
    acc
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn ferrum_secret_ptr() -> *const u8 {
    b"FERRUM_TEST_SEALED_BANNER_2027\0".as_ptr()
}
'''

RUST_RUNNER = r'''
use std::ffi::CStr;
extern "C" {
    fn ferrum_branch_gate(a: u64, b: u64) -> u64;
    fn ferrum_secret_ptr() -> *const i8;
}
fn main() {
    unsafe {
        let s = CStr::from_ptr(ferrum_secret_ptr()).to_str().unwrap();
        let r0 = ferrum_branch_gate(0x100, 0);
        let r1 = ferrum_branch_gate(0x100, 1);
        let r2 = ferrum_branch_gate(0x100, 2);
        println!("R={r0:#x},{r1:#x},{r2:#x} S={s}");
    }
}
'''


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ferrum_llvm = os.path.join(root, "compiler", "bin", "ferrum-llvm.exe")
    with tempfile.TemporaryDirectory(prefix="ferrum_llvm_eval_") as tmp:
        lib_rs = os.path.join(tmp, "fixture.rs")
        main_rs = os.path.join(tmp, "runner.rs")
        bc = os.path.join(tmp, "fixture.bc")
        plain_obj = os.path.join(tmp, "fixture_plain.obj")
        obf_obj = os.path.join(tmp, "fixture_obf.obj")
        exe_plain = os.path.join(tmp, "plain.exe")
        exe_obf = os.path.join(tmp, "obf.exe")
        with open(lib_rs, "w", encoding="utf-8") as f:
            f.write(RUST_FIXTURE)
        with open(main_rs, "w", encoding="utf-8") as f:
            f.write(RUST_RUNNER)

        subprocess.run(
            ["rustc", "--edition", "2021", "--crate-type", "staticlib", "-C", "opt-level=1", "-C", "panic=abort", "--emit=llvm-bc", lib_rs, "--out-dir", tmp],
            check=True,
        )
        subprocess.run(
            ["rustc", "--edition", "2021", "--crate-type", "staticlib", "-C", "opt-level=1", "-C", "panic=abort", "--emit=obj", lib_rs, "-o", plain_obj],
            check=True,
        )
        rep = subprocess.run(
            [ferrum_llvm, bc, "-o", obf_obj, "--ferrum-level=3", "--ferrum-seed=0x8811223344556699", "--ferrum-report"],
            check=True,
            capture_output=True,
            text=True,
        )
        print(rep.stdout.strip())
        assert "cff=1" in rep.stdout and "rodata=1" in rep.stdout and "mba=" in rep.stdout

        subprocess.run(["rustc", "--edition", "2021", main_rs, "-C", "panic=abort", "-C", f"link-arg={plain_obj}", "-o", exe_plain], check=True)
        subprocess.run(["rustc", "--edition", "2021", main_rs, "-C", "panic=abort", "-C", f"link-arg={obf_obj}", "-o", exe_obf], check=True)

        p1 = subprocess.run([exe_plain], check=True, capture_output=True, text=True).stdout.strip()
        p2 = subprocess.run([exe_obf], check=True, capture_output=True, text=True).stdout.strip()
        assert p1 == p2, f"Output mismatch: {p1} != {p2}"
        assert b"FERRUM_TEST_SEALED_BANNER_2027" in open(exe_plain, "rb").read()
        assert b"FERRUM_TEST_SEALED_BANNER_2027" not in open(exe_obf, "rb").read()
        print("Parity verified:", p2)
        print("String erasure verified: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
