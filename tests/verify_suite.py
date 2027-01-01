import json
import os
import shutil
import subprocess
import sys
import tempfile


def run_checked(cmd, cwd, env=None):
    print("+", " ".join(cmd))
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if p.stdout:
        print(p.stdout.rstrip())
    if p.returncode != 0:
        if p.stderr:
            print(p.stderr.rstrip(), file=sys.stderr)
        raise RuntimeError(f"Command failed ({p.returncode}): {' '.join(cmd)}")
    return p


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ferrum_exe = os.path.join(root, "target", "release", "ferrum.exe")
    ferrum_rustc = os.path.join(root, "target", "release", "ferrum-rustc.exe")
    ferrum_llvm = os.path.join(root, "compiler", "bin", "ferrum-llvm.exe")

    assert os.path.isfile(ferrum_llvm), f"Missing {ferrum_llvm}"

    run_checked(["cargo", "build", "--release", "--workspace"], root)
    run_checked(["cargo", "test", "--workspace", "-j", "1"], root)
    run_checked([sys.executable, os.path.join(root, "tests", "verify_ir_passes.py")], root)

    assert os.path.isfile(ferrum_exe), f"Missing {ferrum_exe}"
    assert os.path.isfile(ferrum_rustc), f"Missing {ferrum_rustc}"

    doc = run_checked([ferrum_exe, "doctor", "--json"], root)
    doc_json = json.loads(doc.stdout)
    assert doc_json["ready"] is True, f"Doctor not ready: {doc_json}"

    with tempfile.TemporaryDirectory(prefix="ferrum_e2e_") as tmp:
        ws = os.path.join(tmp, "sample_ws")
        os.makedirs(os.path.join(ws, "core_lib", "src"))
        os.makedirs(os.path.join(ws, "app_bin", "src"))
        os.makedirs(os.path.join(ws, "gui_bin", "src"))
        os.makedirs(os.path.join(ws, "native_dll", "src"))

        with open(os.path.join(ws, "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write(
                '[workspace]\nresolver = "2"\nmembers = ["core_lib", "app_bin", "gui_bin", "native_dll"]\n'
            )

        with open(os.path.join(ws, "core_lib", "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[package]\nname = "core_lib"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["rlib", "staticlib"]\n')

        with open(os.path.join(ws, "core_lib", "src", "lib.rs"), "w", encoding="utf-8") as f:
            f.write(
                r'''
#[no_mangle]
#[inline(never)]
pub extern "C" fn core_compute(x: u64, y: u64) -> u64 {
    let mut acc = x ^ 0x4645_5252_1122_3344u64;
    if (y & 1) == 0 {
        acc = acc.wrapping_add(0x9988_7766u64).rotate_left(7);
    } else {
        acc = acc.wrapping_sub(0x1122_3344u64).rotate_right(3);
    }
    acc
}

#[inline(never)]
pub fn core_banner() -> &'static str {
    "CORE_LIB_SECRET_BANNER_2027"
}
'''
            )

        with open(os.path.join(ws, "app_bin", "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[package]\nname = "app_bin"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ncore_lib = { path = "../core_lib" }\n')

        with open(os.path.join(ws, "app_bin", "src", "main.rs"), "w", encoding="utf-8") as f:
            f.write(
                r'''
#[inline(never)]
fn app_check(v: u64) -> u64 {
    if v > 10 {
        v.wrapping_mul(3) ^ 0x1234_5678u64
    } else {
        v.wrapping_add(99)
    }
}

fn main() {
    let c = core_lib::core_compute(0x55, 2);
    let a = app_check(42);
    println!("APP:{c:#x}:{a:#x}:{}", core_lib::core_banner());
}
'''
            )

        with open(os.path.join(ws, "gui_bin", "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[package]\nname = "gui_bin"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ncore_lib = { path = "../core_lib" }\n')

        with open(os.path.join(ws, "gui_bin", "src", "main.rs"), "w", encoding="utf-8") as f:
            f.write(
                r'''#![windows_subsystem = "windows"]
fn main() {
    let out = format!("{:x}:{}", core_lib::core_compute(7, 1), core_lib::core_banner());
    if let Ok(path) = std::env::var("FERRUM_GUI_OUT") {
        let _ = std::fs::write(path, out);
    }
}
'''
            )

        with open(os.path.join(ws, "native_dll", "Cargo.toml"), "w", encoding="utf-8") as f:
            f.write('[package]\nname = "native_dll"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["cdylib"]\n')

        with open(os.path.join(ws, "native_dll", "src", "lib.rs"), "w", encoding="utf-8") as f:
            f.write(
                r'''
#[no_mangle]
pub extern "C" fn dll_add(a: u64, b: u64) -> u64 {
    if a > b {
        a.wrapping_sub(b) ^ 0xCAFE_BABEu64
    } else {
        a.wrapping_add(b) ^ 0x1357_2468u64
    }
}
'''
            )

        run_checked(
            [ferrum_exe, "build", "--level", "3", "--seed", "0x5566778899AABBCC", "--report", "--", "--release"],
            ws,
        )

        app_exe = os.path.join(ws, "target", "release", "app_bin.exe")
        gui_exe = os.path.join(ws, "target", "release", "gui_bin.exe")
        dll_path = os.path.join(ws, "target", "release", "native_dll.dll")
        static_lib = os.path.join(ws, "target", "release", "core_lib.lib")

        assert os.path.isfile(app_exe)
        assert os.path.isfile(gui_exe)
        assert os.path.isfile(dll_path)
        assert os.path.isfile(static_lib)

        app_out = run_checked([app_exe], ws).stdout.strip()
        assert "CORE_LIB_SECRET_BANNER_2027" in app_out
        assert b"CORE_LIB_SECRET_BANNER_2027" not in open(app_exe, "rb").read()

        gui_marker = os.path.join(tmp, "gui_out.txt")
        gui_env = os.environ.copy()
        gui_env["FERRUM_GUI_OUT"] = gui_marker
        run_checked([gui_exe], ws, env=gui_env)
        assert os.path.isfile(gui_marker)
        assert "CORE_LIB_SECRET_BANNER_2027" in open(gui_marker, "r", encoding="utf-8").read()

        run_checked([ferrum_exe, "audit", app_exe, "--json"], root)
        run_checked([ferrum_exe, "audit", gui_exe, "--json"], root)

        if doc_json.get("clang"):
            packed_app = os.path.join(tmp, "app_packed.exe")
            packed_gui = os.path.join(tmp, "gui_packed.exe")
            run_checked([ferrum_exe, "pack", app_exe, packed_app, "--seed", "0x1122334455667788"], root)
            run_checked([ferrum_exe, "pack", gui_exe, packed_gui, "--seed", "0x8877665544332211"], root)

            packed_out = run_checked([packed_app], ws).stdout.strip()
            assert packed_out == app_out, f"Packed output mismatch: {packed_out} != {app_out}"

            gui_marker2 = os.path.join(tmp, "gui_out_packed.txt")
            gui_env2 = os.environ.copy()
            gui_env2["FERRUM_GUI_OUT"] = gui_marker2
            run_checked([packed_gui], ws, env=gui_env2)
            assert os.path.isfile(gui_marker2)

            run_checked([ferrum_exe, "audit", packed_app, "--json"], root)

        standalone_lib = os.path.join(tmp, "standalone.lib")
        run_checked(
            [
                ferrum_exe,
                "staticlib",
                os.path.join(ws, "core_lib", "src", "lib.rs"),
                standalone_lib,
                "--seed",
                "0x9988776655443322",
                "--level",
                "3",
            ],
            root,
        )
        assert os.path.isfile(standalone_lib)

        ui_dir = os.path.join(tmp, "ui_dist")
        os.makedirs(ui_dir, exist_ok=True)
        with open(os.path.join(ui_dir, "index.html"), "w", encoding="utf-8") as f:
            f.write("<html><body>FerrumLLVM GUI</body></html>")
        fas1_out = os.path.join(tmp, "ui.fas1")
        run_checked(
            [
                ferrum_exe,
                "seal-assets",
                ui_dir,
                fas1_out,
                "--seed",
                "0x778899AABBCCDDEE",
                "--key",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ],
            root,
        )
        assert os.path.isfile(fas1_out)

    print("FerrumLLVM Full Suite: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
