# FerrumLLVM

Compile-time LLVM IR obfuscation, protected runtime primitives, encrypted bytecode VM, authenticated asset sealing, and PE64 executable protection for Rust.

Created and maintained by **BOZO**.

---

## Architecture

FerrumLLVM combines an LLVM IR pass pipeline with a modular Rust workspace and a unified CLI driver (`ferrum` + `ferrum-rustc`):

| Component | Path | Purpose |
| :--- | :--- | :--- |
| `ferrum-llvm` | `compiler/` | Standalone LLVM IR obfuscator and native x86_64 COFF object emitter |
| `ferrum_cli` | `crates/ferrum_cli` | Unified `ferrum` CLI and `ferrum-rustc` (`RUSTC_WRAPPER` + linker proxy) |
| `ferrum_krypt` | `crates/ferrum_krypt` | `no_std` duplex AEAD, domain-separated 256-bit hashing, and 3-share split keys |
| `ferrum_macros` | `crates/ferrum_macros` | Compile-time `ferrum_bytes!`, `ferrum_opaque_u64!`, `ferrum_build_seed!`, and `#[ferrum_reorder]` |
| `ferrum_vm` | `crates/ferrum_vm` | Encrypted `FRVM` bytecode VM, obfuscated register bank, anti-debug guards, and rotating `FerrumVault` |
| `ferrum_asset_shield` | `crates/ferrum_asset_shield` | Authenticated `FAS1` encrypted asset archive for desktop/WebView/Tauri UIs |
| `ferrum_crypter` | `crates/ferrum_crypter` | PE64 LZSS + chunked AEAD crypter with an LLVM-obfuscated loader stub |
| `ferrum_pe_audit` | `crates/ferrum_pe_audit` | PE32/PE64 security flag, PDB path leak, Shannon entropy, and forbidden string auditor |

### LLVM IR Protection Passes

- **Constant Masking**: Replaces 32/64-bit integer literals with runtime arithmetic reconstructed from per-function volatile seed globals.
- **ARX Mixed Boolean-Arithmetic (MBA)**: Rewrites `add`, `sub`, `xor`, `and`, `or` instructions using randomized algebraic identities while keeping hot crypto loops fast.
- **Opaque Predicates & Bogus Blocks**: Splits basic blocks with algebraic predicates and dead-branch noise writes.
- **Control-Flow Flattening (CFF)**: Demotes cross-block values and PHI nodes, then flattens function control flow behind a masked switch dispatcher with decoy states.
- **Read-Only Data Sealing**: Encrypts local constant byte arrays/strings at compile time and emits an internal constructor to unseal them at startup.
- **Metadata & Symbol Scrubbing**: Strips debug metadata, source filenames, `llvm.ident`, `llvm.commandline`, and randomizes local function/global symbol names.

---

## Prerequisites

- **Rust** (`rustc` and `cargo`, edition 2021+)
- **Visual Studio 2022** (MSVC C++ build tools + Windows 10/11 SDK)
- **LLVM C++ SDK** (headers & static libraries for building `ferrum-llvm`)
- **Clang** (`clang.exe`, required only if using `ferrum pack` / `ferrum_crypter`)

---

## Building

### 1. Build the LLVM Pass Compiler (`ferrum-llvm`)

Using the Windows batch script:

```bat
set FERRUM_LLVM_DIR=C:\path\to\llvm
scripts\build_llvm_pass.bat
```

If your LLVM build uses separate source and build include directories, also set `FERRUM_LLVM_SRC_INC`.

Or with CMake:

```bat
cmake -B build -DLLVM_DIR=C:\path\to\llvm\lib\cmake\llvm
cmake --build build --config Release
```

This produces `compiler\bin\ferrum-llvm.exe`.

### 2. Build the Rust Workspace & CLI

```bat
cargo build --release --workspace
```

The CLI binaries are emitted to `target\release\ferrum.exe` and `target\release\ferrum-rustc.exe`. Add `target\release` and `compiler\bin` to your `PATH`, or keep `ferrum-llvm.exe` beside `ferrum.exe`.

### 3. Verify Toolchain Readiness

```bat
ferrum doctor
```

---

## CLI Reference

### `ferrum build`

Builds any Cargo binary, library (`rlib`, `staticlib`, `cdylib`), workspace, or Windows GUI application (`#![windows_subsystem = "windows"]`) with LLVM IR obfuscation:

```bat
ferrum build --release
ferrum build --level 3 --seed 0x46455252554D3237 --report -- --release
ferrum build --crates my_app,my_core --pack -- --release
ferrum build --all-crates -- --release
```

| Flag | Description |
| :--- | :--- |
| `--crates <a,b\|*>` | Comma-separated crate names to obfuscate (defaults to workspace members) |
| `--all-crates` | Obfuscate every crate in the dependency graph |
| `--level <1..3>` | Protection intensity (`1` = constants + MBA + rodata, `2` = + opaque + CFF, `3` = aggressive) |
| `--seed <hex>` | 64-bit hex build seed for reproducible transformations |
| `--scope <substr>` | Restrict passes to functions whose symbol contains `<substr>` |
| `--pack` | Automatically pack produced `.exe` artifacts via `ferrum_crypter` |
| `--report` | Print per-crate pass counters to `stderr` |

### `ferrum staticlib`

Compiles a standalone `.rs` file directly into an obfuscated Windows static library:

```bat
ferrum staticlib core.rs dist\core.lib --seed 0x123456789ABCDEF1 --level 3
```

### `ferrum pass`

Runs `ferrum-llvm` directly on an LLVM bitcode (`.bc`) or IR (`.ll`) file:

```bat
ferrum pass module.bc -o module_obf.obj --level 3 --seed 0x8811223344556699 --report
```

Options: `--seed <hex>`, `--level <1..3>`, `--scope <substr>`, `--no-cff`, `--no-rodata`, `--emit-bc`, `--report`.

### `ferrum pack`

Encrypts a PE64 console or GUI executable inside a low-entropy `.rsrc` container driven by an LLVM-obfuscated loader stub:

```bat
ferrum pack target\release\app.exe target\release\app_packed.exe
```

### `ferrum seal-assets`

Encrypts a directory of frontend assets (HTML, JS, CSS, WASM, images) into an authenticated `FAS1` archive:

```bat
ferrum seal-assets dist assets.fas1 --seed 0x778899AABBCCDDEE --key 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

### `ferrum audit`

Audits a PE32/PE64 binary for ASLR, NX/DEP, CFG, Debug Directory presence, `.pdb` path leaks, per-section Shannon entropy, and forbidden patterns:

```bat
ferrum audit target\release\app.exe --json --forbid SECRET_TOKEN
```

### `ferrum doctor`

Checks availability of `rustc`, `cargo`, `ferrum-llvm`, `ferrum-rustc`, `clang`, `lld-link`/`rust-lld`, `link.exe`, and `lib.exe`:

```bat
ferrum doctor --json
```

---

## Using the Rust Crates

Add the crates you need to your `Cargo.toml`:

```toml
[dependencies]
ferrum_krypt = { path = "crates/ferrum_krypt" }
ferrum_macros = { path = "crates/ferrum_macros" }
ferrum_vm = { path = "crates/ferrum_vm" }
ferrum_asset_shield = { path = "crates/ferrum_asset_shield" }
```

### Compile-Time String, Constant & Struct Protection

```rust
use ferrum_macros::{ferrum_build_seed, ferrum_bytes, ferrum_opaque_u64, ferrum_reorder};

#[ferrum_reorder]
struct SessionKeys {
    epoch: u64,
    token: [u8; 32],
    flags: u32,
}

fn runtime_gate() {
    let seed = ferrum_build_seed!();
    let magic = ferrum_opaque_u64!(0xDEAD_BEEF_CAFE_1234u64);
    let banner = ferrum_bytes!("FERRUM-LICENSE-CHECK");
    assert_eq!(magic, 0xDEAD_BEEF_CAFE_1234u64);
    assert_eq!(&banner, b"FERRUM-LICENSE-CHECK");
    let _ = seed;
}
```

### Encrypted Bytecode VM & Rotating Secret Vault

```rust
use ferrum_vm::{FerrumOp, FerrumVault, FerrumVm, SealedProgram, VmInsn};

fn run_protected_logic() {
    let key = [0x2Du8; 32];
    let nonce = [0x71u8; 16];
    let insns = vec![
        VmInsn::ldi(2, 0x1122_3344_5566_7788),
        VmInsn::op(FerrumOp::Xor, 0, 2, 0, 0),
        VmInsn::op(FerrumOp::Add, 0, 1, 0, 0),
        VmInsn::halt(),
    ];
    let sealed = SealedProgram::seal(&insns, b"RO", &key, &nonce, 0x1234_5678).unwrap();
    let outcome = FerrumVm::default().execute(&sealed, &key, &[100, 200]).unwrap();
    assert!(outcome.steps > 0);

    let mut vault = FerrumVault::seal(b"secret-api-token", &key, 0x9988_7766);
    let value = vault.open_and_rotate(|pt| pt.to_vec()).unwrap();
    assert_eq!(value, b"secret-api-token");
}
```

---

## Testing

Run all Rust unit tests:

```bat
cargo test --workspace -j 1
```

Run the full end-to-end verification suite (unit tests, LLVM IR pass verification, `rlib`/`staticlib`/`cdylib`/`bin`/GUI builds, PE packing, and PE audit):

```bat
python tests\verify_suite.py
```

---

## License

MIT License — Copyright (c) 2026-2027 **BOZO**. See [LICENSE](LICENSE).
