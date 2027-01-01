pub mod bank;
pub mod engine;
pub mod guard;
pub mod isa;
pub mod vault;

pub use engine::{FerrumVm, VmExecOutcome};
pub use isa::{FerrumOp, SealedProgram, VmError, VmInsn};
pub use vault::FerrumVault;

#[cfg(test)]
mod tests {
    use super::*;
    use ferrum_macros::{ferrum_build_seed, ferrum_bytes, ferrum_opaque_u64};

    #[test]
    fn sealed_vm_program_executes_and_rejects_tamper() {
        let seed = ferrum_build_seed!();
        let key = [0x2Du8; 32];
        let nonce = [0x71u8; 16];

        let insns = vec![
            VmInsn::ldi(2, 0x1122_3344_5566_7788),
            VmInsn::op(FerrumOp::Xor, 0, 2, 0, 0),
            VmInsn::op(FerrumOp::SboxPerm, 0, 0, 0x9876_5432, 0),
            VmInsn::op(FerrumOp::Add, 0, 1, 0, 0),
            VmInsn::op(FerrumOp::MacFold, 0, 0, 0xAA, 0),
            VmInsn::halt(),
        ];
        let sealed = SealedProgram::seal(&insns, b"RO", &key, &nonce, seed).unwrap();
        let wire = sealed.to_bytes();
        let parsed = SealedProgram::from_bytes(&wire).unwrap();

        let vm = FerrumVm::default();
        let r1 = vm.execute(&parsed, &key, &[100, 200]).unwrap();
        let r2 = vm.execute(&parsed, &key, &[100, 200]).unwrap();
        assert_eq!(r1.reg0, r2.reg0);
        assert_eq!(r1.exec_mac, r2.exec_mac);

        let r_poison = vm
            .execute_with_injected_jitter(&parsed, &key, &[100, 200], 90_000_000)
            .unwrap();
        assert_ne!(r1.exec_mac, r_poison.exec_mac);

        let mut bad_wire = wire.clone();
        let mid = bad_wire.len() - 24;
        bad_wire[mid] ^= 0x04;
        let tampered = SealedProgram::from_bytes(&bad_wire).unwrap();
        assert_eq!(
            vm.execute(&tampered, &key, &[100, 200]).err(),
            Some(VmError::ContainerTampered)
        );
    }

    #[test]
    fn vault_rotates_ciphertext_each_open() {
        let root = [0x91u8; 32];
        let mut vault = FerrumVault::seal(b"top-secret-buffer", &root, 0x1234_5678);
        let first = vault.open_and_rotate(|pt| pt.to_vec()).unwrap();
        let second = vault.open_and_rotate(|pt| pt.to_vec()).unwrap();
        assert_eq!(first, b"top-secret-buffer");
        assert_eq!(second, b"top-secret-buffer");
    }

    #[test]
    fn macros_encrypt_strings_and_constants() {
        let plain = ferrum_bytes!("FERRUM-RUNTIME-GATE");
        assert_eq!(&plain, b"FERRUM-RUNTIME-GATE");
        let val = ferrum_opaque_u64!(0xDEAD_BEEF_CAFE_1234u64);
        assert_eq!(val, 0xDEAD_BEEF_CAFE_1234u64);
    }
}
