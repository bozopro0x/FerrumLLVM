use zeroize::Zeroize;

use crate::bank::{ObfRegFile, VM_REG_COUNT};
use crate::guard::collect_env_integrity_mask;
use crate::isa::{FerrumOp, OpCodec, SealedProgram, VmError};

pub const VM_MEM_WORDS: usize = 1024;
pub const MAX_EXEC_STEPS: usize = 100_000;
pub const MAX_CALL_DEPTH: usize = 64;

#[inline(always)]
fn poly_add(a: u64, b: u64, variant: u8) -> u64 {
    match variant & 3 {
        0 => (a ^ b).wrapping_add((a & b) << 1),
        1 => (a | b).wrapping_add(a & b),
        2 => a.wrapping_sub(!b).wrapping_sub(1),
        _ => ((a | b) << 1).wrapping_sub(a ^ b).wrapping_sub(a ^ b),
    }
}

#[inline(always)]
fn poly_sub(a: u64, b: u64, variant: u8) -> u64 {
    match variant & 1 {
        0 => (a ^ !b).wrapping_add((a & !b) << 1).wrapping_add(1),
        _ => poly_add(a, (!b).wrapping_add(1), variant >> 1),
    }
}

#[inline(always)]
fn poly_xor(a: u64, b: u64) -> u64 {
    (a | b).wrapping_sub(a & b)
}

#[inline(always)]
fn poly_sbox_perm(val: u64, round_key: u32) -> u64 {
    let mut b = val.to_le_bytes();
    for (idx, byte) in b.iter_mut().enumerate() {
        let rk = ((round_key >> ((idx & 3) * 8)) as u8).wrapping_add((idx as u8).wrapping_mul(29));
        let mut x = byte.wrapping_add(rk) ^ rk.rotate_left(3);
        x ^= (x << 1) ^ (x >> 3);
        x = x.rotate_left(3).wrapping_mul(0x6Du8);
        *byte = x;
    }
    u64::from_le_bytes(b).rotate_left(13) ^ val.rotate_right(7)
}

pub struct VmExecOutcome {
    pub reg0: u64,
    pub registers: [u64; VM_REG_COUNT],
    pub exec_mac: [u8; 32],
    pub steps: usize,
}

pub struct FerrumVm {
    pub max_steps: usize,
}

impl Default for FerrumVm {
    fn default() -> Self {
        Self {
            max_steps: MAX_EXEC_STEPS,
        }
    }
}

impl FerrumVm {
    pub fn execute(
        &self,
        program: &SealedProgram,
        prog_key: &[u8; 32],
        args: &[u64],
    ) -> Result<VmExecOutcome, VmError> {
        self.execute_internal(program, prog_key, args, 0)
    }

    pub fn execute_with_injected_jitter(
        &self,
        program: &SealedProgram,
        prog_key: &[u8; 32],
        args: &[u64],
        injected_cycles: u64,
    ) -> Result<VmExecOutcome, VmError> {
        self.execute_internal(program, prog_key, args, injected_cycles)
    }

    fn execute_internal(
        &self,
        program: &SealedProgram,
        prog_key: &[u8; 32],
        args: &[u64],
        injected_cycles: u64,
    ) -> Result<VmExecOutcome, VmError> {
        program.verify_outer_integrity(prog_key)?;

        let codec = OpCodec::from_seed(
            program.domain_seed ^ u64::from_le_bytes(program.nonce[0..8].try_into().unwrap()),
        );
        let mut regs = ObfRegFile::new(program.domain_seed);
        let mut mem = [0u64; VM_MEM_WORDS];
        let mut call_stack = Vec::<usize>::with_capacity(16);

        let poison = collect_env_integrity_mask(injected_cycles);
        regs.fold_poison(poison);

        for (i, &val) in args.iter().take(8).enumerate() {
            regs.write_reg(i, val);
        }

        let mut pc: usize = 0;
        let mut zero_flag = false;
        let mut carry_flag = false;
        let mut signed_lt = false;
        let mut steps: usize = 0;

        loop {
            if steps >= self.max_steps {
                mem.zeroize();
                return Err(VmError::StepBudgetExceeded);
            }
            if pc >= program.slots.len() {
                mem.zeroize();
                return Err(VmError::InvalidPacket);
            }

            let insn = program.verify_and_decode_slot(pc, prog_key, &codec)?;
            let op = FerrumOp::from_raw(insn.op)?;
            if (insn.dst as usize) >= VM_REG_COUNT || (insn.src as usize) >= VM_REG_COUNT {
                mem.zeroize();
                return Err(VmError::RegisterOutOfBounds);
            }

            regs.fold_execution(insn.op, insn.dst, insn.src, pc);
            steps += 1;

            let d = insn.dst as usize;
            let s = insn.src as usize;
            let mut next_pc = pc + 1;

            match op {
                FerrumOp::Halt => break,
                FerrumOp::DecoyNop => {}
                FerrumOp::Ldi => {
                    regs.write_reg(d, insn.imm);
                }
                FerrumOp::Mov => {
                    let v = regs.read_reg(s);
                    regs.write_reg(d, v);
                }
                FerrumOp::Add => {
                    let a = regs.read_reg(d);
                    let b = regs.read_reg(s);
                    regs.write_reg(d, poly_add(a, b, (steps as u8).wrapping_add(d as u8)));
                }
                FerrumOp::Sub => {
                    let a = regs.read_reg(d);
                    let b = regs.read_reg(s);
                    regs.write_reg(d, poly_sub(a, b, steps as u8));
                }
                FerrumOp::Mul => {
                    let a = regs.read_reg(d);
                    let b = regs.read_reg(s);
                    regs.write_reg(d, a.wrapping_mul(b));
                }
                FerrumOp::Xor => {
                    let a = regs.read_reg(d);
                    let b = regs.read_reg(s);
                    regs.write_reg(d, poly_xor(a, b));
                }
                FerrumOp::And => {
                    let a = regs.read_reg(d);
                    let b = regs.read_reg(s);
                    regs.write_reg(d, a & b);
                }
                FerrumOp::Or => {
                    let a = regs.read_reg(d);
                    let b = regs.read_reg(s);
                    regs.write_reg(d, a | b);
                }
                FerrumOp::RotL => {
                    let a = regs.read_reg(d);
                    let amt = (regs.read_reg(s) as u32 ^ insn.aux) & 63;
                    regs.write_reg(d, a.rotate_left(amt));
                }
                FerrumOp::RotR => {
                    let a = regs.read_reg(d);
                    let amt = (regs.read_reg(s) as u32 ^ insn.aux) & 63;
                    regs.write_reg(d, a.rotate_right(amt));
                }
                FerrumOp::Shl => {
                    let a = regs.read_reg(d);
                    let amt = (regs.read_reg(s) as u32 ^ insn.aux) & 63;
                    regs.write_reg(d, a.wrapping_shl(amt));
                }
                FerrumOp::Shr => {
                    let a = regs.read_reg(d);
                    let amt = (regs.read_reg(s) as u32 ^ insn.aux) & 63;
                    regs.write_reg(d, a.wrapping_shr(amt));
                }
                FerrumOp::Cmp => {
                    let a = regs.read_reg(d);
                    let b = regs.read_reg(s);
                    zero_flag = a == b;
                    carry_flag = a < b;
                    signed_lt = (a as i64) < (b as i64);
                }
                FerrumOp::Jmp => {
                    next_pc = insn.aux as usize;
                }
                FerrumOp::Jz => {
                    if zero_flag {
                        next_pc = insn.aux as usize;
                    }
                }
                FerrumOp::Jnz => {
                    if (!zero_flag || carry_flag || signed_lt) && !zero_flag {
                        next_pc = insn.aux as usize;
                    }
                }
                FerrumOp::Call => {
                    if call_stack.len() >= MAX_CALL_DEPTH {
                        mem.zeroize();
                        return Err(VmError::StackFault);
                    }
                    call_stack.push(next_pc);
                    next_pc = insn.aux as usize;
                }
                FerrumOp::Ret => {
                    let ret_pc = call_stack.pop().ok_or(VmError::StackFault)?;
                    next_pc = ret_pc;
                }
                FerrumOp::LoadU64 => {
                    let base = regs.read_reg(s) as usize;
                    let idx = base.wrapping_add(insn.aux as usize);
                    if idx >= VM_MEM_WORDS {
                        mem.zeroize();
                        return Err(VmError::MemoryOutOfBounds);
                    }
                    regs.write_reg(d, mem[idx]);
                }
                FerrumOp::StoreU64 => {
                    let base = regs.read_reg(d) as usize;
                    let idx = base.wrapping_add(insn.aux as usize);
                    if idx >= VM_MEM_WORDS {
                        mem.zeroize();
                        return Err(VmError::MemoryOutOfBounds);
                    }
                    mem[idx] = regs.read_reg(s);
                }
                FerrumOp::SboxPerm => {
                    let a = regs.read_reg(d);
                    regs.write_reg(d, poly_sbox_perm(a, insn.aux));
                }
                FerrumOp::MacFold => {
                    let v = regs.read_reg(d);
                    regs.fold_poison(v ^ (insn.aux as u64));
                }
                FerrumOp::Trap => {
                    mem.zeroize();
                    return Err(VmError::Trapped(insn.aux));
                }
            }
            pc = next_pc;
        }

        let mut out_regs = [0u64; VM_REG_COUNT];
        for (i, slot) in out_regs.iter_mut().enumerate() {
            *slot = regs.read_reg(i);
        }
        let exec_mac = regs.finalize_exec_mac();
        mem.zeroize();

        Ok(VmExecOutcome {
            reg0: out_regs[0],
            registers: out_regs,
            exec_mac,
            steps,
        })
    }
}
