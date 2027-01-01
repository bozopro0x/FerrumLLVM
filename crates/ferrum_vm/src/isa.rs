use ferrum_krypt::duplex::{ferrum_aead_open, ferrum_aead_seal, ferrum_digest256};
use ferrum_krypt::vault_seed::sip_domain_u64;
use thiserror::Error;
use zeroize::Zeroize;

pub const FRVM_MAGIC: [u8; 4] = [0x46, 0x52, 0x56, 0x4D];
pub const FRVM_VERSION: u16 = 1;
pub const MAX_PROGRAM_SLOTS: usize = 16_384;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VmError {
    #[error("Invalid FRVM container magic or version")]
    InvalidContainer,
    #[error("Container authentication tag mismatch")]
    ContainerTampered,
    #[error("Bytecode packet decryption or integrity fault")]
    InvalidPacket,
    #[error("Invalid virtual opcode")]
    InvalidOpcode,
    #[error("Register index out of range")]
    RegisterOutOfBounds,
    #[error("Virtual memory access out of range")]
    MemoryOutOfBounds,
    #[error("Call stack overflow or underflow")]
    StackFault,
    #[error("Execution step budget exceeded")]
    StepBudgetExceeded,
    #[error("Integer division by zero in VM")]
    DivideByZero,
    #[error("VM execution trapped")]
    Trapped(u32),
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FerrumOp {
    Halt = 0,
    Ldi = 1,
    Mov = 2,
    Add = 3,
    Sub = 4,
    Mul = 5,
    Xor = 6,
    And = 7,
    Or = 8,
    RotL = 9,
    RotR = 10,
    Shl = 11,
    Shr = 12,
    Cmp = 13,
    Jmp = 14,
    Jz = 15,
    Jnz = 16,
    Call = 17,
    Ret = 18,
    LoadU64 = 19,
    StoreU64 = 20,
    SboxPerm = 21,
    MacFold = 22,
    DecoyNop = 23,
    Trap = 24,
}

impl FerrumOp {
    pub fn from_raw(v: u8) -> Result<Self, VmError> {
        match v {
            0 => Ok(Self::Halt),
            1 => Ok(Self::Ldi),
            2 => Ok(Self::Mov),
            3 => Ok(Self::Add),
            4 => Ok(Self::Sub),
            5 => Ok(Self::Mul),
            6 => Ok(Self::Xor),
            7 => Ok(Self::And),
            8 => Ok(Self::Or),
            9 => Ok(Self::RotL),
            10 => Ok(Self::RotR),
            11 => Ok(Self::Shl),
            12 => Ok(Self::Shr),
            13 => Ok(Self::Cmp),
            14 => Ok(Self::Jmp),
            15 => Ok(Self::Jz),
            16 => Ok(Self::Jnz),
            17 => Ok(Self::Call),
            18 => Ok(Self::Ret),
            19 => Ok(Self::LoadU64),
            20 => Ok(Self::StoreU64),
            21 => Ok(Self::SboxPerm),
            22 => Ok(Self::MacFold),
            23 => Ok(Self::DecoyNop),
            24 => Ok(Self::Trap),
            _ => Err(VmError::InvalidOpcode),
        }
    }
}

#[derive(Debug, Clone, Copy, Zeroize)]
pub struct VmInsn {
    pub op: u8,
    pub dst: u8,
    pub src: u8,
    pub flags: u8,
    pub aux: u32,
    pub imm: u64,
}

impl VmInsn {
    pub fn op(op: FerrumOp, dst: u8, src: u8, aux: u32, imm: u64) -> Self {
        Self {
            op: op as u8,
            dst,
            src,
            flags: 0,
            aux,
            imm,
        }
    }

    pub fn ldi(dst: u8, imm: u64) -> Self {
        Self::op(FerrumOp::Ldi, dst, 0, 0, imm)
    }

    pub fn halt() -> Self {
        Self::op(FerrumOp::Halt, 0, 0, 0, 0)
    }
}

pub struct OpCodec {
    enc_to_raw: [u8; 256],
    raw_to_enc: [u8; 256],
}

impl OpCodec {
    pub fn from_seed(seed: u64) -> Self {
        let mut perm = [0u8; 256];
        for (i, slot) in perm.iter_mut().enumerate() {
            *slot = i as u8;
        }
        let mut st = seed ^ 0x4F50_4D41_5032_3536u64;
        for i in (1..256).rev() {
            st = sip_domain_u64(st, i as u64, 0x77);
            let j = (st as usize) % (i + 1);
            perm.swap(i, j);
        }
        let mut rev = [0u8; 256];
        for (raw, &enc) in perm.iter().enumerate() {
            rev[enc as usize] = raw as u8;
        }
        Self {
            enc_to_raw: rev,
            raw_to_enc: perm,
        }
    }

    #[inline(always)]
    pub fn encode_op(&self, raw: u8) -> u8 {
        self.raw_to_enc[raw as usize]
    }

    #[inline(always)]
    pub fn decode_op(&self, enc: u8) -> u8 {
        self.enc_to_raw[enc as usize]
    }
}

#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SealedProgram {
    pub domain_seed: u64,
    pub nonce: [u8; 16],
    pub header_mac: [u8; 32],
    pub slot_count: u32,
    pub rodata: Vec<u8>,
    pub slots: Vec<[u8; 32]>,
    pub container_tag: [u8; 16],
}

impl SealedProgram {
    pub fn seal(
        insns: &[VmInsn],
        rodata: &[u8],
        prog_key: &[u8; 32],
        nonce: &[u8; 16],
        domain_seed: u64,
    ) -> Result<Self, VmError> {
        if insns.is_empty() || insns.len() > MAX_PROGRAM_SLOTS {
            return Err(VmError::InvalidContainer);
        }
        let codec =
            OpCodec::from_seed(domain_seed ^ u64::from_le_bytes(nonce[0..8].try_into().unwrap()));
        let mut slots = Vec::with_capacity(insns.len());
        let mut flat_for_tag = Vec::with_capacity(insns.len() * 16 + rodata.len() + 8);
        flat_for_tag.extend_from_slice(&(insns.len() as u32).to_le_bytes());
        flat_for_tag.extend_from_slice(&(rodata.len() as u32).to_le_bytes());
        flat_for_tag.extend_from_slice(rodata);

        for (pc, insn) in insns.iter().enumerate() {
            let mut plain = [0u8; 16];
            plain[0] = codec.encode_op(insn.op);
            plain[1] = insn.dst;
            plain[2] = insn.src;
            plain[3] = insn.flags;
            plain[4..8].copy_from_slice(&insn.aux.to_le_bytes());
            plain[8..16].copy_from_slice(&insn.imm.to_le_bytes());

            let mut slot_nonce = *nonce;
            let pc_bytes = (pc as u64).to_le_bytes();
            for i in 0..8 {
                slot_nonce[i] ^= pc_bytes[i];
            }
            let aad = (pc as u64)
                .wrapping_mul(0x517C_C1B7_2722_0A95u64)
                .to_le_bytes();
            let (ct, tag) = ferrum_aead_seal(
                prog_key,
                &slot_nonce,
                &aad,
                &plain,
                domain_seed,
                (pc as u32).wrapping_add(1),
            );
            plain.zeroize();
            let mut sealed_slot = [0u8; 32];
            sealed_slot[0..16].copy_from_slice(&ct);
            sealed_slot[16..32].copy_from_slice(&tag);
            flat_for_tag.extend_from_slice(&sealed_slot);
            slots.push(sealed_slot);
        }

        let header_mac = ferrum_digest256(&flat_for_tag, domain_seed, 0x4656_4D31u32);
        let (_, container_tag) = ferrum_aead_seal(
            prog_key,
            nonce,
            &flat_for_tag,
            &[],
            domain_seed,
            0x4656_4D32u32,
        );

        Ok(Self {
            domain_seed,
            nonce: *nonce,
            header_mac,
            slot_count: insns.len() as u32,
            rodata: rodata.to_vec(),
            slots,
            container_tag,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.rodata.len() + self.slots.len() * 32);
        out.extend_from_slice(&FRVM_MAGIC);
        out.extend_from_slice(&FRVM_VERSION.to_le_bytes());
        out.extend_from_slice(&self.domain_seed.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.header_mac);
        out.extend_from_slice(&self.slot_count.to_le_bytes());
        out.extend_from_slice(&(self.rodata.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.rodata);
        for slot in &self.slots {
            out.extend_from_slice(slot);
        }
        out.extend_from_slice(&self.container_tag);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VmError> {
        if bytes.len() < 82 {
            return Err(VmError::InvalidContainer);
        }
        if bytes[0..4] != FRVM_MAGIC {
            return Err(VmError::InvalidContainer);
        }
        let ver = u16::from_le_bytes([bytes[4], bytes[5]]);
        if ver != FRVM_VERSION {
            return Err(VmError::InvalidContainer);
        }
        let domain_seed = u64::from_le_bytes(bytes[6..14].try_into().unwrap());
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[14..30]);
        let mut header_mac = [0u8; 32];
        header_mac.copy_from_slice(&bytes[30..62]);
        let slot_count = u32::from_le_bytes(bytes[62..66].try_into().unwrap());
        let rodata_len = u32::from_le_bytes(bytes[66..70].try_into().unwrap()) as usize;
        if slot_count == 0 || (slot_count as usize) > MAX_PROGRAM_SLOTS {
            return Err(VmError::InvalidContainer);
        }
        let slots_bytes = (slot_count as usize)
            .checked_mul(32)
            .ok_or(VmError::InvalidContainer)?;
        let expected_len = 70usize
            .checked_add(rodata_len)
            .and_then(|v| v.checked_add(slots_bytes))
            .and_then(|v| v.checked_add(16))
            .ok_or(VmError::InvalidContainer)?;
        if bytes.len() != expected_len {
            return Err(VmError::InvalidContainer);
        }
        let rodata = bytes[70..70 + rodata_len].to_vec();
        let mut slots = Vec::with_capacity(slot_count as usize);
        let mut pos = 70 + rodata_len;
        for _ in 0..slot_count {
            let mut slot = [0u8; 32];
            slot.copy_from_slice(&bytes[pos..pos + 32]);
            slots.push(slot);
            pos += 32;
        }
        let mut container_tag = [0u8; 16];
        container_tag.copy_from_slice(&bytes[pos..pos + 16]);
        Ok(Self {
            domain_seed,
            nonce,
            header_mac,
            slot_count,
            rodata,
            slots,
            container_tag,
        })
    }

    pub fn verify_and_decode_slot(
        &self,
        pc: usize,
        prog_key: &[u8; 32],
        codec: &OpCodec,
    ) -> Result<VmInsn, VmError> {
        let slot = self.slots.get(pc).ok_or(VmError::InvalidPacket)?;
        let mut slot_nonce = self.nonce;
        let pc_bytes = (pc as u64).to_le_bytes();
        for i in 0..8 {
            slot_nonce[i] ^= pc_bytes[i];
        }
        let aad = (pc as u64)
            .wrapping_mul(0x517C_C1B7_2722_0A95u64)
            .to_le_bytes();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&slot[16..32]);
        let mut pt = ferrum_aead_open(
            prog_key,
            &slot_nonce,
            &aad,
            &slot[0..16],
            &tag,
            self.domain_seed,
            (pc as u32).wrapping_add(1),
        )
        .ok_or(VmError::InvalidPacket)?;
        if pt.len() != 16 {
            pt.zeroize();
            return Err(VmError::InvalidPacket);
        }
        let insn = VmInsn {
            op: codec.decode_op(pt[0]),
            dst: pt[1],
            src: pt[2],
            flags: pt[3],
            aux: u32::from_le_bytes(pt[4..8].try_into().unwrap()),
            imm: u64::from_le_bytes(pt[8..16].try_into().unwrap()),
        };
        pt.zeroize();
        Ok(insn)
    }

    pub fn verify_outer_integrity(&self, prog_key: &[u8; 32]) -> Result<(), VmError> {
        let mut flat = Vec::with_capacity(self.slots.len() * 32 + self.rodata.len() + 8);
        flat.extend_from_slice(&self.slot_count.to_le_bytes());
        flat.extend_from_slice(&(self.rodata.len() as u32).to_le_bytes());
        flat.extend_from_slice(&self.rodata);
        for s in &self.slots {
            flat.extend_from_slice(s);
        }
        let calc = ferrum_digest256(&flat, self.domain_seed, 0x4656_4D31u32);
        if calc != self.header_mac {
            return Err(VmError::ContainerTampered);
        }
        ferrum_aead_open(
            prog_key,
            &self.nonce,
            &flat,
            &[],
            &self.container_tag,
            self.domain_seed,
            0x4656_4D32u32,
        )
        .ok_or(VmError::ContainerTampered)?;
        Ok(())
    }
}
