#include "FerrumPasses.hpp"

#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/NoFolder.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/Local.h"

#include <algorithm>
#include <cstdio>
#include <vector>

using namespace llvm;

namespace ferrum_llvm {
namespace {

bool function_is_in_scope(const Function &F, const FerrumPassConfig &cfg) {
  if (F.isDeclaration() || F.isIntrinsic())
    return false;
  StringRef name = F.getName();
  if (name.starts_with("__ferrum_") || name.starts_with("llvm."))
    return false;
  if (cfg.scope_prefix.empty())
    return true;
  return name.contains(cfg.scope_prefix);
}

bool function_has_eh(const Function &F) {
  for (const BasicBlock &BB : F) {
    if (BB.isEHPad() || BB.isLandingPad())
      return true;
    for (const Instruction &I : BB) {
      if (isa<InvokeInst>(&I) || isa<CatchSwitchInst>(&I) || isa<CleanupPadInst>(&I) ||
          isa<CatchPadInst>(&I) || isa<LandingPadInst>(&I))
        return true;
    }
  }
  return false;
}

GlobalVariable *get_or_create_named_seed_gv(Module &M, Function &F, FerrumPrng &prng, const char *prefix, uint64_t domain_salt) {
  std::string gv_name = std::string(prefix) +
      std::to_string(FerrumPrng::mix_bytes(prng.next_u64(), domain_salt, F.getName().data(), F.getName().size()));
  if (auto *existing = M.getGlobalVariable(gv_name, true))
    return existing;
  Type *i64_ty = Type::getInt64Ty(M.getContext());
  auto *init = ConstantInt::get(i64_ty, prng.next_u64() | 1ULL);
  auto *gv = new GlobalVariable(M, i64_ty, false, GlobalValue::PrivateLinkage, init, gv_name);
  gv->setAlignment(Align(8));
  return gv;
}

void run_const_mask(Module &M, Function &F, FerrumPrng &prng, const FerrumPassConfig &cfg, FerrumPassStats &stats) {
  struct MaskTarget {
    Instruction *inst;
    unsigned op_idx;
    bool is_call_arg;
  };
  std::vector<MaskTarget> targets;

  auto should_mask_ci = [&](ConstantInt *ci) -> bool {
    if (!ci || ci->isZero() || ci->isOne() || ci->isMinusOne())
      return false;
    unsigned bw = ci->getType()->getIntegerBitWidth();
    if (bw != 32 && bw != 64)
      return false;
    return ci->getValue().getActiveBits() >= 8;
  };

  for (BasicBlock &BB : F) {
    if (BB.isEHPad())
      continue;
    for (Instruction &I : BB) {
      if (I.isTerminator() || isa<PHINode>(&I) || isa<GetElementPtrInst>(&I) ||
          isa<AllocaInst>(&I) || isa<IntrinsicInst>(&I) || isa<ExtractValueInst>(&I) ||
          isa<InsertValueInst>(&I) || isa<ShuffleVectorInst>(&I))
        continue;
      if (auto *bo = dyn_cast<BinaryOperator>(&I)) {
        if (!bo->getType()->isIntegerTy())
          continue;
        for (unsigned op_idx = 0; op_idx < bo->getNumOperands(); ++op_idx) {
          if (should_mask_ci(dyn_cast<ConstantInt>(bo->getOperand(op_idx))) && prng.chance_percent(cfg.const_prob)) {
            targets.push_back({bo, op_idx, false});
          }
        }
      } else if (auto *ic = dyn_cast<ICmpInst>(&I)) {
        for (unsigned op_idx = 0; op_idx < 2; ++op_idx) {
          if (should_mask_ci(dyn_cast<ConstantInt>(ic->getOperand(op_idx))) && prng.chance_percent(cfg.const_prob)) {
            targets.push_back({ic, op_idx, false});
          }
        }
      } else if (auto *st = dyn_cast<StoreInst>(&I)) {
        if (should_mask_ci(dyn_cast<ConstantInt>(st->getValueOperand())) && prng.chance_percent(cfg.const_prob)) {
          targets.push_back({st, 0, false});
        }
      } else if (auto *sel = dyn_cast<SelectInst>(&I)) {
        for (unsigned op_idx = 1; op_idx <= 2; ++op_idx) {
          if (should_mask_ci(dyn_cast<ConstantInt>(sel->getOperand(op_idx))) && prng.chance_percent(cfg.const_prob)) {
            targets.push_back({sel, op_idx, false});
          }
        }
      } else if (auto *cb = dyn_cast<CallBase>(&I)) {
        if (cb->isInlineAsm() || cb->isMustTailCall())
          continue;
        for (unsigned arg_idx = 0; arg_idx < cb->arg_size(); ++arg_idx) {
          if (cb->paramHasAttr(arg_idx, Attribute::ImmArg))
            continue;
          if (should_mask_ci(dyn_cast<ConstantInt>(cb->getArgOperand(arg_idx))) && prng.chance_percent(cfg.const_prob)) {
            targets.push_back({cb, arg_idx, true});
          }
        }
      }
    }
  }

  if (targets.empty())
    return;

  GlobalVariable *seed_a_gv = get_or_create_named_seed_gv(M, F, prng, "__ferrum_ka_", 0x51u);
  GlobalVariable *seed_b_gv = get_or_create_named_seed_gv(M, F, prng, "__ferrum_kb_", 0x62u);
  uint64_t sa = cast<ConstantInt>(seed_a_gv->getInitializer())->getZExtValue();
  uint64_t sb = cast<ConstantInt>(seed_b_gv->getInitializer())->getZExtValue();
  Type *i64_ty = Type::getInt64Ty(M.getContext());

  for (const auto &t : targets) {
    Value *cur_op = t.is_call_arg
        ? cast<CallBase>(t.inst)->getArgOperand(t.op_idx)
        : t.inst->getOperand(t.op_idx);
    auto *ci = cast<ConstantInt>(cur_op);
    uint64_t val = ci->getZExtValue();
    uint64_t k_mul = prng.next_u64() | 1ULL;
    uint64_t k_add = prng.next_u64();
    uint64_t comb = sa + (sb * k_mul);
    uint64_t mask = (val + k_add) ^ comb;

    IRBuilder<NoFolder> B(t.inst);
    LoadInst *lda = B.CreateLoad(i64_ty, seed_a_gv, true);
    LoadInst *ldb = B.CreateLoad(i64_ty, seed_b_gv, true);
    Value *prod_b = B.CreateMul(ldb, ConstantInt::get(i64_ty, k_mul));
    Value *comb_rt = B.CreateAdd(lda, prod_b);
    Value *xored = B.CreateXor(comb_rt, ConstantInt::get(i64_ty, mask));
    Value *reconstructed = B.CreateSub(xored, ConstantInt::get(i64_ty, k_add));
    if (cur_op->getType()->getIntegerBitWidth() == 32) {
      reconstructed = B.CreateTrunc(reconstructed, cur_op->getType());
    }
    if (t.is_call_arg) {
      cast<CallBase>(t.inst)->setArgOperand(t.op_idx, reconstructed);
    } else {
      t.inst->setOperand(t.op_idx, reconstructed);
    }
    ++stats.consts_masked;
  }
}

void run_arx_mba(Function &F, FerrumPrng &prng, const FerrumPassConfig &cfg, FerrumPassStats &stats) {
  auto rewrite_pass = [&](uint32_t prob, size_t cap) {
    std::vector<BinaryOperator *> candidates;
    for (BasicBlock &BB : F) {
      if (BB.isEHPad())
        continue;
      for (Instruction &I : BB) {
        auto *bo = dyn_cast<BinaryOperator>(&I);
        if (!bo || !bo->getType()->isIntegerTy())
          continue;
        unsigned bw = bo->getType()->getIntegerBitWidth();
        if (bw != 32 && bw != 64)
          continue;
        switch (bo->getOpcode()) {
        case Instruction::Add:
        case Instruction::Sub:
        case Instruction::Xor:
        case Instruction::And:
        case Instruction::Or:
          if (prng.chance_percent(prob)) {
            candidates.push_back(bo);
            if (candidates.size() >= cap)
              break;
          }
          break;
        default:
          break;
        }
      }
      if (candidates.size() >= cap)
        break;
    }

    for (BinaryOperator *bo : candidates) {
      IRBuilder<NoFolder> B(bo);
      Value *a = bo->getOperand(0);
      Value *b = bo->getOperand(1);
      Type *ty = bo->getType();
      Value *two = ConstantInt::get(ty, 2);
      Value *res = nullptr;
      uint32_t v = static_cast<uint32_t>(prng.next_u64() % 3u);

      switch (bo->getOpcode()) {
      case Instruction::Add: {
        if (v == 0u) {
          Value *xr = B.CreateXor(a, b);
          Value *an = B.CreateAnd(a, b);
          Value *sh = B.CreateMul(an, two);
          res = B.CreateAdd(xr, sh);
        } else if (v == 1u) {
          Value *orv = B.CreateOr(a, b);
          Value *an = B.CreateAnd(a, b);
          res = B.CreateAdd(orv, an);
        } else {
          Value *orv = B.CreateOr(a, b);
          Value *sh = B.CreateMul(orv, two);
          Value *xr = B.CreateXor(a, b);
          res = B.CreateSub(sh, xr);
        }
        break;
      }
      case Instruction::Sub: {
        if (v == 0u) {
          Value *na = B.CreateNot(a);
          Value *nb = B.CreateNot(b);
          Value *lhs = B.CreateAnd(a, nb);
          Value *rhs = B.CreateAnd(na, b);
          res = B.CreateSub(lhs, rhs);
        } else if (v == 1u) {
          Value *one = ConstantInt::get(ty, 1);
          Value *nb = B.CreateNot(b);
          Value *xr = B.CreateXor(a, nb);
          Value *an = B.CreateAnd(a, nb);
          Value *sh = B.CreateMul(an, two);
          res = B.CreateAdd(B.CreateAdd(xr, sh), one);
        } else {
          Value *xr = B.CreateXor(a, b);
          Value *na = B.CreateNot(a);
          Value *nab = B.CreateAnd(na, b);
          Value *sh = B.CreateMul(nab, two);
          res = B.CreateSub(xr, sh);
        }
        break;
      }
      case Instruction::Xor: {
        if (v == 0u) {
          Value *orv = B.CreateOr(a, b);
          Value *an = B.CreateAnd(a, b);
          res = B.CreateSub(orv, an);
        } else if (v == 1u) {
          Value *sm = B.CreateAdd(a, b);
          Value *an = B.CreateAnd(a, b);
          Value *sh = B.CreateMul(an, two);
          res = B.CreateSub(sm, sh);
        } else {
          Value *na = B.CreateNot(a);
          Value *nb = B.CreateNot(b);
          res = B.CreateAdd(B.CreateAnd(a, nb), B.CreateAnd(na, b));
        }
        break;
      }
      case Instruction::And: {
        if (v == 0u) {
          Value *na = B.CreateNot(a);
          Value *nb = B.CreateNot(b);
          res = B.CreateNot(B.CreateOr(na, nb));
        } else if (v == 1u) {
          res = B.CreateSub(B.CreateAdd(a, b), B.CreateOr(a, b));
        } else {
          Value *na = B.CreateNot(a);
          res = B.CreateSub(B.CreateOr(na, b), na);
        }
        break;
      }
      case Instruction::Or: {
        if (v == 0u) {
          res = B.CreateAdd(B.CreateAnd(a, b), B.CreateXor(a, b));
        } else if (v == 1u) {
          Value *na = B.CreateNot(a);
          Value *nb = B.CreateNot(b);
          res = B.CreateNot(B.CreateAnd(na, nb));
        } else {
          Value *nb = B.CreateNot(b);
          res = B.CreateAdd(B.CreateAnd(a, nb), b);
        }
        break;
      }
      default:
        break;
      }

      if (res) {
        bo->replaceAllUsesWith(res);
        bo->eraseFromParent();
        ++stats.mba_ops_rewritten;
      }
    }
  };

  uint32_t first_prob = (cfg.level >= 3) ? std::min<uint32_t>(cfg.mba_prob, 55u) : cfg.mba_prob;
  rewrite_pass(first_prob, 350u);
  if (cfg.level >= 3) {
    rewrite_pass(22u, 220u);
  }
}

void run_opaque_splits(Module &M, Function &F, FerrumPrng &prng, const FerrumPassConfig &cfg, FerrumPassStats &stats) {
  if (function_has_eh(F))
    return;
  std::vector<BasicBlock *> blocks;
  for (BasicBlock &BB : F) {
    if (BB.isEHPad() || BB.hasAddressTaken())
      continue;
    if (isa<PHINode>(BB.begin()))
      continue;
    if (BB.size() >= 3 && (blocks.empty() || prng.chance_percent(cfg.opaque_prob)))
      blocks.push_back(&BB);
  }
  if (blocks.empty())
    return;

  GlobalVariable *seed_x_gv = get_or_create_named_seed_gv(M, F, prng, "__ferrum_ox_", 0x73u);
  GlobalVariable *seed_y_gv = get_or_create_named_seed_gv(M, F, prng, "__ferrum_oy_", 0x84u);
  GlobalVariable *sink_gv = get_or_create_named_seed_gv(M, F, prng, "__ferrum_snk_", 0x95u);
  IntegerType *i64_ty = Type::getInt64Ty(M.getContext());

  auto emit_split_on = [&](BasicBlock *bb) -> BasicBlock * {
    Instruction *split_pt = bb->getFirstNonPHI();
    if (bb == &F.getEntryBlock()) {
      split_pt = nullptr;
      for (Instruction &I : *bb) {
        if (!isa<AllocaInst>(&I) && !isa<PHINode>(&I)) {
          split_pt = &I;
          break;
        }
      }
      if (split_pt && !split_pt->isTerminator()) {
        if (Instruction *nxt = split_pt->getNextNode()) {
          split_pt = nxt;
        }
      }
    }
    if (!split_pt || split_pt->isTerminator())
      return nullptr;
    BasicBlock *tail = SplitBlock(bb, split_pt);
    BasicBlock *bogus = BasicBlock::Create(M.getContext(), "", &F, tail);

    IRBuilder<NoFolder> BBogus(bogus);
    LoadInst *bv = BBogus.CreateLoad(i64_ty, sink_gv, true);
    Value *scrambled = BBogus.CreateXor(bv, ConstantInt::get(i64_ty, prng.next_u64()));
    BBogus.CreateStore(scrambled, sink_gv, true);
    BBogus.CreateBr(tail);

    bb->getTerminator()->eraseFromParent();
    IRBuilder<NoFolder> BHead(bb);
    LoadInst *x = BHead.CreateLoad(i64_ty, seed_x_gv, true);
    LoadInst *y = BHead.CreateLoad(i64_ty, seed_y_gv, true);
    uint32_t kind = static_cast<uint32_t>(prng.next_u64() & 3u);
    Value *always_true = nullptr;
    if (kind == 0u) {
      Value *lhs = BHead.CreateAdd(BHead.CreateXor(x, y), BHead.CreateShl(BHead.CreateAnd(x, y), ConstantInt::get(i64_ty, 1)));
      Value *rhs = BHead.CreateAdd(x, y);
      always_true = BHead.CreateICmpEQ(lhs, rhs);
    } else if (kind == 1u) {
      Value *lhs = BHead.CreateSub(BHead.CreateOr(x, y), BHead.CreateAnd(x, y));
      Value *rhs = BHead.CreateXor(x, y);
      always_true = BHead.CreateICmpEQ(lhs, rhs);
    } else if (kind == 2u) {
      Value *p1 = BHead.CreateAnd(x, BHead.CreateNot(y));
      Value *p2 = BHead.CreateAnd(x, y);
      Value *sum = BHead.CreateAdd(p1, p2);
      always_true = BHead.CreateICmpEQ(BHead.CreateXor(sum, x), ConstantInt::get(i64_ty, 0));
    } else {
      Value *sq = BHead.CreateMul(x, x);
      Value *b1 = BHead.CreateAnd(sq, ConstantInt::get(i64_ty, 2));
      always_true = BHead.CreateICmpEQ(b1, ConstantInt::get(i64_ty, 0));
    }
    BHead.CreateCondBr(always_true, tail, bogus);
    ++stats.opaque_splits;
    return tail;
  };

  for (BasicBlock *bb : blocks) {
    BasicBlock *tail = emit_split_on(bb);
    if (blocks.size() == 1 && tail && tail->size() >= 4) {
      emit_split_on(tail);
    }
  }
}

void run_cff_feistel(Module &M, Function &F, FerrumPrng &prng, const FerrumPassConfig &cfg, FerrumPassStats &stats) {
  if (!cfg.enable_cff || function_has_eh(F))
    return;
  if (F.size() < 3 || F.size() > cfg.cff_max_blocks)
    return;

  for (BasicBlock &BB : F) {
    for (Instruction &I : BB) {
      if (isa<IndirectBrInst>(&I) || isa<CallBrInst>(&I))
        return;
      if (auto *cb = dyn_cast<CallBase>(&I)) {
        if (cb->isMustTailCall())
          return;
      }
    }
  }

  BasicBlock *entry = &F.getEntryBlock();
  Instruction *first_non_alloca = nullptr;
  for (Instruction &I : *entry) {
    if (!isa<AllocaInst>(&I) && !isa<PHINode>(&I)) {
      first_non_alloca = &I;
      break;
    }
  }
  if (first_non_alloca && first_non_alloca != entry->getTerminator()) {
    SplitBlock(entry, first_non_alloca);
  }

  std::vector<PHINode *> phis;
  for (BasicBlock &BB : F) {
    for (Instruction &I : BB) {
      if (auto *phi = dyn_cast<PHINode>(&I)) {
        phis.push_back(phi);
      }
    }
  }
  for (PHINode *p : phis) {
    DemotePHIToStack(p, std::optional<BasicBlock::iterator>(entry->getTerminator()->getIterator()));
  }

  std::vector<Instruction *> cross_vals;
  for (BasicBlock &BB : F) {
    for (Instruction &I : BB) {
      if (isa<AllocaInst>(&I) && I.getParent() == entry)
        continue;
      if (I.isUsedOutsideOfBlock(&BB)) {
        cross_vals.push_back(&I);
      }
    }
  }
  for (Instruction *inst : cross_vals) {
    DemoteRegToStack(*inst, false, std::optional<BasicBlock::iterator>(entry->getTerminator()->getIterator()));
  }

  std::vector<BasicBlock *> orig_blocks;
  for (BasicBlock &BB : F) {
    if (&BB != entry)
      orig_blocks.push_back(&BB);
  }
  if (orig_blocks.size() < 2)
    return;

  std::vector<uint32_t> state_ids(orig_blocks.size());
  for (size_t i = 0; i < orig_blocks.size(); ++i) {
    uint32_t cand = static_cast<uint32_t>(prng.next_u64() | 1ULL);
    while (true) {
      bool dup = false;
      for (size_t j = 0; j < i; ++j) {
        if (state_ids[j] == cand) {
          dup = true;
          break;
        }
      }
      if (!dup)
        break;
      cand = static_cast<uint32_t>(prng.next_u64() | 1ULL);
    }
    state_ids[i] = cand;
  }

  auto state_of = [&](BasicBlock *bb) -> uint32_t {
    for (size_t i = 0; i < orig_blocks.size(); ++i) {
      if (orig_blocks[i] == bb)
        return state_ids[i];
    }
    return 0;
  };

  LLVMContext &C = M.getContext();
  IntegerType *i32_ty = Type::getInt32Ty(C);
  IntegerType *i64_ty = Type::getInt64Ty(C);
  GlobalVariable *cff_key_gv = get_or_create_named_seed_gv(M, F, prng, "__ferrum_ck_", 0xA6u);
  uint32_t static_k32 = static_cast<uint32_t>(cast<ConstantInt>(cff_key_gv->getInitializer())->getZExtValue());
  uint32_t cff_mask32 = static_cast<uint32_t>(prng.next_u64() | 1ULL);
  uint32_t pad32 = static_k32 ^ cff_mask32;

  auto make_encoded_state = [&](IRBuilder<NoFolder> &B, uint32_t sid) -> Value * {
    LoadInst *k64 = B.CreateLoad(i64_ty, cff_key_gv, true);
    Value *k32 = B.CreateTrunc(k64, i32_ty);
    return B.CreateXor(k32, ConstantInt::get(i32_ty, pad32 ^ sid));
  };

  IRBuilder<NoFolder> BEntry(entry->getTerminator());
  AllocaInst *state_var = BEntry.CreateAlloca(i32_ty, nullptr, "");

  uint32_t first_target_id = 0;
  if (auto *br = dyn_cast<BranchInst>(entry->getTerminator())) {
    if (br->isUnconditional()) {
      first_target_id = state_of(br->getSuccessor(0));
    }
  }
  if (first_target_id == 0) {
    first_target_id = state_ids[0];
  }

  BEntry.CreateStore(make_encoded_state(BEntry, first_target_id), state_var, true);

  BasicBlock *dispatch_bb = BasicBlock::Create(C, "", &F);
  BasicBlock *default_bb = BasicBlock::Create(C, "", &F);

  if (auto *term = entry->getTerminator()) {
    if (auto *br = dyn_cast<BranchInst>(term)) {
      if (br->isUnconditional()) {
        br->setSuccessor(0, dispatch_bb);
      } else {
        uint32_t t_id = state_of(br->getSuccessor(0));
        uint32_t f_id = state_of(br->getSuccessor(1));
        IRBuilder<NoFolder> BC(br);
        Value *sel = BC.CreateSelect(
            br->getCondition(),
            make_encoded_state(BC, t_id ? t_id : first_target_id),
            make_encoded_state(BC, f_id ? f_id : first_target_id));
        BC.CreateStore(sel, state_var, true);
        BC.CreateBr(dispatch_bb);
        br->eraseFromParent();
      }
    }
  }

  IRBuilder<NoFolder> BDef(default_bb);
  BDef.CreateBr(dispatch_bb);

  IRBuilder<NoFolder> BDisp(dispatch_bb);
  LoadInst *dk64 = BDisp.CreateLoad(i64_ty, cff_key_gv, true);
  Value *dk32 = BDisp.CreateTrunc(dk64, i32_ty);
  Value *dyn_mask = BDisp.CreateXor(dk32, ConstantInt::get(i32_ty, pad32));
  LoadInst *cur_enc = BDisp.CreateLoad(i32_ty, state_var, true);
  Value *cur_state = BDisp.CreateXor(cur_enc, dyn_mask);
  SwitchInst *sw = BDisp.CreateSwitch(cur_state, default_bb, static_cast<unsigned>(orig_blocks.size()));

  for (size_t i = 0; i < orig_blocks.size(); ++i) {
    sw->addCase(cast<ConstantInt>(ConstantInt::get(i32_ty, state_ids[i])), orig_blocks[i]);
  }
  for (int d = 0; d < 2; ++d) {
    uint32_t fake_id = static_cast<uint32_t>(prng.next_u64() | 1ULL);
    bool used = (fake_id == 0);
    for (uint32_t s_id : state_ids) {
      if (s_id == fake_id) {
        used = true;
        break;
      }
    }
    if (!used) {
      BasicBlock *fake_bb = BasicBlock::Create(C, "", &F);
      IRBuilder<NoFolder> BF(fake_bb);
      uint32_t next_fake = state_ids[d % state_ids.size()];
      BF.CreateStore(make_encoded_state(BF, next_fake), state_var, true);
      BF.CreateBr(dispatch_bb);
      sw->addCase(cast<ConstantInt>(ConstantInt::get(i32_ty, fake_id)), fake_bb);
    }
  }

  for (BasicBlock *bb : orig_blocks) {
    Instruction *term = bb->getTerminator();
    if (auto *br = dyn_cast<BranchInst>(term)) {
      if (br->isUnconditional()) {
        uint32_t nxt = state_of(br->getSuccessor(0));
        if (nxt != 0) {
          IRBuilder<NoFolder> BT(br);
          BT.CreateStore(make_encoded_state(BT, nxt), state_var, true);
          BT.CreateBr(dispatch_bb);
          br->eraseFromParent();
        }
      } else {
        uint32_t t_id = state_of(br->getSuccessor(0));
        uint32_t f_id = state_of(br->getSuccessor(1));
        if (t_id != 0 && f_id != 0) {
          IRBuilder<NoFolder> BT(br);
          Value *sel = BT.CreateSelect(
              br->getCondition(),
              make_encoded_state(BT, t_id),
              make_encoded_state(BT, f_id));
          BT.CreateStore(sel, state_var, true);
          BT.CreateBr(dispatch_bb);
          br->eraseFromParent();
        }
      }
    }
  }

  ++stats.cff_flattened;
}

void run_rodata_seal(Module &M, FerrumPrng &prng, const FerrumPassConfig &cfg, FerrumPassStats &stats) {
  if (!cfg.enable_rodata_seal)
    return;

  struct TargetGlob {
    GlobalVariable *gv;
    StructType *wrap_st;
    std::vector<uint8_t> plain;
    uint64_t key;
  };
  std::vector<TargetGlob> list;

  for (GlobalVariable &GV : M.globals()) {
    if (!GV.isConstant() || !GV.hasInitializer())
      continue;
    if (!GV.hasLocalLinkage())
      continue;
    if (GV.hasSection() || GV.isThreadLocal())
      continue;
    StringRef nm = GV.getName();
    if (nm.starts_with("llvm.") || nm.starts_with("__ferrum_"))
      continue;

    StructType *wrap_st = nullptr;
    ConstantDataSequential *cds = dyn_cast<ConstantDataSequential>(GV.getInitializer());
    if (!cds) {
      if (auto *cs = dyn_cast<ConstantStruct>(GV.getInitializer())) {
        if (cs->getNumOperands() == 1) {
          cds = dyn_cast<ConstantDataSequential>(cs->getOperand(0));
          wrap_st = cs->getType();
        }
      }
    }
    if (!cds || cds->getElementByteSize() != 1)
      continue;
    if (cds->getNumElements() < 8 || cds->getNumElements() > 8192)
      continue;

    bool safe_users = true;
    for (User *U : GV.users()) {
      if (!isa<Instruction>(U) && !isa<ConstantExpr>(U) && !isa<ConstantAggregate>(U)) {
        safe_users = false;
        break;
      }
    }
    if (!safe_users)
      continue;

    StringRef raw = cds->getRawDataValues();
    std::vector<uint8_t> bytes(raw.bytes_begin(), raw.bytes_end());
    list.push_back({&GV, wrap_st, std::move(bytes), prng.next_u64()});
  }

  if (list.empty())
    return;

  LLVMContext &C = M.getContext();
  Type *void_ty = Type::getVoidTy(C);
  Type *i8_ty = Type::getInt8Ty(C);
  IntegerType *i32_ty = Type::getInt32Ty(C);
  Type *ptr_ty = PointerType::get(C, 0);

  FunctionType *ctor_ft = FunctionType::get(void_ty, false);
  Function *ctor_fn = Function::Create(ctor_ft, GlobalValue::InternalLinkage, "__ferrum_unseal_ro", &M);
  BasicBlock *bb = BasicBlock::Create(C, "", ctor_fn);
  IRBuilder<NoFolder> B(bb);

  for (auto &item : list) {
    std::vector<uint8_t> enc(item.plain.size());
    uint64_t k = item.key;
    for (size_t i = 0; i < item.plain.size(); ++i) {
      uint8_t kb = static_cast<uint8_t>((k >> ((i & 7) * 8)) ^ (i * 37));
      enc[i] = item.plain[i] ^ kb;
      if ((i & 7) == 7) {
        k = FerrumPrng::mix_bytes(k, i, reinterpret_cast<const char *>(&item.key), 8);
      }
    }
    item.gv->setConstant(false);
    Constant *enc_arr = ConstantDataArray::get(C, ArrayRef<uint8_t>(enc));
    if (item.wrap_st) {
      item.gv->setInitializer(ConstantStruct::get(item.wrap_st, {enc_arr}));
    } else {
      item.gv->setInitializer(enc_arr);
    }

    uint64_t rk = item.key;
    for (size_t i = 0; i < item.plain.size(); ++i) {
      uint8_t kb = static_cast<uint8_t>((rk >> ((i & 7) * 8)) ^ (i * 37));
      Value *gep = nullptr;
      if (item.wrap_st) {
        Value *idxs[] = {
            ConstantInt::get(i32_ty, 0),
            ConstantInt::get(i32_ty, 0),
            ConstantInt::get(i32_ty, static_cast<uint32_t>(i)),
        };
        gep = B.CreateInBoundsGEP(item.wrap_st, item.gv, idxs);
      } else {
        gep = B.CreateInBoundsGEP(i8_ty, item.gv, ConstantInt::get(i32_ty, static_cast<uint32_t>(i)));
      }
      LoadInst *cur = B.CreateLoad(i8_ty, gep, true);
      Value *dec = B.CreateXor(cur, ConstantInt::get(i8_ty, kb));
      B.CreateStore(dec, gep, true);
      if ((i & 7) == 7) {
        rk = FerrumPrng::mix_bytes(rk, i, reinterpret_cast<const char *>(&item.key), 8);
      }
    }
    ++stats.rodata_encrypted;
  }

  B.CreateRetVoid();

  StructType *ctor_entry_ty = StructType::get(i32_ty, ptr_ty, ptr_ty);
  Constant *ctor_elem = ConstantStruct::get(
      ctor_entry_ty,
      ConstantInt::get(i32_ty, 65535),
      ctor_fn,
      ConstantPointerNull::get(cast<PointerType>(ptr_ty)));
  if (auto *existing = M.getGlobalVariable("llvm.global_ctors")) {
    if (auto *arr = dyn_cast<ConstantArray>(existing->getInitializer())) {
      SmallVector<Constant *, 8> elems;
      for (unsigned i = 0; i < arr->getNumOperands(); ++i)
        elems.push_back(arr->getOperand(i));
      elems.push_back(ctor_elem);
      ArrayType *at = ArrayType::get(ctor_entry_ty, elems.size());
      auto *ngv = new GlobalVariable(M, at, false, GlobalValue::AppendingLinkage,
                                     ConstantArray::get(at, elems), "");
      ngv->takeName(existing);
      existing->eraseFromParent();
    }
  } else {
    ArrayType *at = ArrayType::get(ctor_entry_ty, 1);
    new GlobalVariable(M, at, false, GlobalValue::AppendingLinkage,
                       ConstantArray::get(at, {ctor_elem}), "llvm.global_ctors");
  }
}

void run_meta_scrub(Module &M, FerrumPrng &prng, const FerrumPassConfig &cfg, FerrumPassStats &stats) {
  if (!cfg.enable_meta_scrub)
    return;
  StripDebugInfo(M);
  M.setSourceFileName("");
  if (auto *ident = M.getNamedMetadata("llvm.ident")) {
    M.eraseNamedMetadata(ident);
  }
  if (auto *cmdline = M.getNamedMetadata("llvm.commandline")) {
    M.eraseNamedMetadata(cmdline);
  }
  for (Function &F : M) {
    if (F.isDeclaration() || F.isIntrinsic() || !F.hasLocalLinkage())
      continue;
    char buf[32];
    std::snprintf(buf, sizeof(buf), "__fl_%012llx", static_cast<unsigned long long>(prng.next_u64() & 0xFFFFFFFFFFFFULL));
    F.setName(buf);
    ++stats.symbols_scrubbed;
  }
  for (GlobalVariable &GV : M.globals()) {
    if (GV.isDeclaration() || !GV.hasLocalLinkage())
      continue;
    if (GV.getName().starts_with("llvm."))
      continue;
    char buf[32];
    std::snprintf(buf, sizeof(buf), "__fg_%012llx", static_cast<unsigned long long>(prng.next_u64() & 0xFFFFFFFFFFFFULL));
    GV.setName(buf);
    ++stats.symbols_scrubbed;
  }
}

}

bool is_hot_inner_loop(const Function &F) {
  StringRef n = F.getName();
  return ((n.contains("ThreeplaneArx") || n.contains("Keccak400Plane")) &&
          (n.contains("permute") || n.contains("squeeze") || n.contains("absorb"))) ||
         n.contains("absorb_block16") || n.contains("decrypt_in_place") ||
         n.contains("decode_low_entropy") || n.contains("lzss_decompress") ||
         n == "memcpy" || n == "memset";
}

bool run_ferrum_pass_pipeline(Module &M, const FerrumPassConfig &cfg, FerrumPassStats &stats) {
  FerrumPrng prng(cfg.build_seed);

  run_rodata_seal(M, prng, cfg, stats);

  SmallVector<Function *, 64> funcs;
  for (Function &F : M) {
    if (function_is_in_scope(F, cfg)) {
      funcs.push_back(&F);
    }
  }

  for (Function *F : funcs) {
    ++stats.functions_scanned;
    FerrumPrng fprng = prng.fork(F->getName().str());
    bool hot_loop = is_hot_inner_loop(*F);
    run_const_mask(M, *F, fprng, cfg, stats);
    if (!hot_loop) {
      run_arx_mba(*F, fprng, cfg, stats);
      if (cfg.level >= 2) {
        run_opaque_splits(M, *F, fprng, cfg, stats);
        run_cff_feistel(M, *F, fprng, cfg, stats);
      }
    } else {
      FerrumPassConfig light_cfg = cfg;
      light_cfg.level = 2;
      light_cfg.mba_prob = 35;
      run_arx_mba(*F, fprng, light_cfg, stats);
    }
  }

  run_meta_scrub(M, prng, cfg, stats);

  return !verifyModule(M, &errs());
}

}
