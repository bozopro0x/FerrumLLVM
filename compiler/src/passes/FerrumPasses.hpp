#pragma once

#include "llvm/IR/Module.h"
#include "FerrumPrng.hpp"
#include <cstdint>
#include <string>

namespace ferrum_llvm {

struct FerrumPassConfig {
  uint64_t build_seed = 0x46455252554D3237ULL;
  uint32_t level = 2;
  uint32_t mba_prob = 45;
  uint32_t const_prob = 50;
  uint32_t opaque_prob = 35;
  bool enable_cff = true;
  bool enable_rodata_seal = true;
  bool enable_meta_scrub = true;
  bool enable_call_indir = false;
  uint32_t cff_max_blocks = 128;
  std::string scope_prefix;
};

struct FerrumPassStats {
  uint32_t functions_scanned = 0;
  uint32_t consts_masked = 0;
  uint32_t mba_ops_rewritten = 0;
  uint32_t opaque_splits = 0;
  uint32_t cff_flattened = 0;
  uint32_t rodata_encrypted = 0;
  uint32_t symbols_scrubbed = 0;
};

bool run_ferrum_pass_pipeline(llvm::Module &M, const FerrumPassConfig &cfg, FerrumPassStats &stats);

}
