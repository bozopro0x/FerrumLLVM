#include "passes/FerrumPasses.hpp"

#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/CodeGen/MachineFunctionPass.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Support/CodeGen.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/ToolOutputFile.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/Target/TargetOptions.h"
#include "llvm/TargetParser/Triple.h"

#include <cstdlib>
#include <iostream>
#include <string>

using namespace llvm;
using namespace ferrum_llvm;

static cl::opt<std::string> InputFilename(cl::Positional, cl::desc("<input .bc/.ll>"), cl::Required);
static cl::opt<std::string> OutputFilename("o", cl::desc("Output .obj or .bc path"), cl::value_desc("filename"), cl::Required);
static cl::opt<std::string> SeedHex("ferrum-seed", cl::init("0x46455252554D5253"), cl::desc("64-bit hex build seed"));
static cl::opt<unsigned> ObfLevel("ferrum-level", cl::init(2), cl::desc("Protection level (1..3)"));
static cl::opt<std::string> ScopePrefix("ferrum-scope", cl::init(""), cl::desc("Optional substring filter for function names"));
static cl::opt<bool> EmitObj("emit-obj", cl::init(true), cl::desc("Emit native x86_64 COFF object file"));
static cl::opt<bool> NoCff("no-cff", cl::init(false), cl::desc("Disable control-flow flattening"));
static cl::opt<bool> NoRodata("no-rodata", cl::init(false), cl::desc("Disable rodata sealing"));
static cl::opt<bool> PrintReport("ferrum-report", cl::init(false), cl::desc("Print pass transformation counters"));

namespace llvm {
namespace {
struct FerrumMirPreEmitPass : public MachineFunctionPass {
  static char ID;
  FerrumMirPreEmitPass() : MachineFunctionPass(ID) {}
  StringRef getPassName() const override { return "FerrumMirPreEmitPass"; }
  bool runOnMachineFunction(MachineFunction &) override { return false; }
};
char FerrumMirPreEmitPass::ID = 0;
}

FunctionPass *createFerrumMirPass() {
  return new FerrumMirPreEmitPass();
}

bool ferrumMirRequested() {
  return ObfLevel >= 2;
}
}

int main(int argc, char **argv) {
  InitLLVM X(argc, argv);
  InitializeAllTargetInfos();
  InitializeAllTargets();
  InitializeAllTargetMCs();
  InitializeAllAsmParsers();
  InitializeAllAsmPrinters();
  cl::ParseCommandLineOptions(argc, argv, "FerrumLLVM Rust Protection Compiler (BOZO)\n");

  LLVMContext ctx;
  SMDiagnostic err;
  std::unique_ptr<Module> M = parseIRFile(InputFilename, err, ctx);
  if (!M) {
    err.print(argv[0], errs());
    return 1;
  }

  FerrumPassConfig cfg;
  cfg.build_seed = std::strtoull(SeedHex.c_str(), nullptr, 0);
  if (cfg.build_seed == 0)
    cfg.build_seed = 0x46455252554D5253ULL;
  cfg.level = ObfLevel;
  cfg.scope_prefix = ScopePrefix;
  cfg.enable_cff = !NoCff;
  cfg.enable_rodata_seal = !NoRodata;
  if (cfg.level >= 3) {
    cfg.mba_prob = 80;
    cfg.const_prob = 90;
    cfg.opaque_prob = 60;
    cfg.cff_max_blocks = 512;
  }

  FerrumPassStats stats;
  if (!run_ferrum_pass_pipeline(*M, cfg, stats)) {
    errs() << "ferrum-llvm: module verification failed after obfuscation passes\n";
    return 2;
  }

  if (PrintReport) {
    outs() << "ferrum-llvm report: funcs=" << stats.functions_scanned
           << " consts=" << stats.consts_masked
           << " mba=" << stats.mba_ops_rewritten
           << " opaque=" << stats.opaque_splits
           << " cff=" << stats.cff_flattened
           << " rodata=" << stats.rodata_encrypted
           << " symbols=" << stats.symbols_scrubbed << "\n";
  }

  std::error_code ec;
  ToolOutputFile out(OutputFilename, ec, sys::fs::OF_None);
  if (ec) {
    errs() << "ferrum-llvm: failed to open output: " << ec.message() << "\n";
    return 3;
  }

  if (!EmitObj) {
    WriteBitcodeToFile(*M, out.os());
    out.keep();
    return 0;
  }

  Triple triple(M->getTargetTriple());
  if (triple.getTriple().empty()) {
    triple = Triple("x86_64-pc-windows-msvc");
    M->setTargetTriple(triple);
  }

  std::string target_err;
  const Target *target = TargetRegistry::lookupTarget(triple, target_err);
  if (!target) {
    errs() << "ferrum-llvm: target lookup error: " << target_err << "\n";
    return 4;
  }

  TargetOptions opt;
  std::unique_ptr<TargetMachine> tm(target->createTargetMachine(
      triple, "generic", "", opt, Reloc::PIC_, std::nullopt, CodeGenOptLevel::Aggressive));
  if (!tm) {
    errs() << "ferrum-llvm: failed to create TargetMachine\n";
    return 5;
  }

  M->setDataLayout(tm->createDataLayout());

  legacy::PassManager pm;
  if (tm->addPassesToEmitFile(pm, out.os(), nullptr, CodeGenFileType::ObjectFile)) {
    errs() << "ferrum-llvm: TargetMachine cannot emit COFF object file\n";
    return 6;
  }

  pm.run(*M);
  out.keep();
  return 0;
}
