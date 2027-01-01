cmake_minimum_required(VERSION 3.20)
project(FerrumLLVM LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(LLVM REQUIRED CONFIG)

message(STATUS "Found LLVM ${LLVM_PACKAGE_VERSION}")
message(STATUS "Using LLVMConfig.cmake in: ${LLVM_DIR}")

add_executable(ferrum-llvm
  compiler/src/main.cpp
  compiler/src/passes/FerrumPasses.cpp
)

target_include_directories(ferrum-llvm PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/compiler/src
  ${LLVM_INCLUDE_DIRS}
)

if(DEFINED FERRUM_LLVM_SRC_INC AND EXISTS "${FERRUM_LLVM_SRC_INC}")
  target_include_directories(ferrum-llvm PRIVATE "${FERRUM_LLVM_SRC_INC}")
endif()

separate_arguments(LLVM_DEFINITIONS_LIST NATIVE_COMMAND ${LLVM_DEFINITIONS})
target_compile_definitions(ferrum-llvm PRIVATE ${LLVM_DEFINITIONS_LIST})

llvm_map_components_to_libnames(LLVM_LIBS
  X86CodeGen
  X86AsmParser
  X86Desc
  X86Info
  AsmPrinter
  GlobalISel
  SelectionDAG
  CodeGen
  CodeGenTypes
  Target
  CFGuard
  CGData
  ipo
  Passes
  Coroutines
  Linker
  Instrumentation
  Vectorize
  ScalarOpts
  AggressiveInstCombine
  InstCombine
  TransformUtils
  Analysis
  ProfileData
  Symbolize
  DebugInfoDWARF
  DebugInfoPDB
  DebugInfoCodeView
  DebugInfoMSF
  DebugInfoDWARFLowLevel
  Object
  IRPrinter
  ObjCARCOpts
  MC
  MCParser
  MCDisassembler
  TextAPI
  IRReader
  AsmParser
  BitWriter
  BitReader
  BitstreamReader
  Core
  BinaryFormat
  Remarks
  TargetParser
  Support
  Demangle
)

target_link_libraries(ferrum-llvm PRIVATE ${LLVM_LIBS})

if(MSVC)
  target_compile_options(ferrum-llvm PRIVATE /O2 /EHsc /wd4624 /D_SILENCE_ALL_CXX17_DEPRECATION_WARNINGS)
  target_link_libraries(ferrum-llvm PRIVATE ntdll.lib ws2_32.lib advapi32.lib ole32.lib uuid.lib shell32.lib version.lib)
endif()
