@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
set "ROOT=%SCRIPT_DIR:~0,-1%"
for %%I in ("%ROOT%") do set "ROOT=%%~dpI"
set "ROOT=%ROOT:~0,-1%"

if "%LLVM_DIR%"=="" (
  if not "%FERRUM_LLVM_DIR%"=="" (
    set "LLVM_DIR=%FERRUM_LLVM_DIR%"
  ) else if exist "C:\Program Files\LLVM\lib\LLVMCore.lib" (
    set "LLVM_DIR=C:\Program Files\LLVM"
  )
)

if "%LLVM_DIR%"=="" (
  echo Set FERRUM_LLVM_DIR or LLVM_DIR to your LLVM install/build prefix.
  exit /b 1
)

set "LLVM_INC_BUILD=%LLVM_DIR%\include"
set "LLVM_LIB=%LLVM_DIR%\lib"
if not exist "%LLVM_LIB%\LLVMCore.lib" (
  if exist "%LLVM_DIR%\..\..\lib\LLVMCore.lib" (
    for %%I in ("%LLVM_DIR%\..\..") do set "LLVM_LIB=%%~fI\lib"
    for %%I in ("%LLVM_DIR%\..\..") do set "LLVM_INC_BUILD=%%~fI\include"
  )
)

set "LLVM_INC_SRC=%FERRUM_LLVM_SRC_INC%"
if "%LLVM_INC_SRC%"=="" set "LLVM_INC_SRC=%LLVM_INC_BUILD%"

if not exist "%ROOT%\compiler\bin" mkdir "%ROOT%\compiler\bin"
if not exist "%ROOT%\compiler\obj" mkdir "%ROOT%\compiler\obj"

set "VSDEVCMD="
for %%P in (
  "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Professional\Common7\Tools\VsDevCmd.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\Common7\Tools\VsDevCmd.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat"
) do (
  if exist %%P set "VSDEVCMD=%%~P"
)
if "%VSDEVCMD%"=="" (
  echo Visual Studio 2022 VsDevCmd.bat not found.
  exit /b 1
)

call "%VSDEVCMD%" -arch=x64 -host_arch=x64 >nul || exit /b 1

cl /nologo /std:c++17 /O2 /MD /EHsc /wd4624 /D_SILENCE_ALL_CXX17_DEPRECATION_WARNINGS ^
  /I "%LLVM_INC_SRC%" /I "%LLVM_INC_BUILD%" /I "%ROOT%\compiler\src" ^
  /c "%ROOT%\compiler\src\passes\FerrumPasses.cpp" /Fo"%ROOT%\compiler\obj\FerrumPasses.obj" || exit /b 1

cl /nologo /std:c++17 /O2 /MD /EHsc /wd4624 /D_SILENCE_ALL_CXX17_DEPRECATION_WARNINGS ^
  /I "%LLVM_INC_SRC%" /I "%LLVM_INC_BUILD%" /I "%ROOT%\compiler\src" ^
  /c "%ROOT%\compiler\src\main.cpp" /Fo"%ROOT%\compiler\obj\main.obj" || exit /b 1

set "ALT_RSP=%ROOT%\compiler\obj\alt_hooks.rsp"
if exist "%ALT_RSP%" del /q "%ALT_RSP%"
powershell -NoProfile -Command "$out = dumpbin /SYMBOLS '%LLVM_LIB%\LLVMX86CodeGen.lib' 2>$null; $flags = @(); foreach ($line in $out) { if ($line -match 'UNDEF.*\| (\?\S*MachineObfLegacyPass\S*)') { $flags += ('/ALTERNATENAME:' + $matches[1] + '=?createFerrumMirPass@llvm@@YAPEAVFunctionPass@1@XZ') } elseif ($line -match 'UNDEF.*\| (\?\S*ObfuscationRequested\S*)') { $flags += ('/ALTERNATENAME:' + $matches[1] + '=?ferrumMirRequested@llvm@@YA_NXZ') } }; Set-Content -Path '%ALT_RSP%' -Value ($flags -join ' ') -Encoding ASCII"

link /nologo /OUT:"%ROOT%\compiler\bin\ferrum-llvm.exe" /LIBPATH:"%LLVM_LIB%" ^
  "%ROOT%\compiler\obj\FerrumPasses.obj" "%ROOT%\compiler\obj\main.obj" @"%ALT_RSP%" ^
  LLVMX86CodeGen.lib LLVMX86AsmParser.lib LLVMX86Desc.lib LLVMX86Info.lib ^
  LLVMAsmPrinter.lib LLVMGlobalISel.lib LLVMSelectionDAG.lib LLVMCodeGen.lib ^
  LLVMCodeGenTypes.lib LLVMTarget.lib LLVMCFGuard.lib LLVMCGData.lib ^
  LLVMipo.lib LLVMPasses.lib LLVMCoroutines.lib LLVMLinker.lib LLVMInstrumentation.lib ^
  LLVMVectorize.lib LLVMScalarOpts.lib LLVMAggressiveInstCombine.lib LLVMInstCombine.lib ^
  LLVMTransformUtils.lib LLVMAnalysis.lib LLVMProfileData.lib LLVMSymbolize.lib ^
  LLVMDebugInfoDWARF.lib LLVMDebugInfoPDB.lib LLVMDebugInfoCodeView.lib ^
  LLVMDebugInfoMSF.lib LLVMDebugInfoDWARFLowLevel.lib LLVMObject.lib ^
  LLVMIRPrinter.lib LLVMObjCARCOpts.lib ^
  LLVMMC.lib LLVMMCParser.lib LLVMMCDisassembler.lib LLVMTextAPI.lib ^
  LLVMIRReader.lib LLVMAsmParser.lib LLVMBitWriter.lib LLVMBitReader.lib ^
  LLVMBitstreamReader.lib LLVMCore.lib LLVMBinaryFormat.lib LLVMRemarks.lib ^
  LLVMTargetParser.lib LLVMSupport.lib LLVMDemangle.lib ^
  ntdll.lib ws2_32.lib advapi32.lib ole32.lib uuid.lib shell32.lib version.lib || exit /b 1

echo Built %ROOT%\compiler\bin\ferrum-llvm.exe successfully.
