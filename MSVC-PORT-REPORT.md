# MSVC x86-64 Windows Port Report

## Scope

This work adds two build routes for SBCL on x86-64 Windows while preserving
the existing GCC/MinGW build as the default:

1. MSVC (cl or clang-cl) for target C and assembly code, with Git Bash and
   MinGW/MSYS tools for build orchestration.
2. A native PowerShell build using MSVC (cl or clang-cl) without MinGW or MSYS
   build tools.

Both routes require an existing SBCL as the cross-compilation host. The port
does not change the supported architecture scope: MSVC builds are supported
only for x86-64 Windows.

## Toolchain Used for Verification

- Visual Studio Build Tools 2026, version 18.12.1
- MSVC version 19.52.37029
- Windows SDK 10.0.26100.0
- MSYS2 with GCC 16.2.0 for the hybrid route and GCC comparison builds
- Bootstrap SBCL 2.6.10

## Building

### Hybrid MSVC Build

Start Git Bash from an x64 Native Tools environment and run:

```sh
sh make.sh --arch=x86-64 --toolchain=msvc
```

This retains the existing `make.sh` orchestration while selecting `cl`,
`ml64`, `link`, `nmake`, and `dumpbin` for target compilation and inspection.
Set `CC=clang-cl` to use clang-cl instead of `cl`, and `LD=lld-link` to use
LLVM's linker instead of `link`; `ml64`, `nmake`, and `dumpbin` are still
provided by the Microsoft toolchain. The default Windows build remains
`sh make.sh --arch=x86-64` with GCC/MinGW.

### Native MSVC Build

From an x64 Native Tools PowerShell, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\make.ps1 `
    -XCHost C:\path\to\sbcl.exe
```

The native driver performs configuration, feature probes, both Genesis
passes, Genesis header comparison, runtime compilation, warm/core generation,
and contrib builds. It uses PowerShell and Visual Studio/Microsoft SDK tools,
not a shell, GNU Make, GCC, MinGW binutils, or MinGW headers.

The driver also supports `-Prefix`, `-CC`, `-Linker`, `-DynamicSpaceSize`,
`-WithFeatures`, `-WithoutFeatures`, `-WithoutContribs`, `-NoContribs`, and the
developer incremental option `-Resume`. Pass `-CC clang-cl` to compile target C
code with clang-cl instead of cl, and `-Linker lld-link` to link with lld-link
instead of link.

### clang-cl and lld-link

Both routes accept clang-cl as a drop-in replacement for cl and lld-link as a
drop-in replacement for link. The LLVM tools must be on PATH; the Visual Studio
assembler and inspection tools are still used.

```sh
CC=clang-cl LD=lld-link sh make.sh --arch=x86-64 --toolchain=msvc
```

```powershell
powershell -ExecutionPolicy Bypass -File .\make.ps1 -CC clang-cl `
    -Linker lld-link -XCHost C:\path\to\sbcl.exe
```

## Implementation Overview

- `src/runtime/compiler.h` abstracts compiler-specific attributes, atomics,
  frame-address operations, floating-point helpers, and compiler barriers.
- `src/runtime/Makefile-msvc` builds and links the runtime with cl or clang-cl
  and link or lld-link, plus MASM.
- `src/runtime/x86-64-assem-msvc.asm` supplies Microsoft x64 ABI entry points,
  callbacks, CPU/FPU helpers, interrupt stubs, and stack scrubbing.
- `src/runtime/msvc/` provides UCRT compatibility declarations and constants.
- `src/runtime/msvc-dirent.c` implements directory iteration with Win32.
- `tools-for-build/gen-msvc-asm.ps1` generates MASM constants from Genesis
  headers.
- `tools-for-build/msvc-exports.ps1` generates runtime COFF exports and UCRT
  forwarders.
- `make.ps1` and `tests/run-tests.ps1` provide native build and test drivers.
- The runtime links against the shared UCRT so CRT descriptors created by
  Lisp-called UCRT functions and descriptors consumed by the runtime belong
  to the same CRT instance.
- Native stack scrubbing restores the Windows guard page after manually
  committing stack pages.
- Exception returns use the Microsoft x64 register convention when entering
  the MSVC assembly runtime.
- MSVC foreign test fixtures cover callbacks, structs and unions by value,
  stack alignment, thread entry, Win64 exceptions, and `alloca`.
- `sb-posix` uses the MSVC `_stat64` structure and matching UCRT field types.

## Regression Verification

### GCC/MinGW Compatibility

An unmodified GCC/MinGW baseline build and full regression suite completed
successfully before the port. After the shared runtime changes, the default
GCC/MinGW build and full suite completed successfully again.

The post-port GCC run had no unexpected failures and retained the same three
unexpected successes as the baseline. It ended with:

```text
ok
//apparent success (reached end of run-tests.sh normally)
```

### Native MSVC

The native build completed successfully with 20 contributed modules. The
PowerShell test driver was run with:

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\run-tests.ps1
```

The complete pure, pure-cload, impure, and impure-cload Lisp test set finished
with no unexpected failures. The report contains expected platform failures,
broken/disabled skips, and two unexpected successes. Focused verification
also covered:

- foreign callbacks and foreign threads with concurrent GC
- struct and union arguments, returns, and callbacks
- Microsoft x64 stack alignment
- stack, binding-stack, and alien-stack exhaustion and recovery
- Win64 structured exceptions
- core saving and loading
- floating-point modes and thread inheritance
- `sb-posix` stat structures and file modes

### Hybrid MSVC

The hybrid build completed successfully. The full existing test harness was
run with:

```sh
cd tests
sh run-tests.sh
```

This included all Lisp test categories and the shell-specific `.test.sh`
tests. The run finished with no unexpected failures, with expected platform
failures/skips and two unexpected successes, and ended with `ok` and
`//apparent success`.

### Relocation and Dependency Checks

Both routes were built and tested from independent clean Git clones in
randomized directories on `D:`:

```text
D:\sbcl-msvc-dbe91a206c47
D:\sbcl-msvc-hybrid-495479969650
```

These checks verified that builds and tests do not depend on the original
source-tree path or on generated files left in it. No original workspace path
was found in the tracked port sources. The temporary clones were removed
after verification.

`dumpbin /imports` showed Windows SDK, API-set, and Visual C++ runtime
dependencies only. There were no MinGW runtime DLL dependencies.

The final original-workspace native build included 20 contributed modules and
passed a runtime/core smoke test producing:

```text
(:FINAL-MSVC 42)
```

The source whitespace policy check rewrote zero files, `git diff --check`
passed, and the tracked working tree was clean after the final source commit.

## Notes

- Shell-specific tests still require the existing shell harness; the native
  PowerShell runner covers the Lisp test categories without shell test files.
- Shared Visual C++/UCRT runtime DLLs must be available when running the MSVC
  binary, as with other `/MD` MSVC applications.
- No unexpected regression failures remain in the verified native, hybrid, or
  default GCC/MinGW suites.
