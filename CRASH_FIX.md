# Hyper-Animus Crash Fix — BSOD `0x1E` on `leap`/teardown

**Fixes the `KMODE_EXCEPTION_NOT_HANDLED` (`0x1E` / `STATUS_ILLEGAL_INSTRUCTION`)
documented in `CRASH_REPORT.md`.**

Analysis was done offline from the minidump (`dumps/120926-9171-01.dmp`) +
`Animus.pdb` on Linux (llvm-objdump / llvm-symbolizer / manual `PAGEDU64`
parse). No WinDbg needed.

## What actually crashed

- Bugcheck `0x1E`, param1 `0xFFFFFFFF_C000001D` = `STATUS_ILLEGAL_INSTRUCTION`
  (#UD), param2 `0xFFFFF803_28D0F790` = faulting RIP.
- Animus.sys load base (from the dump's module region) = `0xFFFFF803_28CE0000`,
  so fault **RVA = `0x2F790`**.
- `llvm-symbolizer` on that RVA against the PDB: **`Asm_Vmcall`,
  `vmx_asm.asm:183`**. Disassembly at the RVA: `0f 01 c1` = **`vmcall`**.

A `VMCALL` faults #UD when the CPU is **not in VMX non-root (guest) operation**.
So an LP executed the teardown hypercall while it was *not* a running guest.

## Root cause (two bugs, chained)

### Bug A — teardown issues VMCALL on a devirtualized LP (the #UD)

`Vmx::Disable_On_Cpu` gated the teardown `Asm_Vmcall()` on nothing but
`oVcpu.pVendorState != null`. But every fatal VM-exit path (EPT
violation/misconfig, triple fault, unhandled reason) **devirtualizes the LP in
place** — `__vmx_off()` + clears `CR4.VMXE`, sets `pState->u64ExitVm = 1` — and
**leaves `pVendorState` set**. On the next teardown broadcast that LP passed the
`if (pVendorState)` check and ran `vmcall` outside VMX operation → #UD → `0x1E`.
`CR4.VMXE` can't be used as the guard because the backend shadows it from the
guest; `u64ExitVm` is the reliable per-LP "already left VMX" signal (all 7
devirtualize paths set it).

**Fix:** gate the teardown `VMCALL`/`VMMCALL` on `!pState->u64ExitVm`. If the LP
already devirtualized, skip the hypercall and just free state (with a defensive
direct `__vmx_off` if somehow still in VMX). Applied to both
`src/arch/intel/vmx/vmx_backend.cpp` and `src/arch/amd/svm/svm_backend.cpp`.

### Bug B — EPT/NPT identity map undersized (the likely trigger)

`Build_Identity_Map` sized the map from `page_count * PAGE_SIZE`
(`Physical_Page_Count()` / `MmGetNumberOfPhysicalPages`). That is the count of
usable RAM pages, **not** the top physical address. On any machine with >4GB RAM
the sub-4GB MMIO hole pushes high RAM *above* `page_count * PAGE_SIZE`, so the
top slice of real RAM is left unmapped. A guest touch of it → EPT/NPT violation →
(pre-fix) fatal LP teardown → then Bug A's #UD. On the crash box (~20 GB) the map
covered ~20 GB but RAM tops out near ~20.8 GB.

**Fix:** new `wdkcompat::Highest_Physical_Address()` = `max(Base + Size)` over
`MmGetPhysicalMemoryRanges`; `ept.cpp` and `npt.cpp` size the map from that
instead of the page count.

## Files changed

| File | Fix |
|---|---|
| `src/arch/intel/vmx/vmx_backend.cpp` | Bug A — guard teardown VMCALL on `u64ExitVm` |
| `src/arch/amd/svm/svm_backend.cpp`   | Bug A — guard teardown VMMCALL on `u64ExitVm` |
| `src/platform/wdk_compat.hpp`        | Bug B — add `Highest_Physical_Address()` |
| `src/arch/intel/ept/ept.cpp`         | Bug B — size map from top-of-RAM |
| `src/arch/amd/npt/npt.cpp`           | Bug B — size map from top-of-RAM |

## Validation

All four modified driver TUs compile clean (`clang-cl -c`,
`--target=x86_64-pc-windows-msvc`, real WDK 10.0.26100 km headers), 0 errors, on
the `81016e5` base + this overlay. The `.sys` still needs a real Windows link +
on-hardware `leap`/`unleap` run to confirm the BSOD is gone.
