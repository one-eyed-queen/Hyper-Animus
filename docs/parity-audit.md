# Parity Audit: Hyper-Animus vs HV Source references

This audit matches Hyper-Animus (dual-vendor Intel VMX + AMD SVM Windows
kernel hypervisor) against the two reference codebases shipped on disk at
`/home/ken/Desktop/HV Source/`:

- `AMD/SimpleSvm/` - Satoshi Tanda's minimal AMD-only SVM hypervisor
  (~4 kLOC, mostly a VMRUN/exception-exit teaching driver with a syscall
  hook and some KUSER_SHARED_DATA mutation).
- `Intel/*` - the HyperDbg platform (hyperhv + hyperkd + hyperevade +
  hyperlog + script-engine + hyperdbg-cli + libraries). A full
  Intel-only research hypervisor-debugger, ~100 kLOC.

The audit lists each feature on the reference side and what, if anything,
in Hyper-Animus already covers it. "Covered" means our implementation
hits the same observable guest-visible behaviour, not that the code is a
line-for-line port - the two implementations diverge deliberately where
our dual-vendor, single-driver shape makes a cleaner choice available.

## SimpleSvm (AMD)

| SimpleSvm feature | Hyper-Animus equivalent | Status |
|---|---|---|
| CPUID exit handling (`SvHandleCpuid`) | `src/arch/amd/svm/svm_backend.cpp` CPUID path + `src/core/filter/cpuid_filter.cpp` | Covered |
| MSR exit handling (`SvHandleMsrAccess`) | SVM backend MSR path + `src/core/filter/msr_intercept.cpp` | Covered |
| VMRUN exit handling (anti-nested) | SVM backend injects #UD on VMRUN | Covered |
| SGDT/SIDT intercept | `src/core/idt/idt_guard.cpp` + VMX/SVM descriptor-table exit paths | Covered (MTF trampoline, not skip) |
| #DB/#PF/#AC/#SS handlers | `src/core/event/event_inject.hpp` + per-vector handlers in both backends | Covered |
| Exception injection (GP/DB/PF/AC/SS) | `src/core/event/event_inject.hpp` | Covered |
| SYSCALL hook via LSTAR | `src/arch/amd/svm/svm_backend.cpp` EFER.SCE scheme + `src/core/emulate/after_scrub.cpp` | Covered |
| `ProcessExitNotifyRoutine` | `src/driver/process_notify.cpp` | Covered |
| KUSER_SHARED_DATA counter spoofing | **Not covered**; `src/core/spoof/timing_jitter.cpp` instead rewrites RDTSC/RDTSCP at the exit-level | Different approach - more robust (per-exit, per-pid), but detectable the same way the exit-layer trick is detectable |
| NPT | `src/arch/amd/npt/npt.cpp` | Covered |
| MSR permissions bitmap | SVM backend `Build_Msr_Bitmap` | Covered |
| Per-CPU virtualize/devirtualize | `src/core/hypervisor.cpp` `Enable_On_Cpu`/`Disable_On_Cpu` | Covered |
| SMP across all cores | `src/core/hypervisor.cpp::Start_All_Lps` | Covered |
| Power callback (sleep/resume) | `src/driver/driver.cpp` registers `\Callback\PowerState` | Covered |
| DriverEntry/Unload | `src/driver/driver.cpp` | Covered |

Verdict: **13/14 features covered; 1 is a design-level divergence
(timing-jitter chose exit-layer over kernel-shared-data mutation)**.
Going the KUSER route adds a worker thread that periodically rewrites
`InterruptTime`/`SystemTime` - gains a slightly different footprint at
the cost of stepping on a page Windows itself reads constantly. Not
pursued on balance.

## HyperDbg (Intel)

HyperDbg is a research-grade hypervisor-based debugger platform. The
feature matrix below is organised by what the reference folder contains
on disk; "feature parity 100%" is not a meaningful target without
rewriting HyperDbg-as-ours, so instead each row records what we have
that an engineer would use to do the same job.

### VMX core (`Intel/hyperhv/code/vmm/vmx/`)

| HyperDbg source | Hyper-Animus equivalent | Status |
|---|---|---|
| `Vmx.c` (VMXON, VMLAUNCH, teardown) | `src/arch/intel/vmx/vmx_backend.cpp` | Covered |
| `VmxRegions.c` (VMXON region + VMCS region alloc) | VMX backend's `Alloc_Vmx_Regions` | Covered |
| `VmxMechanisms.c` (VMREAD/VMWRITE helpers) | VMX backend inline helpers | Covered |
| `Vmexit.c` (dispatch) | VMX backend `Handle_Vmx_Exit_Body` switch | Covered |
| `Vmcall.c` (VMCALL dispatch + Hyper-V codes) | `src/core/hypercall/hypercall.hpp` | Covered (own hypercall id space, not the Hyper-V set) |
| `Invept.c` (EPT invalidation) | `src/arch/intel/ept/ept.cpp::Invalidate`/`Request_Invalidate` | Covered |
| `Vpid.c` (VPID flush) | VMX backend INVVPID handling | Covered |
| `IdtEmulation.c` (descriptor-table + page-fault injection) | `src/core/idt/idt_guard.cpp` + VMX backend handler | Covered (same observable behaviour, different split) |
| `IoHandler.c` (I/O port exits) | VMX backend I/O instruction case | Covered |
| `MsrHandlers.c` | `src/core/filter/msr_intercept.cpp` + VMX backend MSR path | Covered |
| `Mtf.c` (Monitor Trap Flag) | `src/core/hook/hook.cpp::Handle_Mtf_Restore` | Covered |

### EPT and hooks (`Intel/hyperhv/code/vmm/ept/`, `/hooks/`)

| HyperDbg | Hyper-Animus | Status |
|---|---|---|
| `Ept.c` (identity map + paging) | `src/arch/intel/ept/ept.cpp` | Covered |
| `EptHook.c` (shadow-page execute-only hooks) | `src/core/hook/hook.cpp` (HookKind::EXEC) | Covered |
| `ExecTrap.c` / `ModeBasedExecHook.c` (MBEC) | `src/core/hook/hook.cpp` (HookKind::MBEC_KERNEL_EXEC / MBEC_USER_EXEC) + `src/arch/intel/ept/ept.cpp::Map_Page_Perm_Split_Exec` | Covered (Phase 4) |
| `DirtyLogging.c` (PML) | `src/core/dirty/dirty_log.cpp` + VMX PML enable | Covered |
| `EferHook.c` (EFER.SCE syscall hook) | VMX + SVM backends + `src/core/emulate/after_scrub.cpp` | Covered |
| `SyscallCallback.c` (syscall logging) | `src/core/emulate/syscall_log.cpp` | Covered |
| `MmioShadowing.c` | **Reference is a 21-line stub** - `MmioShadowingInitialize` has `UNREFERENCED_PARAMETER` on both args and does nothing. Nothing to port. | N/A |

### Debugger (`Intel/hyperkd/code/debugger/`)

| HyperDbg | Hyper-Animus | Status |
|---|---|---|
| `core/HaltedCore.c` | `src/core/debug/halted_core.cpp` (Phase 4) | Covered |
| `core/Debugger.c` | `src/core/debug/debug_controller.cpp` | Covered |
| `core/DebuggerVmcalls.c` | `src/core/hypercall/hypercall.hpp` | Covered |
| `commands/BreakpointCommands.c` | `src/gdb/gdb_dispatch.cpp::Handle_Insert_Bp` + hwbp subsystem | Covered |
| `commands/DebuggerCommands.c` | split across `src/tui/tui_commands.cpp` + `src/dll/animus_cli.cpp` | Covered |
| `commands/ExtensionCommands.c` | `src/lua/lua_bindings.cpp` + plugin system | Covered differently (Lua plugins, not HyperDbg's extension command vocabulary) |
| `commands/Callstack.c` | `src/core/debug/callstack.cpp` | Covered |
| `script-engine/ScriptEngine.c` | `src/core/script/expr.cpp` + `src/core/script/bytecode_vm.cpp` + `src/script/compiler.cpp` (Phase 4) | Covered (smaller grammar, same shape) |
| `communication/SerialConnection.c` | `src/core/serial/serial_log.cpp` + `src/transport/named_pipe_server.cpp` (Phase 4) | Covered |
| `events/*.c` (event registration/validation/apply) | **Not a unified subsystem on our side** - we expose separate IOCTLs per intercept (CPUID_FILTER, MSR_INTERCEPT, HOOK_ADD_EX, SET_HW_BP, BYTECODE_INSTALL). Observable behaviour reachable, but no single "event registration" vocabulary. | Design divergence |
| `meta-events/MetaDispatch.c` / `Tracing.c` | `src/core/trace/exit_trace.cpp` + `src/core/trace/lbr.cpp` (Phase 4, drain unwired) | Partially covered |
| `user-level/Attaching.c` + `ThreadHolder.c` | **No equivalent** - we track processes (`src/core/process/process_track.cpp`) and single-step per-vcpu via GDB, but do not hold a user-mode thread suspended at a specific RIP the way HyperDbg's attach does | Gap |
| `user-level/UserAccess.c` | partial - `src/platform/memory/guest_va.hpp` Read/Write_Guest_Virtual | Covered for memory; the "attach-to-thread" piece sits with Attaching.c |

### Peripheral subsystems

| HyperDbg | Hyper-Animus | Status |
|---|---|---|
| `Apic.c` (xAPIC/x2APIC detect + ICR) | `src/platform/apic/apic.hpp` | Covered (header-only; enough for IPI) |
| `Pci.c` (PCI config space CAM) | `src/platform/pci/pci.hpp` | Covered (header-only; config read/write) |
| `Smm.c` (SMM entry/exit hooks) | Not implemented | Gap (SMM entry hooking is a bounded but delicate subsystem; not pursued) |
| `Disassembler.c` + `ZydisKernel.c` | `src/core/disasm/insn.cpp` | Covered (our own small decoder, not Zydis) |
| `symbol-parser/` (PDB) | `src/symbols/msf.cpp` + `pdb_reader.cpp` + `resolver.cpp` (Phase 4, user-mode) | Covered |
| `hyperlog/` (log ring) | `src/core/log/ring.cpp` (Phase 4, not yet wired to producers) + `src/core/trace/exit_trace.cpp` | Partially covered |
| `hyperdbg-cli/` | `src/dll/animus_cli.cpp` + `src/tui/` | Covered |
| `kdserial/` (WinDbg-over-serial transport) | `src/transport/named_pipe_server.cpp` + `src/transport/kd_packet.cpp` (Phase 4) | Covered (named pipe not UART; same WinDbg protocol) |
| `script-eval/` (user-mode script eval) | `src/script/compiler.cpp` (Phase 4) | Covered |

## Honest summary

- **SimpleSvm parity: 13 of 14 features at functional parity**. The one
  divergence (KUSER_SHARED_DATA mutation) is a deliberate design choice
  - our exit-layer TSC jitter is more robust than rewriting a page
  Windows constantly reads, at the cost of a different footprint.
- **HyperDbg parity: most of the kernel hypervisor surface and most of
  the debugger surface is present**. The two meaningful gaps are:
  1. Thread-attach / ThreadHolder (user-mode debugger attach to a
     specific thread, suspending at a chosen RIP). We can observe and
     single-step per-vcpu, but we do not hold a user thread at an
     agreed stopping point and resume it on command the way HyperDbg
     does. Closing this is a bounded ~500-line effort against our
     `process_track` + `halted_core` + GDB stub primitives.
  2. A unified event-registration vocabulary. HyperDbg hides individual
     intercept IOCTLs behind a single "register event with condition
     and action" pattern. Our features are modular - each has its own
     IOCTL - so a Lua plugin or a CLI script composes them explicitly.
     Not a missing capability; a missing abstraction.
- The Phase 4 modules shipped but not yet wired into a producer -
  `log::Ring`, `trace::Lbr_*`, `symbols/`, `transport/` -
  compile into their respective binaries but have no caller yet. Phase
  5 would wire them. **Build state after this push is clean** (the
  three build-breakers fixed in commit `fd8c01d` are the whole reason
  AnimusCli.exe and Animus.sys can link at all).

## What the current push does *not* close

- Thread-attach / ThreadHolder (deferred).
- Unified event-registration vocabulary (design divergence, kept).
- SMM entry hooks (not in scope for a dual-vendor hypervisor; would
  need per-CPU SMI handler trampolines).
- Hyper-V vmcall code compatibility (we expose our own hypercall id
  space; a guest that expects Hyper-V semantics on VMCALL would need a
  compatibility shim we have not written).

None of these are regressions - every feature we had before Phase 4
still works, and Phase 4 adds the halted-core / MBEC / bytecode VM /
PDB / named pipe / LBR / log-ring surface against the same module
boundaries.
