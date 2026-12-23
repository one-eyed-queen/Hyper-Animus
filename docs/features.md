# Features

Grouped by what you'd reach for. The [cli-reference](cli-reference.md)
has the exact syntax and [c-api](c-api.md) the matching exports.

## Core virtualization

- Both vendors from one binary, backend chosen at load.
- Every LP virtualized through a per LP DPC broadcast, all or nothing rollback.
- Passthrough for CPUID, MSRs, CR/DR access, I/O (including `REP INS/OUTS`),
  RDTSC(P), RDPMC, XSETBV (validated), INVD/WBINVD, INVLPG, INVPCID,
  XSAVES/XRSTORS, HLT, PAUSE, MONITOR/MWAIT, descriptor table access.
- Correct event delivery: IDT vectoring (Intel) and EXITINTINFO (AMD)
  re injection, NMI windowing, #GP/#UD/#DB/#PF injection.
- Guest VMX/SVM instructions raise #UD, like on a CPU without the feature.
- MTRR-aware identity map, per LP VPID/ASID, VMCB clean bits, PAUSE loop
  exiting, VM-entry failure diagnostics.
- Clean teardown via VMCALL/VMMCALL; sleep/resume re virtualizes itself.

## Debugger

| feature | CLI | notes |
|---|---|---|
| hardware breakpoints DR0-3, per LP or all | `hwbp` | |
| conditional breakpoints (expression over guest regs) | `hwbp set ... "<cond>"` | [conditional-breakpoints](conditional-breakpoints.md) |
| freeze / resume every LP | `dbg` | |
| KTRAP_FRAME reconstruction for WinDbg | `trapframe` | |
| heuristic guest stack walk | `callstack` | |
| per reason exit counters | `exitstats` | |
| VM-exit trace ring | `exittrace` | [exit-trace](exit-trace.md) |
| syscall trace (EFER.SCE hook) | `syscall` | |
| expression evaluator | `eval` | [script-engine](script-engine.md) |
| instruction length/mnemonic decoder | `insn` | [instruction-decoder](instruction-decoder.md) |
| one-shot report | `snapshot` | |

## Memory

| feature | CLI |
|---|---|
| guest virtual read/write through any CR3 | `vmread`, `vmwrite` |
| guest memory to a file | `memdump` |
| page permissions (R/W/X per 4 KB page) | `hook add/del/query` |
| shadow hooks (execute a different page than reads see) | C++ `HookManager::Add_Shadow_Hook` |
| write xor execute over a range | `hook wx` |
| dirtypage stream (Intel PML) | `pml` |

## Intercepts

Instruction intercepts (`intercept`), exception bitmap (`exception`), per MSR
(`msr`), per port (`ioport`), CPUID result overrides (`cpuid filter`), CR0/CR4
write exiting (`crintercept`), descriptor table exiting (`desctable`, Intel).
They all apply lazily to every LP on its next exit.

## Debuggee transparency

So the code you are studying doesnt notice the debugger. The scope line is in
[SECURITY.md](../SECURITY.md): guest-facing only.

| feature | CLI | notes |
|---|---|---|
| hide the hypervisor CPUID bit, vendor leaf, the whole 0x40000000 range; hide VMX/SVM bits | `Animus_Set_Shapeshift` (CLI covers TSC only) | [shapeshift](shapeshift.md) |
| CR0/CR4 and DR shadows | `Animus_Set_Shapeshift` | same |
| TSC offset / scale | `shapeshift tsc` | same |
| native looking `rdtsc; cpuid; rdtsc` timing | `jitter` | |
| re inject single step #DB after emulated instructions | always on | |
| syscall hook leaves no EFER footprint | always on with `syscall` | |
| per process scoping (PID -> CR3) | `process` | |

## Optional layers

Off by default, caller configured, no baked in values.

| layer | CLI | notes |
|---|---|---|
| syscall return path output scrub | `afterscrub` | [after-scrub](after-scrub.md) |
| CPUID handshake + identity override | `evade` | [evade](evade.md) |
| SMBIOS Type 1 identity patch | `smbioswmi` | [smbios-wmi](smbios-wmi.md) |
| polled 16550 serial log | `serial` | [serial](serial.md) |
| guest IDT snapshot / page guard / LIDT gate | `idt` | [idt-guard](idt-guard.md) |

## Driverless mode (WHP)

A second way in, for when you can't ship a signed driver: the Windows Hypervisor
Platform backend (`src/whp/`) runs as an ordinary user-mode process. No driver,
no signing. It can't shape what the guest sees (that layer is Hyper-V's), so it's
not a stealth path - but it gets you a partition, guest memory, a vCPU, and
syscall interception/emulation with per-call `PASS`/`NOTIFY`/`REDIRECT`/`SUPPRESS`
policy. See [whp-driverless](whp-driverless.md).

## Things to build on

- The numbered hypercall gate (`core/hypercall`).
- `IVirtualization` capability queries: `Has_Ept_Npt`, `Has_Vpid_Asid`,
  `Has_Pml`, `Has_Mbec`, `Has_Vmfunc`, `Has_Preemption_Timer`.
- Physical memory mapper, guest page-table walker, CR3 switch guard.
- APIC (xAPIC/x2APIC) helpers, PCI CAM config access.
- The `codex` structured logger with runtime level control.
