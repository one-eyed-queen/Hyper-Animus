# Architecture

## The shape of it

```
 Ring 3   AnimusCli.exe ---+      your tool -- Animus.dll
                           +----------+-----------+
                               DeviceIoControl(\\.\Animus)
 Ring 0   driver/device.cpp -- IOCTL dispatch (PASSIVE_LEVEL, admin only)
                 |
          core/hypervisor  -- the engine, singleton Yggdrasil()
                 |              Init -> Probe -> Start -> Stop
          core/backend/IVirtualization
           +-- arch/intel/vmx  (VMCS, EPT, PML, VPID)
           +-- arch/amd/svm    (VMCB, NPT, ASID)
 Ring -1  per-LP exit handler -- the core modules (hooks, filters, spoof,
                                  debug, trace, emulate, ...)
```

Single OS agnostic core drives but two vendor backends through `IVirtualization`
(`core/backend/virtualization.hpp`). `cpu::Detect_Vendor()` picks the backend
at load the other one is compiled in but never built. See
[dual-vendor](dual-vendor.md).

It's a thin type 2 hypervisor: `start` captures each logical processor's
current state into a VMCS/VMCB and relaunches it as the guest after that all
of Windows including this driver's own IOCTL handler runs as the guest.
Only the exit handler runs in root mode. That one fact explains most of the
rules below.

## Source layout

```
src/
  shared/     types, status codes, vendor id, bit helpers
  platform/   cpu (cpuid/msr/CRs), codex logger, memory (pool, contiguous,
              physical mapper, guest VA walk), smp (per-LP DPC broadcast)
  arch/x86/   architectural constants, MTRR reader
  arch/intel/ vmx backend + asm stubs, ept
  arch/amd/   svm backend + asm stubs, npt
  core/       the engine, vcpu, slat interface, and one folder per module:
              backend, exit, hook, filter, dirty, debug, spoof, event,
              hypercall, emulate, evade, serial, script, disasm, idt, trace,
              process
  driver/     DriverEntry, device + IOCTL dispatch, ioctl.hpp (shared header)
  dll/        Animus.dll client, AnimusCli.exe
```

## Lifecycle

| step | where | what happens |
|---|---|---|
| load | `DriverEntry` | create `\\.\Animus`, then `Init()`: detect vendor, `Probe()` capabilities, build the EPT/NPT identity map, allocate one `Vcpu` per LP. If it fails the driver stays loaded but inert, with the reason in `status` |
| start | `IOCTL_START` | `smp::Broadcast_Dpc` runs enable + setup on every LP, then VMLAUNCH/VMRUN. Any LP failure rolls them all back |
| run | exit handler | per-LP VM exits (below) |
| stop | `IOCTL_STOP`, unload, sleep | each LP does a VMCALL/VMMCALL to turn VMX/SVM off and go back to running natively, then `Destroy_Global_Resources()` frees hooks, SLAT tables, the PML ring |
| sleep/resume | `\Callback\PowerState` | sleep calls `Stop()`, resume calls `Init()` + `Start()`. Everything rebuilds from scratch |

## The exit path

```
Asm_Vmx_Exit_Handler / Asm_Svm_Run        save guest GPRs
  +- Handle_Vmx_Exit / Handle_Svm_Exit     IRQL wrapper
       +- Handle_*_Exit_Body
            +- snapshot regs into Vcpu     (for trapframe / conditions)
            +- debugger halt loop          (dbg break)
            +- bResume = [&]{ switch(reason){...} }()
            +- common tail, runs after every exit:
                 lazy per-LP apply (intercepts, exception bitmap, MSR/IO
                 bitmaps, PML, CR/descriptor exiting, DR7)
                 event re-injection (IDT-vectoring / EXITINTINFO)
                 deferred SLAT flush (generation check)
```

The two invariants hold this together:

1. Every exit reaches the common tail the reason `switch` is inside a lambda
    so a `return true` in any case returns from the lambda, not the function.
   Nothing skips the per LP housekeeping.
2. The IRQL wrapper owns IRQL. It raises to `DISPATCH_LEVEL` if the host came
   in below that and restores on the way out so no case can leak an IRQL. It
   does not handle arriving above `DISPATCH_LEVEL`; see
   [known-limitations](known-limitations.md).

## Changing VMCS/VMCB state from an IOCTL

An IOCTL thread runs as the guest so it cannott VMWRITE, and each LP has its own
VMCS/VMCB anyway. So every runtime toggle works the same way:

1. The IOCTL stores an absolute desired state in the backend; a sticky mask
   or a persistent deduplicated table, never a one shot delta queue.
2. It sets an `LpDirtyFlags` bit for every LP.
3. Each LP on its next exit test and clears its own bit and replays the
   whole desired state into its own VMCS/VMCB.

Replaying is idempotent so it doesn't matter which LP gets there first or how
many changes piled up. A single shared "dirty" flag would only reach the first
LP that claimed it. That bug existed, which is why `LpDirtyFlags` does.

## SLAT changes and cross-LP flushing

All LPs share one EPT/NPT hierarchy but cache translations privately, so a
mapping change needs one of two strengths of flush:

| need | mechanism |
|---|---|
| every LP should pick this up soon | `ISlat::Request_Invalidate()` bumps a generation; each LP compares it in the common tail and flushes (INVEPT on Intel, TLB_CONTROL on AMD) |
| every LP has flushed, so I can free the old page | `smp::Broadcast_Dpc` runs a keyed `HC_FLUSH_EPT` hypercall on every LP; those always exit, so when the broadcast returns each LP has done the real flush in root mode |

`HookManager::Remove_Hook` uses the second one before freeing shadow pages,
which is why it's only reachable from the IOCTL path (PASSIVE_LEVEL) and the
in-guest `HC_UNHOOK_PAGE` hypercall is refused.

## Rules for root-mode code

- No allocation, no freeing, no paged memory inside the exit handler.
- Anything vendor specific (injecting #GP, writing a VMCS field) stays in the
  backend. Vendor neutral modules raise a request flag on the `Vcpu` (e.g.
  `bPendingGpInject`) and the backend acts on it.
- Reach a singleton through its accessor (`emulate::After_Scrub()`), never by
  naming the class; `emulate::AfterScrub()` default-constructs a throwaway
  object, which silently disabled a whole feature once.

## Hypercalls

`VMCALL` (Intel) / `VMMCALL` (AMD) with `RCX = HYPERCALL_KEY`, `RDX = id`, args
in `R8`/`R9`, result in `RAX`. Ring-3 callers get `#UD`. A call without the key
is treated as teardown. IDs: `HC_TEARDOWN`, `HC_PING`, `HC_QUERY_FEATURE`,
`HC_FLUSH_EPT`, `HC_HOOK_PAGE`; `HC_UNHOOK_PAGE` is reserved and returns
`HCR_NOT_SUPPORTED`.

## Further reading

- [vmx-svm-notes](vmx-svm-notes.md): vendor terminology side by side
- [coding-style](coding-style.md) and [codenames](codenames.md)
