# Exit-trace ring

A fixed size, cheap "what just exited" log for the debugger but off by default
armed per run and drained on demand. Same idea as the exit-trace hooks barevisor,
HyperPlatform and hyperdbg have.

## What it records

One 40 byte record per VM-exit, in a 256 entry ring:

| field | notes |
|---|---|
| `u64Tsc` | TSC at the exit |
| `u64Rip` | guest RIP (post emulation for emulated instructions) |
| `u64Cr3` | CR3 of the address space that exited |
| `u64Pid` | `PsGetCurrentProcessId()` of the faulting thread |
| `u32CoreId` | core it happened on |
| `u16Vendor` | 1 = VMX, 2 = SVM |
| `u32Reason` | raw VMX exit reason / raw SVM VMEXIT code |

It stores the raw reason code rather than the classified `ExitReason` because
paying for the classification on every exit isn't worth it. Classify in the
consumer with `vmx_defs.hpp` (`VMX_REASON_*`), `svm_defs.hpp` (`VMEXIT_*`), or
`core/exit/exit_reason.cpp`.

## Scope and overflow

PID scope is the usual convention: `0` every process, `~0` the process finder
registry only anything else that one PID.

When the ring is full it drops the record and bumps `Overflows`; it never
overwrites data you havent drained and it never blocks the exit path if you
can't afford drops thrn narrow the workload (pin the target, raise the core's
affinity) rather than expecting the ring to grow.

## Interface

```
AnimusCli exittrace on [pid|all|list]
AnimusCli exittrace off
AnimusCli exittrace stats
AnimusCli exittrace drain [count]
```

Module `animus::trace::ExitTrace` / `Exit_Trace()`. IOCTLs
`EXIT_TRACE_SET`/`_STATS`/`_DRAIN`. C exports `Animus_Set_Exit_Trace`,
`Animus_Query_Exit_Trace`, `Animus_Drain_Exit_Trace`.

## Maybe later

- Per LP rings aggregated at drain and to drop the spinlock from the hot path.
- A reason-filter mask so `drain` doesn't drown in the common exits.
- Emitting into the codex log for long captures.
