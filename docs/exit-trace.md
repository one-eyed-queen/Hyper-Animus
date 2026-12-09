# Exit-trace ring

(On the CLI this is the `eaglevision` command.)

A fixed-size, cheap "what just exited" log for the debugger. Off by default,
armed per run, drained whenever you ask. Same basic idea as the exit-trace
hooks in barevisor, HyperPlatform and hyperdbg, nothing clever.

## What it records

One 40-byte record per VM-exit, in a 256-entry ring:

| field | notes |
|---|---|
| `u64Tsc` | TSC at the exit |
| `u64Rip` | guest RIP (post-emulation, for the emulated instructions) |
| `u64Cr3` | CR3 of whichever address space exited |
| `u64Pid` | `PsGetCurrentProcessId()` of the faulting thread |
| `u32CoreId` | core it happened on |
| `u16Vendor` | 1 = VMX, 2 = SVM |
| `u32Reason` | raw VMX exit reason / raw SVM VMEXIT code |

It keeps the raw reason code, not the classified `ExitReason`. Paying for the
classification on literally every exit just isn't worth it. Do the classifying
in the consumer with `vmx_defs.hpp` (`VMX_REASON_*`), `svm_defs.hpp`
(`VMEXIT_*`), or `core/exit/exit_reason.cpp`.

## Scope and overflow

PID scope, usual convention: `0` is every process, `~0` is the process-finder
registry only, anything else is that one PID.

Ring fills up, it drops the record and bumps `Overflows`. It will never clobber
data you haven't drained, and it never ever blocks the exit path. If drops hurt
you, shrink the workload (pin the target, mess with the core affinity) instead
of hoping the ring grows, because it won't.

## Interface

```
AnimusCli eaglevision on [pid|all|list]
AnimusCli eaglevision off
AnimusCli eaglevision stats
AnimusCli eaglevision drain [count]
```

(`exittrace` is the same command if you prefer the plain name.) Module
`animus::trace::ExitTrace` / `Exit_Trace()`. IOCTLs `EXIT_TRACE_SET` / `_STATS`
/ `_DRAIN`. C exports `Animus_Set_Exit_Trace`, `Animus_Query_Exit_Trace`,
`Animus_Drain_Exit_Trace`.

## Maybe later

- Per-LP rings, aggregated at drain, to get the spinlock off the hot path.
- A reason-filter mask so `drain` isn't drowning in the common exits.
- Spilling into the codex log for the long captures.
