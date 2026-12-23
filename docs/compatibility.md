# Compatibility

## Platforms

| axis | supported |
|---|---|
| Windows | 7 SP1, 10, 11 - x64 only, any edition |
| Intel | VT-x required. Core 2 / Xeon 5100 (2006) onward; EPT, VPID, PML, MBEC, VMFUNC, TSC scaling used when present |
| AMD | SVM required. Athlon 64 X2 / Barcelona (2007) onward; NPT, NRIPS used when present |
| another hypervisor | detected and reported (`status` nested-HV flag). Hyper-V/VBS has to be off for `start` to work |
| driverless (WHP) | user-mode backend (`src/whp/`); needs Hyper-V/VBS *on*, no driver. See [whp-driverless](whp-driverless.md) |

## When the CPU is missing stuff

Everything gets probed at load time. If a capability isn't there, the feature
set just gets smaller - the driver doesn't refuse to load over it. Point is you
can run this on an old part, you'll just have fewer toys.

| missing | effect |
|---|---|
| EPT / NPT | virtualization still works; SLAT features (hooks, W^X, IDT page guard, PML) report not-supported |
| EPT/NPT map alloc fails | same, logged as an error |
| VPID / secondary controls | controls get trimmed to what the CPU allows |
| NRIPS (early AMD) | instruction length comes from fetched bytes / fixed tables |
| unlocked IA32_FEATURE_CONTROL | the driver enables VMX and locks it |
| hardware TSC scaling (Intel) | `shapeshift tsc scale` turns on the RDTSC intercept and scales in software |
| preemption timer | immediate-exit requests fall back to the next natural exit |

## Intel vs AMD parity

| feature | Intel | AMD | notes |
|---|:-:|:-:|---|
| passthrough virtualization, all LPs | yes | yes | |
| SLAT identity map, MTRR-aware types | EPT | NPT | |
| page hooks, shadow hooks, W^X | yes | yes | |
| cross-LP synchronous SLAT flush | INVEPT | TLB_CONTROL | via the `HC_FLUSH_EPT` broadcast |
| hardware breakpoints + conditions | yes | yes | |
| debugger break / continue | yes | yes | |
| exit stats, exit trace | yes | yes | |
| MSR / I/O / CPUID / exception intercepts | yes | yes | |
| EFER.SCE syscall hook, after-scrub | yes | yes | |
| CR0/CR4 shadowing (shapeshift) | hw read shadows | every CR access intercepted | AMD is slower, same result |
| DR shadowing | yes | yes | |
| TSC offset | hardware | hardware | |
| TSC scale | hw or software | software (RDTSC always intercepted) | |
| PML dirty logging | yes | - | no AMD equivalent |
| descriptor-table exiting | yes | - | so the IDT guard's LIDT gate is Intel only; page guard works on both |
| MBEC, VMFUNC/EPTP switching | yes | - | Intel-only hardware |
| preemption-timer immediate exit | yes | NMI broadcast | |
