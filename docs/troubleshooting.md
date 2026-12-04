# Troubleshooting

## Logs first

Everything goes through the `codex` logger and each line carries context:

```
[Animus][DBG ][cpu=0 irql=0 tsc=123456789] vmx_backend.cpp:28 Probe(): IA32_FEATURE_CONTROL=0x5 ...
```

- DbgView: run it as admi and turn on Capture Kernel and Enable Verbose Kernel
  Output filter `[Animus]`.
- WinDbg (kernel debugging the test box): the output shows up directly.
- `AnimusCli log 5` cranks it to trace at runtime. Debug builds log everything;
  Release compiles out Debug/Trace.
- If the machine hangs before DbgView can catch anything,
  `AnimusCli serial on 0x3F8 1 mirror` mirrors the log to COM1 at 115200.

## Load and start

| symptom | cause | fix |
|---|---|---|
| `sc start` -> can't verify the digital signature (577) | driver signature enforcement | test signing or the one boot bypass ([getting-started](getting-started.md)) |
| `sc start` -> a hypervisor feature is not available | VBS / Memory Integrity / Hyper-V owns Ring -1 | turn off Core Isolation -> Memory Integrity, Credential Guard, Hyper-V, WSL2, Sandbox; reboot |
| `ping` fails, error 2 | driver not loaded, or wrong device name | `sc query Animus`, reload |
| `ping` fails, error 5 | not elevated | run the CLI as admin |
| `status` shows nested-HV | another hypervisor is there | as above; in a VM, expose VT-x/AMD-V to the guest |
| `start` reports N LPs failed | VMXON/VMRUN refused on those LPs | check the log for that LP; usually VT-x off in firmware, or locked off in IA32_FEATURE_CONTROL |
| `status` ok but hook/PML say not supported | no EPT/NPT, or the identity map didn't allocate | look for "running without SLAT" in the log; free memory or use a CPU with SLAT |
| `-3` from the DLL | DLL and driver from different builds | rebuild both; compare `status` API version with `ANIMUS_API_VERSION` |

## Runtime

| symptom | likely cause |
|---|---|
| `shapeshift` says device busy | it has to be set before `start` (TSC and CR masks go in at launch). stop, set it, start |
| a conditional breakpoint never fires | the condition runs against the guest regs at the #DB; sanity-check it with `eval "<cond>" rax=... rcx=...` first |
| `hook del` takes a beat | it waits for every LP to flush its cached translation before freeing. that's intentional |
| a hooked page starts #GP'ing on every access | its permission restore failed once and it's now failing closed. `hook del` it; the log has the original error |
| `pml drain` returns nothing | PML is Intel only, and pages only show up after the guest writes to them |
| exit counters climb fast on AMD | AMD intercepts every CR/DR access and RDTSC by design. expected |

## Crashes

1. Get a dump: Kernel memory dump in System Properties -> Startup and Recovery,
   or break in with WinDbg.
2. `!analyze -v`, then map the faulting RIP back to `Animus.sys` with the PDB
   from `x64\<Config>\`.
3. Common ones:

| bugcheck | usual meaning |
|---|---|
| IRQL_NOT_LESS_OR_EQUAL from inside the exit handler | an exit taken while the host was above DISPATCH_LEVEL. See [known-limitations](known-limitations.md) |
| UNEXPECTED_KERNEL_MODE_TRAP right after `start` | bad guest/host launch state; check the VM-entry failure dump in the log |
| CRITICAL_STRUCTURE_CORRUPTION (0x109) | PatchGuard saw a modified kernel structure; usually an IDT or MSR change made outside the hypervisor's view |
