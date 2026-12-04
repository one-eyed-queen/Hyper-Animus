# One binary for Intel and AMD

A single `Animus.sys` and a single `Animus.dll` run on both Intel (VT-x) and
AMD (SVM). No separate builds and no `#ifdef INTEL/AMD` no per vendor binaries.
Here's how that holds up.

## Runtime dispatch, compile-time union

- The binary contains both backends (VMX and SVM) and both asm stubs. Which one
  runs is decided at load from the `CPUID.0` vendor string (`GenuineIntel` and
  `CentaurHauls`/Zhaoxin go VMX; `AuthenticAMD` and `HygonGenuine` go SVM).
- Selection happens once in `Create_Backend(vendor)`, which returns the
  `IVirtualization*` for this CPU. Everything in `core/` drives that interface,
  so there is exactly one vendor neutral code path.
- Vendor specific instructions (`VMXON`/`VMLAUNCH` vs `VMRUN`, `INVEPT` vs
  `INVLPGA`) live only inside the matching backend, which is only ever entered
  on the matching CPU. The wrong instruction never executes because the wrong
  backend is never built.

```
          CPUID.0 vendor
                |
      +---------+---------+
   Intel                 AMD
   VmxBackend            SvmBackend      (both compiled into the one .sys)
      +---------+---------+
          IVirtualization*   <- core/ only ever sees this
```

## Why it's safe

x86-64 bit is one ISA. VMX and SVM are disjoint instruction sets but both are plain
machine code in the same binary and code you never jump to never runs; so
carrying AMD's `VMRUN` path on an Intel box costs bytes not faults.

The one hard rule: never touch a vendor MSR or instruction outside its backend.
Reading `VM_CR` (AMD) or `IA32_FEATURE_CONTROL` (Intel) has to sit behind the
selected backend. A `#GP` on a bad MSR is a bugcheck. The `IVirtualization`
boundary enforces that structurally.

## Feature detection is runtime too

Capabilities differ per model and get probed, not assumed:

- Intel: EPT, VPID, unrestricted guest, PML, from the `IA32_VMX_*` capability
  MSRs and CPUID.
- AMD: NPT, ASID count, NRIPS, decode assists, from `CPUID 8000_000Ah`.

Controls are built against the allowed-0/allowed-1 capability MSRs (Intel) and
the SVM feature bits (AMD), so only supported bits get set. That's how one
binary goes from an old Haswell to a new EPYC with no rebuild.

## What stays single vs what branches

| layer | single code? | vendor branch |
|---|---|---|
| `Animus.dll` (ring 3) | fully | never |
| `core/` (vcpu, exit, slat iface, lifecycle) | fully | never, uses `IVirtualization`/`ISlat` |
| `platform/` (cpu, logger) | mostly | `cpu::Detect_Vendor()` only |
| `arch/intel/` + `arch/amd/` | branches by design | all VMX vs SVM code, isolated here |
| asm stubs | branches by design | one pair per vendor |

## Takeaways

- `Create_Backend()` is the single vendor fork; everything above it is neutral.
- Gate every vendor MSR/instruction behind its backend; the one real safety rule.
- Probe features at runtime against the capability MSRs; don't bake a
  model specific assumption into the binary.
