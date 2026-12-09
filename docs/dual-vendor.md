# One binary for Intel and AMD

One `Animus.sys`, one `Animus.dll`, and they run on both Intel (VT-x) and AMD
(SVM). No separate builds, no `#ifdef INTEL/AMD` sprinkled everywhere, no
per-vendor binaries to ship. Here's how it actually holds together.

## Runtime dispatch, compile-time union

- The binary contains both backends (VMX and SVM) and both asm stubs. Which one
  runs is decided at load from the `CPUID.0` vendor string (`GenuineIntel` and
  `CentaurHauls`/Zhaoxin go VMX; `AuthenticAMD` and `HygonGenuine` go SVM).
- Selection happens once in `Create_Backend(vendor)`, which returns the
  `IVirtualization*` for this CPU. Everything in `core/` drives that interface,
  so there's exactly one vendor-neutral code path.
- Vendor-specific instructions (`VMXON`/`VMLAUNCH` vs `VMRUN`, `INVEPT` vs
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

## Why it's safe, not just convenient

x86-64 is one ISA. VMX and SVM are disjoint instruction sets, sure, but both are
just plain machine code sitting in the same binary, and code you never jump to
never runs. So carrying AMD's `VMRUN` path around on an Intel box costs you some
bytes. Not faults.

The one hard rule, and I mean hard: never touch a vendor MSR or instruction
outside its backend. Reading `VM_CR` (AMD) or `IA32_FEATURE_CONTROL` (Intel) has
to sit behind the selected backend, full stop. A `#GP` on a bad MSR is a
bugcheck, and nobody wants to debug that. The `IVirtualization` boundary makes
it structural so you can't get it wrong by accident.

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
- Gate every vendor MSR/instruction behind its backend - the one real safety rule.
- Probe features at runtime against the capability MSRs; don't bake a
  model-specific assumption into the binary.
