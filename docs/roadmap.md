# Roadmap

Rough direction, not a promise of dates.

## Now - reliability

- A full Windows build and on-hardware run of the latest changes on both CPUs.
- SMP stress at high LP counts; concurrent-exit fuzzing.
- TSC consistency checks; Hyper-V coexistence testing.
- Move root mode locking and physical mapping onto IRQL independent
  primitives (see [known-limitations](known-limitations.md)).

## Next - environment probe

Report what the OS already enforces before enforcing anything: test signing
state (`KUSER_SHARED_DATA.CodeIntegrityOptions`), HVCI
(`SystemCodeIntegrityInformation`), VBS services and whether VMXON/VMRUN succeeds. Fail cleanly with a status report never a bugcheck.

## Later - kernel W^X

Use the existing identity map to enforce write xor execute on kernel code:
split the `ntoskrnl`/`hal` ranges to 4 KB, mark code R+X and data R+W+NX, trap
violations for a policy decision. Targeted W^X not full HVCI.

## Further - boot-start split

| component | role |
|---|---|
| boot-start driver | verify an embedded signed policy, virtualize early, build SLAT, lock kernel code R+X, keep the policy in hypervisor only memory |
| user-mode service | probe the environment, diff loaded kernel images against disk, push policy updates |

## Maybe - more debugger surface

- LBR (Last Branch Record) capture next to the exit trace.
- Intel Processor Trace integration (big, hardware-gated).
- Per-VCPU EPT views for hooks, which would close the shared-window race.
