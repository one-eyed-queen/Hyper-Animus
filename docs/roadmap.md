# Roadmap

Rough direction. Not promising any dates, don't hold me to this.

## Right now - just make it solid

- A clean Windows build + an actual on-hardware run of everything that's
  landed recently. This is the big one.
- Hammer SMP at high LP counts. Fuzz concurrent exits.
- TSC consistency checks, and testing that it coexists with Hyper-V.
- Get root-mode locking and the physical mapping off anything IRQL-sensitive
  (there's more on why in [known-limitations](known-limitations.md)).

## Next - probe the environment first

Idea here is to report what the OS already enforces before we go enforcing
anything ourselves. Test-signing state
(`KUSER_SHARED_DATA.CodeIntegrityOptions`), HVCI
(`SystemCodeIntegrityInformation`), VBS services, and whether VMXON/VMRUN even
succeeds. If something's off, fail with a status report and say why. Never a
bugcheck. A bugcheck here would be embarrassing.

## Later - kernel W^X

Reuse the identity map we already have to enforce write-xor-execute on kernel
code. Split the `ntoskrnl`/`hal` ranges down to 4 KB, mark code R+X and data
R+W+NX, trap the violations and make a policy call. This is targeted W^X, not a
full HVCI clone, to be clear.

## Further out - split it into boot-start + service

| component | role |
|---|---|
| boot-start driver | verify an embedded signed policy, virtualize early, build SLAT, lock kernel code R+X, keep the policy in hypervisor-only memory |
| user-mode service | probe the environment, diff loaded kernel images against disk, push policy updates |

## Someday maybe - more debugger surface

- LBR (Last Branch Record) capture sitting next to the exit trace.
- Intel PT integration. This one's big and hardware-gated, so, we'll see.
- Per-VCPU EPT views for hooks. That'd close the shared-window race, which
  honestly bugs me.
