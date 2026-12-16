# Evade layer

(This is the `hidden` command on the CLI.)

Optional bypass surface, all caller-driven. Three bits to it: a CPUID
activation handshake, a syscall bypass magic, and a fake CPU identity. It runs
alongside the normal debuggee-transparency stuff, not instead of it, and it's
off until you turn it on. Nothing's baked in and I didn't import any of the
fork's lists.

## How it works

- Activation gate (`Should_Arm`). Fires when the layer's enabled, the guest's
  CPUID leaf matches the caller's activation leaf, and the process doing the
  CPUID is inside the caller's PID scope. Scope convention: 0 means all, `~0`
  means the process-finder registry, anything else is a single PID.
- Fake identity. Gate passes, backend arms the caller's fake identity through
  the CPUID override list we already have (`Add_Cpuid_Override`, plus the
  PID-scoped filter). Every override field - mask, EAX/EBX/ECX/EDX, leaf,
  subleaf - comes from the caller, none of it from us.
- Bypass magic (`Should_Hijack`). True when a guest syscall arg carries the
  caller's magic value, for an in-scope process. The syscall hook keeps a tally
  (`Evade_Arms` / `Evade_Hijacks` / `Evade_Rejected`).

The fork's hardcoded numbers (activation leaf `0x1337`, magic
`0x1337133713371337`, fake identity leaf `0x000D0670`) survive only as defaults
sitting in the config struct. Override any of them.

## Interface

```
AnimusCli hidden on <activationLeaf> <bypassMagic> [pid|all|list]
AnimusCli hidden off
AnimusCli hidden stats
```

(`evade` still works too, same thing.) IOCTLs `EVADE_SET` / `_STATS`, C exports
`Animus_Set_Evade` / `Query_Evade`.

## Not ported (deliberately, for now anyway)

- The fork's `TargetDR3` / `gs:[188h]` KTHREAD side-channel plumbing. Our
  generic PID<->CR3 resolution already does identity scoping, so the hand-rolled
  tricks werent worth dragging along.
- The per-process `KUSER_SHARED_DATA` MDL remap with the XSAVE/AVX/RDRAND
  zeroing. That's a heavier host-side page-remap thing, parked for later.
- Multi-magic / multi-activation sets. First pass does one activation leaf and
  one magic, same shape the fork has.

It composes with the CPUID filter and the syscall hook through the same
machinery, and it never patches guest kernel text.
