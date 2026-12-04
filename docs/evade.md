# Evade layer

An optional caller configured bypass surface: a CPUID activation handshakes a syscall bypass magic and a fake CPU identity. It sits alongside the normal
debuggee transparency machinery, not instead of it and it iss off by default.
Nothing is baked in and no fork lists are imported.

## How it works

- Activation gate (`Should_Arm`): true when the layer is enabled the guest
  CPUID leaf equals the callers activation leaf and the issuing process is in
  the caller's PID scope (0 all, `~0` the process finder registry or else a PID).
- Fake identity: on a passed gate and the backend arms the caller's fake identity
  through the existing CPUID override list (`Add_Cpuid_Override` plus the
  PID scoped filter). The override fields (mask/EAX/EBX/ECX/EDX/leaf/subleaf)
  come from the caller.
- Bypass magic (`Should_Hijack`): true when a guest syscall argument carries
  the caller's magic value for an in scope process. The syscall hook records it
  (`Evade_Arms`/`Evade_Hijacks`/`Evade_Rejected` counters).

The fork's hardcoded constants (activation leaf `0x1337`, magic
`0x1337133713371337`, fake identity leaf `0x000D0670`) exist only as defaults
in the config struct and the caller can override all of them.

## Interface

```
AnimusCli evade on <activationLeaf> <bypassMagic> [pid|all|list]
AnimusCli evade off
AnimusCli evade stats
```

IOCTLs `EVADE_SET`/`_STATS`, C exports `Animus_Set_Evade`/`Query_Evade`.

## Not ported (on purpose, ......at least for now :3 )
 
- The fork's `TargetDR3` / `gs:[188h]` KTHREAD side channel plumbing the
  generic PID<->CR3 resolution already covers identity scoping without the
  hand rolled tricks.
- The perprocess `KUSER_SHARED_DATA` MDL remap with XSAVE/AVX/RDRAND zeroing -
  a heavier host side page remap surface and left as a followup.
- Mult magic / multi activation sets. First pass takes one activation leaf and
  one magic which is the fork's shape.

It composes with the CPUID filter and syscall hook through the same machinery;
it does not patch guest kernel text.
