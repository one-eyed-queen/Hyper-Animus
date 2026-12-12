# Hyper Animus docs

Jump in wherever makes sense for what you're doing. You dont have to read these
in order.

## Guides

- [getting-started](getting-started.md) - build it, sign it, load it, and get
  through a first session without bugchecking.
- [cli-reference](cli-reference.md) - every `AnimusCli` command there is.
- [c-api](c-api.md) - all 55 C exports plus an example that actually compiles.
- [features](features.md) - what's in the box, grouped by why you'd reach for it.
- [compatibility](compatibility.md) - CPUs, Windows builds, Intel vs AMD parity.
- [architecture](architecture.md) - how the thing's put together, and the
  invariants that stop it faceplanting.
- [troubleshooting](troubleshooting.md) - won't load, does nothing, bugchecks.
- [known-limitations](known-limitations.md) - the sharp edges, read these.
- [roadmap](roadmap.md) - where it's going.
- [credits](credits.md) - who we learned it all from.

## Reference

- [coding-style](coding-style.md) - naming rules. Not optional.
- [codenames](codenames.md) - the internal codename layer + the CLI skin.
- [dual-vendor](dual-vendor.md) - one binary, both vendors, how.
- [vmx-svm-notes](vmx-svm-notes.md) - VMX vs SVM terms lined up side by side so
  you stop mixing them up.

## Per-feature notes

- [shapeshift](shapeshift.md) - CPUID/CR/DR shadowing and the TSC spoofing.
- [conditional-breakpoints](conditional-breakpoints.md)
- [exit-trace](exit-trace.md) (the `eaglevision` command)
- [after-scrub](after-scrub.md)
- [evade](evade.md) (the `hidden` command)
- [smbios-wmi](smbios-wmi.md) (the `bloodline` command)
- [serial](serial.md)
- [script-engine](script-engine.md)
- [instruction-decoder](instruction-decoder.md)
- [idt-guard](idt-guard.md)
