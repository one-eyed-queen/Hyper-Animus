# Hyper Animus docs

Start wherever fits what you're doing.

## Guides

- [getting-started](getting-started.md): build it, sign it, load it, run a
  first session.
- [cli-reference](cli-reference.md): every `AnimusCli` command.
- [c-api](c-api.md): the 55 C exports with a working example.
- [features](features.md): whats in the box grouped by what you use it for.
- [compatibility](compatibility.md): CPUs, Windows versions and Intel/AMD parity.
- [architecture](architecture.md): how it is built and the invariants that
  keep it from crashing.
- [troubleshooting](troubleshooting.md): load failures, noops, bugchecks.
- [known-limitations](known-limitations.md): the sharp edges.
- [roadmap](roadmap.md): where its headed.
- [credits](credits.md): the projects it learned from.

## Reference

- [codenames](codenames.md): the internal codename layer :3
- [dual-vendor](dual-vendor.md): how one binary serves Intel and AMD.
- [vmx-svm-notes](vmx-svm-notes.md): Intel VMX vs AMD SVM terminology side by side.

## Per-feature notes

- [shapeshift](shapeshift.md): CPUID/CR/DR shadowing and TSC spoofing.
- [conditional-breakpoints](conditional-breakpoints.md)
- [exit-trace](exit-trace.md)
- [after-scrub](after-scrub.md)
- [evade](evade.md)
- [smbios-wmi](smbios-wmi.md)
- [serial](serial.md)
- [script-engine](script-engine.md)
- [instruction-decoder](instruction-decoder.md)
- [idt-guard](idt-guard.md)
