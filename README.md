<!-- drop a banner image at assets/banner.png and it shows up here -->
![Hyper Animus](assets/banner.png)

# Hyper Animus

Hypervisor + kernel debugger for 64-bit Windows. One `.sys`, runs on Intel
VT-x and AMD-V both. It virtualizes whatever Windows is already running and
lets you look at it from below: breakpoints, page hooks, syscall and exit
tracing, reading guest memory. And the thing you're poking at mostly doesn't
notice it's being watched, which is the whole point.

MIT. It's a research/debugging toy. Put it on a test box. Not your daily
driver, please.

## What you get

- One binary covers both vendors. Detects the CPU when it loads, picks a
  backend. Old parts without EPT/NPT or VPID or NRIPS still work, you just
  lose the fast paths.
- An actual debugger. DR0-3 hardware breakpoints, and they can carry a
  condition like `"rax == 0x1234 && rcx > 10"`. Freeze and resume every core.
  A rebuilt `KTRAP_FRAME` WinDbg will eat. Stack walk, exit counters, an
  exit-trace ring.
- Memory: read/write guest VA through any CR3, EPT/NPT perms + shadow hooks,
  W^X ranges. PML dirty logging too but that's Intel only.
- Intercepts for instructions, exceptions, MSRs, IO ports, CPUID, CR writes.
  Plus a syscall hook that doesn't leave an EFER footprint the guest can spot.
- Transparency knobs, all per-process: CPUID/CR/DR shadowing, TSC offset and
  scale, timing jitter.
- Run it from the CLI or link the DLL and call plain C. 55 exports.

## Quick start

```bat
scripts\build.bat Debug              :: VS 2022 + WDK, from an x64 Native Tools prompt
bcdedit /set testsigning on          :: on the TEST machine, then reboot
scripts\load.bat
AnimusCli status
AnimusCli leap
AnimusCli hwbp set 0 exec 1 0xfffff80012345678 all "rcx == 0x10"
AnimusCli syscall on
AnimusCli syscall log 50
AnimusCli stop
```

One gotcha: kill Memory Integrity / VBS / Hyper-V on the test machine before
`leap`, otherwise it won't come up. Something else already owns Ring -1 at
that point and there's only room for one. Long version lives in
[docs/getting-started.md](docs/getting-started.md).

## Docs

All in [`docs/`](docs/):

| | |
|---|---|
| [getting-started](docs/getting-started.md) | build, sign, load, first session |
| [cli-reference](docs/cli-reference.md) / [c-api](docs/c-api.md) | every command and export |
| [features](docs/features.md) / [compatibility](docs/compatibility.md) | what it does, on what hardware |
| [architecture](docs/architecture.md) | how it's wired, and the rules that keep it correct |
| [troubleshooting](docs/troubleshooting.md) / [known-limitations](docs/known-limitations.md) | when it misbehaves |
| [roadmap](docs/roadmap.md) / [credits](docs/credits.md) | where it's going, who it learned from |

The per-feature notes (shapeshift, evade, IDT guard, conditional breakpoints,
exit trace, serial, the script engine, the decoder, after-scrub, SMBIOS) sit
in the same folder. Runnable examples under [`examples/`](examples/).

## Status

Pre-release. The feature set is done for what it's trying to be, and I've read
over the source a bunch of times, but it hasn't had a clean Windows build plus
a real on-hardware run since the last batch of fixes landed. So: read
[known-limitations](docs/known-limitations.md) first, don't lean on it yet.

## Scope

Hiding the hypervisor from the guest you're debugging - yes, that's the job.
Hiding it from the person who owns the machine, or from their AV, or building
a bypass against some specific product, or anything meant to sit on someone
else's computer without them knowing - no. Not what this is for. See
[SECURITY.md](SECURITY.md).

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has the build setup, the naming rules (not
optional, sorry) and the per-change checklist. Don't be a jerk:
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Using it in academic work? there's a
[CITATION.cff](CITATION.cff).
