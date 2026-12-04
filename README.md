<!-- drop a banner image at assets/banner.png and it shows up here -->

![Hyper Animus](assets/banner.png)

# Hyper Animus

A hypervisor and kernel debugger made for x64 bit Windows that runs on both Intel(VT-x) and AMD-V from a single `.sys`. 
It virtualizes the OS that is already running and gives you a view of it from underneath:-
breakpoints, page hooks, syscall and exit tracing, guest memory reads, while keeping the code you are poking at from noticing it's being watched.

MIT licensed. This is a research and debugging tool. Load it on a test box, not the machine you care about lol.

## What you get as of now

- Singular binary, both CPU vendors. It auto detects the CPU at load and picks the backend accordingly and it degrades gracefully on older parts (no EPT/NPT, no VPID, no NRIPS).
- A real debugger: DR0-3 breakpoints that can carry a condition
  (`"rax == 0x1234 && rcx > 10"`), freeze/resume every core a reconstructed
  `KTRAP_FRAME` for WinDbg and a stack walk, exit counters and an exit trace ring.
- Memory tools: read or/and write guest virtual memory through any CR3, EPT/NPT page permissions and shadow hooks, W^X ranges, and PML dirty logging on Intel.
- Intercepts for instructions, exceptions, MSRs, I/O ports, CPUID, CR writes,and also a syscall hook that leaves no EFER footprint the guest can see.
- Transparency knobs: CPUID/CR/DR shadowing, TSC offset and scale, timingjitter, all scopeable per each process.
- Drive it from the CLI or you can link the DLL and call plain the C (has 55 exports).

## Quick start

```bat
scripts\build.bat Debug              :: VS 2022 + WDK, from an x64 Native Tools prompt
bcdedit /set testsigning on          :: on the TEST machine, then reboot
scripts\load.bat
AnimusCli status
AnimusCli start
AnimusCli hwbp set 0 exec 1 0xfffff80012345678 all "rcx == 0x10"
AnimusCli syscall on
AnimusCli syscall log 50
AnimusCli stop
```

Don't forget to urn off Memory Integrity / VBS / Hyper-V on the test machine first or the VM or `start` won't come up. Something else already owns Ring -1. Full walkthrough is in [docs/getting-started.md](docs/getting-started.md).

## Docs

Everything lives in [`docs/`](docs/):

| | |
|---|---|
| [getting-started](docs/getting-started.md) | build, sign, load, first session |
| [cli-reference](docs/cli-reference.md) / [c-api](docs/c-api.md) | every command and export |
| [features](docs/features.md) / [compatibility](docs/compatibility.md) | what it does, on what hardware |
| [architecture](docs/architecture.md) | how it's put together and the rules that keep it correct |
| [troubleshooting](docs/troubleshooting.md) / [known-limitations](docs/known-limitations.md) | when it misbehaves |
| [roadmap](docs/roadmap.md) / [credits](docs/credits.md) | where it's going, who it learned from |

Feature wisee notes (shapeshift, evade, IDT guard, conditional breakpoints, exit trace, serial, script engine, decoder, after scrub, and SMBIOS) are all in the same folder and example programs are under [`examples/`](examples/).

## Status

The feature set is complete for its current scope(which mainly is to get the system running on both CPU vendors automatically detecting the vendor, and failing to start if hypervisor state in that machine is allready occupied by something like Hyper-V )and the source has gone been over several times, but it hasn't had a full Windows build + on-hardware run since yet the last round of fixes. Treat it as pre release and read
[known-limitations](docs/known-limitations.md) before you lean on it. In clear words- "**WARNING- IT IS NOT TESTED YET!!!**"

## Scope

Hiding the hypervisor from the guest you are debugging is in scope and also that is the whole point of a debugger like this. Hiding it from the machine's owner or its security software, bypasses aimed at a specific product, or anything meant to run on someone else's box without their knowledge is not. See [SECURITY.md](SECURITY.md).

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has the build setup, the naming rules (**they are not optional**) and the checklist for a change. 
Be civil - [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). 
If you use this in academic work,there's a [CITATION.cff](CITATION.cff).
