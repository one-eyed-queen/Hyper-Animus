# CLI reference

`AnimusCli.exe <command> [args]`, run elevated. `AnimusCli help` prints the
same list grouped by task and numbers take decimal or `0x` hex.

Scopes: commands that take `[pid|all|list]` apply to one PID, every process,
or the set you registered with `process track`. Default is `all`.

VCPU selectors: `[vcpu]` is an LP index, `all` means every LP.

## Lifecycle

| command | does |
|---|---|
| `ping` | is the driver loaded and answering |
| `status` | vendor, LP count, backend, running flag, nested Hyper Visor warning |
| `start` | virtualize every LP; any failure rolls them all back |
| `stop` | tear down and free global resources |
| `log <0-5>` | verbosity: 0 none, 1 error, 2 warn, 3 info, 4 debug, 5 trace |
| `selftest [all\|decoder\|expr\|shapeshift]` | driver-side checks, prints the first failure |
| `layers` | one screen of state + counters for every optional layer |
| `snapshot` | status + layers + exit stats + drained trace + trapframe + process list, as one report |

## Debugging

| command | does |
|---|---|
| `hwbp set <slot> <exec\|write\|io\|rw> <1\|2\|4\|8> <addr> [vcpu\|all] [cond]` | program DR0-3; `cond` is an expression over the guest regs and only fires the break when nonzero. See [conditional-breakpoints](conditional-breakpoints.md) |
| `hwbp clear <slot> [vcpu\|all]` | drop a slot |
| `hwbp list [vcpu]` | show slots and their conditions |
| `dbg break` / `continue` / `status` | freeze every guest LP (NMI), resume, query |
| `trapframe [vcpu]` | hex dump of a reconstructed KTRAP_FRAME (WinDbg-friendly) |
| `callstack [cr3 stackVa [frames]]` | heuristic return-address scan of a guest stack |
| `exitstats [vcpu]` | per-reason VM-exit counters |
| `exittrace on [scope]` / `off` / `stats` / `drain [n]` | 256-entry ring of {reason, RIP, CR3, PID, core, TSC}. See [exit-trace](exit-trace.md) |
| `eval <expr> [name=value ...]` | evaluate an integer expression driver-side. See [script-engine](script-engine.md) |
| `insn <hex bytes...>` | length + mnemonic decode. See [instruction-decoder](instruction-decoder.md) |

## Guest memory and page hooks

| command | does |
|---|---|
| `vmread <cr3> <va> <size>` | read guest virtual memory through a CR3, as hex |
| `vmwrite <cr3> <va> <hex...>` | write guest virtual memory (page boundary safe) |
| `memdump <cr3> <va> <size> <file>` | read guest memory to a file |
| `hook add <gpa> <r\|w\|x\|rx\|rw\|wx\|rwx\|none>` | set EPT/NPT perms on one 4 KB guest physical page |
| `hook del <gpa>` | restore RWX and remove the hook (waits for every LP to flush) |
| `hook query <gpa>` | current perms and whether the page is tracked |
| `hook wx <base> <size>` | enforce write xor execute over a GPA range |
| `pml on` / `off` / `drain [n]` | Intel Page Modification Logging dirty page stream (Intel only) |

## Intercepts

| command | does |
|---|---|
| `intercept <rdtsc\|rdpmc\|cpuid\|hlt\|invlpg\|io\|msr\|pause\|dr> on\|off` | toggle an instruction intercept on every LP |
| `exception <mask>` | exception bitmap: bit N catches vector N |
| `msr <msr> read\|write\|both [clear]` | per-MSR interception |
| `ioport <port> on\|off` | per-port I/O interception |
| `cpuid filter <leaf> <sub> <eax> <ebx> <ecx> <edx> <mask> [pid]` | override CPUID output bits for a leaf |
| `desctable <gdtr\|idtr\|ldtr\|tr> on\|off` | descriptor table access exiting (Intel only) |
| `crintercept <0\|4> on\|off` | exit on every write to CR0 / CR4 |
| `syscall on` / `off` / `log [n]` | EFER.SCE syscall hook and its trace ring |

## Debuggee transparency

Set `shapeshift` before `start`; TSC and CR settings get written into each
VMCS/VMCB at launch.

| command | does |
|---|---|
| `shapeshift off` | disable every sub feature |
| `shapeshift tsc pass` | guest sees the real TSC |
| `shapeshift tsc offset <ticks>` | guest TSC = real + offset (hardware, no exits) |
| `shapeshift tsc scale <q48-mul>` | guest TSC = real x mul / 2^48 (`0x1000000000000` is 1.0x). Uses hardware scaling where it exists otherwise turns on the RDTSC intercept |
| `jitter on <avg> <stddev> [scope]` / `off` | make `rdtsc; cpuid; rdtsc` timing look native |
| `process track <pid>` / `untrack <pid>` / `list` | maintain the `list` scope, show resolved CR3s |

See [shapeshift](shapeshift.md).

## Optional layers

All off by default. Each has `off` and `stats`.

| command | does | notes |
|---|---|---|
| `afterscrub on <classMask> <syscallNum> [scope]` | scrub a syscall's output buffer on its return path | [after-scrub](after-scrub.md) |
| `evade on <activationLeaf> <bypassMagic> [scope]` | caller-set CPUID handshake + identity override | [evade](evade.md) |
| `smbioswmi on <mfr> <product> <version> <serial> [leaf] [scope]` | one-shot SMBIOS Type 1 string patch | [smbios-wmi](smbios-wmi.md) |
| `serial on <portBase> <divisor> [mirror\|nomirror]` / `write <text>` | polled 16550 UART log | [serial](serial.md) |
| `idt dump [n]` / `stats` / `verify [restore]` | guest IDT snapshot and live vs snapshot diff | [idt-guard](idt-guard.md) |
| `idt guard on <pages> <repair> <allow\|log\|deny> [scope]` / `guard off` | protect IDT pages, LIDT gate on Intel | [idt-guard](idt-guard.md) |
