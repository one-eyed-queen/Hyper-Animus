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

## Started - ecosystem hooks

- `src/gdb/` - a GDB remote serial protocol stub (TCP + packet framing,
  command dispatch) so IDA/Ghidra/r2 can attach. Single VCPU only so
  far; no register-write IOCTL exists yet so `G` is unimplemented.
- `src/trace/tenet_export.*` - exports the exit-trace ring to CSV and a
  best-effort Tenet-format file (the ring has no per-entry GPRs, so the
  Tenet export is `rip=` lines only).
- `src/lua/` - a LuaJIT host with real bindings (`log`, `ping`,
  `read_memory`, `write_memory`, `read_register`, `set_breakpoint`,
  `clear_breakpoint`, `on_stop`, `hook_page`, `unhook_page`,
  `exit_trace_enable`, `on_exit`, `cpuid_filter`, `msr_intercept`,
  `process_track`, `process_untrack`, `process_list`) and a working
  event-loop thread (`lua_event_loop.cpp`) that drains both
  `Wait_For_Event` and `Drain_Exit_Trace` into their registered
  callbacks. Hook violations arrive as ordinary exit-trace entries, not
  a separate callback - there's no driver-side plumbing that tags "this
  exit was a hook violation" differently from any other exit, so the
  Lua side doesn't pretend otherwise. The on_stop/on_exit callback is
  stored per-`lua_State` (a fixed registry key, not a C++ global)
  specifically so more than one plugin can be loaded at once - see
  `src/tui/` below. No `disasm` binding yet - needs vendoring Capstone.
- `src/tui/` - `AnimusTui.exe`: probes elevation/HVCI/test-signing/
  other-hypervisor-present, installs+starts the Animus service via the
  real SCM APIs, then IOCTL_START. A real policy table
  (`tui_policy.cpp`) backed by the existing `Track_Process`/
  `Set_Exit_Trace` IOCTLs - but PASSTHROUGH is the only level with a
  distinct real effect (nothing tracked); MONITOR/GUARD/FULL all
  currently do the same thing (tracked + exit-traced), since GUARD's
  W^X/IDT-guard and FULL's KVA-shadow/CI enforcement are Phase 4, not
  built - the level is recorded and reported, not faking enforcement it
  doesn't have. Real plugin load/unload via `src/lua/`'s LuaHost,
  several at once (that's what motivated the on_stop/on_exit
  per-`lua_State` fix above). Real auto-escalate via a new driver
  module, `process_notify.cpp` (`PsSetCreateProcessNotifyRoutineEx` +
  `PsSetLoadImageNotifyRoutine`, PASSIVE_LEVEL, a small ring the same
  shape as the exit-trace one) - a tracked process loading Animus.dll
  bumps it to FULL. Deliberately simplified: the "status bar/log
  pane/layer overview" live console UI is plain sequential scroll-back
  output instead - a raw-Console-API redraw loop has cursor/resize/
  color edge cases this environment can't verify by actually running
  it. The CLI's ~30 memory/register/breakpoint/hook/cpuid/msr commands
  aren't duplicated into the TUI - run `AnimusCli.exe` alongside it for
  those. Not in `Animus.sln` - see `CMakeLists.txt`'s comment on
  `AnimusTui` for why.
