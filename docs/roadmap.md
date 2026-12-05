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
  `exit_trace_enable`, `on_exit`) and a working event-loop thread
  (`lua_event_loop.cpp`) that drains both `Wait_For_Event` and
  `Drain_Exit_Trace` into their registered callbacks. Hook violations
  arrive as ordinary exit-trace entries, not a separate callback -
  there's no driver-side plumbing that tags "this exit was a hook
  violation" differently from any other exit, so the Lua side doesn't
  pretend otherwise. One callback slot per event type, one script per
  `AnimusLuaHost.exe` process - still not the multi-plugin
  auto-discovery the roadmap describes. No `disasm`, `cpuid_filter`,
  `msr_intercept`, or `process_track` bindings yet.
