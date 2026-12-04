# IDT guard

Optional: snapshot the guest IDT notice when it changes protect its pages,
repair tampered gates and (on Intel) gate LIDT. Off by default nothing baked
in; the caller supplies the page count, the repair flag, the LIDT policy and
the PID scope.

This is passthrough first so unlike the fork's IDT emulation there is no
host side IDT shadow and no hardcoded handler addresses. It leaves the guest's
IDT alone unless you ask for a guard.

## What it does

| piece | behavior |
|---|---|
| snapshot | `SIDT` on the requesting LP, then read `min(limit+1, 256)` gates through the guest CR3, storing the raw 16 bytes of each. Stops at the first unreadable gate and flags the captured count |
| decode | offset/selector/IST/type/DPL/present are assembled on demand; the stored snapshot stays raw so it fits on a 4 KiB stack |
| page protection | the first `pages` (0..2) pages of the table are marked RX through the hook manager, with a per page handler that only bumps counters and sets the repair flag |
| repair | a write to a protected page gets RWX for that one instruction; at the next MTF (Intel) or #DB (SVM) the snapshot gates are compared and rewritten where they differ, then the page goes back to RX |
| LIDT gate | Intel only. While the guard is on, descriptor-table exits are armed. LIDT is identified from the instruction info field and decided by policy; every other descriptor access runs natively through the same one-instruction trampoline |
| recapture | after an allowed LIDT, the MTF completion reads the new IDTR and re snapshots; guarded pages move with the table |
| verify | fresh SIDT + per-gate compare; `restore` writes the snapshot gates back when base and limit still match, through a direct physical write |

## LIDT policy

| policy | in-scope LIDT | out-of-scope LIDT |
|---|---|---|
| allow | run natively, re-snapshot, count | run natively, re snapshot |
| log | run natively, re-snapshot, count | run natively, re snapshot |
| deny | inject #GP, RIP unchanged, count | run natively, re snapshot |

Scope is the usual `0` all / `~0` registry / PID. Page protection is **not**
PID scoped; the IDT is system state and one SLAT covers everything. `deny` and
`log` need the Intel descriptor table exit; `Configure` returns `NOT_SUPPORTED`
on SVM rather than silently passing LIDT through.

### The trampoline

The old descriptortable handler advanced RIP past the instruction to hide the
intercept  which is fine for observing but throws away the actual operation.
While the guard is armed the handler instead clears descriptor table exiting,
sets MTF  and resumes so the instruction runs natively, then re-arms (and runs
repair/recapture) on the MTF exit. The skip path is unchanged when the guard is
off.

## Interface

```
AnimusCli idt dump [count]
AnimusCli idt guard on <pages> <repair> <allow|log|deny> [pid|all|list]
AnimusCli idt guard off
AnimusCli idt verify [restore]
AnimusCli idt stats
```

Module `animus::idt::IdtGuard` / `Idt_Guard()`. IOCTLs `IDT_GUARD_SET`,
`IDT_QUERY`, `IDT_VERIFY`. C exports `Animus_Set_Idt_Guard`, `Animus_Query_Idt`,
`Animus_Verify_Idt`.

## Known gaps

- SVM has no LIDT trampoline in this build; page protection, repair and verify
  work but `log`/`deny` are rejected.
- The initial permission change rides the deferred root mode flush, so a guest
  write that lands before the first exit after arming sees RWX.
- The snapshot is per LP. Modern Windows uses per CPU IDTs, so configure on
  each LP you care about or treat it as guarding the LP that answered.
- A guarded page is protected whole; if the IDT shares a 4 KiB page with
  writable data, that data is read-only while the guard is armed.
