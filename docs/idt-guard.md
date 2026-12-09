# IDT guard

Optional. Snapshot the guest IDT, notice when something changes it, protect its
pages, repair tampered gates, and on Intel gate LIDT. Off by default and nothing
baked in. You hand it the page count, the repair flag, the LIDT policy, the PID
scope.

It's passthrough-first, which is the whole difference from the fork's IDT
emulation - no host-side IDT shadow, no hardcoded handler addresses. It just
leaves the guest's IDT completely alone until you ask for a guard.

## What it does

| piece | behavior |
|---|---|
| snapshot | `SIDT` on the requesting LP, then read `min(limit+1, 256)` gates through the guest CR3, storing the raw 16 bytes of each. Stops at the first unreadable gate and flags the captured count |
| decode | offset/selector/IST/type/DPL/present are assembled on demand; the stored snapshot stays raw so it fits on a 4 KiB stack |
| page protection | the first `pages` (0..2) pages of the table are marked RX through the hook manager, with a per-page handler that only bumps counters and sets the repair flag |
| repair | a write to a protected page gets RWX for that one instruction; at the next MTF (Intel) or #DB (SVM) the snapshot gates are compared and rewritten where they differ, then the page goes back to RX |
| LIDT gate | Intel only. While the guard is on, descriptor-table exits are armed. LIDT is identified from the instruction-info field and decided by policy; every other descriptor access runs natively through the same one-instruction trampoline |
| recapture | after an allowed LIDT, the MTF completion reads the new IDTR and re-snapshots; guarded pages move with the table |
| verify | fresh SIDT + per-gate compare; `restore` writes the snapshot gates back when base and limit still match, through a direct physical write |

## LIDT policy

| policy | in-scope LIDT | out-of-scope LIDT |
|---|---|---|
| allow | run natively, re-snapshot, count | run natively, re-snapshot |
| log | run natively, re-snapshot, count | run natively, re-snapshot |
| deny | inject #GP, RIP unchanged, count | run natively, re-snapshot |

Scope is the usual `0` all / `~0` registry / PID. Page protection is **not**
PID-scoped - the IDT is system state and one SLAT covers everything. `deny` and
`log` need the Intel descriptor-table exit; `Configure` returns `NOT_SUPPORTED`
on SVM rather than silently passing LIDT through.

### The trampoline

The old descriptor-table handler just shoved RIP past the instruction to hide
the intercept. Fine if all you want is to watch, but it throws the actual
operation on the floor. So while the guard's armed the handler does something
else: clears descriptor-table exiting, sets MTF, resumes so the instruction runs
for real, then re-arms (and does repair/recapture) on the MTF exit. When the
guard's off, the old skip path is exactly as it was.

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

- SVM's got no LIDT trampoline in this build. Page protection, repair and verify
  all work, but `log`/`deny` just get rejected there.
- The first permission change rides the deferred root-mode flush, so a guest
  write that sneaks in before the first exit after arming will still see RWX.
- Snapshot's per-LP. Modern Windows runs per-CPU IDTs, so either configure on
  every LP you care about or just accept you're guarding the one that answered.
- A guarded page gets protected as a whole page. So if the IDT happens to share
  a 4 KiB page with writable data, that data goes read-only while the guard's
  up. Annoying but that's the granularity we've got.
