# Known limitations

The sharp edges. Each of these needs a design change rather than a one line
patch  so they are documented rather than papered over.

## Not run on hardware yet since the last fixes

The source has been gone over several times and passes the structural checker,
but it hasn't had a full Windows build plus on machine run since the latest
round of changes. Treat it as pre-release.

## Exits taken above DISPATCH_LEVEL

The exit handler's IRQL wrapper raises to DISPATCH_LEVEL when the host came in
below it. If guest code was already at device IRQL (inside an ISR) when it
caused an exit  say by touching a hooked page  the handler still calls
`KeAcquireSpinLock` and `MmMapIoSpace`, which are only documented up to
DISPATCH_LEVEL. Don't hook memory that interrupt handlers touch until this is
reworked onto IRQL-independent primitives.

## Shadow hook windows are shared across LPs

All LPs share one EPT/NPT hierarchy. When a shadow hooked page faults, its
mapping is relaxed for one instruction and restored at the next MTF /
single step. If two LPs fault on the same page at nearly the same time, each
can briefly see the other's relaxed mapping. Separately an interrupt landing
in that one instruction window can push the restore out by one instruction.
Both widen a window; neither breaks debugging but don't treat a hook as a
security boundary.

## One IDT snapshot, not per LP

The IDT guard keeps a single snapshot. On systems where LPs run different IDTs,
verify/restore compares against whichever one was captured.

## Vendor gaps

PML descriptor-table exiting (so the IDT guard's LIDT gate), MBEC and VMFUNC
are Intel-only hardware. See [compatibility](compatibility.md).

## Config timing

`shapeshift` has to be set before `start`; its TSC and CR settings go into
each VMCS/VMCB at launch and are refused while running.

## In guest hook removal

The `HC_UNHOOK_PAGE` hypercall is refused. Removing a shadow hook only frees
memory after every LP confirms a flush, which needs PASSIVE_LEVEL, so use the
IOCTL (`hook del` / `Animus_Hook_Del`).
