# Known limitations

The sharp edges. These each want a design change, not a one-line patch, so I'm
writing them down instead of pretending they aren't there.

## Hasn't run on hardware since the last fixes

Source has been over the structural checker a bunch of times and passes, but
there hasn't been a full Windows build + on-machine run since the latest round
of changes landed. So yeah, pre-release. Don't be surprised by anything.

## Exits taken above DISPATCH_LEVEL

The exit handler's IRQL wrapper bumps up to DISPATCH_LEVEL if the host came in
below it. Problem is, if guest code was already at device IRQL (inside an ISR)
when it took the exit - say it touched a hooked page - the handler still goes
and calls `KeAcquireSpinLock` and `MmMapIoSpace`, and those are only documented
up to DISPATCH_LEVEL. So: don't hook memory that interrupt handlers touch, not
until this gets reworked onto IRQL-independent primitives. It's on the list.

## Shadow-hook windows are shared across LPs

Every LP shares the one EPT/NPT hierarchy. When a shadow-hooked page faults, we
relax its mapping for a single instruction and put it back at the next MTF /
single-step. Now if two LPs fault on the same page at basically the same moment,
each one can catch a glimpse of the other's relaxed mapping. And separately, an
interrupt landing inside that one-instruction window shoves the restore out by
an instruction. Both just widen the window. Neither breaks debugging. But don't
go treating a hook like a security boundary, it isn't one.

## One IDT snapshot, not per-LP

IDT guard keeps a single snapshot. On boxes where the LPs run different IDTs,
verify/restore is comparing against whichever one it happened to capture. Keep
that in mind.

## Vendor gaps

PML, descriptor-table exiting (hence the IDT guard's LIDT gate), MBEC and VMFUNC
are Intel-only silicon. More in [compatibility](compatibility.md).

## Config timing

`shapeshift` has got to be set before `start`. Its TSC and CR settings get baked
into each VMCS/VMCB at launch, and it refuses to change while running.

## In-guest hook removal

The `HC_UNHOOK_PAGE` hypercall is refused, on purpose. Pulling a shadow hook
only frees the memory once every LP confirms a flush, and that needs
PASSIVE_LEVEL, which you don't have in there. So use the IOCTL instead
(`hook del` / `Animus_Hook_Del`).
