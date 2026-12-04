# Syscall after-scrub

The EFER.SCE syscall hook sees a guest syscall go in but never the return 
the kernel service runs writes its output into the caller's user buffer and
hands control back with SYSRET, all without another exit. So scrubbing a
syscall's output has to happen on the return path. This layer does that. Off by
default caller configured.

## How it works

SYSRET (`48 0F 07`) raises #UD whenever EFER.SCE is 0 so both the syscall
entry and the kernel's return are already trapped. The trick:

```
user SYSCALL -> #UD
  opcode 0F 05: emulate SYSCALL as usual. if the syscall number is in the
    caller's scrub set, the process is in scope, arm a per-LP pending context
    {syscall, args, out ptr, len, cr3, pid, tid} on the Vcpu (no locks, owner
    LP only). resume.
  kernel service runs, writes output to the user buffer.
kernel SYSRET -> #UD
  opcode 48 0F 07: emulate SYSRET with RFLAGS.TF forced on. resume.
  first user instruction -> #DB: if a pending context is armed for this LP,
    scrub the buffer, clear it, clear TF. guest continues with a clean buffer.
```

Because SYSRET returns to ring 3 and the #DB fires on the first user
instruction the caller never sees the unscrubbed buffer. The single step
mechanics are the same ones used for other emulated instructions hence so the
window and  the flags match real hardware. Though Cost is one extra #DB exit per *scrubbed*
syscall; non scrubbed ones pay only the existing #UD path.

A thread id check guards against the thread getting swapped out mid window if
`PsGetCurrentThreadId()` at the #DB differs from the armed value the pending
context is dropped and the #DB falls through to normal handling.

## Caller-configured, not baked-in lists

The syscall number set, the class mask and the PID scope all come from the
caller over the IOCTL. And the per c lass handlers map a syscall to a class and
apply a specific rewrite (kernel-debugger-info, file attributes, an NTSTATUS,
and so on).

## Interface

```
AnimusCli afterscrub on <classMask> <syscallNum> [pid|all|list]
AnimusCli afterscrub off
AnimusCli afterscrub stats
```

IOCTLs `AFTER_SCRUB_SET` (payload: enabled, class mask, PID scope, and 1..8
scrubbed syscall numbers) and `AFTER_SCRUB_STATS`. C exports
`Animus_Set_After_Scrub`/`Query_After_Scrub`.

## Safety

- It runs at DISPATCH inside the exit path: no allocation (a per LP fixed scratch
  buffer) no waits, no synchronous I/O and no Zw* calls.
- The user buffer's VA is walked through the guest CR3 and resolved by physical
  reads. If a page faults on translation it logs once and leaves the buffer alone and resumes. It never corrupts the caller's memory and never crashes the LP.
- Any failure (translation, size mismatch) is passthrough; the guest gets
  whatever the kernel produced. That is the only safe by default.
- x32 bit callers are out of scope (x64 bit `KiSystemCall64` only); they get
  passthrough.

The `SYSTEM_MODULE_INFO` class is a placeholder for now; rewriting the module
list needs a caller-supplied module list the IOCTL doesn't carry yet.
