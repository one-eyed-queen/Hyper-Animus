# Conditional hardware breakpoints

A hardware breakpoint (DR0-3) can carry a condition. When it does, the #DB it
throws gets checked against a snapshot of the guest registers right at that
instant, and the guest only actually sees the exception if the condition comes
out nonzero. Same idea as a conditional breakpoint in gdb or WinDbg basically.
The breakpoint is always there either way, it's just that execution only
visibly stops when the condition's true.

Built on `core/script/expr.cpp`, the bounded allocation-free evaluator that's
also exposed on its own ([script-engine](script-engine.md)). Didn't write any
new parsing for this, just reused that.

## Variables

Your expression gets the guest's whole register set as of the #DB:

```
rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip rflags
```

So, `"rax == 0x1234 && rcx > 10"`, that kind of thing.

No memory dereference in the expression language, that's on purpose. Means
something like HyperDbg's `*(rcx+8) == 0x1234` you can't write yet. Register-only
covers what people actually need most of the time. Adding derefs would mean
translating a guest VA through `Translate_Gva` in the middle of evaluation,
which is a real feature, not a one-liner, so, later.

## How it works

- The condition comes in on the `IOCTL_SET_HW_BP` / `AnimusCli hwbp set` surface
  that already exists. `acCondition` is 256 bytes, empty = unconditional. No new
  IOCTL for this.
- It gets validated when you set it (evaluated once against an all-zero
  snapshot), so a condition that won't parse is kicked back right away with
  `STATUS_INVALID_PARAMETER`. Beats a breakpoint that silently never fires and
  you spend an hour wondering why.
- A DR0-3 hit lands in DR6 bits 0-3. The exit handler reads DR6 and, for every
  matched slot that's ours and has a condition, evaluates it. The #DB gets
  swallowed only when at least one matched slot is ours AND every one of those
  conditions is false. Anything else - an unconditioned match, a condition that
  fails to evaluate, someone else's breakpoint - lets the #DB through. Fail
  open. A silently dead breakpoint is the worst outcome so we avoid it.
- Conditioned breakpoints need #DB intercepted (VMX exception bitmap bit 1, SVM
  `InterceptExceptions` bit 1). Ref-counted the same way the syscall hook owns
  its #UD bit: first conditioned breakpoint armed anywhere flips it on, last one
  cleared flips it off. An unconditioned breakpoint never needed any of that,
  the CPU just hands it to the guest with no exit at all.
