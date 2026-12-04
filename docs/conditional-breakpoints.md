# Conditional hardware breakpoints

A hardware breakpoint (DR0-3) can carry a condition. When it has one the #DB
it raises is checked against a snapshot of the guest registers at that moment 
and the guest only sees the exception when the condition is nonzero the same idea as
a conditional breakpoint in gdb or WinDbg. The breakpoint exists
either way execution stops visibly only when the condition holds.

It iss built on `core/script/expr.cpp`, the bounded allocation free expression
evaluator that is also exposed on its own (see [script-engine](script-engine.md)).
Nothing new was written for parsing.

## Variables

The expression can use the guest's full register set at the #DB:

```
rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip rflags
```

Example: `"rax == 0x1234 && rcx > 10"`.

Theres no memory dereference in the expression language by design, so
something like HyperDbg's `*(rcx+8) == 0x1234` is not expressible yet 
and the register only conditions cover the common case so adding dereferences would mean
translating a guest VA through `Translate_Gva` mid-evaluation, which is a real
extension not just a tweak.

## How it works

- The condition rides in on the existing `IOCTL_SET_HW_BP` /
  `AnimusCli hwbp set` surface. `acCondition` is 256 bytes, empty means
  unconditional. No new IOCTL.
- It's validated when you set it (evaluated once against an all zero snapshots),
  so a condition that wont parse is rejected right away with
  `STATUS_INVALID_PARAMETER` instead of silently neverfiring.
- A DR0-3 match shows up in DR6 bits 0-3. The exit handler reads DR6 and for
  every matched slot that is one of ours and has a condition evaluates it. The
  #DB is swallowed only when at least one matched slot is ours and every such
  slot's condition is false. An unconditioned match, a condition that fails to
  evaluate, or someone else's breakpoint always lets the #DB through; fail
  open, never a silently dead breakpoint.
- Conditioned breakpoints need #DB intercepted (VMX exception bitmap bit 1,
  SVM `InterceptExceptions` bit 1). That is ref counted the same way the syscall
  hook owns its #UD bit: the first conditioned breakpoint armed anywhere turns
  it on the last one cleared turns it off. An unconditioned breakpoint never
  needed it; the CPU delivers it straight to the guest with no exit.
