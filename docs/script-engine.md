# Expression core

A bounded allocation free integer expression evaluator that runs driver side.
It's the kernel useful half of a script engine: just "is this condition
true?", nothing more.

## What it does and doesn't

Does: `+ - * / %`, shifts, bitwise, comparisons, `&& || !`, `?:`, parentheses;
decimal / `0x` hex / `0b` binary literals; a caller variable table (up to 8
`name=value` pairs per eval). It's total; bounded time, 32 level nesting cap,
256 byte input, u64 literals with an overflow check, no allocation, no loops,
no side effects, and an error offset for bad input.

Doesn't: statements, loops, script files, symbol resolution. A kernel driver
running arbitrary scripts is a liability; loops mean unbounded execution next
to the exit path. That stuff belongs in a user mode debugger UI, not here.

## Interface

```
AnimusCli eval "1 + 2 * 3"                      -> 7
AnimusCli eval "(0x10 & 0x1F) == 0x10"          -> 1
AnimusCli eval "rax > 0x1000 && rcx != 0" rax=0x2000 rcx=1   -> 1
```

IOCTL `EXPR_EVAL`, C export `Animus_Eval_Expr`. The conditional hardware
breakpoints ([conditional-breakpoints](conditional-breakpoints.md)) are the
first real caller; they hand it a guest register snapshot as the variable
table.

## Maybe later

- Let a caller attach an expression to a hook page or syscall record so the
  event only fires when it holds. The evaluator's ready; the policy plumbing
  isn't built.
- Built-in variable providers (the guest regs at the current exit) so it's
  directly useful from exit paths without the caller supplying them.
