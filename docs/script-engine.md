# Expression core

Small integer expression evaluator that runs down in the driver. Bounded, no
allocation. Basically it's the only half of a "script engine" that makes sense
to have in the kernel. All it answers is one question: is this condition true
right now. Thats it.

## What it does and doesnt

Does: `+ - * / %`, the shifts, bitwise, comparisons, `&& || !`, ternary `?:`,
parens. Literals in decimal, `0x` hex, `0b` binary. And a caller variable table,
up to 8 `name=value` pairs per eval.

It's total, which is the important bit. 32 levels of nesting max, input capped
at 256 bytes, u64 literals get an overflow check, no allocation anywhere, no
loops, zero side effects. Feed it junk and it hands you back an offset to where
it choked instead of doing something dumb.

Doesnt: statements, loops, script files, symbol resolution. None of that. A
driver that runs arbitrary scripts is a loaded gun pointed at yourself, loops
alone mean execution you cant bound and this code lives right next to the exit
path. So all of that stays in the user-mode debugger where it belongs.

## Interface

```
AnimusCli eval "1 + 2 * 3"                      -> 7
AnimusCli eval "(0x10 & 0x1F) == 0x10"          -> 1
AnimusCli eval "rax > 0x1000 && rcx != 0" rax=0x2000 rcx=1   -> 1
```

IOCTL `EXPR_EVAL`, C export `Animus_Eval_Expr`. First real user of it is the
conditional hardware breakpoints over in
[conditional-breakpoints](conditional-breakpoints.md). They snapshot the guest
regs and pass them in as the variable table.

## Maybe later

- Hang an expression off a hook page or a syscall record, so the event only
  fires when it's true. Evaluator can already do it. Nobody's wired the policy
  side yet.
- Built-in variable providers, i.e. the guest regs at whatever exit you're
  sitting in, so you dont have to feed them in by hand every time.
