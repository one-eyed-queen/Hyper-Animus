# Instruction decoder

A careful x86-64 length/mnemonic decoder for the debugger side of things.
Optional, caller-driven, pure function.

## Why not just Zydis

Zydis is a chunky dependency. It brings its own allocation, its own formatting,
its own versioning headaches, and the exit paths in here go out of their way to
avoid disassembly in the first place (emulated instructions use fixed-length
tables). Dragging all that in for a debugger feature most runs never even touch
would just bloat the driver for no good reason. So this keeps the one useful
bit - bytes in, length plus a few fields out - and skips the rest.

## What it decodes

- Prefixes: legacy groups 1-4 (`66 67 F0 F2 F3`, the segment overrides), REX
  (`40-4F`, last one wins, and a later legacy prefix cancels it).
- Opcode maps: one-byte, `0F`, `0F 38`, `0F 3A`.
- ModRM/SIB/displacement, RIP-relative included, and that annoying `base=5
  mod=0` disp32 case.
- Immediates: `imm8/16`, `immz`, `immv`, moffs, ENTER, group-3 TEST, the 3DNow
  selector.
- `rel8`/`rel32`, handed back sign-extended in `u64Rel`.
- Mnemonics for the common instructions plus the condition-code families
  (`Jcc`, `CMOVcc`, `SETcc`) and the ModRM opcode groups.

## What it rejects

Rejecting is the whole safety story here. A decoder that guesses at a length
will happily corrupt anything that uses it to skip bytes, so these just come
back `bValid = false` and that's that:

- VEX (`C4`, `C5`), EVEX (`62`), XOP (`8F` with a non-zero ModRM.reg).
- Opcodes that aren't valid in 64-bit mode, plus `UD0`/`UD1`.
- `MOV` to/from CR/DR with a memory-form ModRM. No memory form exists in 64-bit,
  so if you see one, something's wrong.
- Undefined ModRM-group slots.
- Truncated buffers, anything past the 15-byte max, 16-plus prefix bytes.

`0F 38`/`0F 3A` have one uniform operand shape, so the length still decodes even
for slots this thing can't name - it just leaves the mnemonic blank and sets
`bMnemonicKnown` false.

## Interface

```
AnimusCli insn 48 89 e5
MOV        len=3 map=0 opcode=0x89 modrm=0xe5 rex=0x48
```

Takes separated or packed bytes, whatever (`48 89 e5`, `4889e5`, `0x48 0x89
0xe5`). `animus::disasm::Decode(bytes, count)`, IOCTL `INSN_DECODE`, C export
`Animus_Decode_Insn`.

## Limits

- Mnemonics are base names only, no operand rendering. That's on the caller.
- SSE/MMX mnemonics aren't mandatory-prefix aware. The prefix flags come back
  though, so a caller can sort it out.
- No guest-VA fetch yet. A follow-up could marry it to the GVA translator and
  decode right at RIP.
