# Instruction decoder

A conservative x86-64 buit length/mnemonic decoder for the debugger surface.
Optional, caller driven and pure.

## Why not Zydis

Zydis is a big dependency with its own allocation, formatting and versioning
story and the exit paths here deliberately avoid disassembly (emulated
instructions use fixed length tables). Pulling it in to satisfy a debugger
feature most runs never touch would bloat the driver. This keeps the useful
part: bytes in, length plus basic fields out, with none of the weight.

## What it decodes

- Prefixes: legacy groups 1-4 (`66 67 F0 F2 F3`, segment overrides), REX
  (`40-4F`, last one wins, cancelled by a later legacy prefix).
- Opcode maps: one-byte, `0F`, `0F 38`, `0F 3A`.
- ModRM/SIB/displacement, including RIP-relative and the `base=5 mod=0` disp32
  case.
- Immediates: `imm8/16`, `immz`, `immv`, moffs, ENTER, group-3 TEST, 3DNow
  selector.
- `rel8`/`rel32`, returned sign-extended in `u64Rel`.
- Mnemonics for the common instructions plus the condition code families
  (`Jcc`, `CMOVcc`, `SETcc`) and the ModRM opcode groups.

## What it rejects

Rejecting is the safety property; a decoder that guesses a length corrupts
anything using it to skip bytes so these return `bValid = false`:

- VEX (`C4`, `C5`), EVEX (`62`), XOP (`8F` with non-zero ModRM.reg).
- Opcodes invalid in x64 bit mode and `UD0`/`UD1`.
- `MOV` to/from CR/DR with a memory form ModRM (no memory form in x64 bit).
- Undefined ModRM-group slots.
- Truncated buffers, anything over the 15 byte max, 16+ prefix bytes.

`0F 38`/`0F 3A` have a uniform operand shape so their length decodes even for
slots this doesn't name; the mnemonic is just left empty and
`bMnemonicKnown` is false.

## Interface

```
AnimusCli insn 48 89 e5
MOV        len=3 map=0 opcode=0x89 modrm=0xe5 rex=0x48
```

Accepts separated or packed bytes (`48 89 e5`, `4889e5`, `0x48 0x89 0xe5`).
`animus::disasm::Decode(bytes, count)`, IOCTL `INSN_DECODE`, C export
`Animus_Decode_Insn`.

## Limits

- Mnemonics are base names, no operand rendering; that's the caller's job.
- SSE/MMX mnemonics aren't mandatory prefix aware; the prefix flags come back
  so a caller can refine.
- No guest-VA fetch yet; a follow-up could pair it with the GVA translator to
  decode at RIP.
