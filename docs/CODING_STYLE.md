# Coding style

The naming convention this codebase actually follows, written down so it
stops living only in people's heads. `tools/check_style.py` checks the
parts of this that are mechanically checkable.

## Case rules

| kind | case | example |
|---|---|---|
| namespace | flatcase | `animus::hook`, `animus::debug` |
| type (class/struct/enum) | PascalCase | `VmxBackend`, `HaltedTask` |
| function | Train_Case | `Handle_Vmx_Exit`, `Set_Hw_Bp` |
| constant / enum value / macro | SCREAMING_SNAKE | `MAX_LP_COUNT`, `ANIMUS_IOCTL_PING` |
| local/member variable | Hungarian-prefixed | `u32Len`, `pBuffer`, `bEnabled`, `rVmcb` |

Hungarian prefixes in use: `u8/u16/u32/u64/i64` (fixed-width ints), `b`
(bool), `p` (pointer), `r` (reference), `sz`/`psz` (C string / pointer to
one), `o` (object/struct by value), `a` (array), `e` (enum value).

A codenamed identifier (see `codenames.md`) still obeys whichever case
rule its kind requires - the style rule wins over the codename's own
shape.

## Comments

State the non-obvious constraint, invariant, or why-not-the-obvious-way.
Don't narrate what the next line does - the Hungarian-prefixed, Train_Case
names already say that. One to three lines is normal; a paragraph-long
comment is a sign the code needs a name change instead.

## Formatting

`.clang-format` at the repo root encodes brace placement, indent width,
and column limit. It does not and cannot enforce the naming rules above -
`tools/check_style.py` covers what it can of those instead.
