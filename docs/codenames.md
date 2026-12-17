# Codenames

There is a small fun naming
convention: some internal symbols that don't carry any meaning for a reader
get a codename instead of a bland generic name. It's a naming choice and
nothing more. It changes what things are called, never what the code does.

## The one test

For any identifier, ask: does the plain name teach a reader something?

- Yes -> keep it generic. Interfaces (`IVirtualization`, `ISlat`), hardware
  terms (`Vmx*`, `Svm*`, `Ept`, `Npt`, `Vmcs`, `Vmcb`, `Read_Msr`, `Cpuid`,
  `IA32_FEATURE_CONTROL`), vendor backends (`VmxBackend`, `SvmBackend`),
  `Vcpu`, `Status`, the plain user-facing command strings (a few also carry
  an Assassin flavored alias; see "The CLI skin" below).
- No (it is just a label for the engine a module, a helper) -> a codename is
  fine. It still obeys the case rule for its kind.

## What's codenamed today

The project name is **Hyper Animus**. These are the codenames in the code:

| concept | codename | where |
|---|---|---|
| the hypervisor engine | **Animus** | namespace `animus`, `class Animus` in `core/hypervisor` |
| the single driver-lifetime engine instance | **Yggdrasil** | the `Yggdrasil()` accessor that returns it |
| the logger | **codex** | the `codex` namespace and the `ANIMUS_*` log macros |
| the spoofing / identity module | **Shapeshift** | module `spoof`, `class Shapeshift` |

Thats the whole list. If you add a codename, add it here in the same commit -
this file is the source of truth and nothing should get a second name for the
same thing. Do not put codenames for anything on the generic list above.

A codename still reads as its case category: a codenamed function is still
Train_Case, a codenamed module is still a flatcase namespace. The style rule
wins on form.

## The CLI skin (Hyper Animus security layer)- designed by me entirely and I am the creator of the idea as well :3

The optional transparency layers and a couple of the verbs carry an
assassin's creed base name on the command line. These are *aliases*; the plain
name still works everywhere so old scripts and the examples in these docs
don't break. The skinned name is just what the help text shows first.

| plain verb | skinned name | idea |
|---|---|---|
| `start` | `leap` | leap of faith - take the leap into VMX/SVM root |
| `evade` | `hidden` | stay hidden - the CPUID evade / magic-handshake bypass |
| `smbioswmi` | `bloodline` | Isu bloodline - the raw hardware-identity strings |
| `exittrace` | `eaglevision` | eagle vision - reveal what the guest is doing |
| `process` | `brotherhood` | the brotherhood - who you recruit / track |

The whole optional layer set together is the **Hyper Animus** security skin.
Internal symbols, the C exports (`Animus_*`) and the IOCTL names are untouched
by the skin; it lives only at the command verb. Both names dispatch to the
same handler, so `smbioswmi on ...` and `bloodline on ...` are identical.
