# SMBIOS identity layer

(The `bloodline` command on the CLI - your machine's "ancestry".)

Optional, caller-configured patch of the SMBIOS Type 1 (System Information)
strings. That's Manufacturer, Product, Version, Serial. Nothing's baked in - the
four strings, the activation CPUID leaf, the PID scope, all of it comes from the
caller. Off by default.

## How it works

Both backends' CPUID exits call `Should_Arm(leaf, cr3, &pid)`. It arms when the
layer's on, hasn't armed yet, the field mask and slot count aren't zero, the
leaf matches (0 means any CPUID), and the process doing it is in scope (0 all,
`~0` the process-finder registry, else a PID).

Once it arms, exactly one LP grabs the patch with an interlocked compare-
exchange so two cores don't both go for it. It hunts down the SMBIOS entry point
(`_SM3_` first, then `_SM_`/`_DMI_` as a fallback) in the `0xF0000-0xFFFFF` BIOS
window, walks the structure table along to Type 1, and overwrites the four
string fields right where they sit. Whether it works or hits an unpatchable
table, the one-shot's spent either way, so a failed scan won't keep re-running
on every CPUID exit after. Re-send the IOCTL and it re-arms.

### Why in-place

SMBIOS string sets are variable length and get read by their NUL terminators,
and the header length byte only covers the fixed fields. So overwriting in place
- truncated to the old field length, space-padded out - leaves every offset,
length byte, checksum and firmware pointer still valid. Relocating the tables
instead would mean rewriting every single reference into them. No thanks.

## Interface

```
AnimusCli bloodline on <manufacturer> <product> <version> <serial> [leaf] [pid|all|list]
AnimusCli bloodline off
AnimusCli bloodline stats
```

(`smbioswmi` is the same command.) IOCTLs `SMBIOSWMI_SET` / `_STATS`, C exports
`Animus_Set_SmbiosWmi` / `Query_SmbiosWmi`.

## Safety

- Off unless you enable it with a non-zero field mask and slot count.
- Entry-point checksum has to check out and the structure-table address can't be
  zero before it writes a single byte.
- Bounded walk: 256 structures max, 4 KiB of string bytes max. An impossible
  header or an unterminated set aborts without writing anything.
- No allocation, no waits.

## Limits

- Windows caches SMBIOS at boot, so the WMI classes like `Win32_BIOS` hand back
  the cached copy, not the live table. Patching the live table reaches whatever
  reads it directly. For the cached surfaces you want the
  [after-scrub](after-scrub.md) return-path scrub instead, they pair up.
- It's machine-scoped by its nature. The PID gate picks *when* to patch, it
  can't hand different processes different tables. Just how it is.
- Type 1 only right now. Type 0 (BIOS), Type 2 (Board), Type 3 (Chassis) could
  come later if anyone needs them.

One more thing: the scan only looks in the legacy BIOS window. Nearly every
x86-64 UEFI box still shadows the entry point down there, but a firmware that
only hands out SMBIOS through the EFI config table will come up empty. And when
it does, it fails clean - a warning, no write - instead of doing something dumb.
