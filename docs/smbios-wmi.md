# SMBIOS identity layer

An optional callerconfigured patch of the SMBIOS Type 1 (System Information)
strings: Manufacturer, Product, Version, Serial. Nothing is baked in: the four
strings the activation CPUID leaf and the PID scope all come from the caller which is off by default.

## How it works

Both backends' CPUID exits call `Should_Arm(leaf, cr3, &pid)`. It arms when the
layer is enabled not yet armed the field mask and slot count are non zero,
the leaf matches (0 means any CPUID), and the issuing process is in scope
(0 all, `~0` the process-finder registry, else a PID).

When it arms exactly one LP claims the patch (via an interlocked compare exchange). It finds the SMBIOS entry point (`_SM3_` first, `_SM_`/`_DMI_`
fallback) in the `0xF0000-0xFFFFF` BIOS window, walks the structure table to
Type 1, and overwrites the four string fields in place. Success or an
unpatchable table both consume the one shot, so a failed scan doesn't re run on
every later CPUID exit; re sending the IOCTL re arms it.

### Why in-place

SMBIOS string sets are variable length and read by their NUL terminators; the
header length byte only covers the fixed fields. Overwriting in place -
truncated to the old field length, space padded; leaves every offset, length
byte, checksum and firmware pointer valid. Relocating the tables would mean
rewriting every reference into them.

## Interface

```
AnimusCli smbioswmi on <manufacturer> <product> <version> <serial> [leaf] [pid|all|list]
AnimusCli smbioswmi off
AnimusCli smbioswmi stats
```

IOCTLs `SMBIOSWMI_SET`/`_STATS`, C exports `Animus_Set_SmbiosWmi`/
`Query_SmbiosWmi`.

## Safety

- Off unless enabled with a non-zero field mask and slot count.
- The entry point checksum has to be valid and the structure table address
  non zero before anything is written.
- Bounded walk: at most 256 structures and 4 KiB of string bytes; an
  impossible header or unterminated set aborts without writing.
- No allocation, no waits.

## Limits

- Windows caches SMBIOS at boot, so WMI classes like `Win32_BIOS` serve the
  cached copy. Patching the live table reaches consumers that read it directly;
  for cached surfaces the [after-scrub](after-scrub.md) return-path scrub is the
  complementary tool.
- It's machine-scoped by nature; the PID gate chooses *when* to patch, it
  can't give different processes different tables.
- Only Type 1 for now. Type 0 (BIOS), Type 2 (Board), Type 3 (Chassis) could
  follow.

The scan only looks in the legacy BIOS window. Almost every x86-64 bit UEFI box
still shadows the entry point there but a firmware that only exposes SMBIOS
through the EFI config table finds nothing; and it fails clean (a warning, no
write) rather than misbehaving.
