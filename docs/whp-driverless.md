# Driverless mode (WHP)

The kernel backends (Intel VMX, AMD SVM) own ring -1 but need a signed driver.
The WHP backend takes the opposite trade: no driver, no signing, no DSE bypass -
a user-mode process becomes a hypervisor *client* through the Windows Hypervisor
Platform. It's the same path WinVisor demonstrates, and it lives in `src/whp/`.

## What it is

`WHvCreatePartition` -> set processor count -> `WHvSetupPartition` ->
`WHvCreateVirtualProcessor` -> `WHvMapGpaRange` -> `WHvRunVirtualProcessor`. Guest
re-entry is a Win32 call from Ring 3; there is no VMCS, no `VMLAUNCH`, no `VMREAD`
anywhere in the backend. The entry points are resolved by name at load, so one
binary runs across Windows versions and a missing export is a null pointer rather
than a load failure.

## What it cannot do

It cannot influence anything the guest observes about the hardware. There's no
CPUID/MSR interception and no second-level paging control - that layer is
Microsoft's (Hyper-V or the VBS hypervisor). So:

- **Hyper-V must be enabled.** You're a passenger on Microsoft's hypervisor.
- It is **not** a concealment layer. "Can I use WHP to hide that I'm
  virtualized?" doesn't arise - WHP doesn't claim to, and can't.

For stealth, CPUID/MSR shaping, SLAT hooks and the rest, use the kernel backends.

## Syscall emulation

`src/whp/syscall_emulator.*` traps the guest's syscall entry and applies a
per-call policy: `PASS`, `NOTIFY`, `REDIRECT` or `SUPPRESS`. The ABI layer
(`syscall_abi.*`) extracts the number and arguments per guest ABI (Windows x64,
Linux x64, and the two ia32 compat forms), selected at arm time rather than
guessed per call. The real LSTAR/STAR are retained so a read interception hands
back the guest's own values.

## Building and running

```
cmake -S src/whp -B build/whp
cmake --build build/whp --config Release
build/whp/whpctl         # reports WHP availability + a one-step smoke test
```

The ABI mapping and the entry-instruction decoder are covered by
`tests/unit/test_syscall_abi.cpp`.
