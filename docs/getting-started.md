# Getting started

From a fresh checkout to a virtualized test box in five steps.

> Use a test machine. A VM with nested virtualization turned on (VMware:
> "Virtualize Intel VT-x/EPT or AMD-V/RVI"; Hyper-V: `Set-VMProcessor
> -ExposeVirtualizationExtensions $true`) or a spare physical box. Not your
> daily driver: a bug here is a bugcheck.

## 1. Build

You need Visual Studio 2022 and the matching WDK (10.0.22621 or newer). From
an **x64 Native Tools Command Prompt for VS 2022**:

```bat
scripts\build.bat Debug
```

Output lands in `x64\Debug\`:

| file | what |
|---|---|
| `Animus\Animus.sys` | the driver, both vendors in one binary |
| `Animus.dll` + `Animus.lib` | the C client library |
| `AnimusCli.exe` | standalone CLI, doesn't need the DLL |

No WDK handy? `python scripts/check_structure.py` runs the static sanity
checks (delimiter balance, backend ordering) on any machine.
`python scripts/check_style.py` checks naming (see
[CODING_STYLE.md](CODING_STYLE.md)) the same way.

The driver itself (Animus.sys) only builds via VS + WDK - see
`src/driver/Animus.vcxproj`. The user-mode pieces (DLL, CLI, the GDB
stub, trace tools, the Lua plugin host, the TUI launcher) also build via
`premake5 vs2022` (or `vs2019`/`vs2026`, whichever your premake5
supports) or plain CMake (`CMakeLists.txt` at the repo root) if you'd
rather not touch the WDK for those.

## 2. Get the test machine ready

64-bit Windows only loads signed drivers. For dev, pick one:

| option | how | notes |
|---|---|---|
| test-signing | `bcdedit /set testsigning on`, reboot | persistent, puts a watermark on the desktop |
| one-boot bypass | F8 / Advanced Startup -> disable driver signature enforcement | reverts next boot |
| real signature | attestation / WHQL signing | for anything you hand out |

Then turn off whatever already owns Ring -1, or `start` won't work:

- Settings -> Device security -> Core isolation -> Memory integrity: Off
- Credential Guard, the Hyper-V role, WSL2, Windows Sandbox: off for bring up

`AnimusCli status` flags the `nested-HV` condition if something else is still
sitting under the OS.

## 3. Load it

As Administrator:

```bat
scripts\load.bat                 :: or: scripts\load.bat C:\path\to\Animus.sys
AnimusCli ping
AnimusCli status
```

Loading never fails because virtualization isn't available; the driver
stays loaded, logs why and `status` tells you. Logs go to DbgView (enable
Capture Kernel and Verbose Kernel Output) or WinDbg; filter on `[Animus]`.

## 4. First session

```bat
AnimusCli start                  :: virtualize every LP, rolls back if any fail
AnimusCli selftest               :: driver side smoke checks
AnimusCli exitstats 0            :: VM-exit counters for LP 0
AnimusCli exittrace on all
AnimusCli exittrace drain 20     :: last 20 exits: reason, RIP, CR3, PID, core
AnimusCli layers                 :: which optional layers are on
AnimusCli stop
```

Something debugger shaped: break on execution of an address on every core,
but only when `rcx` is 0x10:

```bat
AnimusCli hwbp set 0 exec 1 0xfffff80012345678 all "rcx == 0x10"
AnimusCli hwbp list
AnimusCli hwbp clear 0 all
```

Trace every syscall the guest makes:

```bat
AnimusCli syscall on
AnimusCli syscall log 50
AnimusCli syscall off
```

## 5. Unload

```bat
AnimusCli stop
scripts\unload.bat
```

Iterating on driver code? `scripts\reload.bat Debug` rebuilds, unloads and
reloads in one shot.

## Next

- Every command: [cli-reference](cli-reference.md)
- Your own tooling: [c-api](c-api.md)
- When it breaks: [troubleshooting](troubleshooting.md)
