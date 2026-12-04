# Examples

Small programs that drive the driver through the C client library. Each one
links `Animus.lib` and includes `animus_client.hpp` (both come out of the
`AnimusDll` build). The driver has to be loaded and you have to run these
elevated, same as the CLI.

Build one with the x64 Native Tools prompt, e.g.:

```bat
cl /EHsc /I..\src\dll ping_status.c ..\x64\Debug\Animus.lib
```

- `ping_status.c`: check the driver is alive, print status, start and stop.
- `hw_breakpoint.c`: set a conditional hardware breakpoint on every core.
- `syscall_trace.c`: turn on the syscall hook and drain the trace ring.

Return codes from every export: `0` ok, `-1` Win32 error (`GetLastError()`),
`-2` the driver rejected it, `-3` short/garbled reply (usually a DLL/driver
version mismatch). Payload structs live in `src/driver/ioctl.hpp`.
