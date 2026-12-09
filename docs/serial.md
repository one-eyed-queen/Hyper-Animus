# Serial transport

A polled 16550 UART logger. Optional, you configure it. Handy when the target
can't host a debugger - a throwaway VM, a box with no second machine to hang off
it, or a crash where COM1 is about the only thing still breathing. codex already
talks to WinDbg/DbgView, so think of this as a one-way mirror, not a second
debug transport. It doesn't talk back.

Only kept the half of a serial stack that's actually useful here:

- polled TX on a bog-standard 16550,
- port base and baud divisor you pick,
- an optional mirror of every codex record,
- a one-shot `serial write` so you can check the wire's alive.

No interrupts, no DMA, no device enumeration, and no baked-in port/baud tables.

## Interface

```
AnimusCli serial on <portBase> <divisor> [mirror|nomirror]
AnimusCli serial off
AnimusCli serial stats
AnimusCli serial write <text...>
```

Baud divisor off the 1.8432 MHz PC clock: `1` = 115200, `2` = 57600, `3` =
38400, `12` = 9600.

Module `serial::SerialLog` / `Serial_Log()`. IOCTLs `SERIAL_SET` / `_STATS` /
`_WRITE`. C exports `Animus_Set_Serial` / `Query_Serial` / `Write_Serial`.

## Safety

- Off by default. No port gets poked until you say so.
- `Set_Config` (that's the UART register dance) runs at PASSIVE from the IOCTL.
  Only TX is callable at raised IRQL, and port I/O is legal at any IRQL anyway,
  so the codex mirror can fire from the exit paths no problem.
- `Write` polls `LSR.THRE` with a bound per byte and just drops the line
  (counting it) instead of spinning forever when there's no UART listening.
- No allocation. The mirror formats into fixed stack buffers over in codex.

## Limits

- TX only. No RX, no remote-debug protocol. It is a log sink, full stop.
- One UART at a time, whichever you configured.
- No loopback self-test. `serial write` is the connectivity check, use that.
- `serial off` and codex goes back to debugger-only output.
