# Serial transport

A polled 16550 UART logger. Optional caller configured. Useful when the target
can not host a debugger; a disposable VM a box with no second host or a crash
where only COM1 survives. codex already goes to WinDbg/DbgView so this is a
one way mirror and not a second debug transport.

It keeps only the useful half of a full serial stack:

- polled TX on a standard 16550 UART,
- callerchosen port base and baud divisor,
- an optional mirror of every codex record,
- a one shot `serial write` for a connectivity test.

No interrupts, no DMA, no device enumeration, no baked in port/baud tables.

## Interface

```
AnimusCli serial on <portBase> <divisor> [mirror|nomirror]
AnimusCli serial off
AnimusCli serial stats
AnimusCli serial write <text...>
```

Baud divisor (1.8432 MHz PC clock): `1` = 115200, `2` = 57600, `3` = 38400,
`12` = 9600.

Module `serial::SerialLog` / `Serial_Log()`. IOCTLs `SERIAL_SET`/`_STATS`/
`_WRITE`. C exports `Animus_Set_Serial`/`Query_Serial`/`Write_Serial`.

## Safety

- Off by default; no port is touched until you enable it.
- `Set_Config` (the UART register sequence) runs at PASSIVE from the IOCTL.
  Only TX is callable at raised IRQL, and port I/O is legal at any IRQL, so the
  codex mirror can fire from exit paths.
- `Write` polls `LSR.THRE` with a bound per byte and drops the line (counting
  it) instead of spinning forever when there's no UART.
- No allocation; the mirror formats into fixed stack buffers in codex.

## Limits

- TX only. No RX, no remote debug protocol. It's a log sink.
- One UART at a time; the configured port.
- No loopback self-test; `serial write` is the explicit connectivity check.
- `serial off` puts codex back to debugger-only output.
