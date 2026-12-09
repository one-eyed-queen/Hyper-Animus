// SPDX-License-Identifier: MIT
//
// optional serial transport: a polled 16550-compatible UART
// logger, the driver-side answer to the hv-src fork's kdserial transport.
//
// the fork had a whole kernel-debug serial stack (SoC UART tables, DMA,
// interrupt RX). we keep the one bit that's useful to an exit-path hv:
// caller-configured, polled TX on a plain COM port, mirroring the codex
// log so you still get diagnostics on a box that can't run WinDbg. no
// interrupts, no DMA, no enumeration, no baked-in port/baud tables.
//
// Set_Config is the only init path, runs at PASSIVE via IOCTL. Write()
// polls LSR.THRE with a bound and drops (counting it) instead of spinning
// forever when there's no UART. port I/O is legal at any IRQL so the codex
// mirror can fire from exit paths.

#pragma once

#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::serial {

constexpr u32 ANIMUS_SERIAL_WRITE_MAX = 128;

struct SerialConfig {
    bool bEnabled     = false;
    bool bMirrorCodex = true;   // forward every codex record to the UART
    u16  u16PortBase  = 0x3F8;  // COM1
    u16  _pad         = 0;
    u32  u32Divisor   = 1;      // 115200 baud @ 1.8432 MHz
};

class SerialLog {
public:
    // Replace the configuration. Enabling initialises the UART (IER=0,
    // DLAB divisor, 8N1, FIFO, DTR/RTS) and, when requested, registers the
    // codex mirror. Disabling unregisters the mirror first.
    Status Set_Config(const SerialConfig& rCfg);

    const SerialConfig& Get_Config() const { return m_oConfig; }

    // Best-effort transmit. Safe at any IRQL; bounded THRE polling.
    void Write(const char* pszText, u32 u32Len);

    // Called from the codex emit path when mirroring is enabled.
    void Write_Line(const char* pszText, u32 u32Len);

    u64 Serial_Writes() const;
    u64 Serial_Drops() const;

private:
    SerialConfig m_oConfig = {};
    mutable KSPIN_LOCK   m_oLock   = {};
    u64          m_u64Writes = 0;
    u64          m_u64Drops  = 0;
};

SerialLog& Serial_Log();

} // namespace animus::serial
