// SPDX-License-Identifier: MIT
#include "serial_log.hpp"
#include "../../platform/codex/codex.hpp"
#include "../../platform/irql_guard.hpp"

namespace animus::serial {

namespace {

// 16550 register offsets from the caller's port base.
constexpr u16 UART_DATA         = 0;  // THR/RBR (DLAB=0), DLL (DLAB=1)
constexpr u16 UART_IER          = 1;  // IER (DLAB=0), DLM (DLAB=1)
constexpr u16 UART_FIFO_CTRL    = 2;
constexpr u16 UART_LINE_CTRL    = 3;
constexpr u16 UART_MODEM_CTRL   = 4;
constexpr u16 UART_LINE_STATUS  = 5;

constexpr u8 LSR_THRE = 0x20;  // transmit holding register empty
constexpr u8 LCR_DLAB = 0x80;
constexpr u8 LCR_8N1  = 0x03;

// Bounded THRE wait: long enough for a real UART at any caller baud rate,
// short enough to stay well inside an exit-latency budget.
constexpr u32 TX_POLL_LIMIT = 100000;

u8 Port_In(u16 u16Port) {
    return READ_PORT_UCHAR(reinterpret_cast<PUCHAR>(
        static_cast<ULONG_PTR>(u16Port)));
}

void Port_Out(u16 u16Port, u8 u8Value) {
    WRITE_PORT_UCHAR(reinterpret_cast<PUCHAR>(
        static_cast<ULONG_PTR>(u16Port)), u8Value);
}

// Thunk registered with codex; the callback signature carries no context.
SerialLog* g_pSerial = nullptr;

void Serial_Mirror_Thunk(const char* pszText, unsigned long ulLen) {
    if (g_pSerial != nullptr)
        g_pSerial->Write_Line(pszText, static_cast<u32>(ulLen));
}

void Uart_Init(u16 u16Base, u32 u32Divisor) {
    Port_Out(u16Base + UART_IER, 0x00);                      // no interrupts
    Port_Out(u16Base + UART_LINE_CTRL, LCR_DLAB);            // divisor latch
    Port_Out(u16Base + UART_DATA, static_cast<u8>(u32Divisor & 0xFF));
    Port_Out(u16Base + UART_IER, static_cast<u8>((u32Divisor >> 8) & 0xFF));
    Port_Out(u16Base + UART_LINE_CTRL, LCR_8N1);             // 8N1, DLAB off
    Port_Out(u16Base + UART_FIFO_CTRL, 0xC7);                // enable+clear FIFO
    Port_Out(u16Base + UART_MODEM_CTRL, 0x03);               // DTR | RTS
    (void)Port_In(u16Base + UART_LINE_STATUS);               // clear line status
}

} // namespace

static SerialLog g_oSerialLog;

SerialLog& Serial_Log() { return g_oSerialLog; }

Status SerialLog::Set_Config(const SerialConfig& rCfg) {
    // Unregister the mirror before touching the port so a concurrent codex
    // emit cannot write through a half-initialised UART.
    codex::Set_Serial_Mirror(nullptr);
    g_pSerial = nullptr;

    KIRQL oldIrql = KeGetCurrentIrql();
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    m_oConfig = rCfg;
    KeReleaseSpinLock(&m_oLock, oldIrql);

    if (!rCfg.bEnabled)
        return Status::OK;

    // Reject port bases that cannot hold the six 16550 registers or that
    // overlap the architectural legacy ranges in an impossible way.
    if (rCfg.u16PortBase == 0 || rCfg.u16PortBase > 0xFFF0)
        return Status::FAILED;
    if (rCfg.u32Divisor == 0 || rCfg.u32Divisor > 0xFFFF)
        return Status::FAILED;

    Uart_Init(rCfg.u16PortBase, rCfg.u32Divisor);

    if (rCfg.bMirrorCodex) {
        g_pSerial = this;
        codex::Set_Serial_Mirror(&Serial_Mirror_Thunk);
    }
    return Status::OK;
}

void SerialLog::Write(const char* pszText, u32 u32Len) {
    if (pszText == nullptr || u32Len == 0)
        return;

    const SerialConfig oCfg = m_oConfig;
    if (!oCfg.bEnabled)
        return;

    u64 u64Drops = 0;
    for (u32 i = 0; i < u32Len; ++i) {
        bool bReady = false;
        for (u32 spin = 0; spin < TX_POLL_LIMIT; ++spin) {
            if ((Port_In(oCfg.u16PortBase + UART_LINE_STATUS) & LSR_THRE) != 0) {
                bReady = true;
                break;
            }
        }
        if (!bReady) {
            ++u64Drops;
            break;
        }
        Port_Out(oCfg.u16PortBase + UART_DATA,
                 static_cast<u8>(pszText[i]));
    }

    // See platform/irql_guard.hpp. Write() is codex::Emit's serial mirror,
    // so this can run above DISPATCH_LEVEL - only the trailing stats
    // counter below is skipped; the raw UART I/O above already happened.
    // No ANIMUS_ERR here like the other guards: that routes back through
    // codex::Emit into this same mirror - unbounded recursion.
    if (!irql::Safe_To_Lock()) {
        irql::Note_Unsafe_Irql_Skip();
        return;
    }

    KIRQL oldIrql = KeGetCurrentIrql();
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    ++m_u64Writes;
    m_u64Drops += u64Drops;
    KeReleaseSpinLock(&m_oLock, oldIrql);
}

void SerialLog::Write_Line(const char* pszText, u32 u32Len) {
    Write(pszText, u32Len);
    Write("\r\n", 2);
}

u64 SerialLog::Serial_Writes() const {
    KIRQL oldIrql = KeGetCurrentIrql();
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Writes = m_u64Writes;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Writes;
}

u64 SerialLog::Serial_Drops() const {
    KIRQL oldIrql = KeGetCurrentIrql();
    KeAcquireSpinLock(&m_oLock, &oldIrql);
    const u64 u64Drops = m_u64Drops;
    KeReleaseSpinLock(&m_oLock, oldIrql);
    return u64Drops;
}

} // namespace animus::serial
