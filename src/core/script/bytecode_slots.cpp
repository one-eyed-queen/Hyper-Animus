// SPDX-License-Identifier: MIT
#include "bytecode_slots.hpp"
#ifdef _KERNEL_MODE
// No <cstring> in the kernel TU: the desktop vcruntime.h it pulls in
// collides with the WDK's km\crt headers under /WX (C4083 + C4005 chain).
// RtlCopyMemory is the same operation without the CRT header.
#else
#include <cstring>
#endif

namespace animus::script {

int BytecodeSlots::Install(u32 u32TriggerKind, u32 u32TriggerParam,
                           const u8* pProgram, u32 u32Size) {
    if (!pProgram || u32Size == 0 || u32Size > ANIMUS_BYTECODE_MAX_SIZE)
        return -1;

    // Replace existing program for the same trigger, or find a free slot
    int iFree = -1;
    for (u32 i = 0; i < MAX_BYTECODE_SLOTS; ++i) {
        if (m_aSlots[i].bUsed &&
            m_aSlots[i].u32TriggerKind == u32TriggerKind &&
            m_aSlots[i].u32TriggerParam == u32TriggerParam) {
            iFree = static_cast<int>(i);
            break;
        }
        if (!m_aSlots[i].bUsed && iFree < 0)
            iFree = static_cast<int>(i);
    }
    if (iFree < 0) return -1;

    auto& rSlot = m_aSlots[iFree];
    rSlot.u32TriggerKind  = u32TriggerKind;
    rSlot.u32TriggerParam = u32TriggerParam;
    rSlot.u32Size         = u32Size;
#ifdef _KERNEL_MODE
    RtlCopyMemory(rSlot.aProgram, pProgram, u32Size);
#else
    memcpy(rSlot.aProgram, pProgram, u32Size);
#endif
    rSlot.bUsed = true;
    return iFree;
}

bool BytecodeSlots::Remove(u32 u32TriggerKind, u32 u32TriggerParam) {
    for (u32 i = 0; i < MAX_BYTECODE_SLOTS; ++i) {
        if (m_aSlots[i].bUsed &&
            m_aSlots[i].u32TriggerKind == u32TriggerKind &&
            m_aSlots[i].u32TriggerParam == u32TriggerParam) {
            m_aSlots[i].bUsed = false;
            return true;
        }
    }
    return false;
}

bool BytecodeSlots::Try_Run(u32 u32TriggerKind, u32 u32TriggerParam,
                            const BytecodeContext& rCtx) {
    for (u32 i = 0; i < MAX_BYTECODE_SLOTS; ++i) {
        if (!m_aSlots[i].bUsed) continue;
        if (m_aSlots[i].u32TriggerKind != u32TriggerKind) continue;
        if (m_aSlots[i].u32TriggerParam != u32TriggerParam) continue;

        u64 u64Result = 0;
        const Status e = Execute(m_aSlots[i].aProgram, m_aSlots[i].u32Size,
                                 rCtx, &u64Result);
        if (e == Status::OK && u64Result == 0)
            return false;   // program says swallow
    }
    return true;   // no match, or all matched programs said pass
}

static BytecodeSlots s_oSlots;
BytecodeSlots& Bytecode_Slots() { return s_oSlots; }

} // namespace animus::script
