// SPDX-License-Identifier: MIT
//
// Kernel-side storage for installed bytecode programs. Up to 16 programs
// can be installed simultaneously, each bound to a trigger. The exit
// handler calls Try_Run() on every event; matching programs execute and
// their RET result (nonzero = pass, zero = swallow) gates whether the
// event propagates to user mode.
#pragma once

#include "bytecode.hpp"
#include "../../shared/types.hpp"

namespace animus::script {

constexpr u32 MAX_BYTECODE_SLOTS = 16;

struct BytecodeSlot {
    bool bUsed            = false;
    u32  u32TriggerKind   = 0;
    u32  u32TriggerParam  = 0;
    u32  u32Size          = 0;
    u8   aProgram[ANIMUS_BYTECODE_MAX_SIZE];
};

class BytecodeSlots {
public:
    // Install a program. Returns the slot index on success, -1 on failure
    // (all slots full, or program too large).
    int Install(u32 u32TriggerKind, u32 u32TriggerParam,
                const u8* pProgram, u32 u32Size);

    // Remove a program by trigger match. Returns true if one was found.
    bool Remove(u32 u32TriggerKind, u32 u32TriggerParam);

    // Run all matching programs for the given trigger. Returns true if
    // the event should propagate (no program matched, or at least one
    // returned nonzero). Returns false if a matching program returned 0
    // (swallow the event).
    bool Try_Run(u32 u32TriggerKind, u32 u32TriggerParam,
                 const BytecodeContext& rCtx);

private:
    BytecodeSlot m_aSlots[MAX_BYTECODE_SLOTS] = {};
};

BytecodeSlots& Bytecode_Slots();

} // namespace animus::script
