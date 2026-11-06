// SPDX-License-Identifier: MIT
//
// per-LP debugger state and halt/resume protocol.
//
// When the debugger breaks (e.g. user-mode issues IOCTL_DEBUG_BREAK), all
// guest LPs are frozen by NMI broadcast. Each LP spins in VMX-root/SVM-host
// checking its HaltedTask slot. The controlling core (or user-mode via IOCTL)
// can dispatch tasks to halted LPs (set MSR bitmap, change exception bitmap,
// flip intercepts) before issuing IOCTL_DEBUG_CONTINUE to resume all.
//
// Paraphrase of the HyperDbg halted-core pattern (GPL-3); our implementation
// is original.
#pragma once

#include <ntddk.h>
#include "../../shared/types.hpp"
#include "../../shared/status.hpp"

namespace animus::debug {

// this previously declared SET_MSR_READ/WRITE,
// CLEAR_MSR_READ/WRITE, CLEAR_EXCEPTION_BIT and TEST, none of which had
// a case in either backend's halted-task switch (they fell through to
// default, silently did nothing, and were still reported "done") - and
// none of which any IOCTL ever dispatches, since Dispatch_Task/
// Broadcast_Task aren't wired to the driver surface yet either. Trimmed
// to exactly the tasks that are implemented; extend both together
// (enum value + switch case in vmx_backend.cpp/svm_backend.cpp + the
// IOCTL that calls Dispatch_Task) when a real caller needs more.
//
// SINGLE_STEP is shaped differently from the other two: it doesn't
// Complete_Task while still halted, it arms RFLAGS.TF and releases the
// LP for exactly one guest instruction. See Report_Stop/Wait_For_Stop
// below for how the caller learns the step actually landed.
enum class HaltedTask : u32 {
    NONE                  = 0,
    SET_EXCEPTION_BITMAP  = 1,
    INVALIDATE_EPT        = 2,
    SINGLE_STEP           = 3,
};

// What woke Wait_For_Stop.
enum class StopReason : u32 {
    NONE        = 0,
    MANUAL      = 1,   // Break_All() - a GDB Ctrl-C or plain IOCTL_DEBUG_BREAK
    SINGLE_STEP = 2,
};

// u64Rip/u64Cr3 are only meaningful for SINGLE_STEP - captured straight
// from the VMCS/VMCB at the #DB that ended the step. MANUAL doesn't know
// them (Break_All() runs on whatever LP issued the IOCTL, not the one
// that stopped); the caller follows up with GET_TRAP_FRAME.
struct StopInfo {
    u32        u32CoreId;
    StopReason eReason;
    u64        u64Rip;
    u64        u64Cr3;
};

struct HaltedTaskSlot {
    volatile u32  u32Ready;
    HaltedTask    eTask;
    u64           u64Param;
    volatile u32  u32Done;
};

struct LpDebugState {
    u32              u32CoreId;
    volatile u32     u32Halted;
    u64              u64HaltStartTick;   // KeQueryInterruptTime() at halt
    HaltedTaskSlot   oTask;
};

static constexpr u32 MAX_LP_COUNT = 256;

// if nobody calls Continue_All within this
// window (e.g. the control thread crashed or the user forgot), each
// halted LP self-resumes rather than freezing the system forever.
// 100ns units (KeQueryInterruptTime), so this is 30 seconds.
static constexpr u64 HALT_TIMEOUT_100NS = 30ull * 10'000'000ull;

class DebugController {
public:
    Status Init(u32 u32LpCount);
    void   Destroy();

    // Break all guest LPs except the caller - sends NMI to every other LP,
    // which will spin in the exit handler's halt check. Called from
    // PASSIVE_LEVEL (IOCTL context).
    //
    // this driver virtualizes the whole running OS, so
    // the thread that calls Break_All() is itself guest code on some LP.
    // Halting every LP including the caller's own means that LP's next
    // VM-exit (even just a timer interrupt) finds its own halted flag set
    // and spins forever right alongside everyone else - at which point no
    // LP is left running Windows to ever service the IOCTL_DEBUG_CONTINUE
    // that would release them. The caller's LP is the control processor:
    // it stays unhalted so the debugger's own IOCTL path keeps working.
    Status Break_All();

    // Continue all halted LPs - releases the spin loop.
    void   Continue_All();

    // Per-LP continue, used by the exit handler's own failsafe timeout.
    void   Continue_One(u32 u32CoreId);

    // Query whether the debugger is currently in break state.
    bool   Is_Broken() const { return m_u32Broken != 0; }

    // Dispatch a task to a specific halted LP. The LP executes it on its
    // next spin iteration and sets u32Done. Caller spins on u32Done.
    Status Dispatch_Task(u32 u32CoreId, HaltedTask eTask, u64 u64Param);

    // Broadcast a task to ALL halted LPs.
    Status Broadcast_Task(HaltedTask eTask, u64 u64Param);

    // Called from the exit handler's spin loop on every iteration.
    // Returns the task to execute (NONE if nothing pending).
    HaltedTaskSlot* Check_Task(u32 u32CoreId);

    // Mark a task as done (called by exit handler after executing it).
    void Complete_Task(u32 u32CoreId);

    // Per-LP state accessor for the exit handler's halt check.
    LpDebugState* Get_State(u32 u32CoreId);

    // Record the most recent stop and wake whoever's in Wait_For_Stop.
    // Callable up to DISPATCH_LEVEL - the #DB single-step handler calls
    // this from the exit path, same IRQL ceiling as everything else there.
    void Report_Stop(u32 u32CoreId, StopReason eReason, u64 u64Rip, u64 u64Cr3);

    // Blocks for the next Report_Stop. u32TimeoutMs == 0 waits forever.
    // PASSIVE_LEVEL only - this is the WAIT_EVENT IOCTL thread blocking,
    // not exit-path code.
    Status Wait_For_Stop(StopInfo& rOut, u32 u32TimeoutMs);

private:
    LpDebugState* m_aStates    = nullptr;
    u32           m_u32LpCount = 0;
    volatile u32  m_u32Broken  = 0;

    KEVENT        m_oStopEvent = {};
    StopInfo      m_oLastStop  = {};
    KSPIN_LOCK    m_oStopLock  = {};
};

// Singleton - initialized alongside Yggdrasil.
DebugController& Debug_Ctrl();

} // namespace animus::debug
