// SPDX-License-Identifier: MIT
#include "syscall_scrub.hpp"
#include "../../platform/memory/guest_va.hpp"
#include "../../platform/codex/codex.hpp"

namespace animus::evade {

bool SyscallScrub::Has_Class_Scrub(u64 u64Arg0) {
    return u64Arg0 == SYSTEM_INFO_CLASS_KERNEL_DEBUGGER ||
           u64Arg0 == SYSTEM_INFO_CLASS_CODE_INTEGRITY;
}

Status SyscallScrub::Scrub(const emulate::AfterScrubPending& rPending) {
    switch (rPending.u64Arg0) {
    case SYSTEM_INFO_CLASS_KERNEL_DEBUGGER: return Scrub_Kernel_Debugger(rPending);
    case SYSTEM_INFO_CLASS_CODE_INTEGRITY:  return Scrub_Code_Integrity(rPending);
    default:                                return Status::NOT_SUPPORTED;
    }
}

// SYSTEM_KERNEL_DEBUGGER_INFORMATION is two BOOLEANs:
//   BOOLEAN KernelDebuggerEnabled;
//   BOOLEAN KernelDebuggerNotPresent;
// Writing {0x00, 0x01} reports "not enabled, not present" - the honest
// opposite of zero-filling, which would report "not enabled, IS present".
Status SyscallScrub::Scrub_Kernel_Debugger(const emulate::AfterScrubPending& rPending) {
    if (rPending.u64OutPtr == 0 || rPending.u64OutLen < 2) return Status::FAILED;

    const u8 au8Clean[2] = { 0x00, 0x01 };
    if (!animus::mem::Write_Guest_Virtual(rPending.u64Cr3, rPending.u64OutPtr,
                                          au8Clean, sizeof(au8Clean)))
        return Status::FAILED;
    return Status::OK;
}

// SYSTEM_CODEINTEGRITY_INFORMATION is {ULONG Length; ULONG
// CodeIntegrityOptions;}. Unlike the kernel-debugger case this can't be
// a fixed clean value - CodeIntegrityOptions carries bits unrelated to
// this hypervisor (e.g. CODEINTEGRITY_OPTION_ENABLED, which legitimately
// varies by system and isn't this module's business to fake) alongside
// the two this scrub cares about. Read-modify-write: clear only
// TESTSIGN/HVCI_KMCI_ENABLED, leave everything else exactly as the real
// syscall reported it.
Status SyscallScrub::Scrub_Code_Integrity(const emulate::AfterScrubPending& rPending) {
    if (rPending.u64OutPtr == 0 || rPending.u64OutLen < 8) return Status::FAILED;

    u32 au32Info[2] = {};   // { Length, CodeIntegrityOptions }
    if (!animus::mem::Read_Guest_Virtual(rPending.u64Cr3, rPending.u64OutPtr,
                                         au32Info, sizeof(au32Info)))
        return Status::FAILED;

    au32Info[1] &= ~(CODEINTEGRITY_OPTION_TESTSIGN | CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED);

    if (!animus::mem::Write_Guest_Virtual(rPending.u64Cr3, rPending.u64OutPtr,
                                          au32Info, sizeof(au32Info)))
        return Status::FAILED;
    return Status::OK;
}

} // namespace animus::evade
