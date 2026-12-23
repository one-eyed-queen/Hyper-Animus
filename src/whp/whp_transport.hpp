// SPDX-License-Identifier: MIT
//
// The Windows Hypervisor Platform transport - driverless ring -1.
//
// WHP is how a user-mode process becomes a hypervisor *client*. It is the
// supported path to ring -1 on Windows without a signed driver, and it is what
// the WinVisor project demonstrates end to end.
//
// What this cannot do: it cannot influence anything the guest observes about the
// hardware. There is no CPUID interception, no MSR interception, no second-level
// paging control - all of that belongs to the hypervisor underneath, which on
// Windows is Hyper-V or the VBS hypervisor. A process using WHP gets a virtual
// machine; it does not get a hypervisor it can modify. That is the opposite
// trade from the kernel backends (arch/intel, arch/amd), which own ring -1 but
// need a driver. Both ship in one tree on purpose.
#pragma once

#include "../shared/types.hpp"
#include "whp_result.hpp"

#if defined(_WIN32)

#include <windows.h>
#include <winhvplatform.h>

namespace animus::whp {

// Permissions for a GPA range mapping.
enum WhpPerm : u32 {
    WHP_PERM_NONE  = 0,
    WHP_PERM_READ  = 1u << 0,
    WHP_PERM_WRITE = 1u << 1,
    WHP_PERM_EXEC  = 1u << 2,
    WHP_PERM_RWX   = (1u << 0) | (1u << 1) | (1u << 2),
};

struct WhpPartition {
    WHV_PARTITION_HANDLE hHandle = nullptr;
    u32 u32VcpuCount = 0;
};

// A run-virtual-processor exit, in WHP's own shape.
struct WhpExit {
    WHV_RUN_VP_EXIT_CONTEXT oContext{};
};

// True if this host provides WHP at all.
bool Whp_Available();

// Resolve the entry points. Idempotent; safe to call before every use.
Result Whp_Transport_Resolve();

// Create a partition with u32VcpuCount virtual processors.
Result Whp_Create(WhpPartition* pPart, u32 u32VcpuCount);

// Tear down a partition and its virtual processors. Safe on a zeroed struct.
void Whp_Destroy(WhpPartition* pPart);

// Map host memory into the guest's address space.
Result Whp_Map(WhpPartition* pPart, void* pHost, u64 u64Gpa, u64 u64Size, u32 uPerm);

// Unmap a guest range.
Result Whp_Unmap(WhpPartition* pPart, u64 u64Gpa, u64 u64Size);

// Run one virtual processor until it exits.
Result Whp_Run(WhpPartition* pPart, u32 u32Vcpu, WhpExit* pOutExit);

// Read / write a guest register (reg is a WHV_REGISTER_NAME value).
Result Whp_Get_Reg(WhpPartition* pPart, u32 u32Vcpu, int iReg, WHV_REGISTER_VALUE* pOut);
Result Whp_Set_Reg(WhpPartition* pPart, u32 u32Vcpu, int iReg, const WHV_REGISTER_VALUE* pIn);

// Name a WHP exit reason. Never null.
const char* Whp_Exit_Reason_Name(WHV_RUN_VP_EXIT_REASON eReason);

} // namespace animus::whp

#endif // _WIN32
