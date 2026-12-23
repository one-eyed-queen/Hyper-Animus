// SPDX-License-Identifier: MIT
//
// There is no VMCS here and no code that could create one: the ring -1 layer is
// Microsoft's, and the Intel-vs-AMD question is entirely the host's business.
// This file only creates partitions, maps memory, and runs virtual processors.
//
// The entry points are resolved by name at load time rather than linked, so a
// binary built on one Windows version runs on another and a function that does
// not exist is a null pointer rather than an import-time failure.
#include "whp_transport.hpp"

#if defined(_WIN32)

#include "whp_log.hpp"
#include "win_proc.hpp"

namespace animus::whp {
namespace {

// --- Resolved entry points (real WHP ABI, WinHvPlatform) -------------------
HRESULT (WINAPI* g_pWHvCreatePartition)(WHV_PARTITION_HANDLE*);
HRESULT (WINAPI* g_pWHvSetupPartition)(WHV_PARTITION_HANDLE);
HRESULT (WINAPI* g_pWHvDeletePartition)(WHV_PARTITION_HANDLE);
HRESULT (WINAPI* g_pWHvSetPartitionProperty)(WHV_PARTITION_HANDLE, WHV_PARTITION_PROPERTY_CODE, const void*, UINT32);
HRESULT (WINAPI* g_pWHvCreateVirtualProcessor)(WHV_PARTITION_HANDLE, UINT32, UINT32);
HRESULT (WINAPI* g_pWHvDeleteVirtualProcessor)(WHV_PARTITION_HANDLE, UINT32);
HRESULT (WINAPI* g_pWHvRunVirtualProcessor)(WHV_PARTITION_HANDLE, UINT32, void*, UINT32);
HRESULT (WINAPI* g_pWHvMapGpaRange)(WHV_PARTITION_HANDLE, void*, WHV_GUEST_PHYSICAL_ADDRESS, UINT64, WHV_MAP_GPA_RANGE_FLAGS);
HRESULT (WINAPI* g_pWHvUnmapGpaRange)(WHV_PARTITION_HANDLE, WHV_GUEST_PHYSICAL_ADDRESS, UINT64);
HRESULT (WINAPI* g_pWHvGetVirtualProcessorRegisters)(WHV_PARTITION_HANDLE, UINT32, const WHV_REGISTER_NAME*, UINT32, WHV_REGISTER_VALUE*);
HRESULT (WINAPI* g_pWHvSetVirtualProcessorRegisters)(WHV_PARTITION_HANDLE, UINT32, const WHV_REGISTER_NAME*, UINT32, const WHV_REGISTER_VALUE*);

bool g_bResolved = false;

struct Import {
    const char* pszName;
    void** ppSlot;
};

const Import g_aImports[] = {
    { "WHvCreatePartition",              reinterpret_cast<void**>(&g_pWHvCreatePartition) },
    { "WHvSetupPartition",               reinterpret_cast<void**>(&g_pWHvSetupPartition) },
    { "WHvDeletePartition",              reinterpret_cast<void**>(&g_pWHvDeletePartition) },
    { "WHvSetPartitionProperty",         reinterpret_cast<void**>(&g_pWHvSetPartitionProperty) },
    { "WHvCreateVirtualProcessor",       reinterpret_cast<void**>(&g_pWHvCreateVirtualProcessor) },
    { "WHvDeleteVirtualProcessor",       reinterpret_cast<void**>(&g_pWHvDeleteVirtualProcessor) },
    { "WHvRunVirtualProcessor",          reinterpret_cast<void**>(&g_pWHvRunVirtualProcessor) },
    { "WHvMapGpaRange",                  reinterpret_cast<void**>(&g_pWHvMapGpaRange) },
    { "WHvUnmapGpaRange",                reinterpret_cast<void**>(&g_pWHvUnmapGpaRange) },
    { "WHvGetVirtualProcessorRegisters", reinterpret_cast<void**>(&g_pWHvGetVirtualProcessorRegisters) },
    { "WHvSetVirtualProcessorRegisters", reinterpret_cast<void**>(&g_pWHvSetVirtualProcessorRegisters) },
};

} // namespace

bool Whp_Available() {
    // The only honest way to find out is to look: the API is present on Windows
    // 10 and later and absent elsewhere. A feature check on the build's own
    // target version would be wrong on a Win10 box running a Win7-targeted build.
    return Ok(Whp_Transport_Resolve());
}

Result Whp_Transport_Resolve() {
    if (g_bResolved) {
        return Result::OK;
    }
    for (const Import& oImport : g_aImports) {
        if (!Win_Get_Proc(oImport.pszName, oImport.ppSlot)) {
            WHP_LOGE("transport", "required entry point '%s' is missing; this "
                                  "Windows build does not provide WHP", oImport.pszName);
            *oImport.ppSlot = nullptr;
            return Result::NOSYS;
        }
    }
    g_bResolved = true;
    return Result::OK;
}

Result Whp_Create(WhpPartition* pPart, u32 u32VcpuCount) {
    if (pPart == nullptr) {
        return Result::INVALID;
    }
    *pPart = WhpPartition{};

    if (Result eResolve = Whp_Transport_Resolve(); Failed(eResolve)) {
        return eResolve;
    }

    if (FAILED(g_pWHvCreatePartition(&pPart->hHandle)) || pPart->hHandle == nullptr) {
        return Result::NOSYS;
    }

    // The processor count is a partition property and has to be set before any
    // virtual processor is created; setting it afterwards is rejected.
    WHV_PARTITION_PROPERTY oProp{};
    oProp.ProcessorCount = u32VcpuCount;
    if (FAILED(g_pWHvSetPartitionProperty(pPart->hHandle, WHvPartitionPropertyCodeProcessorCount,
                                          &oProp, sizeof(oProp)))) {
        Whp_Destroy(pPart);
        return Result::FAULT;
    }

    if (FAILED(g_pWHvSetupPartition(pPart->hHandle))) {
        Whp_Destroy(pPart);
        return Result::FAULT;
    }

    for (u32 i = 0; i < u32VcpuCount; ++i) {
        if (FAILED(g_pWHvCreateVirtualProcessor(pPart->hHandle, i, 0))) {
            Whp_Destroy(pPart);
            return Result::FAULT;
        }
    }

    pPart->u32VcpuCount = u32VcpuCount;
    WHP_LOGI("transport", "partition created with %u virtual processors", u32VcpuCount);
    return Result::OK;
}

void Whp_Destroy(WhpPartition* pPart) {
    if (pPart == nullptr || pPart->hHandle == nullptr) {
        return;
    }
    for (u32 i = 0; i < pPart->u32VcpuCount; ++i) {
        (void)g_pWHvDeleteVirtualProcessor(pPart->hHandle, i);
    }
    (void)g_pWHvDeletePartition(pPart->hHandle);
    pPart->hHandle = nullptr;
    pPart->u32VcpuCount = 0;
}

Result Whp_Map(WhpPartition* pPart, void* pHost, u64 u64Gpa, u64 u64Size, u32 uPerm) {
    if (pPart == nullptr || pPart->hHandle == nullptr) {
        return Result::INVALID;
    }
    WHV_MAP_GPA_RANGE_FLAGS eFlags = WHvMapGpaRangeFlagNone;
    if (uPerm & WHP_PERM_READ)  eFlags = static_cast<WHV_MAP_GPA_RANGE_FLAGS>(eFlags | WHvMapGpaRangeFlagRead);
    if (uPerm & WHP_PERM_WRITE) eFlags = static_cast<WHV_MAP_GPA_RANGE_FLAGS>(eFlags | WHvMapGpaRangeFlagWrite);
    if (uPerm & WHP_PERM_EXEC)  eFlags = static_cast<WHV_MAP_GPA_RANGE_FLAGS>(eFlags | WHvMapGpaRangeFlagExecute);

    if (FAILED(g_pWHvMapGpaRange(pPart->hHandle, pHost, u64Gpa, u64Size, eFlags))) {
        return Result::FAULT;
    }
    return Result::OK;
}

Result Whp_Unmap(WhpPartition* pPart, u64 u64Gpa, u64 u64Size) {
    if (pPart == nullptr || pPart->hHandle == nullptr) {
        return Result::INVALID;
    }
    if (FAILED(g_pWHvUnmapGpaRange(pPart->hHandle, u64Gpa, u64Size))) {
        return Result::FAULT;
    }
    return Result::OK;
}

Result Whp_Run(WhpPartition* pPart, u32 u32Vcpu, WhpExit* pOutExit) {
    if (pPart == nullptr || pPart->hHandle == nullptr || pOutExit == nullptr) {
        return Result::INVALID;
    }
    *pOutExit = WhpExit{};
    // One call. There is no VMCS, no VMLAUNCH, no VMREAD: guest re-entry is a
    // Win32 API call from Ring 3, which is the whole point of the WHP model.
    if (FAILED(g_pWHvRunVirtualProcessor(pPart->hHandle, u32Vcpu, &pOutExit->oContext,
                                         static_cast<UINT32>(sizeof(pOutExit->oContext))))) {
        return Result::FAULT;
    }
    return Result::OK;
}

Result Whp_Get_Reg(WhpPartition* pPart, u32 u32Vcpu, int iReg, WHV_REGISTER_VALUE* pOut) {
    if (pPart == nullptr || pPart->hHandle == nullptr || pOut == nullptr) {
        return Result::INVALID;
    }
    const WHV_REGISTER_NAME eName = static_cast<WHV_REGISTER_NAME>(iReg);
    if (FAILED(g_pWHvGetVirtualProcessorRegisters(pPart->hHandle, u32Vcpu, &eName, 1, pOut))) {
        return Result::FAULT;
    }
    return Result::OK;
}

Result Whp_Set_Reg(WhpPartition* pPart, u32 u32Vcpu, int iReg, const WHV_REGISTER_VALUE* pIn) {
    if (pPart == nullptr || pPart->hHandle == nullptr || pIn == nullptr) {
        return Result::INVALID;
    }
    const WHV_REGISTER_NAME eName = static_cast<WHV_REGISTER_NAME>(iReg);
    if (FAILED(g_pWHvSetVirtualProcessorRegisters(pPart->hHandle, u32Vcpu, &eName, 1, pIn))) {
        return Result::FAULT;
    }
    return Result::OK;
}

const char* Whp_Exit_Reason_Name(WHV_RUN_VP_EXIT_REASON eReason) {
    switch (eReason) {
    case WHvRunVpExitReasonNone:                   return "none";
    case WHvRunVpExitReasonMemoryAccess:           return "memory access";
    case WHvRunVpExitReasonX64IoPortAccess:        return "I/O port";
    case WHvRunVpExitReasonUnrecoverableException: return "unrecoverable exception";
    case WHvRunVpExitReasonInvalidVpRegisterValue: return "invalid register";
    case WHvRunVpExitReasonUnsupportedFeature:     return "unsupported feature";
    case WHvRunVpExitReasonX64InterruptWindow:     return "interrupt window";
    case WHvRunVpExitReasonX64Halt:                return "halt";
    case WHvRunVpExitReasonX64ApicEoi:             return "APIC EOI";
    case WHvRunVpExitReasonX64MsrAccess:           return "MSR access";
    case WHvRunVpExitReasonX64Cpuid:               return "CPUID";
    case WHvRunVpExitReasonException:              return "exception";
    case WHvRunVpExitReasonCanceled:               return "cancelled";
    default:                                       return "unknown";
    }
}

} // namespace animus::whp

#endif // _WIN32
