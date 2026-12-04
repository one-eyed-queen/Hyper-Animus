// SPDX-License-Identifier: MIT
//
// top-level engine lifecycle.
//
// The Animus class owns the single backend instance and the per-LP Vcpu array.
// Lifecycle:
//   Init()  - detect vendor, probe hardware support, allocate Vcpu array
//   Start() - broadcast DPC: Enable_On_Cpu + Setup_Vcpu on every LP, then Run
//   Stop()  - broadcast DPC: Disable_On_Cpu on every LP, free Vcpu resources
//
// Yggdrasil() returns the single driver-lifetime instance.
#pragma once

#include "../shared/status.hpp"
#include "../shared/vendor_id.hpp"
#include "../shared/types.hpp"

namespace animus {

class IVirtualization;
struct Vcpu;

class Animus {
public:
    // Returns Status::OK or a diagnostic code. Safe to call at PASSIVE_LEVEL.
    Status Init();

    // Brings up the hypervisor on every logical processor.
    // Returns Status::OK only if all LPs succeeded.
    Status Start();

    // Tears down the hypervisor on every LP.
    // Safe to call even if Start() was never called or failed partway.
    void Stop();

    Vendor Current_Vendor() const { return m_eVendor; }
    u32    Lp_Count()       const { return m_cLps;    }
    bool   Is_Running()     const { return m_bRunning; }

    Vcpu* Get_Vcpu(u32 u32Index);
    IVirtualization* Backend() { return m_pBackend; }

private:
    static Status Dpc_Enable(u32 u32LpIndex, void* pArg);
    static Status Dpc_Disable(u32 u32LpIndex, void* pArg);

    // Allocate/free the Vcpu array. Called from Init() and Stop().
    Status Alloc_Vcpus();
    void   Free_Vcpus();

    Vendor           m_eVendor  = Vendor::UNKNOWN;
    bool             m_bRunning = false;
    u32              m_cLps     = 0;
    IVirtualization* m_pBackend = nullptr;

    // Non-paged pool array of m_cLps Vcpu structs. Nullptr until Init() succeeds.
    Vcpu*            m_aVcpus   = nullptr;
};

// Single driver-lifetime instance, owned by the driver's data segment.
// Constructed on first call; valid from DriverEntry through DriverUnload.
Animus& Yggdrasil();

} // namespace animus
