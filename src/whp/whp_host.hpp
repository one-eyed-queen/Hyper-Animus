// SPDX-License-Identifier: MIT
//
// The driverless host: a partition, its guest RAM, and a vCPU whose registers
// are synced in and out of WHP around each run. This is the WHP counterpart to
// the kernel hypervisor (core/hypervisor): same idea - bring a guest up, run it,
// service its exits - but the ring -1 layer is Microsoft's, so there is no VMCS
// to own, only registers to shuttle.
#pragma once

#include "../shared/types.hpp"
#include "whp_result.hpp"

#if defined(_WIN32)

#include "whp_transport.hpp"
#include "whp_vcpu.hpp"

namespace animus::whp {

class WhpHost {
public:
    WhpHost() = default;
    ~WhpHost();

    WhpHost(const WhpHost&) = delete;
    WhpHost& operator=(const WhpHost&) = delete;

    // Create a 1-vCPU partition with u64GuestBytes of guest RAM mapped at GPA 0.
    Result Create(u64 u64GuestBytes);
    void Destroy();

    // Read the WHP register file into the vCPU cache / write it back.
    Result Sync_In();
    Result Sync_Out();

    // Run until the vCPU exits, then Sync_In. The exit is left in oLastExit.
    Result Run_Once();

    WhpVcpu& Vcpu() { return m_oVcpu; }
    const WhpExit& Last_Exit() const { return m_oLastExit; }
    u8* Guest_Base() const { return m_pGuestBase; }
    u64 Guest_Size() const { return m_u64GuestSize; }

private:
    WhpPartition m_oPart{};
    WhpVcpu m_oVcpu{};
    WhpExit m_oLastExit{};
    u8* m_pGuestBase = nullptr;
    u64 m_u64GuestSize = 0;
};

} // namespace animus::whp

#endif // _WIN32
