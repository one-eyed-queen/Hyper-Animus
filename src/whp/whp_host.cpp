// SPDX-License-Identifier: MIT
#include "whp_host.hpp"

#if defined(_WIN32)

#include "whp_log.hpp"

namespace animus::whp {
namespace {

// WHP register names for the 16 GPRs are contiguous in architectural order, so
// the vCPU's au64Gpr index maps straight onto them.
WHV_REGISTER_NAME Gpr_Name(u32 u32Index) {
    return static_cast<WHV_REGISTER_NAME>(WHvX64RegisterRax + u32Index);
}

} // namespace

WhpHost::~WhpHost() {
    Destroy();
}

Result WhpHost::Create(u64 u64GuestBytes) {
    if (u64GuestBytes == 0 || (u64GuestBytes & 0xFFFull) != 0) {
        return Result::INVALID;  // must be page-multiple
    }
    if (!Whp_Available()) {
        return Result::NOSYS;
    }

    if (Result e = Whp_Create(&m_oPart, 1); Failed(e)) {
        return e;
    }

    m_pGuestBase = static_cast<u8*>(
        VirtualAlloc(nullptr, u64GuestBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (m_pGuestBase == nullptr) {
        Destroy();
        return Result::NOMEM;
    }
    m_u64GuestSize = u64GuestBytes;

    if (Result e = Whp_Map(&m_oPart, m_pGuestBase, 0, u64GuestBytes, WHP_PERM_RWX); Failed(e)) {
        Destroy();
        return e;
    }

    m_oVcpu.pGuestBase = m_pGuestBase;
    m_oVcpu.u64GuestSize = m_u64GuestSize;
    WHP_LOGI("host", "guest up: %llu bytes mapped at gpa 0",
             static_cast<unsigned long long>(u64GuestBytes));
    return Result::OK;
}

void WhpHost::Destroy() {
    Whp_Destroy(&m_oPart);
    if (m_pGuestBase != nullptr) {
        VirtualFree(m_pGuestBase, 0, MEM_RELEASE);
        m_pGuestBase = nullptr;
    }
    m_u64GuestSize = 0;
}

Result WhpHost::Sync_In() {
    WHV_REGISTER_VALUE oVal{};

    for (u32 i = 0; i < GPR_COUNT; ++i) {
        if (Result e = Whp_Get_Reg(&m_oPart, 0, Gpr_Name(i), &oVal); Failed(e)) return e;
        m_oVcpu.au64Gpr[i] = oVal.Reg64;
    }
    if (Result e = Whp_Get_Reg(&m_oPart, 0, WHvX64RegisterRip, &oVal); Failed(e)) return e;
    m_oVcpu.u64Rip = oVal.Reg64;
    if (Result e = Whp_Get_Reg(&m_oPart, 0, WHvX64RegisterRflags, &oVal); Failed(e)) return e;
    m_oVcpu.u64Rflags = oVal.Reg64;
    if (Result e = Whp_Get_Reg(&m_oPart, 0, WHvX64RegisterCr3, &oVal); Failed(e)) return e;
    m_oVcpu.u64Cr3 = oVal.Reg64;
    if (Result e = Whp_Get_Reg(&m_oPart, 0, WHvX64RegisterEfer, &oVal); Failed(e)) return e;
    m_oVcpu.u64Efer = oVal.Reg64;
    if (Result e = Whp_Get_Reg(&m_oPart, 0, WHvX64RegisterLstar, &oVal); Failed(e)) return e;
    m_oVcpu.u64Lstar = oVal.Reg64;
    if (Result e = Whp_Get_Reg(&m_oPart, 0, WHvX64RegisterStar, &oVal); Failed(e)) return e;
    m_oVcpu.u64Star = oVal.Reg64;
    if (Result e = Whp_Get_Reg(&m_oPart, 0, WHvX64RegisterGs, &oVal); Failed(e)) return e;
    m_oVcpu.au64SegBase[SEG_GS] = oVal.Segment.Base;
    if (Result e = Whp_Get_Reg(&m_oPart, 0, WHvX64RegisterFs, &oVal); Failed(e)) return e;
    m_oVcpu.au64SegBase[SEG_FS] = oVal.Segment.Base;

    return Result::OK;
}

Result WhpHost::Sync_Out() {
    WHV_REGISTER_VALUE oVal{};
    for (u32 i = 0; i < GPR_COUNT; ++i) {
        oVal.Reg64 = m_oVcpu.au64Gpr[i];
        if (Result e = Whp_Set_Reg(&m_oPart, 0, Gpr_Name(i), &oVal); Failed(e)) return e;
    }
    oVal.Reg64 = m_oVcpu.u64Rip;
    if (Result e = Whp_Set_Reg(&m_oPart, 0, WHvX64RegisterRip, &oVal); Failed(e)) return e;
    oVal.Reg64 = m_oVcpu.u64Rflags;
    if (Result e = Whp_Set_Reg(&m_oPart, 0, WHvX64RegisterRflags, &oVal); Failed(e)) return e;
    oVal.Reg64 = m_oVcpu.u64Lstar;
    if (Result e = Whp_Set_Reg(&m_oPart, 0, WHvX64RegisterLstar, &oVal); Failed(e)) return e;
    return Result::OK;
}

Result WhpHost::Run_Once() {
    if (Result e = Whp_Run(&m_oPart, 0, &m_oLastExit); Failed(e)) {
        return e;
    }
    return Sync_In();
}

} // namespace animus::whp

#endif // _WIN32
