// SPDX-License-Identifier: MIT
//
// usage - arm the ring, drain it to empty, export what came out:
//
//   AnimusExitTraceSetIn oSet = {};
//   oSet.u32Enabled   = 1;
//   oSet.u64TargetPid = 0;   // 0 = all processes, ~0 = registry, else one pid
//   animus::client::Set_Exit_Trace(oSet);
//
//   std::vector<AnimusExitTraceEntryOut> vEntries;
//   for (;;) {
//       AnimusExitTraceDrainOut oDrain = {};
//       if (animus::client::Drain_Exit_Trace(oDrain) != animus::client::Result::OK)
//           break;
//       if (oDrain.u32Count == 0)
//           break;   // ring empty - caught up
//       vEntries.insert(vEntries.end(), oDrain.aEntries, oDrain.aEntries + oDrain.u32Count);
//   }
//
//   animus::trace::Export_Sidecar_Csv("exit_trace.csv", vEntries.data(), (u32)vEntries.size());
//   animus::trace::Export_Tenet("exit_trace.tenet.log", vEntries.data(), (u32)vEntries.size());
#include "tenet_export.hpp"
#include <cstdio>

namespace animus::trace {

namespace {

struct ReasonName {
    u32         u32Code;
    const char* pszName;
};

// VMX raw exit reasons (arch/intel/vmx/vmx_defs.hpp). Common cases only -
// this isn't trying to cover every VMX_REASON_* constant that exists.
constexpr ReasonName g_aVmxReasons[] = {
    { 0,  "EXCEPTION_NMI" },
    { 1,  "EXTERNAL_INTERRUPT" },
    { 2,  "TRIPLE_FAULT" },
    { 10, "CPUID" },
    { 12, "HLT" },
    { 14, "INVLPG" },
    { 16, "RDTSC" },
    { 18, "VMCALL" },
    { 28, "CR_ACCESS" },
    { 29, "DR_ACCESS" },
    { 30, "IO_INSTRUCTION" },
    { 31, "RDMSR" },
    { 32, "WRMSR" },
    { 36, "MWAIT" },
    { 39, "MONITOR" },
    { 40, "PAUSE" },
    { 48, "EPT_VIOLATION" },
    { 49, "EPT_MISCONFIG" },
    { 51, "RDTSCP" },
    { 54, "WBINVD" },
    { 55, "XSETBV" },
};

// SVM raw VMEXIT_* codes (arch/amd/svm/svm_defs.hpp). Same deal - common
// cases, not the whole APM Vol 2 Appendix C table.
constexpr ReasonName g_aSvmReasons[] = {
    { 0x060, "EXTERNAL_INTERRUPT" },
    { 0x061, "NMI" },
    { 0x06E, "RDTSC" },
    { 0x072, "CPUID" },
    { 0x076, "INVD" },
    { 0x077, "PAUSE" },
    { 0x078, "HLT" },
    { 0x079, "INVLPG" },
    { 0x07B, "IO_INSTRUCTION" },
    { 0x07C, "MSR" },           // SVM doesn't split RDMSR/WRMSR like VMX does
    { 0x07F, "TRIPLE_FAULT" },  // SHUTDOWN
    { 0x081, "VMCALL" },
    { 0x087, "RDTSCP" },
    { 0x089, "WBINVD" },
    { 0x08A, "MONITOR" },
    { 0x08B, "MWAIT" },
    { 0x08C, "MWAIT" },         // MWAIT_COND
    { 0x08D, "XSETBV" },
    { 0x400, "NPT_VIOLATION" },
};

const char* Find_Reason(const ReasonName* pTable, u32 u32TableLen, u32 u32Reason) {
    for (u32 i = 0; i < u32TableLen; ++i)
        if (pTable[i].u32Code == u32Reason)
            return pTable[i].pszName;
    return "UNKNOWN";
}

} // namespace

const char* Decode_Exit_Reason(u32 u32Vendor, u32 u32Reason) {
    if (u32Vendor == ANIMUS_TRACE_VMX)
        return Find_Reason(g_aVmxReasons, sizeof(g_aVmxReasons) / sizeof(g_aVmxReasons[0]), u32Reason);
    if (u32Vendor == ANIMUS_TRACE_SVM)
        return Find_Reason(g_aSvmReasons, sizeof(g_aSvmReasons) / sizeof(g_aSvmReasons[0]), u32Reason);
    return "UNKNOWN";
}

bool Export_Tenet(const char* pszPath, const AnimusExitTraceEntryOut* pEntries, u32 u32Count) {
    if (!pszPath || (!pEntries && u32Count))
        return false;

    FILE* pFile = fopen(pszPath, "w");
    if (!pFile)
        return false;

    // one key per line, on purpose - see the header comment. rip is the only
    // field here that Tenet's parser can take without throwing.
    for (u32 i = 0; i < u32Count; ++i)
        fprintf(pFile, "rip=0x%llx\n", static_cast<unsigned long long>(pEntries[i].u64Rip));

    fclose(pFile);
    return true;
}

bool Export_Sidecar_Csv(const char* pszPath, const AnimusExitTraceEntryOut* pEntries, u32 u32Count) {
    if (!pszPath || (!pEntries && u32Count))
        return false;

    FILE* pFile = fopen(pszPath, "w");
    if (!pFile)
        return false;

    // our own format, not Tenet's - comment lines are safe here, unlike in
    // Export_Tenet's output.
    fprintf(pFile, "# animus exit-trace export - derived from VM-exit events only.\n");
    fprintf(pFile, "# most guest instructions between exits are NOT represented, and\n");
    fprintf(pFile, "# this driver's exit-trace ring carries no GPR state: rax/rsp/etc\n");
    fprintf(pFile, "# are simply absent, not zero. rip/cr3/pid/core/reason only.\n");
    fprintf(pFile, "tsc,core,pid,cr3,rip,vendor,reason_raw,reason_name\n");

    for (u32 i = 0; i < u32Count; ++i) {
        const AnimusExitTraceEntryOut& rEntry = pEntries[i];
        const char* pszVendor = (rEntry.u32Vendor == ANIMUS_TRACE_VMX) ? "VMX"
                              : (rEntry.u32Vendor == ANIMUS_TRACE_SVM) ? "SVM" : "?";
        fprintf(pFile, "0x%llx,%u,%llu,0x%llx,0x%llx,%s,0x%x,%s\n",
                static_cast<unsigned long long>(rEntry.u64Tsc),
                rEntry.u32CoreId,
                static_cast<unsigned long long>(rEntry.u64Pid),
                static_cast<unsigned long long>(rEntry.u64Cr3),
                static_cast<unsigned long long>(rEntry.u64Rip),
                pszVendor,
                rEntry.u32Reason,
                Decode_Exit_Reason(rEntry.u32Vendor, rEntry.u32Reason));
    }

    fclose(pFile);
    return true;
}

} // namespace animus::trace
