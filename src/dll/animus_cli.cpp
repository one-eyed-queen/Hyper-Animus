// SPDX-License-Identifier: MIT
//
// command-line tool to drive the Animus.sys driver.
//
// Usage:
//   animus-cli ping           -- test that the driver is loaded
//   animus-cli status         -- print engine state
//   animus-cli start          -- bring the hypervisor up on all LPs
//   animus-cli stop           -- tear the hypervisor down
//   animus-cli log <0..5>     -- set log verbosity (0=none, 5=trace)
//   animus-cli jitter on <avg> <stddev> [pid|all|list]
//                             -- enable TSC timing normalisation
//   animus-cli jitter off     -- disable TSC timing normalisation
//   animus-cli afterscrub off
//   animus-cli afterscrub stats
//   animus-cli afterscrub on <classMask> <syscallNum> [pid|all|list]
//                             -- enable return-path syscall output scrub
//   animus-cli evade on <activationLeaf> <bypassMagic> [pid|all|list]
//                             -- enable optional bypass (fake identity + magic)
//   animus-cli smbioswmi on <manufacturer> <product> <version> <serial> [leaf] [pid|all|list]
//                             -- one-shot SMBIOS Type 1 identity patch
//   animus-cli serial on <portBase> <divisor> [mirror|nomirror]
//                             -- polled 16550 UART log mirror
//   animus-cli eval <expression> [name=value ...]
//                             -- bounded driver-side integer expression
//   animus-cli insn <hex bytes...>
//                             -- conservative x86-64 length/mnemonic decode
//   animus-cli idt dump [count]
//                             -- print the stored guest-IDT snapshot
//   animus-cli idt guard on <pages> <repair> <allow|log|deny> [pid|all|list]
//                             -- protect IDT pages and gate LIDT
//   animus-cli idt guard off  -- disable the IDT guard
//   animus-cli idt verify [restore]
//                             -- diff the live IDT against the snapshot
//   animus-cli idt stats      -- IDT guard state and counters
//   animus-cli layers         -- one-shot view of all optional layers
//   animus-cli selftest [all|decoder|expr]
//                             -- driver-side smoke checks
//   animus-cli syscall on|off  -- EFER.SCE syscall hook
//   animus-cli syscall log [count]
//                             -- drain and print the syscall trace ring
//   animus-cli hook wx <base> <size>
//   animus-cli hook add <gpa> <r|w|x|rx|rw|wx|rwx|none>
//   animus-cli hook del <gpa> -- remove a page hook
//   animus-cli hook query <gpa>
//                             -- EPT/NPT page hook manager
//   animus-cli exitstats [vcpu]   -- per-VCPU exit-reason counters
//   animus-cli exception <mask>   -- intercept exceptions (bit N = #N)
//   animus-cli intercept <rdtsc|rdpmc|cpuid|hlt|invlpg|io|msr|pause|dr> on|off
//   animus-cli cpuid filter <leaf> <subleaf> <eax> <ebx> <ecx> <edx> <mask> [pid]
//   animus-cli msr <msr> read|write|both [clear]
//   animus-cli pml on|off|drain [count]
//   animus-cli vmread <cr3> <va> <size>
//   animus-cli vmwrite <cr3> <va> <hex bytes...>
//   animus-cli hwbp set|clear|list
//   animus-cli dbg break|continue|status
//   animus-cli ioport <port> on|off
//   animus-cli desctable <gdtr|idtr|ldtr|tr> on|off
//   animus-cli crintercept <0|4> on|off
//   animus-cli trapframe [vcpu]   -- raw KTRAP_FRAME hex dump
//   animus-cli callstack [cr3 stackVa [frames]]
//                             -- heuristic guest stack walk
//   animus-cli exittrace on [pid|all|list]
//   animus-cli exittrace off
//   animus-cli exittrace stats
//   animus-cli exittrace drain [count]
//                             -- exit-trace ring: raw per-LP exit records
//   animus-cli snapshot       -- one-shot dump of status + layers + trace
//   animus-cli memdump <cr3> <va> <size> <file>
//                             -- read guest memory to a binary file
//   animus-cli process track|untrack <pid>
//                             -- register a PID with the process finder
//   animus-cli process list   -- print the tracked set
//
// Requires the driver to be loaded and the process to be run as Administrator.
// Build: link against Animus.lib (the DLL import library).
#include "animus_client.hpp"
#include "../script/compiler.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using animus::client::Result;

// ---------- small helpers -------------------------------------------------------

static const char* Vendor_Name(u32 u32V) {
    switch (u32V) { case 1: return "Intel"; case 2: return "AMD"; default: return "unknown"; }
}

static bool Cmd_Is(const char* pszArg, const char* pszCmd) {
    return _stricmp(pszArg, pszCmd) == 0;
}

// Parses a VCPU selector. "all" means every LP (0xFFFFFFFF); anything else
// must be a complete number. This exists because strtoul("all") returns 0
// without reporting an error, so `hwbp set ... all` used to install the
// breakpoint on VCPU 0 alone while printing success - the CLI half of the
// hardware-breakpoint fix.
static bool Parse_Vcpu_Arg(const char* pszArg, u32& rOut) {
    if (Cmd_Is(pszArg, "all")) {
        rOut = 0xFFFFFFFFu;
        return true;
    }
    // Reject a leading '-' explicitly: strtoull accepts "-1" and would turn
    // it into 0xFFFFFFFFFFFFFFFF, which is indistinguishable from "all" -
    // the same silent-misinterpretation class this function exists to stop.
    if (!pszArg || pszArg[0] == '\0' || pszArg[0] == '-')
        return false;

    errno = 0;
    char* pszEnd = nullptr;
    const unsigned long long ullValue = strtoull(pszArg, &pszEnd, 0);
    if (errno == ERANGE || !pszEnd || pszEnd == pszArg || *pszEnd != '\0')
        return false;
    // 0xFFFFFFFF means "all", so larger values are out of range rather than
    // a wildcard.
    if (ullValue > 0xFFFFFFFFull)
        return false;

    rOut = static_cast<u32>(ullValue);
    return true;
}

static void Print_Win32_Error(const char* szCtx) {
    fprintf(stderr, "  [!] %s: Win32 error %lu\n", szCtx, (unsigned long)GetLastError());
}

// ---------- command handlers ----------------------------------------------------

static int Do_Ping() {
    puts("pinging driver...");
    const Result r = animus::client::Ping();
    if (r == Result::OK) { puts("  OK - driver is responding"); return 0; }
    Print_Win32_Error("Ping");
    return 1;
}

static int Do_Status() {
    AnimusStatusOut oSt = {};
    const Result r = animus::client::Query_Status(oSt);
    if (r != Result::OK) { Print_Win32_Error("Query_Status"); return 1; }

    printf("API version  : %u\n",    oSt.u32ApiVersion);
    printf("CPU vendor   : %s (%u)\n", Vendor_Name(oSt.u32Vendor), oSt.u32Vendor);
    printf("Logical procs: %u\n",    oSt.u32LpCount);
    printf("Backend      : %s\n",    oSt.szBackendName);
    printf("Driver ver   : %s\n",    oSt.szVersion);
    printf("Running      : %s\n",    (oSt.u32Flags & ANIMUS_FLAG_RUNNING) ? "yes" : "no");
    printf("Nested HV    : %s\n",    (oSt.u32Flags & ANIMUS_FLAG_HV_NEST) ? "yes (e.g. Hyper-V)" : "no");
    return 0;
}

static int Do_Start() {
    puts("requesting hypervisor start...");
    AnimusStartOut oOut = {};
    const Result r = animus::client::Start(oOut);
    if (r == Result::OK) {
        puts("  OK - hypervisor is active");
        return 0;
    }
    if (r == Result::DRIVER_ERROR) {
        fprintf(stderr, "  [!] driver returned NTSTATUS=0x%x (%u LPs failed)\n",
                (unsigned)oOut.u32NtStatus, (unsigned)oOut.u32LpsFailed);
        return 1;
    }
    Print_Win32_Error("Start");
    return 1;
}

static int Do_Stop() {
    puts("requesting hypervisor stop...");
    const Result r = animus::client::Stop();
    if (r == Result::OK) { puts("  OK"); return 0; }
    Print_Win32_Error("Stop");
    return 1;
}

static int Do_Log(int argc, char* argv[], int iArg) {
    if (iArg >= argc) { fputs("error: log level required (0-5)\n", stderr); return 1; }
    const int iLevel = atoi(argv[iArg]);
    if (iLevel < 0 || iLevel > 5) { fputs("error: log level must be 0-5\n", stderr); return 1; }
    const Result r = animus::client::Set_Log_Level(static_cast<u32>(iLevel));
    if (r == Result::OK) { printf("log level set to %d\n", iLevel); return 0; }
    Print_Win32_Error("Set_Log_Level");
    return 1;
}

static int Do_After_Scrub(int argc, char* argv[], int iArg) {
    // Usage:
    //   afterscrub off
    //   afterscrub stats
    //   afterscrub on <classMask> <syscallNum> [pid|all|list]
    if (iArg >= argc) {
        fputs("error: expected 'afterscrub on <classMask> <syscallNum> [pid|all|list]' / 'afterscrub off' / 'afterscrub stats'\n", stderr);
        return 1;
    }
    const char* pszSub = argv[iArg];

    if (Cmd_Is(pszSub, "off")) {
        AnimusAfterScrubSetIn oIn = {};
        oIn.u32Enabled = 0;
        const Result r = animus::client::Set_After_Scrub(oIn);
        if (r == Result::OK) { puts("after-scrub disabled"); return 0; }
        Print_Win32_Error("Set_After_Scrub");
        return 1;
    }

    if (Cmd_Is(pszSub, "stats")) {
        AnimusAfterScrubStatsOut oOut = {};
        const Result r = animus::client::Query_After_Scrub(oOut);
        if (r != Result::OK) { Print_Win32_Error("Query_After_Scrub"); return 1; }
        printf("after-scrub enabled=%u scrubbedSyscalls=%u armed=%llu applied=%llu dropped=%llu failures=%llu\n",
               oOut.u32Enabled, oOut.u32ScrubbedSyscallCount,
               oOut.u64Armed, oOut.u64Applied, oOut.u64Dropped, oOut.u64Failures);
        return 0;
    }

    if (Cmd_Is(pszSub, "on")) {
        // on <classMask> <syscallNum> [pid|all|list]
        if (iArg + 3 > argc) {
            fputs("error: afterscrub on requires <classMask> <syscallNum> [pid|all|list]\n", stderr);
            return 1;
        }
        AnimusAfterScrubSetIn oIn = {};
        oIn.u32Enabled                 = 1;
        oIn.u32ClassMask              = (u32)strtoul(argv[iArg + 1], nullptr, 0);
        oIn.u32ScrubbedSyscallCount  = 1;
        oIn.au32ScrubbedSyscalls[0]  = (u32)strtoul(argv[iArg + 2], nullptr, 0);
        if (iArg + 4 < argc) {
            const char* pszScope = argv[iArg + 3];
            oIn.u64TargetPid = Cmd_Is(pszScope, "all")  ? 0ull
                              : Cmd_Is(pszScope, "list") ? ~0ull
                              : strtoull(pszScope, nullptr, 0);
        }
        const Result r = animus::client::Set_After_Scrub(oIn);
        if (r == Result::OK) {
            printf("after-scrub enabled (classmask=0x%x syscall=0x%x pid=%llu)\n",
                   oIn.u32ClassMask, oIn.au32ScrubbedSyscalls[0], oIn.u64TargetPid);
            return 0;
        }
        Print_Win32_Error("Set_After_Scrub");
        return 1;
    }

    fprintf(stderr, "unknown afterscrub subcommand: %s\n", pszSub);
    return 1;
}

static int Do_Evade(int argc, char* argv[], int iArg) {
    // Usage:
    //   evade off
    //   evade stats
    //   evade on <activationLeaf> <bypassMagic> [pid|all|list]
    if (iArg >= argc) {
        fputs("error: expected 'evade on <activationLeaf> <bypassMagic> [pid|all|list]' / 'evade off' / 'evade stats'\n", stderr);
        return 1;
    }
    const char* pszSub = argv[iArg];

    if (Cmd_Is(pszSub, "off")) {
        AnimusEvadeSetIn oIn = {};
        oIn.u32Enabled = 0;
        const Result r = animus::client::Set_Evade(oIn);
        if (r == Result::OK) { puts("evade disabled"); return 0; }
        Print_Win32_Error("Set_Evade");
        return 1;
    }

    if (Cmd_Is(pszSub, "stats")) {
        AnimusEvadeStatsOut oOut = {};
        const Result r = animus::client::Query_Evade(oOut);
        if (r != Result::OK) { Print_Win32_Error("Query_Evade"); return 1; }
        printf("evade enabled=%u arms=%llu hijacks=%llu rejected=%llu\n",
               oOut.u32Enabled, oOut.u64Arms, oOut.u64Hijacks, oOut.u64Rejected);
        return 0;
    }

    if (Cmd_Is(pszSub, "on")) {
        // on <activationLeaf> <bypassMagic> [pid|all|list]
        if (iArg + 3 > argc) {
            fputs("error: evade on requires <activationLeaf> <bypassMagic> [pid|all|list]\n", stderr);
            return 1;
        }
        AnimusEvadeSetIn oIn = {};
        oIn.u32Enabled         = 1;
        oIn.u32FakeMask        = 0;  // 0 = module default fake identity
        oIn.u64ActivationLeaf = strtoull(argv[iArg + 1], nullptr, 0);
        oIn.u64BypassMagic    = strtoull(argv[iArg + 2], nullptr, 0);
        if (iArg + 4 < argc) {
            const char* pszScope = argv[iArg + 3];
            oIn.u64TargetPid = Cmd_Is(pszScope, "all")  ? 0ull
                              : Cmd_Is(pszScope, "list") ? ~0ull
                              : strtoull(pszScope, nullptr, 0);
        }
        const Result r = animus::client::Set_Evade(oIn);
        if (r == Result::OK) {
            printf("evade enabled (activation=0x%llx magic=0x%llx pid=%llu)\n",
                   oIn.u64ActivationLeaf, oIn.u64BypassMagic, oIn.u64TargetPid);
            return 0;
        }
        Print_Win32_Error("Set_Evade");
        return 1;
    }

    fprintf(stderr, "unknown evade subcommand: %s\n", pszSub);
    return 1;
}

static int Do_SmbiosWmi(int argc, char* argv[], int iArg) {
    // Usage:
    //   smbioswmi off
    //   smbioswmi stats
    //   smbioswmi on <manufacturer> <product> <version> <serial> [leaf] [pid|all|list]
    if (iArg >= argc) {
        fputs("error: expected 'smbioswmi on <manufacturer> <product> <version> <serial> [leaf] [pid|all|list]' / 'smbioswmi off' / 'smbioswmi stats'\n", stderr);
        return 1;
    }
    const char* pszSub = argv[iArg];

    if (Cmd_Is(pszSub, "off")) {
        AnimusSmbiosWmiSetIn oIn = {};
        oIn.u32Enabled = 0;
        const Result r = animus::client::Set_SmbiosWmi(oIn);
        if (r == Result::OK) { puts("smbioswmi disabled"); return 0; }
        Print_Win32_Error("Set_SmbiosWmi");
        return 1;
    }

    if (Cmd_Is(pszSub, "stats")) {
        AnimusSmbiosWmiStatsOut oOut = {};
        const Result r = animus::client::Query_SmbiosWmi(oOut);
        if (r != Result::OK) { Print_Win32_Error("Query_SmbiosWmi"); return 1; }
        printf("smbioswmi enabled=%u armed=%u arms=%llu rejected=%llu\n",
               oOut.u32Enabled, oOut.u32ArmedNow, oOut.u64Arms, oOut.u64Rejected);
        return 0;
    }

    if (Cmd_Is(pszSub, "on")) {
        // on <manufacturer> <product> <version> <serial> [leaf] [pid|all|list]
        if (iArg + 4 >= argc) {
            fputs("error: smbioswmi on requires <manufacturer> <product> <version> <serial> [leaf] [pid|all|list]\n", stderr);
            return 1;
        }
        AnimusSmbiosWmiSetIn oIn = {};
        oIn.u32Enabled  = 1;
        oIn.u32FieldMask = 0xFu;
        oIn.u32StrCount  = ANIMUS_IOCTL_SMBIOS_STRINGS;
        const char* apszFields[ANIMUS_IOCTL_SMBIOS_STRINGS] = {
            argv[iArg + 1], argv[iArg + 2], argv[iArg + 3], argv[iArg + 4]
        };
        for (u32 i = 0; i < static_cast<u32>(ANIMUS_IOCTL_SMBIOS_STRINGS); ++i) {
            strncpy_s(oIn.aacStrings[i], sizeof(oIn.aacStrings[i]),
                      apszFields[i], _TRUNCATE);
        }
        if (iArg + 5 < argc)
            oIn.u64ActivationLeaf = strtoull(argv[iArg + 5], nullptr, 0);
        if (iArg + 6 < argc) {
            const char* pszScope = argv[iArg + 6];
            oIn.u64TargetPid = Cmd_Is(pszScope, "all")  ? 0ull
                              : Cmd_Is(pszScope, "list") ? ~0ull
                              : strtoull(pszScope, nullptr, 0);
        }
        const Result r = animus::client::Set_SmbiosWmi(oIn);
        if (r == Result::OK) {
            printf("smbioswmi enabled (leaf=0x%llx pid=%llu)\n",
                   oIn.u64ActivationLeaf, oIn.u64TargetPid);
            return 0;
        }
        Print_Win32_Error("Set_SmbiosWmi");
        return 1;
    }

    fprintf(stderr, "unknown smbioswmi subcommand: %s\n", pszSub);
    return 1;
}

static int Do_Serial(int argc, char* argv[], int iArg) {
    // Usage:
    //   serial off
    //   serial stats
    //   serial on <portBase> <divisor> [mirror|nomirror]
    //   serial write <text...>
    if (iArg >= argc) {
        fputs("error: expected 'serial on <portBase> <divisor> [mirror|nomirror]' / 'serial off' / 'serial stats' / 'serial write <text>'\n", stderr);
        return 1;
    }
    const char* pszSub = argv[iArg];

    if (Cmd_Is(pszSub, "off")) {
        AnimusSerialSetIn oIn = {};
        oIn.u32Enabled = 0;
        const Result r = animus::client::Set_Serial(oIn);
        if (r == Result::OK) { puts("serial disabled"); return 0; }
        Print_Win32_Error("Set_Serial");
        return 1;
    }

    if (Cmd_Is(pszSub, "stats")) {
        AnimusSerialStatsOut oOut = {};
        const Result r = animus::client::Query_Serial(oOut);
        if (r != Result::OK) { Print_Win32_Error("Query_Serial"); return 1; }
        printf("serial enabled=%u port=0x%x writes=%llu drops=%llu\n",
               oOut.u32Enabled, oOut.u32PortBase, oOut.u64Writes, oOut.u64Drops);
        return 0;
    }

    if (Cmd_Is(pszSub, "on")) {
        if (iArg + 2 >= argc) {
            fputs("error: serial on requires <portBase> <divisor> [mirror|nomirror]\n", stderr);
            return 1;
        }
        AnimusSerialSetIn oIn = {};
        oIn.u32Enabled     = 1;
        oIn.u32MirrorCodex = 1;
        oIn.u32PortBase    = static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
        oIn.u32Divisor     = static_cast<u32>(strtoul(argv[iArg + 2], nullptr, 0));
        if (iArg + 3 < argc)
            oIn.u32MirrorCodex = Cmd_Is(argv[iArg + 3], "nomirror") ? 0u : 1u;
        const Result r = animus::client::Set_Serial(oIn);
        if (r == Result::OK) {
            printf("serial enabled (port=0x%x divisor=%u mirror=%s)\n",
                   oIn.u32PortBase, oIn.u32Divisor,
                   oIn.u32MirrorCodex ? "on" : "off");
            return 0;
        }
        Print_Win32_Error("Set_Serial");
        return 1;
    }

    if (Cmd_Is(pszSub, "write")) {
        if (iArg + 1 >= argc) {
            fputs("error: serial write requires <text>\n", stderr);
            return 1;
        }
        AnimusSerialWriteIn oIn = {};
        const u32 u32Max = static_cast<u32>(ANIMUS_IOCTL_SERIAL_WRITE_MAX) - 1u;
        u32 u32Len = 0;
        for (int i = iArg + 1; i < argc && u32Len < u32Max; ++i) {
            if (i > iArg + 1 && u32Len < u32Max)
                oIn.szText[u32Len++] = ' ';
            for (const char* p = argv[i]; *p != 0 && u32Len < u32Max; ++p)
                oIn.szText[u32Len++] = *p;
        }
        oIn.u32Len = u32Len;
        const Result r = animus::client::Write_Serial(oIn);
        if (r == Result::OK) { puts("serial line written"); return 0; }
        Print_Win32_Error("Write_Serial");
        return 1;
    }

    fprintf(stderr, "unknown serial subcommand: %s\n", pszSub);
    return 1;
}

static int Do_Eval(int argc, char* argv[], int iArg) {
    // Usage: eval <expression> [name=value ...]
    if (iArg >= argc) {
        fputs("error: expected 'eval <expression> [name=value ...]'\n", stderr);
        return 1;
    }

    AnimusExprEvalIn oIn = {};
    strncpy_s(oIn.szExpr, sizeof(oIn.szExpr), argv[iArg], _TRUNCATE);

    u32 u32Count = 0;
    for (int i = iArg + 1;
         i < argc && u32Count < static_cast<u32>(ANIMUS_IOCTL_EXPR_MAX_VARS);
         ++i) {
        const char* pszEq = strchr(argv[i], '=');
        if (pszEq == nullptr || pszEq == argv[i]) {
            fprintf(stderr, "error: variable '%s' is not name=value\n", argv[i]);
            return 1;
        }
        const size_t cbName = static_cast<size_t>(pszEq - argv[i]);
        if (cbName >= static_cast<size_t>(ANIMUS_IOCTL_EXPR_MAX_NAME)) {
            fprintf(stderr, "error: variable name too long: %s\n", argv[i]);
            return 1;
        }
        for (u32 j = 0; j < static_cast<u32>(cbName); ++j)
            oIn.aVars[u32Count].aName[j] = argv[i][j];
        oIn.aVars[u32Count].aName[cbName] = 0;
        oIn.aVars[u32Count].u64Value = strtoull(pszEq + 1, nullptr, 0);
        ++u32Count;
    }
    oIn.u32VarCount = u32Count;

    AnimusExprEvalOut oOut = {};
    const Result r = animus::client::Eval_Expr(oIn, oOut);
    if (r != Result::OK) { Print_Win32_Error("Eval_Expr"); return 1; }
    if (!oOut.u32Valid) {
        fprintf(stderr, "expression error at offset %u\n", oOut.u32ErrorPos);
        return 1;
    }
    printf("%llu (0x%llx)\n", oOut.u64Value, oOut.u64Value);
    return 0;
}

static int Hex_Nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int Do_Insn(int argc, char* argv[], int iArg) {
    // Usage: insn <hex bytes...>   e.g. "insn 48 89 e5" or "insn 4889e5"
    if (iArg >= argc) {
        fputs("error: expected 'insn <hex bytes...>' (e.g. insn 48 89 e5)\n", stderr);
        return 1;
    }

    AnimusInsnDecodeIn oIn = {};
    u32 u32Len = 0;

    for (int i = iArg; i < argc; ++i) {
        const char* pszHex = argv[i];
        if (pszHex[0] == '0' && (pszHex[1] == 'x' || pszHex[1] == 'X'))
            pszHex += 2;

        const size_t cbHex = strlen(pszHex);
        if (cbHex == 0 || (cbHex & 1u) != 0) {
            fprintf(stderr, "error: '%s' is not an even-length hex byte string\n",
                    argv[i]);
            return 1;
        }
        if (u32Len + (cbHex / 2) >
            static_cast<size_t>(ANIMUS_IOCTL_INSN_MAX_BYTES)) {
            fprintf(stderr, "error: at most %u instruction bytes\n",
                    static_cast<unsigned>(ANIMUS_IOCTL_INSN_MAX_BYTES));
            return 1;
        }

        for (size_t j = 0; j < cbHex; j += 2) {
            const int iHi = Hex_Nibble(pszHex[j]);
            const int iLo = Hex_Nibble(pszHex[j + 1]);
            if (iHi < 0 || iLo < 0) {
                fprintf(stderr, "error: non-hex digit in '%s'\n", argv[i]);
                return 1;
            }
            oIn.au8Bytes[u32Len++] = static_cast<u8>((iHi << 4) | iLo);
        }
    }

    oIn.u32Length = u32Len;

    AnimusInsnDecodeOut oOut = {};
    const Result r = animus::client::Decode_Insn(oIn, oOut);
    if (r != Result::OK) { Print_Win32_Error("Decode_Insn"); return 1; }

    if (!oOut.u32Valid) {
        fputs("rejected: unsupported or truncated encoding\n", stderr);
        return 1;
    }

    printf("%-10s len=%u map=%u opcode=0x%02x",
           oOut.u32MnemonicKnown ? oOut.aMnemonic : "?",
           oOut.u32Length, oOut.u32OpcodeMap, oOut.u32Opcode);
    if (oOut.u32HasModRm)
        printf(" modrm=0x%02x", oOut.u32ModRm);
    if (oOut.u32Rex != 0)
        printf(" rex=0x%02x", oOut.u32Rex);
    if (oOut.u32Relative)
        printf(" rel=%lld",
               static_cast<long long>(static_cast<s64>(oOut.u64Rel)));
    if (oOut.u32LockPrefix || oOut.u32Rep || oOut.u32Operand16 ||
        oOut.u32Address32) {
        printf(" prefix=%s%s%s%s",
               oOut.u32LockPrefix ? "lock " : "",
               oOut.u32Rep ? "rep " : "",
               oOut.u32Operand16 ? "66 " : "",
               oOut.u32Address32 ? "67 " : "");
    }
    if (!oOut.u32MnemonicKnown)
        printf(" (mnemonic unknown)");
    putchar('\n');
    return 0;
}

static const char* Idt_Policy_Name(u32 u32Policy) {
    switch (u32Policy) {
    case ANIMUS_IDT_LIDT_ALLOW: return "allow";
    case ANIMUS_IDT_LIDT_LOG:   return "log";
    case ANIMUS_IDT_LIDT_DENY:  return "deny";
    default:                    return "?";
    }
}

static int Do_Idt(int argc, char* argv[], int iArg) {
    // Usage:
    //   idt dump [count]
    //   idt guard on <pages> <repair> <allow|log|deny> [pid|all|list]
    //   idt guard off
    //   idt verify [restore]
    //   idt stats
    if (iArg >= argc) {
        fputs("error: expected 'idt dump|guard|verify|stats'\n", stderr);
        return 1;
    }

    const char* pszSub = argv[iArg];

    if (Cmd_Is(pszSub, "guard")) {
        if (++iArg >= argc) {
            fputs("error: expected 'idt guard on <pages> <repair> <allow|log|deny> [pid|all|list]' or 'idt guard off'\n", stderr);
            return 1;
        }

        AnimusIdtGuardSetIn oIn = {};
        if (Cmd_Is(argv[iArg], "off")) {
            oIn.u32Enabled = 0;
        } else if (Cmd_Is(argv[iArg], "on")) {
            if (iArg + 3 >= argc) {
                fputs("error: idt guard on requires <pages> <repair> <allow|log|deny> [pid|all|list]\n", stderr);
                return 1;
            }
            oIn.u32Enabled      = 1;
            oIn.u32ProtectPages = static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
            oIn.u32Repair       = static_cast<u32>(strtoul(argv[iArg + 2], nullptr, 0));

            const char* pszPolicy = argv[iArg + 3];
            if (Cmd_Is(pszPolicy, "allow"))
                oIn.u32LidtPolicy = ANIMUS_IDT_LIDT_ALLOW;
            else if (Cmd_Is(pszPolicy, "log"))
                oIn.u32LidtPolicy = ANIMUS_IDT_LIDT_LOG;
            else if (Cmd_Is(pszPolicy, "deny"))
                oIn.u32LidtPolicy = ANIMUS_IDT_LIDT_DENY;
            else {
                fprintf(stderr, "error: unknown LIDT policy '%s' (allow|log|deny)\n",
                        pszPolicy);
                return 1;
            }

            if (iArg + 4 < argc) {
                const char* pszScope = argv[iArg + 4];
                oIn.u64TargetPid =
                    Cmd_Is(pszScope, "all")  ? 0ull :
                    Cmd_Is(pszScope, "list") ? ~0ull :
                    strtoull(pszScope, nullptr, 0);
            }
        } else {
            fputs("error: expected 'idt guard on' or 'idt guard off'\n", stderr);
            return 1;
        }

        const Result r = animus::client::Set_Idt_Guard(oIn);
        if (r == Result::OK) {
            if (!oIn.u32Enabled) {
                puts("idt guard disabled");
            } else {
                printf("idt guard enabled (pages=%u repair=%u lidt=%s targetpid=%llu)\n",
                       oIn.u32ProtectPages, oIn.u32Repair,
                       Idt_Policy_Name(oIn.u32LidtPolicy),
                       static_cast<unsigned long long>(oIn.u64TargetPid));
            }
            return 0;
        }
        if (GetLastError() == 0xC00000BBul) {   // STATUS_NOT_SUPPORTED
            fputs("  [!] the active backend cannot enforce that policy\n",
                  stderr);
            return 1;
        }
        Print_Win32_Error("Set_Idt_Guard");
        return 1;
    }

    if (Cmd_Is(pszSub, "stats") || Cmd_Is(pszSub, "dump")) {
        AnimusIdtQueryOut oOut = {};
        const Result r = animus::client::Query_Idt(oOut);
        if (r != Result::OK) { Print_Win32_Error("Query_Idt"); return 1; }

        printf("guard        : %s\n", oOut.u32Enabled ? "enabled" : "disabled");
        printf("snapshot     : %s\n", oOut.u32Valid ? "valid" : "none");
        if (oOut.u32Valid) {
            printf("IDT base     : 0x%llx\n",
                   static_cast<unsigned long long>(oOut.u64Base));
            printf("IDT limit    : 0x%x (%u gates)\n",
                   static_cast<unsigned>(oOut.u16Limit),
                   static_cast<unsigned>(oOut.u32Count));
        }
        printf("protect pages: %u\n", oOut.u32ProtectPages);
        printf("repair       : %s\n", oOut.u32Repair ? "on" : "off");
        printf("LIDT policy  : %s%s\n", Idt_Policy_Name(oOut.u32LidtPolicy),
               oOut.u32LidtGate ? "" : " (no hardware gate)");
        printf("target pid   : 0x%llx%s\n",
               static_cast<unsigned long long>(oOut.u64TargetPid),
               oOut.u64TargetPid == 0 ? " (all)"
                                      : (oOut.u64TargetPid == ~0ull
                                             ? " (registry)" : ""));
        printf("violations   : %llu\n",
               static_cast<unsigned long long>(oOut.u64Violations));
        printf("repairs      : %llu\n",
               static_cast<unsigned long long>(oOut.u64Repairs));
        printf("LIDT allowed : %llu\n",
               static_cast<unsigned long long>(oOut.u64LidtAllowed));
        printf("LIDT logged  : %llu\n",
               static_cast<unsigned long long>(oOut.u64LidtLogged));
        printf("LIDT denied  : %llu\n",
               static_cast<unsigned long long>(oOut.u64LidtDenied));
        printf("recaptures   : %llu\n",
               static_cast<unsigned long long>(oOut.u64Recaptures));

        if (Cmd_Is(pszSub, "dump")) {
            if (!oOut.u32Valid) {
                puts("no snapshot - enable the guard first");
                return 0;
            }
            u32 u32Show = oOut.u32Count;
            if (iArg + 1 < argc) {
                const u32 u32Arg =
                    static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
                if (u32Arg < u32Show) u32Show = u32Arg;
            }
            printf("  %-3s %-3s %-18s %-6s %-2s %-3s %s\n",
                   "vec", "typ", "offset", "sel", "dpl", "ist", "present");
            for (u32 i = 0; i < u32Show; ++i) {
                const AnimusIdtEntryOut& rEntry = oOut.aEntries[i];
                printf("  %-3u 0x%02x 0x%016llx 0x%04x %-3u %-3u %s\n",
                       i, static_cast<unsigned>(rEntry.u8Type),
                       static_cast<unsigned long long>(rEntry.u64Offset),
                       static_cast<unsigned>(rEntry.u16Selector),
                       static_cast<unsigned>(rEntry.u8Dpl),
                       static_cast<unsigned>(rEntry.u8Ist),
                       rEntry.u8Present ? "yes" : "no");
            }
        }
        return 0;
    }

    if (Cmd_Is(pszSub, "verify")) {
        AnimusIdtVerifyIn oIn = {};
        if (iArg + 1 < argc)
            oIn.u32Restore = Cmd_Is(argv[iArg + 1], "restore") ? 1u : 0u;

        AnimusIdtVerifyOut oOut = {};
        const Result r = animus::client::Verify_Idt(oIn, oOut);
        if (r != Result::OK) { Print_Win32_Error("Verify_Idt"); return 1; }

        if (!oOut.u32Valid) {
            puts("no snapshot - enable the guard first");
            return 1;
        }

        printf("snapshot base: 0x%llx limit=0x%x (%u gates)\n",
               static_cast<unsigned long long>(oOut.u64SnapshotBase),
               static_cast<unsigned>(oOut.u16SnapshotLimit),
               static_cast<unsigned>(oOut.u16SnapshotCount));
        printf("current base : 0x%llx limit=0x%x (%u gates)\n",
               static_cast<unsigned long long>(oOut.u64CurrentBase),
               static_cast<unsigned>(oOut.u16CurrentLimit),
               static_cast<unsigned>(oOut.u16CurrentCount));

        if (oOut.u32BaseChanged) {
            puts("result       : IDTR base/limit changed since the snapshot");
            return 2;
        }
        if (oOut.u32Changed == 0) {
            printf("result       : clean (%u descriptors compared)\n",
                   static_cast<unsigned>(oOut.u32Compared));
            return 0;
        }

        printf("result       : %u of %u descriptors differ (first vector %u)\n",
               static_cast<unsigned>(oOut.u32Changed),
               static_cast<unsigned>(oOut.u32Compared),
               static_cast<unsigned>(oOut.u32FirstVector));
        if (oIn.u32Restore)
            printf("restored     : %u descriptors\n",
                   static_cast<unsigned>(oOut.u32Restored));
        return 2;
    }

    fprintf(stderr, "error: unknown idt subcommand '%s'\n", pszSub);
    return 1;
}

static u8 Hook_Perms_From_Text(const char* pszText) {
    if (!pszText) return 0xFF;
    if (Cmd_Is(pszText, "none")) return 0;
    u8 u8Perms = 0;
    for (const char* p = pszText; *p; ++p) {
        switch (*p) {
        case 'r': u8Perms |= 1u; break;   // SLAT_PERM_READ
        case 'w': u8Perms |= 2u; break;   // SLAT_PERM_WRITE
        case 'x': u8Perms |= 4u; break;   // SLAT_PERM_EXECUTE
        default: return 0xFF;
        }
    }
    return u8Perms;
}

static const char* Hook_Perms_To_String(u8 u8Perms, char (&rText)[8]) {
    char* p = rText;
    if (u8Perms & 1u) *p++ = 'r';
    if (u8Perms & 2u) *p++ = 'w';
    if (u8Perms & 4u) *p++ = 'x';
    if (p == rText) *p++ = '-';
    *p = 0;
    return rText;
}

// ANIMUS_HOOK_KIND_* by name, or 0xFFFFFFFF if unrecognized.
static u32 Hook_Kind_From_Text(const char* psz) {
    if (Cmd_Is(psz, "exec"))         return ANIMUS_HOOK_KIND_EXEC;
    if (Cmd_Is(psz, "write-shadow")) return ANIMUS_HOOK_KIND_WRITE_SHADOW;
    if (Cmd_Is(psz, "read-shadow"))  return ANIMUS_HOOK_KIND_READ_SHADOW;
    if (Cmd_Is(psz, "mbec-kernel"))  return ANIMUS_HOOK_KIND_MBEC_KERNEL_EXEC;
    if (Cmd_Is(psz, "mbec-user"))    return ANIMUS_HOOK_KIND_MBEC_USER_EXEC;
    return 0xFFFFFFFFu;
}

static int Do_Bytecode(int argc, char* argv[], int iArg) {
    // Usage: bytecode install <trigger> <param> <source-file>
    //   trigger: hook | hwbp | exit
    //   param: hook-id / hwbp-slot / exit-reason (hex)
    //   source-file: path to a .bc source file (the small expression+if language)
    if (iArg >= argc) {
        printf("usage: bytecode install <hook|hwbp|exit> <param> <source-file>\n");
        return 1;
    }
    if (strcmp(argv[iArg], "install") != 0) {
        printf("usage: bytecode install <hook|hwbp|exit> <param> <source-file>\n");
        return 1;
    }
    ++iArg;
    if (iArg + 2 >= argc) {
        printf("usage: bytecode install <hook|hwbp|exit> <param> <source-file>\n");
        return 1;
    }

    u32 u32Kind = 0;
    if (strcmp(argv[iArg], "hook") == 0)      u32Kind = ANIMUS_BYTECODE_TRIGGER_HOOK;
    else if (strcmp(argv[iArg], "hwbp") == 0)  u32Kind = ANIMUS_BYTECODE_TRIGGER_HWBP;
    else if (strcmp(argv[iArg], "exit") == 0)  u32Kind = ANIMUS_BYTECODE_TRIGGER_EXIT;
    else { printf("unknown trigger kind: %s\n", argv[iArg]); return 1; }
    ++iArg;

    const u32 u32Param = static_cast<u32>(strtoull(argv[iArg], nullptr, 0));
    ++iArg;

    FILE* pFile = fopen(argv[iArg], "rb");
    if (!pFile) { printf("cannot open %s\n", argv[iArg]); return 1; }
    char aSrc[4096] = {};
    const size_t uRead = fread(aSrc, 1, sizeof(aSrc) - 1, pFile);
    fclose(pFile);
    aSrc[uRead] = '\0';

    const auto oResult = animus::script::Compile(aSrc);
    if (!oResult.bOk) {
        printf("compile error at offset %u: %s\n", oResult.u32ErrorPos, oResult.oError.c_str());
        return 1;
    }

    printf("compiled %zu bytes of bytecode\n", oResult.oProgram.size());

    const auto e = animus::client::Bytecode_Install(
        u32Kind, u32Param,
        oResult.oProgram.data(), static_cast<u32>(oResult.oProgram.size()));
    if (e != animus::client::Result::OK) {
        printf("install failed\n");
        return 1;
    }
    printf("installed on trigger %s param 0x%x\n", argv[iArg - 2], u32Param);
    return 0;
}

static int Do_Hook(int argc, char* argv[], int iArg) {
    // Usage:
    //   hook wx <base> <size>        enforce W^X on a GPA range
    //   hook add <gpa> <r|w|x|rx|rw|wx|rwx|none>
    //   hook addex <gpa> <exec|write-shadow|read-shadow|mbec-kernel|mbec-user> [content-file]
    //   hook del <gpa>
    //   hook query <gpa>
    if (iArg >= argc) {
        fputs("error: expected 'hook wx|add|addex|del|query'\n", stderr);
        return 1;
    }

    const char* pszSub = argv[iArg];

    if (Cmd_Is(pszSub, "addex")) {
        if (iArg + 2 >= argc) {
            fputs("error: hook addex requires <gpa> "
                  "<exec|write-shadow|read-shadow|mbec-kernel|mbec-user> [content-file]\n",
                  stderr);
            return 1;
        }
        const u64 u64Gpa  = strtoull(argv[iArg + 1], nullptr, 0);
        const u32 u32Kind = Hook_Kind_From_Text(argv[iArg + 2]);
        if (u32Kind == 0xFFFFFFFFu) {
            fprintf(stderr, "error: unknown hook kind '%s'\n", argv[iArg + 2]);
            return 1;
        }

        u8 aContent[ANIMUS_HOOK_CONTENT_SIZE] = {};
        const bool bNeedsContent = (u32Kind == ANIMUS_HOOK_KIND_EXEC ||
                                    u32Kind == ANIMUS_HOOK_KIND_WRITE_SHADOW ||
                                    u32Kind == ANIMUS_HOOK_KIND_READ_SHADOW);
        if (bNeedsContent && iArg + 3 < argc) {
            FILE* pF = fopen(argv[iArg + 3], "rb");
            if (!pF) {
                fprintf(stderr, "error: could not open content file '%s'\n", argv[iArg + 3]);
                return 1;
            }
            fread(aContent, 1, sizeof(aContent), pF);
            fclose(pF);
        }

        const Result r = animus::client::Hook_Add_Ex(u64Gpa, u32Kind, aContent);
        if (r == Result::OK) {
            printf("kind-aware hook set at GPA 0x%llx (kind=%s)\n",
                   static_cast<unsigned long long>(u64Gpa), argv[iArg + 2]);
            return 0;
        }
        Print_Win32_Error("Hook_Add_Ex");
        return 1;
    }

    if (Cmd_Is(pszSub, "wx")) {
        if (iArg + 2 >= argc) {
            fputs("error: hook wx requires <base> <size>\n", stderr);
            return 1;
        }
        const u64 u64Base = strtoull(argv[iArg + 1], nullptr, 0);
        const u64 u64Size = strtoull(argv[iArg + 2], nullptr, 0);
        const Result r = animus::client::Hook_Enforce_Wx(u64Base, u64Size);
        if (r == Result::OK) {
            printf("W^X enforced on GPA range [0x%llx, 0x%llx)\n",
                   static_cast<unsigned long long>(u64Base),
                   static_cast<unsigned long long>(u64Base + u64Size));
            return 0;
        }
        Print_Win32_Error("Hook_Enforce_Wx");
        return 1;
    }

    if (Cmd_Is(pszSub, "add") || Cmd_Is(pszSub, "del") ||
        Cmd_Is(pszSub, "query")) {
        if (iArg + 1 >= argc) {
            fprintf(stderr, "error: 'hook %s' requires a GPA\n", pszSub);
            return 1;
        }
        const u64 u64Gpa = strtoull(argv[iArg + 1], nullptr, 0);

        if (Cmd_Is(pszSub, "del")) {
            const Result r = animus::client::Hook_Del(u64Gpa);
            if (r == Result::OK) { printf("hook removed at GPA 0x%llx\n",
                                           static_cast<unsigned long long>(u64Gpa)); return 0; }
            Print_Win32_Error("Hook_Del");
            return 1;
        }

        if (Cmd_Is(pszSub, "add")) {
            if (iArg + 2 >= argc) {
                fputs("error: hook add requires <gpa> <r|w|x|rx|rw|wx|rwx|none>\n", stderr);
                return 1;
            }
            const u8 u8Perms = Hook_Perms_From_Text(argv[iArg + 2]);
            if (u8Perms == 0xFF) {
                fprintf(stderr, "error: unknown permission set '%s'\n", argv[iArg + 2]);
                return 1;
            }
            const Result r = animus::client::Hook_Add(u64Gpa, u8Perms);
            if (r == Result::OK) {
                char szPerms[8] = {};
                printf("hook set at GPA 0x%llx (%s)\n",
                       static_cast<unsigned long long>(u64Gpa),
                       Hook_Perms_To_String(u8Perms, szPerms));
                return 0;
            }
            Print_Win32_Error("Hook_Add");
            return 1;
        }

        AnimusHookQueryOut oOut = {};
        const Result r = animus::client::Hook_Query(u64Gpa, oOut);
        if (r != Result::OK) { Print_Win32_Error("Hook_Query"); return 1; }
        char szPerms[8] = {};
        printf("GPA 0x%llx  perms %s  hooked %s\n",
               static_cast<unsigned long long>(u64Gpa),
               Hook_Perms_To_String(oOut.u8Perms, szPerms),
               oOut.bHooked ? "yes" : "no");
        return 0;
    }

    fprintf(stderr, "error: unknown hook subcommand '%s'\n", pszSub);
    return 1;
}

static const char* Exit_Reason_Name(u32 u32Index) {
    static const char* aNames[ANIMUS_MAX_EXIT_REASONS] = {
        "unknown", "cpuid", "rdmsr", "wrmsr", "cr_access", "dr_access",
        "io", "exception", "external_int", "nmi", "hlt", "vmcall",
        "ept_npt_fault", "triple_fault", "invalid_guest_state", "rdtsc",
        "rdtscp", "invd", "invlpg", "xsetbv", "rdpmc", "pause",
        "wbinvd", "invpcid", "vmfunc", "preempt_timer", "xsaves", "mtf",
        "monitor", "mwait", "descriptor_table", "reserved"
    };
    if (u32Index >= ANIMUS_MAX_EXIT_REASONS) return "?";
    return aNames[u32Index];
}

static int Do_ExitStats(int argc, char* argv[], int iArg) {
    // Usage: exitstats [vcpu]
    u32 u32Vcpu = 0;
    if (iArg < argc)
        u32Vcpu = static_cast<u32>(strtoul(argv[iArg], nullptr, 0));

    AnimusExitStatsOut oOut = {};
    const Result r = animus::client::Query_Exit_Stats(u32Vcpu, oOut);
    if (r != Result::OK) { Print_Win32_Error("Query_Exit_Stats"); return 1; }

    printf("VCPU %u   total exits %llu\n", u32Vcpu,
           static_cast<unsigned long long>(oOut.u64Total));
    for (u32 i = 0; i < static_cast<u32>(ANIMUS_MAX_EXIT_REASONS); ++i) {
        if (oOut.au64Counts[i] == 0) continue;
        printf("  %-18s %llu\n", Exit_Reason_Name(i),
               static_cast<unsigned long long>(oOut.au64Counts[i]));
    }
    return 0;
}

static int Do_Exception(int argc, char* argv[], int iArg) {
    // Usage: exception <mask>   (bit N = intercept exception #N)
    if (iArg >= argc) {
        fputs("error: exception requires <mask> (bit N = intercept #N)\n",
              stderr);
        return 1;
    }
    const u32 u32Mask = static_cast<u32>(strtoul(argv[iArg], nullptr, 0));
    const Result r = animus::client::Set_Exception_Bitmap(u32Mask);
    if (r == Result::OK) {
        printf("exception bitmap set to 0x%08x\n", u32Mask);
        return 0;
    }
    Print_Win32_Error("Set_Exception_Bitmap");
    return 1;
}

static int Do_Intercept(int argc, char* argv[], int iArg) {
    // Usage: intercept <rdtsc|rdpmc|cpuid|hlt|invlpg|io|msr|pause|dr> on|off
    if (iArg + 1 >= argc) {
        fputs("error: expected 'intercept <name> on|off'\n", stderr);
        return 1;
    }
    static const struct { const char* szName; u32 u32Code; } aTable[] = {
        { "rdtsc", ANIMUS_INTERCEPT_RDTSC }, { "rdpmc", ANIMUS_INTERCEPT_RDPMC },
        { "cpuid", ANIMUS_INTERCEPT_CPUID }, { "hlt",   ANIMUS_INTERCEPT_HLT   },
        { "invlpg", ANIMUS_INTERCEPT_INVLPG }, { "io",   ANIMUS_INTERCEPT_IO    },
        { "msr",   ANIMUS_INTERCEPT_MSR   }, { "pause", ANIMUS_INTERCEPT_PAUSE },
        { "dr",    ANIMUS_INTERCEPT_DR    },
    };
    u32 u32Code = 0;
    bool bFound = false;
    for (const auto& e : aTable) {
        if (Cmd_Is(argv[iArg], e.szName)) { u32Code = e.u32Code; bFound = true; break; }
    }
    if (!bFound) {
        fprintf(stderr, "error: unknown intercept '%s'\n", argv[iArg]);
        return 1;
    }
    if (!Cmd_Is(argv[iArg + 1], "on") && !Cmd_Is(argv[iArg + 1], "off")) {
        fprintf(stderr, "error: expected on|off, got '%s'\n", argv[iArg + 1]);
        return 1;
    }
    const bool bEnable = Cmd_Is(argv[iArg + 1], "on");
    const Result r = animus::client::Set_Intercept(u32Code, bEnable);
    if (r == Result::OK) {
        printf("intercept %s %s\n", argv[iArg], bEnable ? "enabled" : "disabled");
        return 0;
    }
    Print_Win32_Error("Set_Intercept");
    return 1;
}

static int Do_Pml(int argc, char* argv[], int iArg) {
    // Usage: pml on | off | drain [count]
    if (iArg >= argc) { fputs("error: expected 'pml on|off|drain'\n", stderr); return 1; }
    if (Cmd_Is(argv[iArg], "on") || Cmd_Is(argv[iArg], "off")) {
        const bool bEnable = Cmd_Is(argv[iArg], "on");
        const Result r = animus::client::Pml_Enable(bEnable);
        if (r == Result::OK) { printf("PML %s\n", bEnable ? "enabled" : "disabled"); return 0; }
        Print_Win32_Error("Pml_Enable");
        return 1;
    }
    if (Cmd_Is(argv[iArg], "drain")) {
        AnimusPmlDrainOut oOut = {};
        const Result r = animus::client::Pml_Drain(oOut);
        if (r != Result::OK) { Print_Win32_Error("Pml_Drain"); return 1; }
        u32 u32Show = oOut.u32Count;
        if (iArg + 1 < argc) {
            const u32 u32Arg = static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
            if (u32Arg < u32Show) u32Show = u32Arg;
        }
        printf("drained %u dirty GPAs (%u overflowed)\n",
               static_cast<unsigned>(oOut.u32Count),
               static_cast<unsigned>(oOut.u32Overflows));
        for (u32 i = 0; i < u32Show; ++i)
            printf("  GPA 0x%016llx\n",
                   static_cast<unsigned long long>(oOut.aGpas[i]));
        return 0;
    }
    fprintf(stderr, "error: unknown pml subcommand '%s'\n", argv[iArg]);
    return 1;
}

static int Do_Msr(int argc, char* argv[], int iArg) {
    // Usage: msr <msr> read|write|both [clear]
    if (iArg + 1 >= argc) { fputs("error: expected 'msr <msr> read|write|both [clear]'\n", stderr); return 1; }
    const u32 u32Msr = static_cast<u32>(strtoul(argv[iArg], nullptr, 0));
    const char* pszType = argv[iArg + 1];

    u32 u32Flags = 0;
    if (Cmd_Is(pszType, "read"))       u32Flags = ANIMUS_MSR_READ;
    else if (Cmd_Is(pszType, "write")) u32Flags = ANIMUS_MSR_WRITE;
    else if (Cmd_Is(pszType, "both"))  u32Flags = ANIMUS_MSR_READ | ANIMUS_MSR_WRITE;
    else {
        fprintf(stderr, "error: expected read|write|both, got '%s'\n", pszType);
        return 1;
    }
    const char* pszClear = (iArg + 2 < argc) ? argv[iArg + 2] : nullptr;
    if (pszClear) {
        if (!Cmd_Is(pszClear, "clear")) {
            fprintf(stderr, "error: expected 'clear', got '%s'\n", pszClear);
            return 1;
        }
        u32Flags |= ANIMUS_MSR_CLEAR;
    }

    const Result r = animus::client::Msr_Intercept(u32Msr, u32Flags);
    if (r == Result::OK) {
        char szKind[16] = {};
        if (u32Flags & ANIMUS_MSR_READ)  strcat_s(szKind, sizeof(szKind), "read");
        if (u32Flags & ANIMUS_MSR_WRITE) strcat_s(szKind, sizeof(szKind),
                                                  u32Flags & ANIMUS_MSR_READ ? ",write" : "write");
        printf("MSR 0x%08x %s %s\n", u32Msr, szKind,
               (u32Flags & ANIMUS_MSR_CLEAR) ? "cleared" : "set");
        return 0;
    }
    Print_Win32_Error("Msr_Intercept");
    return 1;
}

static int Do_Cpuid_Filter(int argc, char* argv[], int iArg) {
    // Usage: cpuid filter <leaf> <subleaf> <eax> <ebx> <ecx> <edx> <mask> [pid]
    if (iArg + 6 >= argc) {
        fputs("error: expected 'cpuid filter <leaf> <subleaf> <eax> <ebx> <ecx> <edx> <mask> [pid]'\n", stderr);
        return 1;
    }
    if (!Cmd_Is(argv[iArg], "filter")) {
        fprintf(stderr, "error: unknown cpuid subcommand '%s'\n", argv[iArg]);
        return 1;
    }
    ++iArg;

    AnimusCpuidFilterIn oIn = {};
    oIn.u32Leaf     = static_cast<u32>(strtoul(argv[iArg], nullptr, 0));
    oIn.u32Subleaf  = static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
    oIn.u32Eax      = static_cast<u32>(strtoul(argv[iArg + 2], nullptr, 0));
    oIn.u32Ebx      = static_cast<u32>(strtoul(argv[iArg + 3], nullptr, 0));
    oIn.u32Ecx      = static_cast<u32>(strtoul(argv[iArg + 4], nullptr, 0));
    oIn.u32Edx      = static_cast<u32>(strtoul(argv[iArg + 5], nullptr, 0));
    oIn.u32Mask     = static_cast<u32>(strtoul(argv[iArg + 6], nullptr, 0));
    if (iArg + 7 < argc)
        oIn.u64TargetPid = strtoull(argv[iArg + 7], nullptr, 0);

    const Result r = animus::client::Cpuid_Filter(oIn);
    if (r == Result::OK) {
        printf("CPUID override leaf 0x%x subleaf 0x%x mask 0x%x pid 0x%llx\n",
               oIn.u32Leaf, oIn.u32Subleaf, oIn.u32Mask,
               static_cast<unsigned long long>(oIn.u64TargetPid));
        return 0;
    }
    Print_Win32_Error("Cpuid_Filter");
    return 1;
}

static int Do_VmRead(int argc, char* argv[], int iArg) {
    // Usage: vmread <cr3> <va> <size>
    if (iArg + 2 >= argc) {
        fputs("error: vmread requires <cr3> <va> <size>\n", stderr);
        return 1;
    }
    const u64 u64Cr3 = strtoull(argv[iArg], nullptr, 0);
    const u64 u64Va  = strtoull(argv[iArg + 1], nullptr, 0);
    const u32 u32Size = static_cast<u32>(strtoul(argv[iArg + 2], nullptr, 0));
    if (u32Size == 0 || u32Size > 4096) {
        fputs("error: vmread size must be 1..4096\n", stderr);
        return 1;
    }

    AnimusReadGuestVirtOut oOut = {};
    const Result r = animus::client::Read_Guest_Virt(u64Cr3, u64Va, u32Size, oOut);
    if (r != Result::OK) { Print_Win32_Error("Read_Guest_Virt"); return 1; }

    for (u32 i = 0; i < oOut.u32BytesRead; i += 16) {
        printf("%04x: ", i);
        for (u32 j = 0; j < 16 && i + j < oOut.u32BytesRead; ++j)
            printf("%02x ", oOut.aData[i + j]);
        putchar('\n');
    }
    return 0;
}

static int Do_VmWrite(int argc, char* argv[], int iArg) {
    // Usage: vmwrite <cr3> <va> <hex bytes...>
    if (iArg + 2 >= argc) {
        fputs("error: vmwrite requires <cr3> <va> <hex bytes...>\n", stderr);
        return 1;
    }
    const u64 u64Cr3 = strtoull(argv[iArg], nullptr, 0);
    const u64 u64Va  = strtoull(argv[iArg + 1], nullptr, 0);

    u8 aData[4096] = {};
    u32 u32Size = 0;
    for (int i = iArg + 2; i < argc; ++i) {
        const char* pszHex = argv[i];
        if (pszHex[0] == '0' && (pszHex[1] == 'x' || pszHex[1] == 'X'))
            pszHex += 2;
        const size_t cbHex = strlen(pszHex);
        if (cbHex == 0 || (cbHex & 1u) != 0 || u32Size + cbHex / 2 > 4096) {
            fprintf(stderr, "error: '%s' is not a valid byte string\n", argv[i]);
            return 1;
        }
        for (size_t j = 0; j < cbHex; j += 2) {
            const int iHi = Hex_Nibble(pszHex[j]);
            const int iLo = Hex_Nibble(pszHex[j + 1]);
            if (iHi < 0 || iLo < 0) {
                fprintf(stderr, "error: non-hex digit in '%s'\n", argv[i]);
                return 1;
            }
            aData[u32Size++] = static_cast<u8>((iHi << 4) | iLo);
        }
    }

    const Result r = animus::client::Write_Guest_Virt(u64Cr3, u64Va, aData, u32Size);
    if (r == Result::OK) {
        printf("wrote %u bytes at guest 0x%llx (cr3 0x%llx)\n", u32Size,
               static_cast<unsigned long long>(u64Va),
               static_cast<unsigned long long>(u64Cr3));
        return 0;
    }
    Print_Win32_Error("Write_Guest_Virt");
    return 1;
}

static u32 HwBp_Cond_From_Text(const char* pszText) {
    if (Cmd_Is(pszText, "exec"))      return ANIMUS_BP_EXEC;
    if (Cmd_Is(pszText, "write"))     return ANIMUS_BP_WRITE;
    if (Cmd_Is(pszText, "io"))        return ANIMUS_BP_IO;
    if (Cmd_Is(pszText, "read"))      return ANIMUS_BP_RW;
    if (Cmd_Is(pszText, "readwrite")) return ANIMUS_BP_RW;
    if (Cmd_Is(pszText, "rw"))        return ANIMUS_BP_RW;
    return 0xFFFFFFFFu;
}

static u32 HwBp_Len_From_Text(const char* pszText) {
    if (Cmd_Is(pszText, "1"))   return ANIMUS_BP_LEN_1;
    if (Cmd_Is(pszText, "2"))   return ANIMUS_BP_LEN_2;
    if (Cmd_Is(pszText, "4"))   return ANIMUS_BP_LEN_4;
    if (Cmd_Is(pszText, "8"))   return ANIMUS_BP_LEN_8;
    if (Cmd_Is(pszText, "none")) return ANIMUS_BP_LEN_1;   // exec default
    return 0xFFFFFFFFu;
}

static int Do_HwBp(int argc, char* argv[], int iArg) {
    // Usage: hwbp set <slot> <exec|write|io|rw> <1|2|4|8> <address> [vcpu|all] [condition-expr]
    //        hwbp clear <slot> [vcpu]
    //        hwbp list [vcpu]
    // condition-expr (optional, needs an explicit vcpu/all first to
    // disambiguate position) is evaluated against the guest's register
    // snapshot (rax rbx rcx rdx rsi rdi rbp rsp r8-r15 rip rflags) when
    // this slot's #DB fires; the guest only actually sees it when the
    // expression is nonzero - e.g. "rax == 0x1234 && rcx > 10".
    if (iArg >= argc) {
        fputs("error: expected 'hwbp set|clear|list'\n", stderr);
        return 1;
    }
    const char* pszSub = argv[iArg];

    if (Cmd_Is(pszSub, "set")) {
        if (iArg + 4 >= argc) {
            fputs("error: hwbp set requires <slot> <exec|write|io|rw> <1|2|4|8> <address> [vcpu] [condition-expr]\n", stderr);
            return 1;
        }
        const u32 u32Slot = static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
        const u32 u32Condition = HwBp_Cond_From_Text(argv[iArg + 2]);
        const u32 u32Length    = HwBp_Len_From_Text(argv[iArg + 3]);
        if (u32Slot > 3) { fputs("error: slot must be 0-3\n", stderr); return 1; }
        if (u32Condition == 0xFFFFFFFFu) {
            fprintf(stderr, "error: unknown condition '%s'\n", argv[iArg + 2]);
            return 1;
        }
        if (u32Length == 0xFFFFFFFFu) {
            fprintf(stderr, "error: unknown length '%s'\n", argv[iArg + 3]);
            return 1;
        }
        // DR7 rule: exec breakpoints must have LEN=1 (validated driver-side).
        if (u32Condition == ANIMUS_BP_EXEC && u32Length != ANIMUS_BP_LEN_1)
            fputs("note: exec breakpoints require LEN=1; driver will reject\n", stderr);
        const u64 u64Address = strtoull(argv[iArg + 4], nullptr, 0);
        u32 u32Vcpu = 0xFFFFFFFFu;
        if (iArg + 5 < argc &&
            !Parse_Vcpu_Arg(argv[iArg + 5], u32Vcpu)) {
            fputs("error: vcpu must be a number or 'all'\n", stderr);
            return 1;
        }
        const char* pszCondition = (iArg + 6 < argc) ? argv[iArg + 6] : nullptr;

        const Result r = animus::client::Set_Hw_Bp(u32Slot, u32Condition,
                                                   u32Length, u32Vcpu,
                                                   u64Address, pszCondition);
        if (r == Result::OK) {
            printf("hwbp %u set (cond=%u len=%u addr=0x%llx vcpu=%s%s%s)\n",
                   u32Slot, u32Condition, u32Length,
                   static_cast<unsigned long long>(u64Address),
                   u32Vcpu == 0xFFFFFFFFu ? "all" : "one",
                   pszCondition ? " if=" : "",
                   pszCondition ? pszCondition : "");
            return 0;
        }
        Print_Win32_Error("Set_Hw_Bp");
        return 1;
    }

    if (Cmd_Is(pszSub, "clear")) {
        if (iArg + 1 >= argc) { fputs("error: hwbp clear requires <slot> [vcpu]\n", stderr); return 1; }
        const u32 u32Slot = static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
        u32 u32Vcpu = 0xFFFFFFFFu;
        if (iArg + 2 < argc &&
            !Parse_Vcpu_Arg(argv[iArg + 2], u32Vcpu)) {
            fputs("error: vcpu must be a number or 'all'\n", stderr);
            return 1;
        }
        const Result r = animus::client::Clear_Hw_Bp(u32Slot, u32Vcpu);
        if (r == Result::OK) { printf("hwbp %u cleared\n", u32Slot); return 0; }
        Print_Win32_Error("Clear_Hw_Bp");
        return 1;
    }

    if (Cmd_Is(pszSub, "list")) {
        u32 u32Vcpu = 0;
        if (iArg + 1 < argc)
            u32Vcpu = static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
        AnimusListHwBpOut oOut = {};
        const Result r = animus::client::List_Hw_Bp(u32Vcpu, oOut);
        if (r != Result::OK) { Print_Win32_Error("List_Hw_Bp"); return 1; }
        for (u32 i = 0; i < 4; ++i) {
            const auto& rEntry = oOut.aSlots[i];
            printf("  slot %u addr=0x%016llx cond=%u len=%u enabled=%s%s%s\n",
                   i, static_cast<unsigned long long>(rEntry.u64Address),
                   rEntry.u32Condition, rEntry.u32Length,
                   rEntry.u32Enabled ? "yes" : "no",
                   rEntry.u32HasCondition ? " if=" : "",
                   rEntry.u32HasCondition ? rEntry.acCondition : "");
        }
        return 0;
    }

    fprintf(stderr, "error: unknown hwbp subcommand '%s'\n", pszSub);
    return 1;
}

static int Do_Dbg(int argc, char* argv[], int iArg) {
    // Usage: dbg break | continue | status
    if (iArg >= argc) { fputs("error: expected 'dbg break|continue|status'\n", stderr); return 1; }
    if (Cmd_Is(argv[iArg], "break")) {
        const Result r = animus::client::Debug_Break();
        if (r == Result::OK) { puts("all guest LPs halted via NMI"); return 0; }
        Print_Win32_Error("Debug_Break");
        return 1;
    }
    if (Cmd_Is(argv[iArg], "continue")) {
        const Result r = animus::client::Debug_Continue();
        if (r == Result::OK) { puts("guest LPs resumed"); return 0; }
        Print_Win32_Error("Debug_Continue");
        return 1;
    }
    if (Cmd_Is(argv[iArg], "status")) {
        AnimusDebugStatusOut oOut = {};
        const Result r = animus::client::Debug_Status(oOut);
        if (r != Result::OK) { Print_Win32_Error("Debug_Status"); return 1; }
        printf("broken: %s  LPs: %u\n", oOut.u32Broken ? "yes" : "no",
               static_cast<unsigned>(oOut.u32LpCount));
        return 0;
    }
    fprintf(stderr, "error: unknown dbg subcommand '%s'\n", argv[iArg]);
    return 1;
}

static int Do_IoPort(int argc, char* argv[], int iArg) {
    // Usage: ioport <port> on|off
    if (iArg + 1 >= argc) { fputs("error: expected 'ioport <port> on|off'\n", stderr); return 1; }
    const u16 u16Port = static_cast<u16>(strtoul(argv[iArg], nullptr, 0));
    if (!Cmd_Is(argv[iArg + 1], "on") && !Cmd_Is(argv[iArg + 1], "off")) {
        fputs("error: expected on|off\n", stderr);
        return 1;
    }
    const bool bEnable = Cmd_Is(argv[iArg + 1], "on");
    const Result r = animus::client::Io_Port_Intercept(u16Port, bEnable);
    if (r == Result::OK) { printf("port 0x%x intercept %s\n", u16Port, bEnable ? "on" : "off"); return 0; }
    Print_Win32_Error("Io_Port_Intercept");
    return 1;
}

static int Do_DescTable(int argc, char* argv[], int iArg) {
    // Usage: desctable <gdtr|idtr|ldtr|tr> on|off
    if (iArg + 1 >= argc) { fputs("error: expected 'desctable <gdtr|idtr|ldtr|tr> on|off'\n", stderr); return 1; }
    static const struct { const char* szName; u32 u32Reg; } aTable[] = {
        { "gdtr", ANIMUS_DESC_GDTR }, { "idtr", ANIMUS_DESC_IDTR },
        { "ldtr", ANIMUS_DESC_LDTR }, { "tr",   ANIMUS_DESC_TR   },
    };
    u32 u32Reg = 0xFFFFFFFFu;
    for (const auto& e : aTable)
        if (Cmd_Is(argv[iArg], e.szName)) { u32Reg = e.u32Reg; break; }
    if (u32Reg == 0xFFFFFFFFu) {
        fprintf(stderr, "error: unknown descriptor table '%s'\n", argv[iArg]);
        return 1;
    }
    if (!Cmd_Is(argv[iArg + 1], "on") && !Cmd_Is(argv[iArg + 1], "off")) {
        fputs("error: expected on|off\n", stderr);
        return 1;
    }
    const bool bEnable = Cmd_Is(argv[iArg + 1], "on");
    const Result r = animus::client::Desc_Table_Intercept(u32Reg, bEnable);
    if (r == Result::OK) { printf("%s intercept %s\n", argv[iArg], bEnable ? "on" : "off"); return 0; }
    Print_Win32_Error("Desc_Table_Intercept");
    return 1;
}

static int Do_CrIntercept(int argc, char* argv[], int iArg) {
    // Usage: crintercept <0|4> on|off
    if (iArg + 1 >= argc) { fputs("error: expected 'crintercept <0|4> on|off'\n", stderr); return 1; }
    const u32 u32CrNum = static_cast<u32>(strtoul(argv[iArg], nullptr, 0));
    if (u32CrNum != 0 && u32CrNum != 4) { fputs("error: CR number must be 0 or 4\n", stderr); return 1; }
    if (!Cmd_Is(argv[iArg + 1], "on") && !Cmd_Is(argv[iArg + 1], "off")) {
        fputs("error: expected on|off\n", stderr);
        return 1;
    }
    const bool bEnable = Cmd_Is(argv[iArg + 1], "on");
    const Result r = animus::client::Cr_Write_Intercept(u32CrNum, bEnable);
    if (r == Result::OK) { printf("CR%u write intercept %s\n", u32CrNum, bEnable ? "on" : "off"); return 0; }
    Print_Win32_Error("Cr_Write_Intercept");
    return 1;
}

static int Do_TrapFrame(int argc, char* argv[], int iArg) {
    // Usage: trapframe [vcpu] - print the raw 0x190-byte KTRAP_FRAME as hex.
    u32 u32Vcpu = 0;
    if (iArg < argc)
        u32Vcpu = static_cast<u32>(strtoul(argv[iArg], nullptr, 0));

    u8 aFrame[ANIMUS_TRAP_FRAME_SIZE] = {};
    const Result r = animus::client::Get_Trap_Frame(u32Vcpu, aFrame);
    if (r != Result::OK) { Print_Win32_Error("Get_Trap_Frame"); return 1; }

    for (u32 i = 0; i < ANIMUS_TRAP_FRAME_SIZE; i += 16) {
        printf("%04x: ", i);
        for (u32 j = 0; j < 16; ++j)
            printf("%02x ", aFrame[i + j]);
        putchar('\n');
    }
    return 0;
}

static int Do_Callstack(int argc, char* argv[], int iArg) {
    // Usage: callstack [cr3 stackVa [frames]]
    AnimusWalkCallstackIn oIn = {};
    if (iArg < argc) oIn.u64Cr3 = strtoull(argv[iArg], nullptr, 0);
    if (iArg + 1 < argc) oIn.u64StackVa = strtoull(argv[iArg + 1], nullptr, 0);
    if (iArg + 2 < argc) oIn.u32FrameCount = static_cast<u32>(strtoul(argv[iArg + 2], nullptr, 0));
    else if (oIn.u64StackVa != 0) oIn.u32FrameCount = 16;

    AnimusWalkCallstackOut oOut = {};
    const Result r = animus::client::Walk_Callstack(oIn, oOut);
    if (r != Result::OK) { Print_Win32_Error("Walk_Callstack"); return 1; }

    for (u32 i = 0; i < oOut.u32FrameCount; ++i) {
        const AnimusWalkCallstackOut::Frame& rFrame = oOut.aFrames[i];
        printf("  [%2u] stack 0x%016llx value 0x%016llx %s%s\n", i,
               static_cast<unsigned long long>(rFrame.u64StackAddr),
               static_cast<unsigned long long>(rFrame.u64Value),
               rFrame.u32StackAddrValid ? "" : "UNREADABLE ",
               rFrame.u32LooksLikeCode ? "code" : "data");
    }
    return 0;
}

static const char* Vendor_Short(u32 u32Vendor) {
    switch (u32Vendor) {
    case ANIMUS_TRACE_VMX: return "vmx";
    case ANIMUS_TRACE_SVM: return "svm";
    default:               return "?";
    }
}

static int Do_ExitTrace(int argc, char* argv[], int iArg) {
    // Usage:
    //   exittrace on [pid|all|list]
    //   exittrace off
    //   exittrace drain [count]
    if (iArg >= argc) {
        fputs("error: expected 'exittrace on [pid|all|list]' / 'exittrace off' / 'exittrace drain [count]' / 'exittrace stats'\n", stderr);
        return 1;
    }

    if (Cmd_Is(argv[iArg], "stats")) {
        AnimusExitTraceStatsOut oOut = {};
        const Result r = animus::client::Query_Exit_Trace(oOut);
        if (r != Result::OK) { Print_Win32_Error("Query_Exit_Trace"); return 1; }
        printf("exit trace %s\n", oOut.u32Enabled ? "enabled" : "disabled");
        printf("target pid  0x%llx\n",
               static_cast<unsigned long long>(oOut.u64TargetPid));
        printf("records     %llu\n",
               static_cast<unsigned long long>(oOut.u64Written));
        printf("overflows   %u\n", static_cast<unsigned>(oOut.u32Overflows));
        return 0;
    }

    if (Cmd_Is(argv[iArg], "on") || Cmd_Is(argv[iArg], "off")) {
        AnimusExitTraceSetIn oIn = {};
        oIn.u32Enabled = Cmd_Is(argv[iArg], "on") ? 1u : 0u;
        if (oIn.u32Enabled && iArg + 1 < argc) {
            const char* pszScope = argv[iArg + 1];
            oIn.u64TargetPid =
                Cmd_Is(pszScope, "all")  ? 0ull :
                Cmd_Is(pszScope, "list") ? ~0ull :
                strtoull(pszScope, nullptr, 0);
        }
        const Result r = animus::client::Set_Exit_Trace(oIn);
        if (r == Result::OK) {
            printf("exit trace %s (targetpid 0x%llx)\n",
                   oIn.u32Enabled ? "enabled" : "disabled",
                   static_cast<unsigned long long>(oIn.u64TargetPid));
            return 0;
        }
        Print_Win32_Error("Set_Exit_Trace");
        return 1;
    }

    if (Cmd_Is(argv[iArg], "drain")) {
        AnimusExitTraceDrainOut oOut = {};
        const Result r = animus::client::Drain_Exit_Trace(oOut);
        if (r != Result::OK) { Print_Win32_Error("Drain_Exit_Trace"); return 1; }

        u32 u32Show = oOut.u32Count;
        if (iArg + 1 < argc) {
            const u32 u32Arg = static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
            if (u32Arg < u32Show) u32Show = u32Arg;
        }

        printf("drained %u exit records (overflows=%u, total written=%llu)\n",
               oOut.u32Count, oOut.u32Overflows,
               static_cast<unsigned long long>(oOut.u64Written));
        for (u32 i = 0; i < u32Show; ++i) {
            const AnimusExitTraceEntryOut& rEntry = oOut.aEntries[i];
            printf("  [%3u] %s reason 0x%08x  rip 0x%016llx cr3 0x%016llx pid %llu core %u tsc %llu\n",
                   i, Vendor_Short(rEntry.u32Vendor), rEntry.u32Reason,
                   static_cast<unsigned long long>(rEntry.u64Rip),
                   static_cast<unsigned long long>(rEntry.u64Cr3),
                   static_cast<unsigned long long>(rEntry.u64Pid),
                   static_cast<unsigned>(rEntry.u32CoreId),
                   static_cast<unsigned long long>(rEntry.u64Tsc));
        }
        return 0;
    }

    fprintf(stderr, "error: unknown exittrace subcommand '%s'\n", argv[iArg]);
    return 1;
}

static int Do_Snapshot() {
    puts("---- driver status ----");
    (void)Do_Status();
    putchar('\n');

    puts("---- optional layers ----");
    (void)Do_Layers();
    putchar('\n');

    puts("---- exit stats (vcpu 0) ----");
    {
        AnimusExitStatsOut oOut = {};
        if (animus::client::Query_Exit_Stats(0, oOut) == Result::OK) {
            printf("total exits %llu\n",
                   static_cast<unsigned long long>(oOut.u64Total));
        }
    }
    putchar('\n');

    puts("---- exit trace (drained) ----");
    {
        AnimusExitTraceDrainOut oOut = {};
        if (animus::client::Drain_Exit_Trace(oOut) == Result::OK) {
            printf("records %u overflows %u total %llu\n",
                   oOut.u32Count, oOut.u32Overflows,
                   static_cast<unsigned long long>(oOut.u64Written));
            for (u32 i = 0; i < oOut.u32Count; ++i) {
                const AnimusExitTraceEntryOut& rEntry = oOut.aEntries[i];
                printf("  [%3u] %s reason 0x%08x  rip 0x%016llx pid %llu core %u\n",
                       i, Vendor_Short(rEntry.u32Vendor), rEntry.u32Reason,
                       static_cast<unsigned long long>(rEntry.u64Rip),
                       static_cast<unsigned long long>(rEntry.u64Pid),
                       static_cast<unsigned>(rEntry.u32CoreId));
            }
        } else {
            puts("  <drain failed>");
        }
    }
    putchar('\n');

    puts("---- process finder ----");
    {
        AnimusProcessListOut oOut = {};
        if (animus::client::Query_Process_List(oOut) == Result::OK) {
            printf("tracked pids %u\n", oOut.u32Count);
            for (u32 i = 0; i < oOut.u32Count; ++i)
                printf("  pid %llu cr3 0x%016llx %s\n",
                       static_cast<unsigned long long>(oOut.aEntries[i].u64Pid),
                       static_cast<unsigned long long>(oOut.aEntries[i].u64Cr3),
                       oOut.aEntries[i].u32Resolved ? "resolved" : "unresolved");
        } else {
            puts("  <list failed>");
        }
    }
    putchar('\n');

    puts("---- trapframe (hex) ----");
    {
        u8 aFrame[ANIMUS_TRAP_FRAME_SIZE] = {};
        if (animus::client::Get_Trap_Frame(0, aFrame) == Result::OK) {
            for (u32 i = 0; i < ANIMUS_TRAP_FRAME_SIZE; i += 16) {
                printf("%04x: ", i);
                for (u32 j = 0; j < 16; ++j)
                    printf("%02x ", aFrame[i + j]);
                putchar('\n');
            }
        } else {
            puts("  <trapframe failed>");
        }
    }
    return 0;
}

static int Do_MemDump(int argc, char* argv[], int iArg) {
    // Usage: memdump <cr3> <va> <size> <file>
    if (iArg + 3 >= argc) {
        fputs("error: memdump requires <cr3> <va> <size> <file>\n", stderr);
        return 1;
    }
    const u64 u64Cr3 = strtoull(argv[iArg], nullptr, 0);
    const u64 u64Va  = strtoull(argv[iArg + 1], nullptr, 0);
    const u64 u64Size = strtoull(argv[iArg + 2], nullptr, 0);
    if (u64Size == 0 || u64Size > (64ull << 20)) {
        fputs("error: size must be 1..64 MiB\n", stderr);
        return 1;
    }

    FILE* pFile = fopen(argv[iArg + 3], "wb");
    if (!pFile) {
        fprintf(stderr, "error: cannot open '%s' for writing\n", argv[iArg + 3]);
        return 1;
    }

    u8 aBuf[512];
    u64 u64Done = 0;
    while (u64Done < u64Size) {
        const u32 u32Chunk = static_cast<u32>(
            (u64Size - u64Done > sizeof(aBuf)) ? sizeof(aBuf) : (u64Size - u64Done));
        AnimusReadGuestVirtOut oOut = {};
        const Result r = animus::client::Read_Guest_Virt(u64Cr3,
                                                          u64Va + u64Done,
                                                          u32Chunk, oOut);
        if (r != Result::OK || oOut.u32BytesRead == 0) {
            fprintf(stderr, "error: read failed at 0x%llx (%llu bytes written)\n",
                    static_cast<unsigned long long>(u64Va + u64Done),
                    static_cast<unsigned long long>(u64Done));
            fclose(pFile);
            return 1;
        }
        if (fwrite(oOut.aData, 1, oOut.u32BytesRead, pFile) != oOut.u32BytesRead) {
            fputs("error: write failed\n", stderr);
            fclose(pFile);
            return 1;
        }
        u64Done += oOut.u32BytesRead;
    }
    fclose(pFile);
    printf("dumped %llu bytes from 0x%llx to %s\n",
           static_cast<unsigned long long>(u64Done),
           static_cast<unsigned long long>(u64Va),
           argv[iArg + 3]);
    return 0;
}

static int Do_Syscall(int argc, char* argv[], int iArg) {
    // Usage: syscall on | off | log [count]
    if (iArg >= argc) {
        fputs("error: expected 'syscall on' / 'syscall off' / 'syscall log [count]'\n", stderr);
        return 1;
    }

    if (Cmd_Is(argv[iArg], "on")) {
        const Result r = animus::client::Syscall_Hook_Enable();
        if (r == Result::OK) { puts("syscall hook enabled (EFER.SCE forced to 0)"); return 0; }
        Print_Win32_Error("Syscall_Hook_Enable");
        return 1;
    }

    if (Cmd_Is(argv[iArg], "off")) {
        const Result r = animus::client::Syscall_Hook_Disable();
        if (r == Result::OK) { puts("syscall hook disabled"); return 0; }
        Print_Win32_Error("Syscall_Hook_Disable");
        return 1;
    }

    if (Cmd_Is(argv[iArg], "log")) {
        AnimusSyscallLogDrainOut oOut = {};
        const Result r = animus::client::Drain_Syscall_Log(oOut);
        if (r != Result::OK) { Print_Win32_Error("Drain_Syscall_Log"); return 1; }

        u32 u32Show = oOut.u32Count;
        if (iArg + 1 < argc) {
            const u32 u32Arg = static_cast<u32>(strtoul(argv[iArg + 1], nullptr, 0));
            if (u32Arg < u32Show) u32Show = u32Arg;
        }

        printf("drained %u syscalls (%u overflows before drain)\n",
               static_cast<unsigned>(oOut.u32Count),
               static_cast<unsigned>(oOut.u32Overflows));
        for (u32 i = 0; i < u32Show; ++i) {
            const AnimusSyscallLogEntry& rEntry = oOut.aEntries[i];
            printf("  num=%-4llu rip=0x%016llx pid=%llu core=%u\n",
                   static_cast<unsigned long long>(rEntry.u64SyscallNum),
                   static_cast<unsigned long long>(rEntry.u64CallerRip),
                   static_cast<unsigned long long>(rEntry.u64Pid),
                   static_cast<unsigned>(rEntry.u32CoreId));
        }
        printf("(ring drained; new trace starts empty)\n");
        return 0;
    }

    fprintf(stderr, "error: unknown syscall subcommand '%s'\n", argv[iArg]);
    return 1;
}

static int Do_SelfTest(int argc, char* argv[], int iArg) {
    // Usage: selftest [all|decoder|expr|shapeshift]
    u32 u32Mask = ANIMUS_SELFTEST_ALL;
    if (iArg < argc) {
        if (Cmd_Is(argv[iArg], "all"))          u32Mask = ANIMUS_SELFTEST_ALL;
        else if (Cmd_Is(argv[iArg], "decoder")) u32Mask = ANIMUS_SELFTEST_DECODER;
        else if (Cmd_Is(argv[iArg], "expr"))    u32Mask = ANIMUS_SELFTEST_EXPR;
        else if (Cmd_Is(argv[iArg], "shapeshift")) u32Mask = ANIMUS_SELFTEST_SHAPESHIFT;
        else {
            fprintf(stderr,
                    "error: unknown selftest target '%s' (all|decoder|expr|shapeshift)\n",
                    argv[iArg]);
            return 1;
        }
    }

    AnimusSelfTestOut oOut = {};
    const Result r = animus::client::Run_SelfTest(u32Mask, oOut);
    if (r != Result::OK) { Print_Win32_Error("Run_SelfTest"); return 1; }

    printf("selftest    : %u passed, %u failed\n",
           static_cast<unsigned>(oOut.u32Passed),
           static_cast<unsigned>(oOut.u32Failed));
    if (oOut.u32Failed != 0) {
        printf("first fail  : %s\n",
               oOut.aFirstFailure[0] != 0 ? oOut.aFirstFailure : "<unknown>");
        return 1;
    }
    return 0;
}

static int Do_Shapeshift(int argc, char* argv[], int iArg) {
    // Usage: shapeshift off
    //        shapeshift tsc pass|offset <ticks>|scale <q48-mul>
    AnimusShapeshiftSetIn oIn = {};
    if (iArg >= argc) {
        fputs("error: expected 'shapeshift off' or 'shapeshift tsc ...'\n", stderr);
        return 1;
    }

    if (Cmd_Is(argv[iArg], "off")) {
        oIn.u32Flags = 0;  // bActive false, TSC passthrough
    } else if (Cmd_Is(argv[iArg], "tsc")) {
        if (iArg + 1 >= argc) {
            fputs("error: shapeshift tsc requires pass|offset|scale\n", stderr);
            return 1;
        }
        const char* pszMode = argv[iArg + 1];
        oIn.u32Flags = ANIMUS_SHAPE_ACTIVE;
        if (Cmd_Is(pszMode, "pass")) {
            oIn.u32TscMode = ANIMUS_TSC_PASSTHROUGH;
        } else if (Cmd_Is(pszMode, "offset")) {
            if (iArg + 2 >= argc) {
                fputs("error: shapeshift tsc offset requires <ticks>\n", stderr);
                return 1;
            }
            char* pszEnd = nullptr;
            const long long llOffset = strtoll(argv[iArg + 2], &pszEnd, 0);
            if (!pszEnd || pszEnd == argv[iArg + 2] || *pszEnd != '\0') {
                fputs("error: offset must be a number\n", stderr);
                return 1;
            }
            oIn.i64TscOffset = static_cast<i64>(llOffset);
            oIn.u32TscMode = ANIMUS_TSC_OFFSET;
        } else if (Cmd_Is(pszMode, "scale")) {
            if (iArg + 2 >= argc) {
                fputs("error: shapeshift tsc scale requires <q48-mul>\n", stderr);
                return 1;
            }
            char* pszEnd = nullptr;
            const unsigned long long ullMul = strtoull(argv[iArg + 2], &pszEnd, 0);
            if (!pszEnd || pszEnd == argv[iArg + 2] || *pszEnd != '\0' || ullMul == 0) {
                fputs("error: scale multiplier must be a nonzero number (2.0 = 0x2000000000000)\n", stderr);
                return 1;
            }
            oIn.u64TscScaleMul = ullMul;
            oIn.u32TscMode = ANIMUS_TSC_SCALE;
        } else {
            fprintf(stderr, "error: unknown tsc mode '%s' (pass|offset|scale)\n", pszMode);
            return 1;
        }
    } else {
        fprintf(stderr, "error: unknown shapeshift subcommand '%s'\n", argv[iArg]);
        return 1;
    }

    const Result r = animus::client::Set_Shapeshift(oIn);
    if (r != Result::OK) { Print_Win32_Error("Set_Shapeshift"); return 1; }
    printf("shapeshift configured (run 'start' before the guest boots)\n");
    return 0;
}

static int Do_Process(int argc, char* argv[], int iArg) {
    // Usage: process track <pid> | untrack <pid> | list
    if (iArg >= argc) {
        fputs("error: expected 'process track <pid>' / 'process untrack <pid>' / 'process list'\n", stderr);
        return 1;
    }

    const char* pszSub = argv[iArg];

    if (Cmd_Is(pszSub, "track") || Cmd_Is(pszSub, "untrack")) {
        if (iArg + 1 >= argc) {
            fprintf(stderr, "error: 'process %s' requires a pid\n", pszSub);
            return 1;
        }
        const u64 u64Pid = strtoull(argv[iArg + 1], nullptr, 0);
        const Result r = Cmd_Is(pszSub, "track")
                             ? animus::client::Track_Process(u64Pid)
                             : animus::client::Untrack_Process(u64Pid);
        if (r == Result::OK) {
            printf("process %s: pid %llu\n", pszSub,
                   static_cast<unsigned long long>(u64Pid));
            return 0;
        }
        Print_Win32_Error(pszSub);
        return 1;
    }

    if (Cmd_Is(pszSub, "list")) {
        AnimusProcessListOut oOut = {};
        const Result r = animus::client::Query_Process_List(oOut);
        if (r != Result::OK) { Print_Win32_Error("Query_Process_List"); return 1; }

        printf("tracked pids: %u\n", static_cast<unsigned>(oOut.u32Count));
        for (u32 i = 0; i < oOut.u32Count; ++i) {
            printf("  pid %-8llu cr3 0x%016llx %s\n",
                   static_cast<unsigned long long>(oOut.aEntries[i].u64Pid),
                   static_cast<unsigned long long>(oOut.aEntries[i].u64Cr3),
                   oOut.aEntries[i].u32Resolved ? "resolved" : "unresolved");
        }
        return 0;
    }

    fprintf(stderr, "error: unknown process subcommand '%s'\n", pszSub);
    return 1;
}

static int Do_Layers() {
    AnimusStatusOut oStatus = {};
    const Result rStatus = animus::client::Query_Status(oStatus);
    if (rStatus == Result::OK) {
        printf("Status       API %u  vendor %s  LPs %u  running %s  backend %s\n",
               static_cast<unsigned>(oStatus.u32ApiVersion),
               Vendor_Name(oStatus.u32Vendor),
               static_cast<unsigned>(oStatus.u32LpCount),
               (oStatus.u32Flags & ANIMUS_FLAG_RUNNING) ? "yes" : "no",
               oStatus.szBackendName);
    } else {
        printf("Status       driver unreachable\n");
    }

    AnimusAfterScrubStatsOut oAfter = {};
    if (animus::client::Query_After_Scrub(oAfter) == Result::OK)
        printf("AfterScrub   %s  scrubbed=%u armed=%llu applied=%llu dropped=%llu\n",
               oAfter.u32Enabled ? "on " : "off",
               static_cast<unsigned>(oAfter.u32ScrubbedSyscallCount),
               static_cast<unsigned long long>(oAfter.u64Armed),
               static_cast<unsigned long long>(oAfter.u64Applied),
               static_cast<unsigned long long>(oAfter.u64Dropped));

    AnimusEvadeStatsOut oEvade = {};
    if (animus::client::Query_Evade(oEvade) == Result::OK)
        printf("Evade        %s  arms=%llu hijacks=%llu rejected=%llu\n",
               oEvade.u32Enabled ? "on " : "off",
               static_cast<unsigned long long>(oEvade.u64Arms),
               static_cast<unsigned long long>(oEvade.u64Hijacks),
               static_cast<unsigned long long>(oEvade.u64Rejected));

    AnimusSmbiosWmiStatsOut oSmbios = {};
    if (animus::client::Query_SmbiosWmi(oSmbios) == Result::OK)
        printf("SmbiosWmi    %s  armedNow=%u arms=%llu rejected=%llu\n",
               oSmbios.u32Enabled ? "on " : "off",
               static_cast<unsigned>(oSmbios.u32ArmedNow),
               static_cast<unsigned long long>(oSmbios.u64Arms),
               static_cast<unsigned long long>(oSmbios.u64Rejected));

    AnimusSerialStatsOut oSerial = {};
    if (animus::client::Query_Serial(oSerial) == Result::OK)
        printf("Serial       %s  port=0x%x writes=%llu drops=%llu\n",
               oSerial.u32Enabled ? "on " : "off",
               static_cast<unsigned>(oSerial.u32PortBase),
               static_cast<unsigned long long>(oSerial.u64Writes),
               static_cast<unsigned long long>(oSerial.u64Drops));

    AnimusIdtQueryOut oIdt = {};
    if (animus::client::Query_Idt(oIdt) == Result::OK)
        printf("IdtGuard     %s  snapshot=%s pages=%u LIDT=%s viol=%llu repairs=%llu\n",
               oIdt.u32Enabled ? "on " : "off",
               oIdt.u32Valid ? "yes" : "no",
               static_cast<unsigned>(oIdt.u32ProtectPages),
               Idt_Policy_Name(oIdt.u32LidtPolicy),
               static_cast<unsigned long long>(oIdt.u64Violations),
               static_cast<unsigned long long>(oIdt.u64Repairs));

    AnimusProcessListOut oProc = {};
    if (animus::client::Query_Process_List(oProc) == Result::OK)
        printf("ProcessFind  %u tracked (pids registered with the process finder)\n",
               static_cast<unsigned>(oProc.u32Count));

    AnimusExitTraceStatsOut oTrace = {};
    if (animus::client::Query_Exit_Trace(oTrace) == Result::OK)
        printf("ExitTrace    %s  records=%llu drops=%u pid=0x%llx\n",
               oTrace.u32Enabled ? "on " : "off",
               static_cast<unsigned long long>(oTrace.u64Written),
               static_cast<unsigned>(oTrace.u32Overflows),
               static_cast<unsigned long long>(oTrace.u64TargetPid));

    return 0;
}

static int Do_Jitter(int argc, char* argv[], int iArg) {
    if (iArg >= argc) {
        fputs("error: expected 'jitter on <cpuidAvg> <cpuidStdDev> [pid]' or 'jitter off'\n", stderr);
        return 1;
    }

    AnimusTimingJitterIn oIn = {};
    if (Cmd_Is(argv[iArg], "off")) {
        oIn.u32Enabled = 0;
    } else if (Cmd_Is(argv[iArg], "on")) {
        if (iArg + 2 >= argc) {
            fputs("error: jitter on requires <cpuidAvg> <cpuidStdDev> [pid|all|list]\n", stderr);
            return 1;
        }
        oIn.u32Enabled             = 1;
        oIn.u64CpuidAverage        = strtoull(argv[iArg + 1], nullptr, 0);
        oIn.u64CpuidStandardDeviation = strtoull(argv[iArg + 2], nullptr, 0);
        if (iArg + 3 < argc) {
            const char* pszScope = argv[iArg + 3];
            oIn.u64TargetPid =
                Cmd_Is(pszScope, "all")  ? 0ull :
                Cmd_Is(pszScope, "list") ? ~0ull :
                strtoull(pszScope, nullptr, 0);
        }
    } else {
        fputs("error: expected 'jitter on' or 'jitter off'\n", stderr);
        return 1;
    }

    const Result r = animus::client::Set_Timing_Jitter(oIn);
    if (r == Result::OK) { printf("timing jitter %s\n", oIn.u32Enabled ? "enabled" : "disabled"); return 0; }
    Print_Win32_Error("Set_Timing_Jitter");
    return 1;
}

// ---------- main ----------------------------------------------------------------

static void Print_Usage(const char* pszExe) {
    printf(
        "Hyper Animus CLI  (run as Administrator)\n"
        "Usage: %s <command> [args]      numbers accept 0x.. hex\n"
        "\n"
        "Lifecycle\n"
        "  ping | status | leap | stop         leap = start the hypervisor\n"
        "  log <0-5>                         0=none .. 5=trace\n"
        "  selftest [all|decoder|expr|shapeshift]\n"
        "  layers                            state of every optional layer\n"
        "  snapshot                          status + layers + trace + trapframe\n"
        "\n"
        "Debugging\n"
        "  hwbp set <slot> <exec|write|io|rw> <1|2|4|8> <addr> [vcpu|all] [cond]\n"
        "                                    cond: e.g. \"rax == 0x1234 && rcx > 10\"\n"
        "  hwbp clear <slot> [vcpu|all]  |  hwbp list [vcpu]\n"
        "  dbg break | continue | status     freeze/resume every guest LP\n"
        "  trapframe [vcpu]                  raw KTRAP_FRAME hex dump\n"
        "  callstack [cr3 stackVa [frames]]  heuristic guest stack walk\n"
        "  exitstats [vcpu]                  per-reason VM-exit counters\n"
        "  eaglevision on [pid|all|list] | off | stats | drain [count]   (aka exittrace)\n"
        "  eval <expr> [name=value ...]      driver-side integer expression\n"
        "  insn <hex bytes...>               x86-64 length/mnemonic decode\n"
        "\n"
        "Guest memory and page hooks\n"
        "  vmread <cr3> <va> <size>  |  vmwrite <cr3> <va> <hex...>\n"
        "  memdump <cr3> <va> <size> <file>\n"
        "  hook add <gpa> <r|w|x|rx|rw|wx|rwx|none>  |  hook del <gpa>\n"
        "  hook query <gpa>  |  hook wx <base> <size>\n"
        "  hook addex <gpa> <exec|write-shadow|read-shadow|mbec-kernel|mbec-user> [file]\n"
        "  pml on | off | drain [count]      Intel PML dirty-page logging\n"
        "\n"
        "Intercepts\n"
        "  intercept <rdtsc|rdpmc|cpuid|hlt|invlpg|io|msr|pause|dr> on|off\n"
        "  exception <mask>                  bit N intercepts vector N\n"
        "  msr <msr> read|write|both [clear]\n"
        "  ioport <port> on|off\n"
        "  cpuid filter <leaf> <subleaf> <eax> <ebx> <ecx> <edx> <mask> [pid]\n"
        "  desctable <gdtr|idtr|ldtr|tr> on|off   (VMX only)\n"
        "  crintercept <0|4> on|off\n"
        "  syscall on | off | log [count]    EFER.SCE syscall hook + trace ring\n"
        "\n"
        "Debuggee transparency (configure shapeshift before 'start')\n"
        "  shapeshift off | tsc pass | tsc offset <ticks> | tsc scale <q48-mul>\n"
        "  jitter on <avg> <stddev> [pid|all|list] | off\n"
        "  brotherhood track <pid> | untrack <pid> | list   (aka process)\n"
        "\n"
        "Optional layers - the Hyper Animus security skin (all off by default)\n"
        "  afterscrub on <classMask> <syscallNum> [pid|all|list] | off | stats\n"
        "  hidden on <activationLeaf> <bypassMagic> [pid|all|list] | off | stats   (aka evade)\n"
        "  bloodline on <mfr> <product> <version> <serial> [leaf] [scope] | off | stats   (aka smbioswmi)\n"
        "  serial on <portBase> <divisor> [mirror|nomirror] | off | stats | write <text>\n"
        "  idt dump [count] | stats | verify [restore]\n"
        "  idt guard on <pages> <repair> <allow|log|deny> [pid|all|list] | guard off\n",
        pszExe);
}

int main(int argc, char* argv[]) {
    if (argc < 2) { Print_Usage(argv[0]); return 1; }

    const char* pszCmd = argv[1];

    if (Cmd_Is(pszCmd, "help") || Cmd_Is(pszCmd, "-h") ||
        Cmd_Is(pszCmd, "--help") || Cmd_Is(pszCmd, "/?")) {
        Print_Usage(argv[0]);
        return 0;
    }

    if (Cmd_Is(pszCmd, "ping"))   return Do_Ping();
    if (Cmd_Is(pszCmd, "status")) return Do_Status();
    if (Cmd_Is(pszCmd, "start") || Cmd_Is(pszCmd, "leap"))  return Do_Start();
    if (Cmd_Is(pszCmd, "stop"))   return Do_Stop();
    if (Cmd_Is(pszCmd, "log"))    return Do_Log(argc, argv, 2);
    if (Cmd_Is(pszCmd, "jitter")) return Do_Jitter(argc, argv, 2);
    if (Cmd_Is(pszCmd, "afterscrub")) return Do_After_Scrub(argc, argv, 2);
    if (Cmd_Is(pszCmd, "evade") || Cmd_Is(pszCmd, "hidden")) return Do_Evade(argc, argv, 2);
    if (Cmd_Is(pszCmd, "smbioswmi") || Cmd_Is(pszCmd, "bloodline")) return Do_SmbiosWmi(argc, argv, 2);
    if (Cmd_Is(pszCmd, "serial")) return Do_Serial(argc, argv, 2);
    if (Cmd_Is(pszCmd, "eval")) return Do_Eval(argc, argv, 2);
    if (Cmd_Is(pszCmd, "insn")) return Do_Insn(argc, argv, 2);
    if (Cmd_Is(pszCmd, "idt")) return Do_Idt(argc, argv, 2);
    if (Cmd_Is(pszCmd, "layers")) return Do_Layers();
    if (Cmd_Is(pszCmd, "selftest")) return Do_SelfTest(argc, argv, 2);
    if (Cmd_Is(pszCmd, "shapeshift")) return Do_Shapeshift(argc, argv, 2);
    if (Cmd_Is(pszCmd, "process") || Cmd_Is(pszCmd, "brotherhood")) return Do_Process(argc, argv, 2);
    if (Cmd_Is(pszCmd, "syscall")) return Do_Syscall(argc, argv, 2);
    if (Cmd_Is(pszCmd, "hook"))    return Do_Hook(argc, argv, 2);
    if (Cmd_Is(pszCmd, "bytecode")) return Do_Bytecode(argc, argv, 2);
    if (Cmd_Is(pszCmd, "exitstats")) return Do_ExitStats(argc, argv, 2);
    if (Cmd_Is(pszCmd, "exception")) return Do_Exception(argc, argv, 2);
    if (Cmd_Is(pszCmd, "intercept")) return Do_Intercept(argc, argv, 2);
    if (Cmd_Is(pszCmd, "pml"))      return Do_Pml(argc, argv, 2);
    if (Cmd_Is(pszCmd, "msr"))      return Do_Msr(argc, argv, 2);
    if (Cmd_Is(pszCmd, "cpuid"))    return Do_Cpuid_Filter(argc, argv, 2);
    if (Cmd_Is(pszCmd, "vmread"))   return Do_VmRead(argc, argv, 2);
    if (Cmd_Is(pszCmd, "vmwrite"))  return Do_VmWrite(argc, argv, 2);
    if (Cmd_Is(pszCmd, "hwbp"))     return Do_HwBp(argc, argv, 2);
    if (Cmd_Is(pszCmd, "dbg"))      return Do_Dbg(argc, argv, 2);
    if (Cmd_Is(pszCmd, "ioport"))   return Do_IoPort(argc, argv, 2);
    if (Cmd_Is(pszCmd, "desctable")) return Do_DescTable(argc, argv, 2);
    if (Cmd_Is(pszCmd, "crintercept")) return Do_CrIntercept(argc, argv, 2);
    if (Cmd_Is(pszCmd, "trapframe")) return Do_TrapFrame(argc, argv, 2);
    if (Cmd_Is(pszCmd, "callstack")) return Do_Callstack(argc, argv, 2);
    if (Cmd_Is(pszCmd, "exittrace") || Cmd_Is(pszCmd, "eaglevision")) return Do_ExitTrace(argc, argv, 2);
    if (Cmd_Is(pszCmd, "snapshot"))  return Do_Snapshot();
    if (Cmd_Is(pszCmd, "memdump"))   return Do_MemDump(argc, argv, 2);

    fprintf(stderr, "unknown command: %s\n", pszCmd);
    Print_Usage(argv[0]);
    return 1;
}
