// SPDX-License-Identifier: MIT
//
// optional expression core: bounded, allocation-free integer evaluator.
//
// the hv-src fork has a whole user-mode script engine (tokenizer, AST,
// loops) in libhyperdbg. none of that belongs in an exit-path driver. the
// useful half on the kernel side is just expressions: eval a caller string
// against caller variables, no alloc, no loops, no side effects. that's
// all this is, and a conditional-hook/log policy can sit on top of it.
//
// Grammar (precedence low -> high):
//   ternary   ?:
//   logical   || &&
//   bitwise   | ^ &
//   equality  == !=
//   relation  < <= > >=
//   shift     << >>
//   additive  + -
//   multiply  * / %
//   unary     ! ~ -
//   primary   literal | variable | ( expression )
//
// Literals accept decimal, 0x hex and 0b binary. Variables are looked up in
// the caller's bounded table. Evaluation is u64 (two's complement wraps for
// unary minus); logical and comparison results are 0 or 1. Division/modulo by
// zero, overflow of a literal, an unknown variable, an out-of-range nesting
// depth or trailing input all fail the evaluation with the offending offset.

#pragma once

#include "../../shared/types.hpp"

namespace animus::script {

constexpr u32 ANIMUS_EXPR_MAX_LEN     = 256;
// 8 is the IOCTL_EXPR_EVAL wire format's own cap (ioctl.hpp's
// ANIMUS_IOCTL_EXPR_MAX_VARS, a separate constant - unaffected by this
// one). This internal ceiling is higher because the conditional hardware
// breakpoint feature (vcpu.hpp's HwBreakpoint::acCondition) evaluates
// against a full guest register snapshot built straight from kernel code,
// not through that IOCTL: rax/rbx/rcx/rdx/rsi/rdi/rbp/rsp/r8-r15/rip/
// rflags is 18 names.
constexpr u32 ANIMUS_EXPR_MAX_VARS    = 18;
constexpr u32 ANIMUS_EXPR_MAX_NAME    = 16;
constexpr u32 ANIMUS_EXPR_MAX_DEPTH   = 32;

struct ExprVar {
    char aName[ANIMUS_EXPR_MAX_NAME];
    u64  u64Value;
};

struct ExprResult {
    bool bValid      = false;
    u32  u32ErrorPos = 0;
    u64  u64Value    = 0;
};

// Evaluate a NUL-terminated expression. pVars may be null when the expression
// uses literals only. Never allocates, never blocks, no globals.
ExprResult Evaluate(const char* pszExpr, const ExprVar* pVars, u32 u32VarCount);

// Shared register-name table for the conditional hardware breakpoint
// feature (vcpu.hpp's HwBreakpoint, wired in both vendor backends and
// validated at SET_HW_BP time in device.cpp) so the three call sites
// can't drift from each other on naming.
constexpr u32 ANIMUS_EXPR_REG_COUNT = 18;

// Fills aOut[18] with {"rax",rax}, {"rbx",rbx}, ... {"rip",rip},
// {"rflags",rflags}, in that fixed order. No allocation.
inline void Fill_Register_Vars(ExprVar aOut[ANIMUS_EXPR_REG_COUNT],
                                u64 rax, u64 rbx, u64 rcx, u64 rdx,
                                u64 rsi, u64 rdi, u64 rbp, u64 rsp,
                                u64 r8,  u64 r9,  u64 r10, u64 r11,
                                u64 r12, u64 r13, u64 r14, u64 r15,
                                u64 rip, u64 rflags) {
    static constexpr const char* apszNames[ANIMUS_EXPR_REG_COUNT] = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        "rip", "rflags",
    };
    const u64 au64Vals[ANIMUS_EXPR_REG_COUNT] = {
        rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp,
        r8, r9, r10, r11, r12, r13, r14, r15, rip, rflags,
    };
    for (u32 i = 0; i < ANIMUS_EXPR_REG_COUNT; ++i) {
        u32 j = 0;
        for (; apszNames[i][j] != '\0' && j + 1 < ANIMUS_EXPR_MAX_NAME; ++j)
            aOut[i].aName[j] = apszNames[i][j];
        for (; j < ANIMUS_EXPR_MAX_NAME; ++j)
            aOut[i].aName[j] = '\0';
        aOut[i].u64Value = au64Vals[i];
    }
}

} // namespace animus::script
