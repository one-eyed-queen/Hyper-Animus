// SPDX-License-Identifier: MIT
//
// Result codes for the driverless WHP backend.
//
// The kernel side has a coarse animus::Status (shared/status.hpp) that answers
// "did virtualization come up". The WHP path needs a finer vocabulary - it talks
// to a Win32 API with a dozen distinct failure modes and a syscall emulator that
// distinguishes "handled here" from "passed to the guest" - so it carries its
// own result type rather than overloading the kernel one.
#pragma once

namespace animus::whp {

enum class Result {
    OK = 0,
    INVALID,          // a null or malformed argument
    NOMEM,            // allocation failed
    FAULT,            // a WHP entry point returned a failing HRESULT
    NOSYS,            // WHP is not present on this host
    PERM,             // operation not allowed in the current state
    NOTFOUND,         // no such registration
    ABI,              // the guest syscall ABI could not be determined
    SYSCALL_HANDLED,  // the syscall was serviced in the emulator, not passed on
    DECODE,           // the entry instruction could not be decoded
    ALREADY_VIRT,     // the guest is not in a state that can be armed
};

inline bool Failed(Result eResult) { return eResult != Result::OK; }
inline bool Ok(Result eResult) { return eResult == Result::OK; }

const char* Result_Name(Result eResult);

} // namespace animus::whp
