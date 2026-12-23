// SPDX-License-Identifier: MIT
#include "whp_result.hpp"

namespace animus::whp {

const char* Result_Name(Result eResult) {
    switch (eResult) {
    case Result::OK:             return "ok";
    case Result::INVALID:        return "invalid argument";
    case Result::NOMEM:          return "out of memory";
    case Result::FAULT:          return "whp fault";
    case Result::NOSYS:          return "whp not present";
    case Result::PERM:           return "not permitted";
    case Result::NOTFOUND:       return "not found";
    case Result::ABI:            return "unknown abi";
    case Result::SYSCALL_HANDLED: return "handled";
    case Result::DECODE:         return "decode failed";
    case Result::ALREADY_VIRT:   return "not armable";
    }
    return "unknown";
}

} // namespace animus::whp
