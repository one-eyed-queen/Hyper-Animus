// SPDX-License-Identifier: MIT
#include "status.hpp"

namespace animus {

const char* Status_Name(Status eStatus) {
    switch (eStatus) {
    case Status::OK:                   return "OK";
    case Status::NOT_SUPPORTED:        return "NOT_SUPPORTED";
    case Status::DISABLED_BY_FIRMWARE: return "DISABLED_BY_FIRMWARE";
    case Status::ALREADY_RUNNING:      return "ALREADY_RUNNING";
    case Status::OWNED_BY_OTHER_HV:    return "OWNED_BY_OTHER_HV";
    case Status::OUT_OF_MEMORY:        return "OUT_OF_MEMORY";
    case Status::FAILED:               return "FAILED";
    case Status::TIMEOUT:              return "TIMEOUT";
    default:                           return "?";
    }
}

} // namespace animus
