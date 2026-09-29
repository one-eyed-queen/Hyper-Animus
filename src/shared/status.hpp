// SPDX-License-Identifier: MIT
//
// coarse operation result used across the codebase.
#pragma once

namespace animus {

enum class Status {
    OK,
    NOT_SUPPORTED,        // no VT-x / SVM on this CPU
    DISABLED_BY_FIRMWARE, // BIOS lock bit / VM_CR.SVMDIS
    ALREADY_RUNNING,
    OWNED_BY_OTHER_HV,    // Hyper-V / VBS already present
    OUT_OF_MEMORY,
    FAILED,
    TIMEOUT,
};

const char* Status_Name(Status eStatus);

} // namespace animus
