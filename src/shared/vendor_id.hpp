// SPDX-License-Identifier: MIT
//
// CPU vendor identity (which backend to run).
#pragma once

namespace animus {

// Detected from CPUID leaf 0. VIA/Zhaoxin also implement VMX; Hygon implements SVM.
enum class Vendor {
    UNKNOWN,
    INTEL,
    AMD,
};

} // namespace animus
