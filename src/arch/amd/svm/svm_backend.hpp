// SPDX-License-Identifier: MIT
//
// AMD-V (SVM) backend factory.
#pragma once

#include "../../../core/backend/virtualization.hpp"

namespace animus::amd {

IVirtualization* Create_Svm_Backend();  // static singleton

} // namespace animus::amd
