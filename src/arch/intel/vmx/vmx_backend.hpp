// SPDX-License-Identifier: MIT
//
// Intel VT-x (VMX) backend factory.
#pragma once

#include "../../../core/backend/virtualization.hpp"

namespace animus::intel {

IVirtualization* Create_Vmx_Backend();  // static singleton

} // namespace animus::intel
