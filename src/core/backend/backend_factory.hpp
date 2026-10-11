// SPDX-License-Identifier: MIT
//
// backend factory. Single runtime vendor fork for the whole project
// Everything above this stays vendor-neutral.
#pragma once

#include "virtualization.hpp"
#include "../../shared/vendor_id.hpp"

namespace animus {

IVirtualization* Create_Backend(Vendor eVendor);  // nullptr if unsupported
void Destroy_Backend(IVirtualization* pBackend);

} // namespace animus
