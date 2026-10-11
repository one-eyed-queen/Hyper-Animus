// SPDX-License-Identifier: MIT
#include "backend_factory.hpp"
#include "../../arch/intel/vmx/vmx_backend.hpp"
#include "../../arch/amd/svm/svm_backend.hpp"

namespace animus {

IVirtualization* Create_Backend(Vendor eVendor) {
    switch (eVendor) {
    case Vendor::INTEL: return intel::Create_Vmx_Backend();
    case Vendor::AMD:   return amd::Create_Svm_Backend();
    default:            return nullptr;
    }
}

void Destroy_Backend(IVirtualization* pBackend) {
    // Backends are function-local statics for now; nothing to free.
    UNREFERENCED_PARAMETER(pBackend);
}

} // namespace animus
