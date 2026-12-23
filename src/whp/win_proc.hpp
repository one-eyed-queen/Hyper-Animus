// SPDX-License-Identifier: MIT
//
// Windows helpers shared by the WHP transport.
#pragma once

#if defined(_WIN32)

namespace animus::whp {

// Resolve an exported function by name, from KernelBase first and ntdll second.
//
// KernelBase carries the modern user-mode API and ntdll the older surface, so
// trying both covers a function that has lived under two homes across Windows
// versions. Resolving rather than importing is what lets one binary target
// several Windows releases: an import that does not exist on the running system
// is a load-time failure, while a missing resolution is a null pointer the
// caller can degrade around.
bool Win_Get_Proc(const char* pszName, void** ppOut);

// Human-readable last error, for a load path that needs to say why.
const char* Win_Last_Error();

} // namespace animus::whp

#endif // _WIN32
