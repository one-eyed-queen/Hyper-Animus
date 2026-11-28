// SPDX-License-Identifier: MIT
//
// control device object + IOCTL dispatch (ring3 entry point).
#pragma once

#include <ntddk.h>

namespace animus::driver {

// Create the device + symbolic link and wire the major-function handlers.
NTSTATUS Create_Device(PDRIVER_OBJECT pDriver);

// Tear down the device + symbolic link.
void Destroy_Device(PDRIVER_OBJECT pDriver);

} // namespace animus::driver
