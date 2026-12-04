// SPDX-License-Identifier: MIT
//
// driver entry point.
//
// Bring up logging, create the control device, detect + probe vendor backend.
// The hypervisor is started later via IOCTL_START; DriverUnload tears it down.
#include <ntddk.h>

#include "device.hpp"
#include "../core/hypervisor.hpp"
#include "../platform/codex/codex.hpp"

extern "C" DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD Driver_Unload;

static PCALLBACK_OBJECT g_pPowerCbObj = nullptr;
static PVOID            g_pPowerCbReg = nullptr;

static void Power_Callback(PVOID, PVOID pvArg1, PVOID pvArg2) {
    const auto u64Arg1 = reinterpret_cast<ULONG_PTR>(pvArg1);
    const auto u64Arg2 = reinterpret_cast<ULONG_PTR>(pvArg2);

    if (u64Arg1 != PO_CB_SYSTEM_STATE_LOCK)
        return;

    if (u64Arg2 == 0) {
        ANIMUS_INFO("system entering sleep - de-virtualizing");
        animus::Yggdrasil().Stop();
    } else {
        ANIMUS_INFO("system resuming - re-virtualizing");
        const animus::Status eInit = animus::Yggdrasil().Init();
        if (eInit == animus::Status::OK)
            animus::Yggdrasil().Start();
        else
            ANIMUS_ERR("re-init on resume failed: %s", animus::Status_Name(eInit));
    }
}

static void Driver_Unload(PDRIVER_OBJECT pDriver) {
    ANIMUS_TRACE_FN();
    if (g_pPowerCbReg) {
        ExUnregisterCallback(g_pPowerCbReg);
        g_pPowerCbReg = nullptr;
    }
    if (g_pPowerCbObj) {
        ObDereferenceObject(g_pPowerCbObj);
        g_pPowerCbObj = nullptr;
    }
    animus::Yggdrasil().Stop();
    animus::driver::Destroy_Device(pDriver);
    ANIMUS_INFO("unloaded");
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT pDriver, PUNICODE_STRING pRegistryPath) {
    UNREFERENCED_PARAMETER(pRegistryPath);

    animus::codex::Init();
    ANIMUS_TRACE_FN();
#if DBG
    ANIMUS_INFO("Animus loading (DEBUG, verbose logging on)");
#else
    ANIMUS_INFO("Animus loading (RELEASE)");
#endif

    RTL_OSVERSIONINFOW oVer = {};
    oVer.dwOSVersionInfoSize = sizeof(oVer);
    RtlGetVersion(&oVer);
    ANIMUS_INFO("OS: Windows %u.%u build %u",
             oVer.dwMajorVersion, oVer.dwMinorVersion, oVer.dwBuildNumber);

    ANIMUS_DEBUG("DriverObject=%p RegistryPath=%wZ", pDriver, pRegistryPath);

    pDriver->DriverUnload = Driver_Unload;

    NTSTATUS eNt = animus::driver::Create_Device(pDriver);
    if (!NT_SUCCESS(eNt)) {
        ANIMUS_ERR("Create_Device failed 0x%x; aborting load", eNt);
        return eNt;
    }

    const animus::Status eStatus = animus::Yggdrasil().Init();
    if (eStatus != animus::Status::OK) {
        ANIMUS_WARN("init did not reach OK (status=%s); loading anyway as inert",
                 animus::Status_Name(eStatus));
    }

    {
        UNICODE_STRING usName = RTL_CONSTANT_STRING(L"\\Callback\\PowerState");
        OBJECT_ATTRIBUTES oAttr;
        InitializeObjectAttributes(&oAttr, &usName, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
        NTSTATUS eCb = ExCreateCallback(&g_pPowerCbObj, &oAttr, FALSE, TRUE);
        if (NT_SUCCESS(eCb) && g_pPowerCbObj) {
            g_pPowerCbReg = ExRegisterCallback(g_pPowerCbObj, Power_Callback, nullptr);
            if (g_pPowerCbReg)
                ANIMUS_INFO("power state callback registered");
            else
                ANIMUS_WARN("ExRegisterCallback(PowerState) failed");
        } else {
            ANIMUS_WARN("ExCreateCallback(PowerState) failed 0x%x", eCb);
        }
    }

    ANIMUS_INFO("Animus loaded");
    return STATUS_SUCCESS;
}
