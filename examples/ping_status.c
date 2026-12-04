/* ping the driver, print status, start and stop. */
#include "animus_client.hpp"
#include <stdio.h>

int main(void) {
    if (Animus_Ping() != 0) {
        printf("driver isn't loaded (err %lu)\n", GetLastError());
        return 1;
    }

    AnimusStatusOut st = {0};
    if (Animus_Query_Status(&st) != 0) {
        puts("status query failed");
        return 1;
    }

    const char* vendor = st.u32Vendor == 1 ? "Intel"
                       : st.u32Vendor == 2 ? "AMD" : "unknown";
    printf("api %u  vendor %s  LPs %u  backend %s  ver %s\n",
           st.u32ApiVersion, vendor, st.u32LpCount, st.szBackendName, st.szVersion);
    if (st.u32Flags & ANIMUS_FLAG_HV_NEST)
        puts("  note: another hypervisor was present at init - start may fail");
    if (st.u32ApiVersion != ANIMUS_API_VERSION)
        puts("  warning: DLL and driver API versions differ");

    AnimusStartOut start = {0};
    if (Animus_Start(&start) != 0) {
        printf("start failed: NTSTATUS 0x%08x, %u LPs didn't come up\n",
               start.u32NtStatus, start.u32LpsFailed);
        return 1;
    }
    puts("running on every LP");

    Animus_Stop();
    puts("stopped");
    return 0;
}
