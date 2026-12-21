/* set a conditional execute breakpoint on every core, then clear it.
 * assumes the hypervisor is already started (see ping_status.c). */
#include "animus_client.hpp"
#include <stdio.h>

#define ALL_LPS 0xFFFFFFFFu

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("usage: %s <guest-va-hex> [condition]\n", argv[0]);
        printf("  e.g. %s 0xfffff80012345678 \"rcx == 0x10\"\n", argv[0]);
        return 1;
    }

    unsigned long long addr = strtoull(argv[1], NULL, 0);
    const char* cond = argc > 2 ? argv[2] : NULL;  /* NULL = unconditional */

    /* slot 0, break on exec. length must be ANIMUS_BP_LEN_1 for exec bps -
     * these are DR7 encodings, not byte counts. */
    int rc = Animus_Set_Hw_Bp(0, ANIMUS_BP_EXEC, ANIMUS_BP_LEN_1,
                              ALL_LPS, addr, cond);
    if (rc != 0) {
        printf("set failed (%d) - bad condition expression?\n", rc);
        return 1;
    }
    printf("armed slot 0 at 0x%llx%s%s\n", addr,
           cond ? " when " : "", cond ? cond : "");

    puts("press enter to clear");
    getchar();

    Animus_Clear_Hw_Bp(0, ALL_LPS);
    puts("cleared");
    return 0;
}
