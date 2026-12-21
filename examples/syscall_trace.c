/* turn on the EFER.SCE syscall hook, drain whatever it caught, turn it off.
 * assumes the hypervisor is already started. */
#include "animus_client.hpp"
#include <stdio.h>

int main(void) {
    if (Animus_Syscall_Hook_Enable() != 0) {
        puts("couldn't enable the syscall hook");
        return 1;
    }
    puts("hook on - let the guest run for a bit, then draining...");

    /* give it a moment to catch some traffic */
    Sleep(2000);

    AnimusSyscallLogDrainOut out = {0};
    if (Animus_Drain_Syscall_Log(&out) != 0) {
        puts("drain failed");
        Animus_Syscall_Hook_Disable();
        return 1;
    }

    printf("%u entries%s\n", out.u32Count,
           out.u32Overflows ? " (ring overflowed, some were dropped)" : "");
    for (u32 i = 0; i < out.u32Count; i++) {
        const AnimusSyscallLogEntry* e = &out.aEntries[i];
        printf("  num=%llu  rip=0x%llx  pid=%llu  core=%u\n",
               e->u64SyscallNum, e->u64CallerRip, e->u64Pid, e->u32CoreId);
    }

    Animus_Syscall_Hook_Disable();
    puts("hook off");
    return 0;
}
