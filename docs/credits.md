# Credits

Hyper Animus learned from alot of open sourced hypervisors and tools. The code here
is original unless a file says otherwise; the designs below are credited here
and in the source where they were adapted.

| project | what we took from it |
|---|---|
| Amazing logo for my project | My friend and the GOAT professional [Pt.r](https://github.com/xamionex) follow him :3|
| [HyperDbg](https://github.com/hyperdbg/hyperdbg) | EPT hooks (classic + shadow), MSR bitmap, CPUID/I-O/DR monitoring, MTF single step, event injection, VMCALL dispatch, the EFER.SCE syscall hook, debuggee transparency |
| [HyperPlatform](https://github.com/tandasat/hyperplatform) | VMCS setup, NMI windowing, CR guest/host masks, XSETBV validation, IDT vectoring re-injection, VM entry diagnostics, exit statistics |
| [barevisor](https://github.com/tandasat/barevisor) | clean dual vendor architecture |
| [SimpleSvm](https://github.com/tandasat/simplesvm) | minimal AMD SVM / VMCB reference |
| [SimpleVisor](https://ionescu007.github.io/SimpleVisor/) | minimal Type-2 VMX reference |
| [NoirVisor](https://github.com/Zero-Tang/NoirVisor) | MTRR-aware EPT, VMCB clean bits, dual-vendor lifecycle |
| [RedDbg](https://github.com/HyperDbg/RedDbg) | AMD SVM debugging ideas |
| [Bareflank](https://github.com/bareflank/hypervisor) | modular extension layout, INVPCID passthrough |
| [hvpp](https://github.com/wbenny/hvpp) | VMCS wrapper patterns, string I/O handling, INVVPID mapping |
| [WinVisor](https://github.com/x86matthew/WinVisor), [vmtrace](https://github.com/momo5502/vmtrace), [sogen](https://github.com/momo5502/sogen) | trap driven execution, page level traps, snapshot design |
| [gbhv](https://github.com/Gbps/gbhv), [ksm](https://github.com/asamy/ksm), [airhv](https://github.com/AirhvTech/airhv), [jonomango/hv](https://github.com/jonomango/hv), [memN0ps](https://github.com/memN0ps) | VMX implementations to cross check against |
| [Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor), XCP-ng, Proxmox, KVM | VMM architecture and management ideas |

The transparency and the optional layer work is paraphrased from HyperDbg's
hyperevade module. The classification lists and injection paths here are
written from scratch, not copied.
