# Credits

A lot of open-source hypervisors and tools taught me how to do this. The code
in here is mine unless a file says otherwise, but the ideas came from all over,
and the ones I leaned on are credited below (and again in the source, wherever
I actually adapted something).

| project | what we took from it |
|---|---|
| [HyperDbg](https://github.com/hyperdbg/hyperdbg) | EPT hooks (classic + shadow), MSR bitmap, CPUID/I-O/DR monitoring, MTF single-step, event injection, VMCALL dispatch, the EFER.SCE syscall hook, debuggee transparency |
| [HyperPlatform](https://github.com/tandasat/hyperplatform) | VMCS setup, NMI windowing, CR guest/host masks, XSETBV validation, IDT-vectoring re-injection, VM-entry diagnostics, exit statistics |
| [barevisor](https://github.com/tandasat/barevisor) | clean dual-vendor architecture |
| [SimpleSvm](https://github.com/tandasat/simplesvm) | minimal AMD SVM / VMCB reference |
| [SimpleVisor](https://ionescu007.github.io/SimpleVisor/) | minimal Type-2 VMX reference |
| [NoirVisor](https://github.com/Zero-Tang/NoirVisor) | MTRR-aware EPT, VMCB clean bits, dual-vendor lifecycle |
| [RedDbg](https://github.com/HyperDbg/RedDbg) | AMD SVM debugging ideas |
| [Bareflank](https://github.com/bareflank/hypervisor) | modular extension layout, INVPCID passthrough |
| [hvpp](https://github.com/wbenny/hvpp) | VMCS wrapper patterns, string I/O handling, INVVPID mapping |
| [WinVisor](https://github.com/x86matthew/WinVisor), [vmtrace](https://github.com/momo5502/vmtrace), [sogen](https://github.com/momo5502/sogen) | trap-driven execution, page-level traps, snapshot design |
| [gbhv](https://github.com/Gbps/gbhv), [ksm](https://github.com/asamy/ksm), [airhv](https://github.com/AirhvTech/airhv), [jonomango/hv](https://github.com/jonomango/hv), [memN0ps](https://github.com/memN0ps) | VMX implementations to cross-check against |
| [Cloud Hypervisor](https://github.com/cloud-hypervisor/cloud-hypervisor), XCP-ng, Proxmox, KVM | VMM architecture and management ideas |

The transparency and optional-layer stuff is paraphrased from HyperDbg's
hyperevade module. To be clear though, the classification lists and the
injection paths in here I wrote from scratch, none of that was copied.
