# Intel VMX / AMD SVM terminology

Both vendors do the same job, they just picked totally different words for all
of it, which is maddening when you're reading both backends in one sitting.
This is the mapping that actually matters for that. It is not a full ISA
reference - go read Intel SDM Vol 3 and AMD APM Vol 2 for the real thing.

## Side by side

| concept | Intel VMX | AMD SVM |
|---|---|---|
| feature bit | `CPUID.1:ECX[5]` (VMX) | `CPUID.8000_0001:ECX[2]` (SVM) |
| firmware lock | `IA32_FEATURE_CONTROL` lock + VMX-enable bits | `VM_CR.SVMDIS` / `VM_CR.LOCK` |
| turn on | set `CR4.VMXE`, `VMXON` | set `EFER.SVME` |
| control structure | VMCS (opaque, accessed via `VMREAD`/`VMWRITE`) | VMCB (a plain in-memory struct you read/write directly) |
| enter guest | `VMLAUNCH` (first) / `VMRESUME` | `VMRUN` |
| leave to host | automatic on a VM exit | automatic on a #VMEXIT |
| host->guest hypercall | `VMCALL` | `VMMCALL` |
| second-level paging | EPT | NPT (also called RVI) |
| TLB tag | VPID | ASID |
| flush second-level | `INVEPT` | `TLB_CONTROL` field in the VMCB |
| flush by VA | `INVVPID` | `INVLPGA` |

## Intel VMX specifics

- Capability MSRs (`IA32_VMX_*`) give the allowed-0 / allowed-1 bits for each
  control group. A control bit can only be set if its allowed-1 bit says so, so
  the backend builds every control word against these rather than assuming.
- Controls come in groups: pin-based, primary processor-based, secondary
  processor-based (gated by a bit in the primary word), VM-exit controls,
  VM-entry controls. Secondary controls are where EPT, VPID, unrestricted
  guest, MBEC, VMFUNC and so on live.
- Exit info: the basic exit reason is a number (`VMX_REASON_*` in
  `vmx_defs.hpp`); the exit qualification and instruction-information fields
  carry the details. VM-entry failures report through the same reason field
  with a failure bit set.
- A failed `VMLAUNCH`/`VMRESUME` sets a VM-instruction error number you read
  back with `VMREAD`. Log it. Nine times out of ten it points straight at the
  field you got wrong.

## AMD SVM specifics

- The VMCB is a single page, control area then state-save area. You just edit
  it in memory. None of the `VMREAD`/`VMWRITE` dance, which honestly is nicer.
- Intercepts are bit fields in the control area (`InterceptCr`, `InterceptDr`,
  `InterceptExceptions`, `Intercept1`/`Intercept2`). SVM intercepts every CR and
  DR access when you ask, which is why CR/DR shadowing on AMD is simpler but the
  exit counters climb faster.
- Clean bits let the CPU skip reloading VMCB fields that didn't change between
  VMRUNs; the backend clears the relevant clean bit when it touches a field.
- NRIPS (next-RIP save), when present, hands you the address of the next
  instruction on an exit so you don't have to decode length. Early SVM parts
  lack it, so there's a fixed-length fallback.
- Exit codes are `VMEXIT_*` in `svm_defs.hpp`; `EXITINFO1`/`EXITINFO2` carry the
  details, and `EXITINTINFO` carries an event that was being delivered when the
  exit happened (the SVM equivalent of IDT-vectoring info).

## Where this lives in the tree

- `src/arch/intel/vmx/` - `vmx_defs.hpp` (constants), `vmcs.hpp` (field
  encodings), `vmx_backend.cpp`, `vmx_asm.asm`.
- `src/arch/amd/svm/` - `svm_defs.hpp`, `vmcb.hpp`, `svm_backend.cpp`,
  `svm_asm.asm`.
- `src/core/exit/exit_reason.cpp` - the vendor-neutral `ExitReason` enum both
  backends map their raw codes into.
