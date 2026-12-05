-- Clears CPUID leaf 1 ECX bit 31 (the hypervisor-present bit) so guest
-- software doing the textbook "am I virtualized" check sees 0. Only
-- that one bit - leaves the rest of ECX alone by also passing it back
-- unmasked would require reading it first, which this binding doesn't
-- do; this sets the eax/ebx/ecx/edx filter outright, not a bit-patch.
-- Real hiding needs the actual guest ECX value first - this is a demo
-- of the binding, not a drop-in anti-detection script.
local HV_PRESENT_BIT = 0

animus.cpuid_filter(1, 0xFFFFFFFF, 0, 0, HV_PRESENT_BIT, 0, animus.MASK_ECX)
animus.log("cpuid leaf 1 ecx overridden")
