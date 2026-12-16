# Shapeshift

`spoof::Shapeshift` is where all the "don't let the guest notice us" stuff
lives. CPUID filtering, CR/DR shadows, and three different TSC modes.

## Configuring it

One IOCTL takes the whole config at once, `ANIMUS_IOCTL_SHAPESHIFT_SET`
(`AnimusShapeshiftSetIn`). From the CLI you can get at the TSC part:

```
AnimusCli shapeshift tsc pass                 # guest sees the real TSC
AnimusCli shapeshift tsc offset <ticks>       # guest TSC = host TSC + ticks
AnimusCli shapeshift tsc scale <q48-mul>      # guest TSC = host TSC * mul / 2^48
AnimusCli shapeshift off                       # disable the config
```

`scale` is the same Q48 fixed point VMX's TSC multiplier uses. So `1.0x` is
`0x1000000000000`, `1.5x` is `0x1800000000000`, `2.0x` is `0x2000000000000`.
Hand it a zero multiplier, or a mode that isn't 0..2, and the IOCTL says no.

Set this **before `start`**. On Intel the multiplier lands in
`VMCS_CTRL_TSC_MULTIPLIER_FULL`, and on both vendors the TSC offset and the CR
masks / read shadows get written in `Setup_Vcpu()`. Try to set it while the
hypervisor's already up and you get `STATUS_DEVICE_BUSY` back, because otherwise
the hardware registers and the software RDTSC path would be telling the guest
two different stories. CPUID and DR filtering are different, those go live the
moment you configure them. Only the hardware-side bits wait for the next start.

The wire struct also hauls around CPUID/CR/DR shadow fields. Heads up: two of
the CPUID flags (`ANIMUS_SHAPE_CPUID_HV`, `ANIMUS_SHAPE_CPUID_VENDOR`) are there
for layout completeness and do nothing - the HV bit and the vendor-string
filters get registered straight by each backend at init, not through here.

## Notes

- `CpuidFilter::Register()` is idempotent for the same leaf+subleaf+callback+
  context. Which matters, otherwise reconfiguring would keep stacking copies and
  quietly eat the 16-entry filter table.
- Every Shapeshift CPUID callback checks the live `bActive` flag first, so
  `shapeshift off` just stops filtering. Doesn't unregister anything.
- `AnimusCli selftest shapeshift` runs passthrough, the 2x and 1.5x Q48 scaling
  and the offset math. No hardware needed for that one.
