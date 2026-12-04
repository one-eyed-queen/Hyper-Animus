# Shapeshift

`spoof::Shapeshift` is the home for keeping the guest from noticing the
hypervisor: CPUID filtering, CR/DR shadows and three TSC modes.

## Configuring it

`ANIMUS_IOCTL_SHAPESHIFT_SET` (`AnimusShapeshiftSetIn`) feeds the whole config
in one call. The CLI exposes the TSC part:

```
AnimusCli shapeshift tsc pass                 # guest sees the real TSC
AnimusCli shapeshift tsc offset <ticks>       # guest TSC = host TSC + ticks
AnimusCli shapeshift tsc scale <q48-mul>      # guest TSC = host TSC * mul / 2^48
AnimusCli shapeshift off                       # disable the config
```

`scale` uses the same Q48 fixed point as VMX's TSC multiplier: `1.0x` is
`0x1000000000000`, `1.5x` is `0x1800000000000`, `2.0x` is `0x2000000000000`.
The IOCTL rejects a zero multiplier and any mode outside 0..2.

Set it **before `start`**. On Intel the multiplier goes into
`VMCS_CTRL_TSC_MULTIPLIER_FULL`, and both vendors write the TSC offset and CR
masks/read shadows in `Setup_Vcpu()`. While the hypervisor is running the IOCTL
returns `STATUS_DEVICE_BUSY` rather than leave the hardware registers
disagreeing with the software RDTSC path. CPUID and DR filtering are live as
soon as you configure them; the hardware side bits take effect at the next
start.

The wire struct also carries CPUID/CR/DR shadow fields. Two CPUID flags
(`ANIMUS_SHAPE_CPUID_HV`, `ANIMUS_SHAPE_CPUID_VENDOR`) are accepted for layout
completeness but do nothing here; the HV bit and vendor string filters are
registered directly by each backend at init.

## Notes

- `CpuidFilter::Register()` is idempotent for the same leaf+subleaf+callback+
  context, so reconfiguring doesn't keep appending copies and silently filling
  the 16 entry filter table.
- Every Shapeshift CPUID callback gates on the live `bActive` flag, so
  `shapeshift off` stops filtering without unregistering anything.
- `AnimusCli selftest shapeshift` exercises passthrough, 2x/1.5x Q48 scaling
  and the offset math with no hardware needed.
