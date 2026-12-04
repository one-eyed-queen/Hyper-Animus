# Security

## Reporting a vulnerability

Found a memory safety bug, a privilege issue in the device interface, or a way
the driver can be made to bugcheck from user mode? Please report it privately
first. Open a GitHub security advisory on the repo, or if that is not available
open an issue asking the maintainer for a private channel **don't** paste a
working exploit into a public issue.

Give it a few days before disclosing publicly so there's time to look at it.

## What this project is

Hyper Animus is a research hypervisor and kernel debugger. It runs at Ring -1 and by design can read and change guest OS state. That is the tool, not a bug!
Run it on a disposable test machine or a VM, never on a machine whose state
you care about.

## Scope of the transparency layers

This project deliberately includes layers that hides the hypervisor's presence
from the guest being debugged like CPUID bit hiding, timing normalization, the
syscall hook footprint, VMX/SVM probe transparency. That iss totally normal for a
debugger meant to study code that reacts to being observed (anti debug
samples, VM detecting softwares, timing sensitive codes).

The line is the audience:

- In scope: keeping the code running inside the VM from noticing it's being
  debugged, for your own analysis.
- Out of scope: evading the machine's own operator hiding from an EDR/AV
  product watching the host or anything built to run on a third partys
  machine without their knowledge. No product specific bypasses, no baked in
  magic values; the optional layers are all off by default and caller
  configured for exactly this reason. I am totally not responsible for damages done by people, without my permissions along with the permissions of the end user/ software etc, even though I claim, that this project has the capability to do a lot of things,  but it is **NOT** made to do harm!!!

If you are not sure which side of that line a change sits on ask before you write it.
