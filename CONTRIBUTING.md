# Contributing

Patches are welcomed. This is kernel basedcode running at Ring -1, so a mistake is a
bugcheck not a stack trace. A few things will save us both time.

## Before you write anything

- Read [docs/architecture.md](docs/architecture.md). The root mode rules and
  the "lazy per LP apply" pattern are where almost every past bug came from.
- Know the scope line in [SECURITY.md](SECURITY.md). Guest facing transparency
  for your own analysis is fine but hostfacing stealth, product-specific
  bypasses, anything built to run on someone else's machine is not. Don't hard
  code magic values from reference code. Expose the knob, let the caller set it.

## Checklist for a change

1. Do both vendors. If you touch exit handling, handle VMX and SVM in the same
   change or write down the gap in [docs/compatibility.md](docs/compatibility.md).
2. No allocation in root mode. No pool calls, no frees, no paged memory inside
   a VM exit path or anything that runs in VMX root / SVM host.
3. Runtime toggles use the lazy pattern store the full desired state, mark
   every LP dirty, let each LP replay it on its next exit. A single shared
   flag only ever reaches the first LP that grabs it. That was a real bug.
4. Freeing memory a SLAT entry pointed at needs a synchronous all LP flush
   first. See `HookManager::Remove_Hook`.
5. Anything allocated outside per LP state gets released from
   `Destroy_Global_Resources()`. Anything rebuilt by `Probe()` has to be safe
   to call twice sleep/resume calls it again.
6. Wire the feature end to end- kernel module, an IOCTL in `ioctl.hpp`, a
   handler in `device.cpp` with length checks on input and output the C++ and
   C client entry plus the `.def` export a CLI command and its usage line
   and a doc.
7. Build warning clean at `/W4 /WX`, Debug and Release.
8. Run `python scripts/check_structure.py` before you push.

## Testing

- `AnimusCli selftest` runs the pure logic checks (decoder, expression eval,
  TSC math) driver-side.
- Everything else needs a test machine or a VM. See
  [docs/getting-started.md](docs/getting-started.md).
- Good stress: start/stop loops, sleep/resume cycles, hook add/del while a
  workload hammers every core, `pml on` then `off` under write load.

## Commits and PRs

Keep commits focused and describe what changed and why. If a change is
behavioral (error timing, intercept defaults, teardown order), say so plainly
so a reviewer knows to look. No need for a template.
