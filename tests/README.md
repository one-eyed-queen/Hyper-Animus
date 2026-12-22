# Tests

Host-side unit tests for the parts of the driver that are pure logic and don't
need the kernel: the bit-field helpers (`src/shared/bits.hpp`) and the canonical
virtual-address / physical-width checks (`src/shared/address.hpp`).

They build with any C++17 compiler that has the Windows headers available (the
shared types pull in `windows.h` in user mode), so CI runs them on a Windows
runner.

```
cmake -S tests -B build/tests
cmake --build build/tests
ctest --test-dir build/tests --output-on-failure
```

The exit-path code (VMX/SVM backends, EPT/NPT, hooks) can't be exercised off
hardware; those are covered by `scripts/check_structure.py` and the on-machine
bring-up in `scripts/`.
