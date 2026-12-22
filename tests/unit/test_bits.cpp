// SPDX-License-Identifier: MIT
//
// Unit tests for src/shared/bits.hpp.
#include "../../src/shared/bits.hpp"
#include "check.hpp"

using namespace animus;

int main() {
    // Bit()
    CHECK(Bit(0) == 1ull);
    CHECK(Bit(1) == 2ull);
    CHECK(Bit(63) == (1ull << 63));

    // Bits() - inclusive [hi:lo] field extraction
    CHECK(Bits(0xABCDull, 15, 8) == 0xABull);
    CHECK(Bits(0xABCDull, 7, 0) == 0xCDull);
    CHECK(Bits(0b1011ull, 3, 1) == 0b101ull);
    CHECK(Bits(0xFFFFFFFFFFFFFFFFull, 63, 0) == 0xFFFFFFFFFFFFFFFFull);
    CHECK(Bits(0x8000000000000000ull, 63, 63) == 1ull);

    // Test_Bit()
    CHECK(Test_Bit(0b100ull, 2) == true);
    CHECK(Test_Bit(0b100ull, 1) == false);
    CHECK(Test_Bit(1ull << 63, 63) == true);

    REPORT();
}
