// SPDX-License-Identifier: MIT
//
// Unit tests for src/shared/address.hpp (canonical VA + physical width checks).
#include "../../src/shared/address.hpp"
#include "check.hpp"

using namespace animus;

int main() {
    // 48-bit canonical form: upper bits are all 0 (low half) or all 1 (high half).
    CHECK(addr::Is_Canonical(0x0000000000001000ull, 48) == true);
    CHECK(addr::Is_Canonical(0xFFFFFFFF80000000ull, 48) == true);
    CHECK(addr::Is_Canonical(0x1234000000000000ull, 48) == false);
    CHECK(addr::Is_Canonical(0x00FF000000000000ull, 48) == false);

    // Physical width: value must fit in the reported MAXPHYADDR bits.
    CHECK(addr::Is_Valid_Physical(0x0000000FFFFFFFFFull, 36) == true);
    CHECK(addr::Is_Valid_Physical(0x0000001000000000ull, 36) == false);
    CHECK(addr::Is_Valid_Physical(0x000FFFFFFFFFFFFFull, 52) == true);

    REPORT();
}
