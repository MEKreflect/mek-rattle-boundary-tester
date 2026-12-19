/*
 * Copyright 2026 Haris Mekic (MEKREFLECT CONSULTANTS DOOEL Skopje)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Non-constant-time C99 negative fixture: contains hardware integer division
 * (udiv / sdiv) and secret-dependent control-flow branching to a volatile sink
 * so optimizing compilers cannot fold or if-convert the instructions away.
 */

#include <stdint.h>

uint64_t secret_div_and_branch(
    uint64_t val,
    uint64_t denom,
    int64_t signed_num,
    int64_t signed_den,
    volatile uint64_t *sink
) {
    uint64_t q = val / (denom | 1ULL);
    int64_t sq = signed_num / (signed_den | 1LL);
    if ((val & 1ULL) == 0ULL) {
        *sink = q ^ 0x9e3779b97f4a7c15ULL;
        return q + (uint64_t)sq;
    } else {
        *sink = (uint64_t)sq ^ 0xbf58476d1ce4e5b9ULL;
        return (uint64_t)sq - q;
    }
}
