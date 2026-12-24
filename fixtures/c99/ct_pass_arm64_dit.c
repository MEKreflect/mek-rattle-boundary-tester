/*
 * Copyright 2026 MEKREFLECT CONSULTANTS DOOEL Skopje
 * SPDX-License-Identifier: Apache-2.0
 *
 * Constant-time C99 fixture with balanced ARM64 PSTATE.DIT bracketing
 * (msr dit, #1; isb ... isb; msr dit, saved). On non-ARM64 targets the
 * constant-time bitwise selection compiles as straight-line code.
 */

#include <stdint.h>

uint64_t ct_dit_select_u64(uint64_t flag, uint64_t a, uint64_t b) {
#if defined(__aarch64__)
    uint64_t saved_dit = 0;
    __asm__ __volatile__(
        "mrs %0, dit\n\t"
        "msr dit, #1\n\t"
        "isb\n\t"
        : "=r"(saved_dit)
        :
        : "memory"
    );
#endif
    uint64_t nz = (flag | (0ULL - flag)) >> 63;
    uint64_t mask = 0ULL - nz;
    uint64_t out = (a & mask) | (b & ~mask);
#if defined(__aarch64__)
    __asm__ __volatile__(
        "isb\n\t"
        "msr dit, %0\n\t"
        :
        : "r"(saved_dit)
        : "memory"
    );
#endif
    return out;
}
