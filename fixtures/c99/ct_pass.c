/*
 * Copyright 2026 Haris Mekic (MEKREFLECT CONSULTANTS DOOEL Skopje)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Constant-time C99 fixture: branchless Barrett reduction, bitwise selection,
 * and constant-time equality check with non-constant runtime parameters.
 */

#include <stdint.h>

uint64_t ct_select_u64(uint64_t flag, uint64_t a, uint64_t b) {
    uint64_t nz = (flag | (0ULL - flag)) >> 63;
    uint64_t mask = 0ULL - nz;
    return (a & mask) | (b & ~mask);
}

uint32_t ct_mod_fold_3329(uint32_t x) {
    uint32_t xm = x & 0xFFFFU;
    uint64_t q = ((uint64_t)xm * 20159ULL) >> 26;
    int32_t r = (int32_t)xm - (int32_t)(q * 3329ULL);
    uint32_t neg1 = (uint32_t)(r >> 31);
    r += (int32_t)(neg1 & 3329U);
    int32_t r2 = r - 3329;
    uint32_t neg2 = (uint32_t)(r2 >> 31);
    return (uint32_t)r2 + (neg2 & 3329U);
}

uint64_t ct_memeq_pair(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {
    uint64_t diff = (a0 ^ b0) | (a1 ^ b1);
    uint64_t nz = (diff | (0ULL - diff)) >> 63;
    return 1ULL ^ nz;
}

uint64_t ct_pipeline_step(uint32_t x, uint64_t alt, uint64_t flag, volatile uint64_t *sink) {
    uint32_t rx = ct_mod_fold_3329(x);
    uint64_t chosen = ct_select_u64(flag, (uint64_t)rx, alt);
    uint64_t eq = ct_memeq_pair(chosen, (uint64_t)rx, alt, (uint64_t)rx);
    uint64_t out = chosen ^ eq;
    *sink = out;
    return out;
}
