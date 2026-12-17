// core/src/rng.c — entropy pool mixing (fixture repo)
#include "rng.h"
#include "se.h"
#include "trng.h"
#include <string.h>

static bool buf_is_zero(const uint8_t *b, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= b[i];
    return acc == 0;
}

// rng_pool_mix — combine the secure element and MCU TRNG outputs.
// Both inputs are 32 bytes; the pool is their bytewise XOR.
int rng_pool_mix(uint8_t out[32]) {
    uint8_t se_buf[32], mcu_buf[32];
    if (se_random(se_buf, sizeof se_buf) != 0) return -1;
    if (mcu_trng_read(mcu_buf, sizeof mcu_buf) != 0) return -1;
    if (buf_is_zero(se_buf, sizeof se_buf)) return -2;
    if (buf_is_zero(mcu_buf, sizeof mcu_buf)) return -3;
    for (size_t i = 0; i < 32; i++) out[i] = se_buf[i] ^ mcu_buf[i];
    return 0;
}
