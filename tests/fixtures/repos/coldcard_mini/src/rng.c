// src/rng.c — DRBG seeding (fixture repo)
#include "rng.h"
#include "se.h"

int drbg_reseed(const uint8_t *entropy, size_t len);

// rng_seed_from_se — read 32 bytes from the secure element, then reseed the
// DRBG. The reseed interface takes only 4 bytes per call.
int rng_seed_from_se(void) {
    uint8_t se_buf[32];
    if (se_read_random(se_buf, sizeof se_buf) != 0) return -1;
    drbg_reseed(se_buf, 4);
    return 0;
}
