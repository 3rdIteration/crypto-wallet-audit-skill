// core/tests/test_rng.c — source-level RNG tests (fixture repo)
#include "test.h"
#include "rng.h"

static int g_fail_se = 0;

int se_random_stub(uint8_t *buf, size_t len) {
    if (g_fail_se) return -1;
    memset(buf, 0xA5, len);
    return 0;
}

// test_se_error_halts — force the SE read to fail and assert the pool mix
// returns an error instead of mixing a caller-supplied buffer (source-level:
// exercises the failure path, not the output distribution).
void test_se_error_halts(void) {
    uint8_t out[32];
    g_fail_se = 1;
    ASSERT(rng_pool_mix(out) != 0);
}
