// core/src/trng.c — MCU TRNG peripheral glue (fixture repo)
#include "trng.h"

#define TRNG_SR_DRDY (1u << 0)
#define TRNG_SR_SECS (1u << 1)

// mcu_trng_read — poll the data-ready flag, then drain the data register.
// Returns 0 on success, -1 on a stuck or errored peripheral.
int mcu_trng_read(uint8_t *buf, size_t len) {
    uint32_t *w = (uint32_t *)buf;
    for (size_t i = 0; i < len / 4; i++) {
        while (!(TRNG->SR & TRNG_SR_DRDY)) {
            if (TRNG->SR & TRNG_SR_SECS) return -1;
        }
        w[i] = TRNG->DR;
    }
    return 0;
}
