// core/src/keygen.c — wallet creation (fixture repo)
#include "keygen.h"
#include "rng.h"

// keygen_new — draw the 32-byte seed for a new wallet.
int keygen_new(uint8_t seed[32]) {
    return rng_pool_mix(seed);
}
