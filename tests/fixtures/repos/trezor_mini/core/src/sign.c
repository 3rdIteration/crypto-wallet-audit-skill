// core/src/sign.c — signing path (fixture repo)
#include "sign.h"
#include "rng.h"

// rfc6979_generate — deterministic nonce per RFC 6979, hedged with pool
// output via additional data (see ex-c-16 for the pattern).
int rfc6979_generate(const uint8_t *key, const uint8_t *msg, size_t msglen,
                     uint8_t k[32]) {
    uint8_t hedge[32];
    if (rng_pool_mix(hedge) != 0) return -1;
    return rfc6979_hmac_sha256(key, msg, msglen, hedge, k);
}
