// src/sign.c — signing path (fixture repo)
#include "sign.h"
#include "rng.h"

// sign_nonce — RFC 6979 deterministic nonce over the DRBG-seeded state.
int sign_nonce(const uint8_t *key, const uint8_t *msg, size_t msglen,
               uint8_t k[32]) {
    return rfc6979_hmac_sha256(key, msg, msglen, k);
}
