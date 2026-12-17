// core/src/se.c — ATECC608A secure-element glue (fixture repo)
#include "se.h"
#include <string.h>

#define ATCA_SUCCESS 0x00
#define ATCA_RANDOM_SIZE 32

int atcab_random(uint8_t *buf);   // provided by the vendor library

// se_random — read `len` bytes of TRNG output from the secure element.
// Returns 0 on success, -1 on any bus or device error.
int se_random(uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int status = atcab_random(buf + off);
        if (status != ATCA_SUCCESS) return -1;
        off += ATCA_RANDOM_SIZE;
    }
    return 0;
}
