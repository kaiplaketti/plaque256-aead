#pragma once
#include <stdint.h>
typedef struct {
    void *ctx;
    const uint8_t *key, *iv, *aad, *src;
    uint8_t *dst, *tag;
    uint32_t an, n;
    uint8_t *work;
    uint32_t capacity;
} packet;
typedef int (*action)(packet *p);
_Static_assert(sizeof(packet) == 44, "Expected 32-bit target");
