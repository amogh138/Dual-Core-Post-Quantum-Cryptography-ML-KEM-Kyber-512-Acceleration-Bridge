#pragma once
#include <stddef.h>
#include <stdint.h>
typedef struct { uint64_t s[25]; unsigned rate, pos; } keccak_t;
void keccak_init(keccak_t *k, unsigned rate);
void keccak_absorb(keccak_t *k, const uint8_t *in, size_t n);
void keccak_finish(keccak_t *k, uint8_t domain);
void keccak_squeeze(keccak_t *k, uint8_t *out, size_t n);
