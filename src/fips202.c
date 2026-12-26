#include <string.h>
#include "fips202.h"

#define ROL(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static void permute(uint64_t s[25]) {
    static const uint8_t rot[24] = {1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44};
    static const uint8_t pi[24] = {10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
    uint64_t c[5], t, u;
    uint8_t lfsr = 1;
    for (int r = 0; r < 24; r++) {
        for (int x = 0; x < 5; x++) c[x] = s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15] ^ s[x+20];
        for (int x = 0; x < 5; x++) {
            t = c[(x+4)%5] ^ ROL(c[(x+1)%5], 1);
            for (int y = 0; y < 25; y += 5) s[y+x] ^= t;
        }
        t = s[1];
        for (int i = 0; i < 24; i++) { u = s[pi[i]]; s[pi[i]] = ROL(t, rot[i]); t = u; }
        for (int y = 0; y < 25; y += 5) {
            for (int x = 0; x < 5; x++) c[x] = s[y+x];
            for (int x = 0; x < 5; x++) s[y+x] = c[x] ^ (~c[(x+1)%5] & c[(x+2)%5]);
        }
        for (int j = 0; j < 7; j++) {
            if (lfsr & 1) s[0] ^= 1ULL << ((1 << j) - 1);
            lfsr = (uint8_t)((lfsr << 1) ^ ((lfsr >> 7) * 0x71));
        }
    }
}

void keccak_init(keccak_t *k, unsigned rate) { memset(k, 0, sizeof *k); k->rate = rate; }

void keccak_absorb(keccak_t *k, const uint8_t *in, size_t n) {
    while (n--) {
        k->s[k->pos >> 3] ^= (uint64_t)*in++ << (8 * (k->pos & 7));
        if (++k->pos == k->rate) { permute(k->s); k->pos = 0; }
    }
}

void keccak_finish(keccak_t *k, uint8_t domain) {
    k->s[k->pos >> 3] ^= (uint64_t)domain << (8 * (k->pos & 7));
    k->s[(k->rate - 1) >> 3] ^= 0x80ULL << (8 * ((k->rate - 1) & 7));
    k->pos = k->rate;
}

void keccak_squeeze(keccak_t *k, uint8_t *out, size_t n) {
    while (n--) {
        if (k->pos == k->rate) { permute(k->s); k->pos = 0; }
        *out++ = (uint8_t)(k->s[k->pos >> 3] >> (8 * (k->pos & 7)));
        k->pos++;
    }
}
