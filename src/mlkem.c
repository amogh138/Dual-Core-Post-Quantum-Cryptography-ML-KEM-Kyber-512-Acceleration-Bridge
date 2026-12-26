#include <string.h>
#include "mlkem.h"
#include "fips202.h"

#define Q 3329
#define N 256
typedef uint16_t poly[N];

static uint16_t zetas[128], gammas[128];


static struct {
    poly s[2], e[2], t[2], u[2], v, w, mu;
    poly a[2], tmp[2];
    uint8_t ct2[MLKEM_CT], g[64], kbar[32], m[32];
} ws;
static struct { const uint8_t *rho, *sigma; } job;

void secure_zeroize(void *v, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)v;
    while (n--) *p++ = 0;
}


static inline uint32_t divq(uint32_t n) { return (uint32_t)(((uint64_t)n * 330282857u) >> 40); }
static inline uint16_t mulq(uint32_t a, uint32_t b) { uint32_t n = a * b; return (uint16_t)(n - divq(n) * Q); }
static inline uint16_t addq(uint16_t a, uint16_t b) {
    int32_t r = (int32_t)a + b - Q;
    return (uint16_t)(r + (Q & (r >> 31)));
}
static inline uint16_t subq(uint16_t a, uint16_t b) { return addq(a, (uint16_t)(Q - b)); }

static void ntt(poly f) {
    int k = 1;
    for (int len = 128; len >= 2; len >>= 1)
        for (int st = 0; st < N; st += 2 * len) {
            uint16_t z = zetas[k++];
            for (int j = st; j < st + len; j++) {
                uint16_t t = mulq(z, f[j + len]);
                f[j + len] = subq(f[j], t);
                f[j] = addq(f[j], t);
            }
        }
}

static void invntt(poly f) {
    int k = 127;
    for (int len = 2; len <= 128; len <<= 1)
        for (int st = 0; st < N; st += 2 * len) {
            uint16_t z = zetas[k--];
            for (int j = st; j < st + len; j++) {
                uint16_t t = f[j];
                f[j] = addq(t, f[j + len]);
                f[j + len] = mulq(z, subq(f[j + len], t));
            }
        }
    for (int j = 0; j < N; j++) f[j] = mulq(f[j], 3303);
}


static void basemul_acc(poly r, const poly a, const poly b) {
    for (int i = 0; i < 128; i++) {
        uint16_t a0 = a[2*i], a1 = a[2*i+1], b0 = b[2*i], b1 = b[2*i+1];
        r[2*i]   = addq(r[2*i],   addq(mulq(a0, b0), mulq(mulq(a1, b1), gammas[i])));
        r[2*i+1] = addq(r[2*i+1], addq(mulq(a0, b1), mulq(a1, b0)));
    }
}

static void polyadd(poly r, const poly a) { for (int i = 0; i < N; i++) r[i] = addq(r[i], a[i]); }


static void sample_ntt(poly a, const uint8_t rho[32], uint8_t x, uint8_t y) {
    keccak_t k; uint8_t idx[2] = {x, y}, b[3]; int n = 0;
    keccak_init(&k, 168); keccak_absorb(&k, rho, 32); keccak_absorb(&k, idx, 2); keccak_finish(&k, 0x1f);
    while (n < N) {
        keccak_squeeze(&k, b, 3);
        uint16_t d1 = b[0] | ((b[1] & 15) << 8), d2 = (b[1] >> 4) | (b[2] << 4);
        if (d1 < Q) a[n++] = d1;
        if (d2 < Q && n < N) a[n++] = d2;
    }
}

static void sample_cbd(poly f, int eta, const uint8_t seed[32], uint8_t nonce) {
    keccak_t k; uint8_t b[192];
    keccak_init(&k, 136); keccak_absorb(&k, seed, 32); keccak_absorb(&k, &nonce, 1); keccak_finish(&k, 0x1f);
    keccak_squeeze(&k, b, 64 * eta);
    for (int i = 0, bit = 0; i < N; i++) {
        uint16_t x = 0, y = 0;
        for (int j = 0; j < eta; j++, bit++) x += (b[bit >> 3] >> (bit & 7)) & 1;
        for (int j = 0; j < eta; j++, bit++) y += (b[bit >> 3] >> (bit & 7)) & 1;
        f[i] = subq(x, y);
    }
    secure_zeroize(&k, sizeof k); secure_zeroize(b, sizeof b);
}


static void encode(uint8_t *out, const poly f, int d) {
    uint32_t acc = 0; int bits = 0;
    for (int i = 0; i < N; i++) {
        acc |= (uint32_t)f[i] << bits; bits += d;
        while (bits >= 8) { *out++ = (uint8_t)acc; acc >>= 8; bits -= 8; }
    }
}
static void decode(poly f, const uint8_t *in, int d) {
    uint32_t acc = 0; int bits = 0;
    for (int i = 0; i < N; i++) {
        while (bits < d) { acc |= (uint32_t)*in++ << bits; bits += 8; }
        f[i] = acc & ((1u << d) - 1); acc >>= d; bits -= d;
    }
}
static void compress(poly f, int d) {
    for (int i = 0; i < N; i++) f[i] = divq(((uint32_t)f[i] << d) + 1664) & ((1u << d) - 1);
}
static void decompress(poly f, int d) {
    for (int i = 0; i < N; i++) f[i] = ((uint32_t)f[i] * Q + (1u << (d - 1))) >> d;
}

static void hash(unsigned rate, uint8_t dom, const uint8_t *a, size_t an,
                 const uint8_t *b, size_t bn, uint8_t *out, size_t n) {
    keccak_t k;
    keccak_init(&k, rate); keccak_absorb(&k, a, an); keccak_absorb(&k, b, bn);
    keccak_finish(&k, dom); keccak_squeeze(&k, out, n);
    secure_zeroize(&k, sizeof k);
}
#define H(in, n, out)            hash(136, 0x06, in, n, in, 0, out, 32)
#define G(a, an, b, bn, out)     hash(72,  0x06, a, an, b, bn, out, 64)
#define J(a, an, b, bn, out)     hash(136, 0x1f, a, an, b, bn, out, 32)

void mlkem_init(void) {
    for (int i = 0; i < 128; i++) {
        int br = 0;
        for (int b = 0; b < 7; b++) br |= ((i >> b) & 1) << (6 - b);
        uint16_t z = 1;
        for (int j = 0; j < br; j++) z = mulq(z, 17);
        zetas[i] = z;
        gammas[i] = mulq(mulq(z, z), 17);
    }
}


static void keygen_prep(int i) {
    sample_cbd(ws.s[i], 3, job.sigma, i);     ntt(ws.s[i]);
    sample_cbd(ws.e[i], 3, job.sigma, 2 + i); ntt(ws.e[i]);
}
static void keygen_row(int i) {
    memcpy(ws.t[i], ws.e[i], sizeof(poly));
    for (int j = 0; j < 2; j++) {
        sample_ntt(ws.a[i], job.rho, j, i);
        basemul_acc(ws.t[i], ws.a[i], ws.s[j]);
    }
}
static void enc_prep(int i) { sample_cbd(ws.s[i], 3, job.sigma, i); ntt(ws.s[i]); }
static void enc_row(int i) {
    memset(ws.u[i], 0, sizeof(poly));
    for (int j = 0; j < 2; j++) {
        sample_ntt(ws.a[i], job.rho, i, j);
        basemul_acc(ws.u[i], ws.a[i], ws.s[j]);
    }
    invntt(ws.u[i]);
    sample_cbd(ws.tmp[i], 2, job.sigma, 2 + i);
    polyadd(ws.u[i], ws.tmp[i]);
}
static void dec_prep(int i) { ntt(ws.u[i]); }

void mlkem_keypair(uint8_t pk[MLKEM_PK], uint8_t sk[MLKEM_SK], const uint8_t seed[64]) {
    uint8_t k = 2;
    G(seed, 32, &k, 1, ws.g);
    job.rho = ws.g; job.sigma = ws.g + 32;
    par2(keygen_prep);
    par2(keygen_row);
    for (int i = 0; i < 2; i++) { encode(pk + 384*i, ws.t[i], 12); encode(sk + 384*i, ws.s[i], 12); }
    memcpy(pk + 768, ws.g, 32);
    memcpy(sk + 768, pk, MLKEM_PK);
    H(pk, MLKEM_PK, sk + 1568);
    memcpy(sk + 1600, seed + 32, 32);
    secure_zeroize(&ws, sizeof ws);
}

static void pke_encrypt(uint8_t *ct, const uint8_t *pk, const uint8_t *m, const uint8_t *r) {
    job.rho = pk + 768; job.sigma = r;
    par2(enc_prep);
    par2(enc_row);
    memset(ws.v, 0, sizeof(poly));
    for (int i = 0; i < 2; i++) { decode(ws.t[i], pk + 384*i, 12); basemul_acc(ws.v, ws.t[i], ws.s[i]); }
    invntt(ws.v);
    sample_cbd(ws.w, 2, r, 4);       polyadd(ws.v, ws.w);
    decode(ws.mu, m, 1); decompress(ws.mu, 1); polyadd(ws.v, ws.mu);
    for (int i = 0; i < 2; i++) { compress(ws.u[i], 10); encode(ct + 320*i, ws.u[i], 10); }
    compress(ws.v, 4); encode(ct + 640, ws.v, 4);
}

int mlkem_encaps(uint8_t ct[MLKEM_CT], uint8_t ss[32], const uint8_t pk[MLKEM_PK], const uint8_t m[32]) {
    for (int i = 0; i < 2; i++) {
        decode(ws.t[i], pk + 384*i, 12);
        for (int j = 0; j < N; j++) if (ws.t[i][j] >= Q) return -1;
    }
    uint8_t h[32];
    H(pk, MLKEM_PK, h);
    G(m, 32, h, 32, ws.g);
    pke_encrypt(ct, pk, m, ws.g + 32);
    memcpy(ss, ws.g, 32);
    secure_zeroize(&ws, sizeof ws);
    return 0;
}

int mlkem_decaps(uint8_t ss[32], const uint8_t ct[MLKEM_CT], const uint8_t sk[MLKEM_SK]) {
    const uint8_t *pk = sk + 768, *h = sk + 1568, *z = sk + 1600;
    uint8_t check[32];
    H(pk, MLKEM_PK, check);
    if (memcmp(check, h, 32)) return -1;

    for (int i = 0; i < 2; i++) {
        decode(ws.u[i], ct + 320*i, 10); decompress(ws.u[i], 10);
        decode(ws.s[i], sk + 384*i, 12);
        for (int j = 0; j < N; j++) ws.s[i][j] = subq(ws.s[i][j], 0);
    }
    par2(dec_prep);
    memset(ws.w, 0, sizeof(poly));
    for (int i = 0; i < 2; i++) basemul_acc(ws.w, ws.s[i], ws.u[i]);
    invntt(ws.w);
    decode(ws.v, ct + 640, 4); decompress(ws.v, 4);
    for (int i = 0; i < N; i++) ws.v[i] = subq(ws.v[i], ws.w[i]);
    compress(ws.v, 1); encode(ws.m, ws.v, 1);

    G(ws.m, 32, h, 32, ws.g);
    J(z, 32, ct, MLKEM_CT, ws.kbar);
    pke_encrypt(ws.ct2, pk, ws.m, ws.g + 32);

    uint32_t diff = 0;
    for (int i = 0; i < MLKEM_CT; i++) diff |= ct[i] ^ ws.ct2[i];
    uint8_t mask = (uint8_t)(0u - ((diff + 0xff) >> 8));
    for (int i = 0; i < 32; i++) ss[i] = ws.g[i] ^ (mask & (ws.g[i] ^ ws.kbar[i]));
    secure_zeroize(&ws, sizeof ws);
    return 0;
}
