#pragma once
#include <stddef.h>
#include <stdint.h>

#define MLKEM_PK 800
#define MLKEM_SK 1632
#define MLKEM_CT 768
#define MLKEM_SS 32

typedef void (*job_fn)(int row);

void par2(job_fn fn);

void mlkem_init(void);

void mlkem_keypair(uint8_t pk[MLKEM_PK], uint8_t sk[MLKEM_SK], const uint8_t seed[64]);

int mlkem_encaps(uint8_t ct[MLKEM_CT], uint8_t ss[32], const uint8_t pk[MLKEM_PK], const uint8_t m[32]);

int mlkem_decaps(uint8_t ss[32], const uint8_t ct[MLKEM_CT], const uint8_t sk[MLKEM_SK]);
void secure_zeroize(void *v, size_t n);
