#include <stdio.h>
#include "../src/mlkem.h"
void par2(job_fn f) { f(1); f(0); }
int main(void) {
    static uint8_t pk[800], sk[1632], ct[768]; uint8_t in[96], ss[32], d[32], r[32];
    mlkem_init();
    while (fread(in, 1, 96, stdin) == 96) {
        mlkem_keypair(pk, sk, in);
        if (mlkem_encaps(ct, ss, pk, in + 64) || mlkem_decaps(d, ct, sk)) return 1;
        ct[0] ^= 1; mlkem_decaps(r, ct, sk); ct[0] ^= 1;
        fwrite(pk,1,800,stdout); fwrite(sk,1,1632,stdout); fwrite(ct,1,768,stdout);
        fwrite(ss,1,32,stdout); fwrite(d,1,32,stdout); fwrite(r,1,32,stdout);
    }
    return 0;
}
