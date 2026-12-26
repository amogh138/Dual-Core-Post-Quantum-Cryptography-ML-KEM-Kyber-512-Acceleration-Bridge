#!/usr/bin/env python3
import hashlib, os, subprocess, pathlib
Q = 3329
br = lambda i: int(f"{i:07b}"[::-1], 2)
ROOT = [pow(17, 2*br(i)+1, Q) for i in range(128)]
def ntt(f):
    out = []
    for g in ROOT:
        out += [sum(f[2*j+p]*pow(g, j, Q) for j in range(128)) % Q for p in (0, 1)]
    return out
INV = [[pow(g, -j, Q) for g in ROOT] for j in range(128)]
def intt(h):
    f = [0]*256
    for j in range(128):
        for p in (0, 1):
            f[2*j+p] = sum(h[2*i+p]*INV[j][i] for i in range(128))*pow(128, -1, Q) % Q
    return f
def mul(a, b):
    r = []
    for i, g in enumerate(ROOT):
        a0,a1,b0,b1 = *a[2*i:2*i+2], *b[2*i:2*i+2]
        r += [(a0*b0+a1*b1*g) % Q, (a0*b1+a1*b0) % Q]
    return r
add = lambda *p: [sum(c) % Q for c in zip(*p)]
def bits(b): return [(x >> i) & 1 for x in b for i in range(8)]
def dec(b, d):
    x = bits(b); return [sum(x[i*d+j] << j for j in range(d)) for i in range(256)]
def enc(f, d):
    n = sum(v << (i*d) for i, v in enumerate(f)); return n.to_bytes(32*d, "little")
comp = lambda f, d: [(((v << d) + 1664)//Q) % (1 << d) for v in f]
decomp = lambda f, d: [(v*Q + (1 << (d-1))) >> d for v in f]
def A(rho, x, y):
    s = hashlib.shake_128(rho + bytes([x, y])).digest(2016); a = []; i = 0
    while len(a) < 256:
        d1 = s[i] | (s[i+1] & 15) << 8; d2 = s[i+1] >> 4 | s[i+2] << 4; i += 3
        a += [d for d in (d1, d2) if d < Q]
    return a[:256]
def cbd(seed, n, eta):
    x = bits(hashlib.shake_256(seed + bytes([n])).digest(64*eta))
    return [(sum(x[2*i*eta:2*i*eta+eta]) - sum(x[2*i*eta+eta:2*i*eta+2*eta])) % Q for i in range(256)]
H = lambda x: hashlib.sha3_256(x).digest()
G = lambda x: hashlib.sha3_512(x).digest()
def keygen(d, z):
    g = G(d + b"\x02"); rho, sig = g[:32], g[32:]
    s = [ntt(cbd(sig, i, 3)) for i in range(2)]; e = [ntt(cbd(sig, 2+i, 3)) for i in range(2)]
    t = [add(e[i], *[mul(A(rho, j, i), s[j]) for j in range(2)]) for i in range(2)]
    pk = b"".join(enc(p, 12) for p in t) + rho
    return pk, b"".join(enc(p, 12) for p in s) + pk + H(pk) + z
def encaps(pk, m):
    g = G(m + H(pk)); K, r = g[:32], g[32:]; rho = pk[768:]
    t = [dec(pk[384*i:384*i+384], 12) for i in range(2)]
    y = [ntt(cbd(r, i, 3)) for i in range(2)]
    u = [add(intt(add(*[mul(A(rho, i, j), y[j]) for j in range(2)])), cbd(r, 2+i, 2)) for i in range(2)]
    v = add(intt(add(*[mul(t[i], y[i]) for i in range(2)])), cbd(r, 4, 2), decomp(dec(m, 1), 1))
    return b"".join(enc(comp(p, 10), 10) for p in u) + enc(comp(v, 4), 4), K

here = pathlib.Path(__file__).resolve().parent
exe = here / "host.bin"
src = here.parent / "src"
subprocess.run(["cc","-O2","-Wall","-Wextra","-o",exe,here/"host.c",src/"mlkem.c",src/"fips202.c"], check=True)
inputs = [os.urandom(96) for _ in range(25)]
out = subprocess.run([exe], input=b"".join(inputs), capture_output=True, check=True).stdout
for n, x in enumerate(inputs):
    o = out[n*3296:(n+1)*3296]
    pk, sk = keygen(x[:32], x[32:64]); ct, ss = encaps(pk, x[64:])
    bad = bytes([ct[0] ^ 1]) + ct[1:]
    want = pk + sk + ct + ss + ss + hashlib.shake_256(x[32:64] + bad).digest(32)
    assert o == want, f"mismatch in case {n}"
print("25 cases: C matches Python model (keygen, encaps, decaps, rejection)")
