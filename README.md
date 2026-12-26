# Post-Quantum Key Exchange on an ESP32-S3

This project runs **ML-KEM-512** (FIPS 203, based on Kyber) on an ESP32-S3, splitting part of the math across its two cores. ML-KEM lets two parties agree on a shared secret in a way designed to resist attacks by quantum computers.

> **Learning project.** It has not been security audited or checked against NIST's official test vectors. Do not use it to protect real data.

## How it works

1. **KeyGen** makes a public key and a secret key.
2. **Encapsulate** uses the public key to create a shared secret and a ciphertext.
3. **Decapsulate** uses the secret key to recover the same secret from the ciphertext.

One board performs all three steps as a self-test. My friend and I each build our own standalone copy from this code, so the two boards do not need to communicate.

## Quick start

You need one ESP32-S3 board, a USB data cable, [VS Code](https://code.visualstudio.com/) and the PlatformIO IDE extension.

1. Clone this repository and open its folder in VS Code.
2. Plug into the port labelled `UART` or `COM`.
3. Open a PlatformIO terminal and run:

```
pio run -e uart -t upload -t monitor
```

For the port labelled `USB`, replace `uart` with `usb`.

No screen, buttons or LEDs are needed. Type in the serial monitor:

| Key | Action |
|---|---|
| `1` | KeyGen and encapsulate |
| `2` | Decapsulate and verify (run `1` first) |
| `d` | Switch the second core off or on |
| `t` | Timing-leak test |

## Results

One run on one board, using both cores:

| Operation | Time |
|---|---|
| KeyGen | 7,156 µs |
| Encapsulate | 7,523 µs |
| Decapsulate | 10,008 µs |

The shared secrets matched (`KEY VERIFIED`).

## Project layout

| Path | Contents |
|---|---|
| `src/main.cpp` | Commands, buttons, display, dual-core handoff |
| `src/mlkem.c` | ML-KEM-512 |
| `src/fips202.c` | SHA-3 and SHAKE hashing |
| `tools/difftest.py` | Compares the C code with a Python model (needs Python and a C compiler) |
| `platformio.ini` | Build settings |

## Optional hardware (not yet tested)

| Part | GPIO |
|---|---|
| SH1106 OLED, 7-pin SPI: CLK, MOSI, CS, DC, RST | 18, 11, 5, 17, 16 |
| Button 1, Button 2 (wired to 3V3) | 4, 6 |
| Green LED, Red LED (220 Ω each) | 2, 15 |
| Logic analyzer probe | 12 |

Place 100 nF and 10 µF capacitors across 3V3 and GND, minding the electrolytic's polarity.

## Security notes

- Secret-dependent math avoids branches and division. Buffers are wiped after use, though CPU registers and some stack data are not covered.
- The `t` test compares valid and corrupted ciphertexts. A result of |t| < 4.5 means no leak was detected, not that none exists.
- ML-KEM does not prove who you are talking to. A real system also needs authentication, such as ML-DSA signatures.
