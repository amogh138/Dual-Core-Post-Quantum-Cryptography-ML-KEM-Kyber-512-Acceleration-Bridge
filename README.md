# ML-KEM-512 dual-core demo (ESP32-S3)

**Research/learning code. Not audited, not validated against NIST ACVP vectors. Do not protect real data with it.**

## Flash
    pip install platformio
    python3 tools/difftest.py
    pio run -t upload
    pio device monitor

Port labelled UART: use the commands above. Port labelled USB: add `-e usb` to both `pio` commands.
In the monitor: 1 = keygen+encaps, 2 = decaps, t = timing test, d = toggle dual core.

## Wiring (changed from the spec for the S3)
| Signal | GPIO | Note |
|---|---|---|
| OLED CLK / MOSI / CS / DC / RST | 18 / **11** / 5 / 17 / 16 | GPIO23 does not exist on the S3 |
| Button 1 / Button 2 | 4 / **6** | GPIO0 is the boot strap: a pull-down there forces download mode |
| Green / Red LED (220 ohm) | 2 / 15 | |
| Profiling | 12 | High during whole KEM operations, not only the NTT |

Buttons go from 3V3 to the pin (10k pull-down optional; internal ones are enabled).
Your OLED must be the 7-pin SPI version. A 4-pin module is I2C and needs a code change.
Put 100nF and 10uF right across the board's 3V3 and GND (mind electrolytic polarity).

## Design notes
- Core 0: UI, hashing, row 0. Core 1: row 1 (NTT, matrix sampling, multiply).
- Kyber's NTT is incomplete: products are 128 degree-1 multiplies, not pointwise.
- Reduction is Barrett (constant-time, no division) instead of Montgomery. The butterflies need no conditional swap.
- Working buffers are static and wiped after each operation. This does not cover CPU registers or all stack spill.

## Audit corrections
- **Timing:** "under 1 cycle difference" is not achievable with cache and interrupts. Use `t`: |t| < 4.5 means no leak was detected, not proof of none. Repeat it several times.
- **SRAM dump:** `read_mem` reads one word, and 0x3FFAE000 is a classic-ESP32 address. Use the S3's built-in USB-JTAG with OpenOCD: `halt`, then `dump_image sram.bin 0x3FC88000 0x78000`. A reset into the bootloader overwrites some RAM, so dump without resetting.
- **Flash:** keys are never written to flash by this code.
- **Spoofing:** implicit rejection does not authenticate anyone. A real bridge needs signed public keys (e.g. ML-DSA).
- **Tampering:** capacitors do not stop deliberate glitching, and there is no hardware polynomial checksum.

## Not yet built
The link between your two boards. The spec does not say whether it is UART, SPI or ESP-NOW.
