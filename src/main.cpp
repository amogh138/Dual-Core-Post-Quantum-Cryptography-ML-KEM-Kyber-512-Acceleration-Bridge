#include <Arduino.h>
#include <U8g2lib.h>
#include <SPI.h>
#include <math.h>
#include "bootloader_random.h"
extern "C" {
#include "mlkem.h"
}


enum { OLED_CLK = 18, OLED_MOSI = 11, OLED_CS = 5, OLED_DC = 17, OLED_RST = 16,
       BTN_KEM = 4, BTN_DEC = 6, LED_OK = 2, LED_BUSY = 15, PROFILE = 12 };

static U8G2_SH1106_128X64_NONAME_F_4W_HW_SPI oled(U8G2_R0, OLED_CS, OLED_DC, OLED_RST);
static QueueHandle_t jobs;
static SemaphoreHandle_t done;
static volatile bool dual = true;

static uint8_t pk[MLKEM_PK], sk[MLKEM_SK], ct[MLKEM_CT], bad_ct[MLKEM_CT];
static uint8_t ss_enc[32], ss_dec[32];
static bool have_ct = false;

static void worker(void *) {
  job_fn fn;
  for (;;)
    if (xQueueReceive(jobs, &fn, portMAX_DELAY) == pdTRUE) { fn(1); xSemaphoreGive(done); }
}

extern "C" void par2(job_fn fn) {
  if (!dual) { fn(0); fn(1); return; }
  xQueueSend(jobs, &fn, portMAX_DELAY);
  fn(0);
  xSemaphoreTake(done, portMAX_DELAY);
}

static void show(const char *a, const char *b = "", const char *c = "") {
  oled.clearBuffer();
  oled.drawStr(0, 12, a); oled.drawStr(0, 32, b); oled.drawStr(0, 52, c);
  oled.sendBuffer();
  Serial.printf("%s | %s | %s\n", a, b, c);
}
static void busy(bool on) { digitalWrite(LED_BUSY, on); if (on) digitalWrite(LED_OK, LOW); }

static bool keygen_encaps() {
  uint8_t seed[64], m[32];
  esp_fill_random(seed, sizeof seed); esp_fill_random(m, sizeof m);
  digitalWrite(PROFILE, HIGH);
  uint32_t t0 = micros();
  mlkem_keypair(pk, sk, seed);
  uint32_t t1 = micros();
  int rc = mlkem_encaps(ct, ss_enc, pk, m);
  uint32_t t2 = micros();
  digitalWrite(PROFILE, LOW);
  secure_zeroize(seed, sizeof seed); secure_zeroize(m, sizeof m);
  have_ct = (rc == 0);
  if (have_ct) {
    char a[32], b[32];
    snprintf(a, sizeof a, "KeyGen %lu us", (unsigned long)(t1 - t0));
    snprintf(b, sizeof b, "Encaps %lu us", (unsigned long)(t2 - t1));
    show(a, b, dual ? "cores: 0+1" : "core: 0");
  }
  return have_ct;
}


static void decaps() {
  if (!have_ct) { show("Press button 1 first"); digitalWrite(LED_BUSY, HIGH); return; }
  digitalWrite(PROFILE, HIGH);
  uint32_t t0 = micros();
  int rc = mlkem_decaps(ss_dec, ct, sk);
  uint32_t dt = micros() - t0;
  digitalWrite(PROFILE, LOW);
  bool ok = rc == 0 && memcmp(ss_dec, ss_enc, 32) == 0;
  char a[32], b[32];
  snprintf(a, sizeof a, "Decaps %lu us", (unsigned long)dt);

  snprintf(b, sizeof b, "pk %02x%02x%02x%02x", pk[768], pk[769], pk[770], pk[771]);
  show(a, b, ok ? "KEY VERIFIED" : "KEY MISMATCH");
  secure_zeroize(sk, sizeof sk); secure_zeroize(ss_enc, 32); secure_zeroize(ss_dec, 32);
  have_ct = false;
  digitalWrite(LED_OK, ok); digitalWrite(LED_BUSY, !ok);
}


static void timing_test() {
  if (!keygen_encaps()) return;
  memcpy(bad_ct, ct, sizeof ct); bad_ct[5] ^= 0x40;
  double n[2] = {0}, mean[2] = {0}, m2[2] = {0};
  for (int i = 0; i < 4000; i++) {
    int c = esp_random() & 1;
    static uint8_t buf[MLKEM_CT];
    memcpy(buf, c ? bad_ct : ct, sizeof buf);
    digitalWrite(PROFILE, HIGH);
    uint32_t t0 = ESP.getCycleCount();
    mlkem_decaps(ss_dec, buf, sk);
    double x = ESP.getCycleCount() - t0;
    digitalWrite(PROFILE, LOW);
    if (i >= 100) {
      n[c]++; double d = x - mean[c]; mean[c] += d / n[c]; m2[c] += d * (x - mean[c]);
    }
    if (i % 200 == 0) vTaskDelay(1);
  }
  double t = (mean[0] - mean[1]) /
             sqrt(m2[0] / (n[0] - 1) / n[0] + m2[1] / (n[1] - 1) / n[1]);
  Serial.printf("valid %.0f cyc (n=%.0f), invalid %.0f cyc (n=%.0f), t=%.2f %s\n",
                mean[0], n[0], mean[1], n[1], t, fabs(t) < 4.5 ? "(no leak detected)" : "(INVESTIGATE)");
  secure_zeroize(sk, sizeof sk); secure_zeroize(ss_enc, 32); secure_zeroize(ss_dec, 32);
  have_ct = false;
}

static void control(void *) {
  bool last1 = false, last2 = false;
  show("ML-KEM-512 ready", "BTN1: keygen+encaps", "BTN2: decaps");
  digitalWrite(LED_OK, HIGH);
  for (;;) {
    bool b1 = digitalRead(BTN_KEM), b2 = digitalRead(BTN_DEC);
    int cmd = Serial.available() ? Serial.read() : 0;
    if ((b1 && !last1) || cmd == '1') { busy(true); bool ok = keygen_encaps(); busy(false); digitalWrite(LED_OK, ok); }
    if ((b2 && !last2) || cmd == '2') { busy(true); decaps(); }
    if (cmd == 't') { busy(true); timing_test(); busy(false); }
    if (cmd == 'd') { dual = !dual; Serial.printf("dual-core %s\n", dual ? "on" : "off"); }
    last1 = b1; last2 = b2;
    vTaskDelay(pdMS_TO_TICKS(20));
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(BTN_KEM, INPUT_PULLDOWN); pinMode(BTN_DEC, INPUT_PULLDOWN);
  pinMode(LED_OK, OUTPUT); pinMode(LED_BUSY, OUTPUT); pinMode(PROFILE, OUTPUT);
  SPI.begin(OLED_CLK, -1, OLED_MOSI, OLED_CS);
  oled.begin(); oled.setFont(u8g2_font_6x12_tr);
  bootloader_random_enable();
  mlkem_init();
  jobs = xQueueCreate(1, sizeof(job_fn));
  done = xSemaphoreCreateBinary();
  xTaskCreatePinnedToCore(worker, "ntt", 8192, nullptr, 3, nullptr, 1);
  xTaskCreatePinnedToCore(control, "ctl", 12288, nullptr, 2, nullptr, 0);
}

void loop() { vTaskDelay(portMAX_DELAY); }
