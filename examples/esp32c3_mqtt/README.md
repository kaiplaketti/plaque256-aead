# ESP32-C3 + Raspberry Pi MQTT Example

![PLAQUE-256 v0.4.0 End-to-End Authenticated IoT Telemetry](plaque256_iot_example.svg)

This example demonstrates application-layer authenticated encryption with **PLAQUE-256 v0.4.0** between a battery-powered **ESP32-C3 SuperMini** (RISC-V `RV32IMC`, portable C99) and a **Raspberry Pi 4** (ARM64 Linux, `libplaque256.so` via Python `ctypes`) over an untrusted Mosquitto MQTT broker.

> **Research software for public test data.** PLAQUE-256 has no established security level; use a reviewed, standardized AEAD for real secrets.

## Complete Project Repository

The full hardware wiring, Arduino firmware, systemd service, Mosquitto ACL config, and Home Assistant / Domoticz MQTT Discovery bridge live in a dedicated companion repository:

- **[kaiplaketti/boiler2mqtt](https://github.com/kaiplaketti/boiler2mqtt)**

## Wire Frame Format

Each MQTT message carries a self-contained binary frame (104 bytes for a typical 60-byte JSON payload):

```text
[ 4 B boot (LE u32) | 8 B seq (LE u64) | N B ciphertext | 32 B PLAQUE-256 tag ]
  \____________ 12 B Nonce ___________/   \___ AAD = MQTT topic ___/
```

- **96-bit Nonce (`12 B`):** `boot_count` (persisted in ESP32 NVS on cold boot/battery swap) concatenated with `seq` (incremented in RTC memory across deep sleep).
- **AAD:** UTF-8 bytes of the MQTT topic (e.g. `boiler/esp32c3_01/enc`), binding each frame to its topic.
- **Replay Protection:** The receiver verifies the 256-bit tag first (`plaque256_open`), cross-checks `(boot, seq)` inside the decrypted JSON against the nonce, and rejects any frame with `(boot, seq) <= (last_boot, last_seq)`.

## Minimal Seal / Open Pattern

### Sender (ESP32-C3, C99)

```c
plaque256_ctx ctx;
plaque256_init(&ctx, PLAQUE_KEY, 0);
int rc = plaque256_seal(
    &ctx,
    nonce,                                          /* 12 B: boot || seq */
    (const uint8_t *)topic, (uint32_t)strlen(topic),/* AAD = MQTT topic  */
    (const uint8_t *)json,  (uint32_t)json_len,     /* plaintext         */
    frame + 12,                                     /* ciphertext        */
    frame + 12 + json_len                           /* 32 B tag          */
);
plaque256_forget(&ctx);
```

### Receiver (Raspberry Pi / Linux, `libplaque256.so`)

```sh
gcc -O3 -shared -fPIC -I../../include ../../src/plaque256.c ../../src/plaque256_perm.c -o libplaque256.so
```

See [boiler2mqtt.py](https://github.com/kaiplaketti/boiler2mqtt/blob/main/bridge/boiler2mqtt.py) for the complete `ctypes` wrapper, monotonic replay-state persistence, and MQTT Discovery publisher.
