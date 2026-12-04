# OpenHear-Link

A physical BLE remote control for GN hearing aids, built for ESP32 (maybe more microcontrollers in the future): two sliders/variable resistors for the
volume of each ear, buttons for the programs, an RGB LED that shows the active program.
No smartphone and no app needed.

> **Status: experimental.** The protocol code passes its tests on a PC against a simulated aid,
> but the firmware has not yet been built with ESP-IDF or tried on real hearing aids.

## Which hearing aids

GN hearing aids with Bluetooth LE that speak the GN control protocol (GN protocol generations 1–5).
The target is a ReSound Key BTE. Aids from other makers (Phonak, Oticon, Signia,
Widex, Starkey…) use different protocols and are not supported yet. Newer aids with Bluetooth LE Audio
can be controlled through the standard Hearing Access Profile instead.

## How it works

1. **Bluetooth LE link**: the ESP32 is the central and bonds with each aid (SMP, kept in NVS).
2. **GN trusted app**: a one-time *boot bond* (ECDH P-256; the aid is restarted by opening and
   closing its battery door), then a quick *session bond* (~1 s) at every connection.
3. **Handle commands**: AES-128-CTR encrypted reads and writes; volume = handle 5
   (microphone attenuation, lower = louder), program = handle 8.

The remote connects only when a button is pressed and disconnects after 30 s idle, so the
aids' batteries are not drained.

## Layout

```
main/main.c                    test firmware: commands from the serial monitor
components/gn_proto/           GN protocol, portable C (also runs on a PC)
  gn_crypto.c                  keys, AES-CTR, MIC, ECDH, auth packet
  gn_session.c                 prepare, boot bond, session bond, handle reads/writes
  gn_port_mbedtls.c            AES / SHA-256 / ECDH on the ESP32
components/gn_remote/          the API main.c uses (include/gn_remote.h)
  gn_remote.c                  real implementation over NimBLE
  gn_remote_sim.c              simulated aids, no radio
  gn_ble_nimble.c              scan, connect, bond, GATT
test/                          PC tests against a simulated aid
```

## Build

ESP-IDF 5.x:

```
idf.py set-target esp32c3
idf.py build flash monitor
```

It starts in **simulation** (`CONFIG_GN_REMOTE_SIMULATE=y`): nothing is sent to the aids, which is
handy for building the sliders, buttons and LEDs. For real aids: `idf.py menuconfig` → *GN remote*
→ turn the simulation off.

Serial monitor commands:

| Command | What it does |
| --- | --- |
| `pair L` / `pair R` | pair the aid held next to the remote; open and close its battery door when asked |
| `connect` | connect and authenticate both aids |
| `get` | volume, program, programs, battery |
| `vol L 120` | attenuation 0–255 (lower = louder) |
| `prog 1` | program on both aids |
| `disc` / `forget L` | disconnect / forget one aid |

During `pair`, the log shows the aid's GN protocol generation, security version and MIC setting.

## Tests (PC, Linux)

```
cd test
python3 ref_crypto.py vectors.h
gcc -I../components/gn_proto/include -I. test_crypto.c ../components/gn_proto/gn_crypto.c gn_port_openssl.c -lcrypto -o test_crypto && ./test_crypto
gcc -I../components/gn_proto/include -I. test_session.c ../components/gn_proto/gn_session.c ../components/gn_proto/gn_crypto.c gn_port_openssl.c -lcrypto -o test_session && ./test_session
```

## Open points

- Not yet built with ESP-IDF; not yet tried on a real aid.
- Which shared key the aid expects after pairing is not confirmed; the firmware stores both
  candidates and remembers the one the aid accepts.
- The program write (handle 8) is assumed to be one byte.

Bug reports and test results with other GN aids are welcome. Please never post logs that show
your aids' Bluetooth addresses or serial numbers.

## Credits

The GN protocol work comes from **[i-hear-you](https://github.com/jooray/i-hear-you)** by jooray,
an open-source Android remote for GN hearing aids (MIT licence); `components/gn_proto/` is a C port
of its code. See `NOTICE.md`.

## Licence

GNU GPL v3, see `LICENSE`. The parts ported from i-hear-you also keep its MIT notice (`NOTICE.md`).

ESP32 and ESP-IDF are trademarks or registered trademarks of Espressif Systems (Shanghai) Co., Ltd. This project builds upon the [Espressif IoT Development Framework (ESP-IDF)](https://github.com/espressif/esp-idf), which is licensed under the Apache License 2.0.

## Disclaimer

This is an independent hobby project. It is not affiliated with, endorsed by or supported by
GN Hearing A/S. ReSound and the other brand names are trademarks of their owners and are used only
to say which hearing aids this works with.

"GN" and the `gn_` prefix in file, function and variable names refer to GN Hearing's communication protocol, which this project uses for interoperability; the protocol was not created by this project, and their use does not imply any affiliation with or endorsement by GN Hearing.

Hearing aids are medical devices. This software is provided as is, without any warranty; use it at
your own risk. It only changes the settings a user can already change with the official remote or
app (volume and program), never the fitting made by the hearing care professional. If anything
sounds wrong, stop using it and ask your audiologist.

This project implements the over-the-air Bluetooth Low Energy control interface strictly for personal accessibility and interoperability purposes (as permitted under EU Directive 2009/24/EC and equivalent interoperability provisions); it communicates solely over standard BLE GATT characteristics, does not extract, modify, or redistribute proprietary firmware, and does not alter the hearing aids' persistent memory.

If a rights holder has a concern about this repository, please open an issue and it will be addressed promptly.

Ai generated project and description, use it at your own risk. Not tested yet, updates will come.
