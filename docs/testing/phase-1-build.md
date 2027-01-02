# ProxyInspector — build notes

Three kinds of build, cheapest first. Only the third needs the ESP-IDF
toolchain; the project installs nothing on its own (decision D9 in
`docs/requirements/DECISIONS.md`).

## 1. Host tests of the pure-C core (no ESP-IDF)

```bash
sh tools/host_test.sh            # uses cc / gcc / clang from PATH
CC=/path/to/gcc sh tools/host_test.sh
```

Expected:

```
json: 29 checks, 0 failures
state_machine: 90 checks, 0 failures
```

Objects go to `$TMPDIR` (or `/tmp`); the repository stays clean.

## 2. Host syntax/type check of the device layer (no ESP-IDF)

Every file under `firmware/main/` is plain C11 and includes ESP-IDF headers, so
a host compiler can only check it against stub headers. That catches typos,
wrong signatures and missing includes cheaply, and that is how the defects
below were found before any hardware was involved. Write the stubs under
`$TMPDIR/stubs` — they are a debugging aid, not part of the project, and must
not be committed.

```bash
ST="$TMPDIR/stubs"
for f in firmware/main/*.c; do
  gcc -fsyntax-only -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wno-comment \
      -I"$ST" -Ifirmware/main -Ifirmware/components/proxyinsp_core/include "$f"
done
```

Expected: no output for any file.

## 3. Firmware build (requires ESP-IDF v5.5.x)

```bash
# one time, in an ESP-IDF shell (idf.py on PATH):
cd firmware
idf.py set-target esp32s3        # merges sdkconfig.defaults on a fresh build
idf.py build
idf.py -p COMx flash monitor     # Linux usually /dev/ttyACM0
```

What the build must show:

- `App "esp32-s3-proxy-inspector"` fits the single 7 MB `factory` slot (`partitions.csv`); OTA is not supported.
- `Target: esp32s3`, flash 16 MB, `SPI RAM: Enabled, Octal`.
- No warnings from `firmware/main/*.c` (the component is built with `-Wall
  -Wextra`).

If `CONFIG_SPIRAM_MODE_OCT` is missing from the generated `sdkconfig`, PSRAM is
not detected at runtime even though the chip has it; re-run `set-target` from a
clean build directory.

## Known build-time risks (not yet exercised here)

| Risk | Symptom | Handling |
|---|---|---|
| ESP-IDF version drift | `esp_http_client` / `esp_random` include paths differ | default is IDF 5.5 LTS; adjust the `#include` not the logic |
| `esp_psram_get_size` signature | a different header in older IDF | it is a one-line call in `pi_hwinfo.c` |
| LVGL/assets | none used in stage 1 | — |
