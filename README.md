# Wi-Fi OTA Bridge & Conveyor (ESP8285 / ESP32)

A multi-chip Wi-Fi OTA bridge firmware and Windows PowerShell conveyor for batch-flashing ExpressLRS / MILELRS (and compatible ESP-based) receivers over Wi-Fi.

Flashing runs in two stages:

1. **Stage 1 (Install Bridge):** Detects a receiver's Wi-Fi AP, uploads the compact bridge firmware for the selected chip, and waits for it to reboot into `RX_OTA_BRIDGE_<chip-id>`.
2. **Stage 2 (Install Target Firmware):** Connects to the bridge AP, verifies chip match and available OTA space via `/info`, uploads the target `.bin` with size and MD5 verification, waits for the flash copy, and confirms the bridge AP is gone before marking the receiver done.

## Project Structure

Built bridge binaries, target firmwares, and logs are all kept inside this project directory, organized by chip:

```text
ota_bridge/
├── platformio.ini              # Shared settings + per-chip PlatformIO environments
├── chips.json                  # Per-chip limits, flash-mode rules, and timing profiles
├── auto_conv.ps1               # Windows Wi-Fi discovery and two-stage flashing conveyor
├── scripts/
│   └── export_firmware.py      # PlatformIO post-build hook -> firmware/<chip>/bridge/
├── src/
│   ├── board_config.h          # Chip-specific Wi-Fi, OTA, and chip-ID helpers
│   └── main.cpp                # Shared HTTP OTA bridge server
├── firmware/
│   ├── esp8285/
│   │   ├── bridge/             # Auto-exported ota_bridge.bin & ota_bridge.bin.gz
│   │   └── targets/            # Place target ESP8285 .bin images here
│   ├── esp32/
│   │   ├── bridge/
│   │   └── targets/
│   ├── esp32c3/
│   │   ├── bridge/
│   │   └── targets/
│   └── esp32s3/
│       ├── bridge/
│       └── targets/
└── logs/
    └── <chip>/                 # flashed_log.txt & flashed_bssids.txt (auto-created)
```

> Built binaries under `firmware/*/bridge/`, user firmwares under `firmware/*/targets/`, and `logs/` are gitignored by default. Copying the project folder with prebuilt `firmware/<chip>/bridge/` files allows running on bench laptops without PlatformIO installed.

## Supported Chips

| Chip (`-Chip`) | PlatformIO Env | Flash / Mode Notes | Stage 1 Format |
| --- | --- | --- | --- |
| `esp8285` *(default)* | `esp8285` | 1 MB internal flash, **DOUT (`0x03`) required** | `ota_bridge.bin.gz` |
| `esp32` | `esp32` | 4 MB flash (`min_spiffs.csv`, ~1.9 MB OTA slot) | `ota_bridge.bin` |
| `esp32c3` | `esp32c3` | 4 MB flash, RISC-V (`min_spiffs.csv`) | `ota_bridge.bin` |
| `esp32s3` | `esp32s3` | 4 MB+ flash (`min_spiffs.csv`) | `ota_bridge.bin` |

### Building Bridge Firmware

Default build (`esp8285`):

```powershell
pio run
```

Build for another chip (exports automatically into `firmware/<chip>/bridge/`):

```powershell
pio run -e esp32c3
pio run -e esp32
pio run -e esp32s3
```

`auto_conv.ps1` also auto-builds the selected chip's bridge whenever `platformio.ini`, `chips.json`, `scripts/export_firmware.py`, or `src/` changes.

### Adding a New Chip / Board

1. Add a new `[env:<name>]` block in `platformio.ini` (setting `-DBRIDGE_CHIP_NAME=\"<name>\"` and `-DBRIDGE_REQUIRE_DOUT=0|1`).
2. Add a matching entry under `chips` in `chips.json` with its size limits, Stage 1 format (`gz` or `bin`), and wait timings.
3. Run `pio run -e <name>` — `scripts/export_firmware.py` creates `firmware/<name>/bridge/` and `firmware/<name>/targets/` automatically.

## Bridge HTTP API (`src/main.cpp`)

When booted, the bridge opens an access point named `RX_OTA_BRIDGE_<6-hex-chip-id>` (default IP `192.168.4.1`):

- `GET /info` — returns JSON with `chip`, `chipId`, `mac`, `sketchSize`, `freeSketchSpace`, `maxOtaSpace`, and `flashSize`.
- `POST /update` — accepts a multipart upload of a raw ESP image (`0xE9`) or, on ESP8266/ESP8285, a gzip-compressed image (`0x1F 0x8B`).
  - `X-FileSize` *(optional)* — expected HTTP upload size in bytes.
  - `X-MD5` *(optional)* — 32-character hex MD5 verified by `Updater` (decompressed image MD5 for gzip).
  - `X-Allow-Non-Dout` *(optional)* — set to `1` to bypass the ESP8285 DOUT (`0x03`) check on raw `.bin` uploads.

## Requirements

- Windows 10/11 with Wi-Fi support (`netsh.exe` and `curl.exe`, both built in)
- PowerShell 5.1+
- [PlatformIO](https://platformio.org/) CLI (`pio`) to build bridge firmware automatically — or prebuilt bridge files inside `firmware/<chip>/bridge/` (or passed via `-BridgeFirmware`)
- Target firmware `.bin` compiled for the selected chip/receiver hardware

## Usage

### Interactive Mode

Drop one or more target `.bin` files into `firmware/<chip>/targets/` (or pick any path on disk), then run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\auto_conv.ps1
```

The script guides you through:

1. Selecting the chip (`esp8285`, `esp32`, `esp32c3`, `esp32s3`, default `esp8285`)
2. Selecting a Wi-Fi adapter (only shown if multiple Wi-Fi adapters are detected)
3. Picking a `.bin` from `firmware/<chip>/targets/`, pasting/dragging any path, or pressing `B` to browse
4. Confirming the Stage 1 Wi-Fi password (`Enter` keeps default `expresslrs`)

If no stock receiver AP matching `-SourcePattern` is found after a few scans (default `3`, configurable via `-PromptAfterScans`), or whenever you press `M` during scanning, the script lists the visible Wi-Fi networks it detected so you can pick one manually (e.g., a custom-named MILELRS AP) and enter its password. Once Stage 1 succeeds on a manually chosen network, that SSID and password are remembered for the rest of the session so additional receivers with the same AP name flash automatically.

### Non-Interactive / CLI Mode

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\auto_conv.ps1 -Chip esp8285 -TargetSource ".\firmware\esp8285\targets\my_rx.bin"
```

### Dry-Run Scan Mode

Verify Wi-Fi detection and SSID filters without connecting or flashing:

```powershell
.\auto_conv.ps1 -ScanOnly -SourcePattern "^(ExpressLRS|MILELRS)"
```

Stop the conveyor at any time with `Ctrl+C`.

## Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `-Chip` | *(prompted / `esp8285`)* | Chip profile name from `chips.json` |
| `-TargetSource` | *(prompted)* | Path to the Stage 2 target `.bin` firmware |
| `-BridgeFirmware` | *(auto-built)* | Optional path to a prebuilt bridge `.bin` or `.bin.gz` |
| `-SourcePattern` | From `chips.json` | Regex matching Stage 1 receiver SSIDs |
| `-IgnorePattern` | *(empty)* | Regex excluding matching Stage 1 SSIDs |
| `-SourcePassword` | `expresslrs` | Wi-Fi password for protected Stage 1 networks |
| `-BridgePrefix` | `RX_OTA_BRIDGE` | SSID prefix for Stage 2 bridge networks |
| `-Stage1Ip` | `10.0.0.1` | HTTP IP address of Stage 1 receivers |
| `-Stage2Ip` | `192.168.4.1` | HTTP IP address of the Stage 2 bridge |
| `-Interface` | *(auto/prompted)* | Windows Wi-Fi adapter name (useful for USB Wi-Fi dongles) |
| `-LogsDir` | `.\logs\<chip>` | Directory for `flashed_log.txt` and `flashed_bssids.txt` |
| `-EbootWaitSec` | From `chips.json` | Seconds to wait for Stage 2 flash copy |
| `-Stage1WaitSec` | From `chips.json` | Seconds to wait for Stage 1 reboot into the bridge |
| `-MaxRetries` | `3` | Consecutive failures per BSSID before cooldown |
| `-FailureCooldownSec` | `45` | Cooldown seconds after hitting `-MaxRetries` |
| `-PromptAfterScans` | `3` | Empty scans before prompting with visible Wi-Fi networks (`0` disables auto-prompt) |
| `-NoManualPrompt` | *(switch)* | Disable interactive manual Wi-Fi selection during scanning |
| `-AllowReflash` | *(switch)* | Allow flashing BSSIDs already listed in `flashed_bssids.txt` |
| `-ForceNonDout` | *(switch)* | Override the ESP8285 DOUT (`0x03`) flash-mode safety block |
| `-ScanOnly` | *(switch)* | Scan and display matching APs without connecting or flashing |

## Safety & Troubleshooting

- **Do not remove power during flash-copy windows** (Stage 1 or Stage 2). Power loss mid-copy can require UART/serial recovery (bridging GPIO0/BOOT to GND on power-up).
- **Cross-chip protection:** Stage 2 checks `chip` in `/info` and refuses to flash if the connected bridge does not match the selected `-Chip`.
- **Stage 1 `/forceupdate` bypass:** Stage 1 automatically confirms ExpressLRS target-mismatch prompts. Use `-ScanOnly` first to verify `-SourcePattern` and `-IgnorePattern`.
- **DOUT safety check (ESP8285):** Non-DOUT target images are blocked by default. Recompile for DOUT rather than using `-ForceNonDout` unless your hardware requires another flash mode.
- **Re-flashing a receiver:** Pass `-AllowReflash` or remove the receiver's BSSID from `logs\<chip>\flashed_bssids.txt`.
