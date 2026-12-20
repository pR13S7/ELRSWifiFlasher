# ELRS Wi-Fi OTA Bridge & Conveyor

An ESP8285 OTA bridge firmware and Windows PowerShell conveyor for batch-flashing ExpressLRS / MILELRS (and compatible ESP8285) receivers over Wi-Fi.

Flashing runs in two stages so large receiver images fit comfortably inside an ESP8285's 1 MB internal flash:

1. **Stage 1 (Install Bridge):** Detects a receiver's Wi-Fi AP, uploads the compact `ota_bridge.bin.gz` image, and waits for it to reboot into `RX_OTA_BRIDGE_<chip-id>`.
2. **Stage 2 (Install Target Firmware):** Connects to the bridge AP, verifies available OTA space via `/info`, uploads the target `.bin` with size and MD5 verification, waits for eboot to copy the image, and confirms the bridge AP is gone before marking the receiver done.

## How It Works

### Bridge Firmware (`src/main.cpp`)

Built for `esp8285` with `eagle.flash.1m.ld` (1 MB flash, DOUT mode, no filesystem). When booted, it opens an access point named:

```text
RX_OTA_BRIDGE_<6-hex-chip-id>
```

HTTP endpoints (default IP `192.168.4.1`):

- `GET /info` — returns JSON with `chipId`, `mac`, `sketchSize`, `freeSketchSpace`, `maxOtaSpace`, and `flashSize`.
- `POST /update` — accepts a multipart upload of either a raw ESP8266/ESP8285 image (`0xE9`) or a gzip-compressed image (`0x1F 0x8B`).
  - `X-FileSize` *(optional)* — expected HTTP upload byte length (validated strictly when provided).
  - `X-MD5` *(optional)* — 32-character hex MD5 hash verified by ESP8266 `Updater` (for gzip uploads, this matches the decompressed image).
  - `X-Allow-Non-Dout` *(optional)* — set to `1` to bypass the ESP8285 DOUT (`0x03`) flash-mode safety check on raw `.bin` images.

If validation passes, the bridge responds `200 OK` and reboots after a short delay so `eboot` copies the staged firmware into place.

### Conveyor Script (`auto_conv.ps1`)

- Automatically builds and compresses `src/main.cpp` via PlatformIO when run inside this repository (or accepts a prebuilt bridge binary via `-BridgeFirmware`).
- Prompts interactively for the target `.bin` path (supports pasting/drag-and-drop paths, a Windows file picker, or reusing the previously cached binary), Wi-Fi adapter (if multiple adapters exist), and Stage 1 password when invoked without `-TargetSource`.
- Uses Windows `wlanapi.dll` for live scans, locale-independent open/secured detection, and verifying the active SSID/BSSID before uploading.
- Handles Stage 1 target-mismatch responses automatically by posting `action=confirm` to `/forceupdate`.
- Tracks per-BSSID consecutive failures and applies a temporary cooldown so a single unreachable receiver cannot stall the batch.

## Requirements

- Windows 10/11 with Wi-Fi support (`netsh.exe` and `curl.exe`, both built in)
- PowerShell 5.1+
- [PlatformIO](https://platformio.org/) CLI (`pio`) to build the bridge automatically — or a prebuilt bridge `.bin`/`.bin.gz` passed via `-BridgeFirmware`
- Target firmware `.bin` compiled for your exact ESP8285 receiver hardware

## Repository Layout

| Path | Purpose |
| --- | --- |
| `src/main.cpp` | ESP8285 bridge firmware and HTTP OTA server |
| `platformio.ini` | Pinned PlatformIO configuration (`espressif8266@4.2.1`, `esp8285`, `dout`, `1m`) |
| `auto_conv.ps1` | Windows Wi-Fi discovery and two-stage flashing conveyor |

Runtime files (cached binaries and logs) are stored in `%LOCALAPPDATA%\ota_bridge` by default (override with `-WorkDir`):

- `ota_bridge.bin.gz` — compressed bridge firmware
- `target_rx.bin` — copy of the selected target receiver firmware
- `flashed_log.txt` — timestamped log of verified Stage 2 flashes
- `flashed_bssids.txt` — BSSIDs skipped on subsequent runs (unless `-AllowReflash` is used)

## Target Firmware Requirements

The Stage 2 target firmware must:

- Be a raw ESP8266/ESP8285 `.bin` (not `.gz`)
- Start with magic byte `0xE9`
- Fit within available OTA space (`<= 700 KB` script guard, plus live `/info` space check on the bridge)
- Use DOUT flash mode (header byte 2 = `0x03`) for ESP8285 hardware — both the script and bridge reject non-DOUT images unless `-ForceNonDout` is explicitly passed

## Usage

### Interactive Mode

Run without `-TargetSource` to be prompted for the target `.bin` path (and adapter/password if needed):

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\auto_conv.ps1
```

### Non-Interactive / CLI Mode

Pass `-TargetSource` (and any optional parameters) to start immediately without prompts:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\auto_conv.ps1 -TargetSource ".\path\to\receiver_firmware.bin"
```

### Dry-Run Scan Mode

Verify Wi-Fi detection and SSID regex filters without connecting or flashing:

```powershell
.\auto_conv.ps1 -ScanOnly -SourcePattern "^(ExpressLRS|MILELRS)"
```

Stop the conveyor at any time with `Ctrl+C`.

## Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `-TargetSource` | *(prompted)* | Path to the Stage 2 target `.bin` firmware |
| `-BridgeFirmware` | *(auto-built)* | Optional path to a prebuilt bridge `.bin` or `.bin.gz` |
| `-SourcePattern` | `^(ExpressLRS\|MILELRS)` | Regex matching Stage 1 receiver SSIDs |
| `-IgnorePattern` | *(empty)* | Regex excluding matching Stage 1 SSIDs |
| `-SourcePassword` | `expresslrs` | Wi-Fi password for password-protected Stage 1 networks |
| `-BridgePrefix` | `RX_OTA_BRIDGE` | SSID prefix for Stage 2 bridge networks |
| `-Stage1Ip` | `10.0.0.1` | HTTP IP address of Stage 1 receivers |
| `-Stage2Ip` | `192.168.4.1` | HTTP IP address of the Stage 2 bridge |
| `-Interface` | *(auto/prompted)* | Windows Wi-Fi adapter name (useful when using a USB Wi-Fi dongle) |
| `-WorkDir` | `%LOCALAPPDATA%\ota_bridge` | Working directory for cached binaries and logs |
| `-EbootWaitSec` | `18` | Seconds to wait for Stage 2 `eboot` flash copy |
| `-Stage1WaitSec` | `9` | Seconds to wait for Stage 1 reboot into the bridge |
| `-MaxRetries` | `3` | Consecutive failures per BSSID before cooldown |
| `-FailureCooldownSec` | `45` | Cooldown seconds after hitting `-MaxRetries` |
| `-AllowReflash` | *(switch)* | Allow flashing BSSIDs already present in `flashed_bssids.txt` |
| `-ForceNonDout` | *(switch)* | Override the ESP8285 DOUT (`0x03`) flash-mode safety block |
| `-ScanOnly` | *(switch)* | Scan and list matching APs without connecting or flashing |

Example with a dedicated USB Wi-Fi adapter and custom workspace:

```powershell
.\auto_conv.ps1 `
  -TargetSource "D:\firmwares\my_rx_target.bin" `
  -Interface "Wi-Fi 2" `
  -WorkDir "D:\ota_logs" `
  -SourcePassword "expresslrs"
```

## Safety & Troubleshooting

- **Do not remove power during `eboot` copy windows** (both Stage 1 and Stage 2). Power loss mid-copy can leave the receiver unable to boot over Wi-Fi and require UART/serial recovery (bridging GPIO0/BOOT pad to GND on power-up).
- **Stage 1 `/forceupdate` bypass:** Because the bridge is not a stock ExpressLRS target, Stage 1 automatically confirms ExpressLRS's target-mismatch prompt. Double-check `-SourcePattern` and `-IgnorePattern` (e.g., via `-ScanOnly`) so you do not flash unintended devices nearby.
- **DOUT safety check:** If the script refuses your target binary due to non-DOUT flash mode, recompile the receiver firmware for DOUT rather than using `-ForceNonDout`, unless you are certain your hardware uses another flash mode.
- **PlatformIO not found:** Ensure `pio` is on `PATH` or installed in `%USERPROFILE%\.platformio\penv\Scripts\pio.exe`, or pass a prebuilt bridge binary with `-BridgeFirmware`.
- **Re-flashing a receiver:** Run with `-AllowReflash` or remove the receiver's BSSID from `flashed_bssids.txt` inside your `-WorkDir`.
