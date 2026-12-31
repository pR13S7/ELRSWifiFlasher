# Wi-Fi OTA Bridge, Conveyor & FC Flasher

A multi-chip Wi-Fi OTA bridge firmware and single-file Windows PowerShell conveyor (`auto_conv.ps1`) for batch-flashing ExpressLRS / MILELRS and compatible ESP-based receivers over Wi-Fi, plus a standalone Betaflight flight controller flasher ([`fc_flash.ps1`](#fc-flasher-fc_flashps1)) for STM32/AT32 DFU flashing, CLI dump/OSD replay, and MSP accelerometer calibration.

Flashing runs in three stages:

1. **Stage 1 (Install Bridge):** Detects a receiver's Wi-Fi AP, uploads the compact bridge firmware for the selected chip, and waits for it to reboot into `RX_OTA_BRIDGE_<chip-id>`.
2. **Stage 2 (Install Target Firmware):** Connects to the bridge AP, verifies chip match and available OTA space via `/info`, uploads the target `.bin` with size and MD5 verification, and waits for the flash copy to complete.
3. **Stage 3 (Verify Alive):** Waits for the newly flashed receiver to come up on Wi-Fi (matching the same BSSID), connects to its AP, and probes `http://10.0.0.1/config` (falling back to `/`) to confirm the ELRS/MILELRS board booted and is responding before logging `OK` and marking it done.

## Why a Two-Stage Bridge Is Needed (ESP8285 1 MB Flash)

On 1 MB ESP8285 receivers, the stock ExpressLRS/MILELRS image typically uses ~650 KB, leaving only ~350 KB of free OTA space, too small to upload a ~630 KB target firmware directly. Flashing the compact bridge (~307 KB raw / ~224 KB `.gz`) first frees ~708 KB of OTA space so the final target image fits cleanly with MD5 and DOUT verification.

## Architecture & Flow Diagrams

### 3-Stage Protocol Sequence

```mermaid
sequenceDiagram
    autonumber
    participant PC as auto_conv.ps1 (Windows PC)
    participant RX as Receiver (ESP8285 / ESP32)

    rect rgb(14, 116, 144)
        Note over PC,RX: STAGE 1 — Install Compact Bridge
        PC->>RX: Connect to Stock ELRS / MILELRS AP (10.0.0.1)
        PC->>RX: POST /update (ota_bridge.bin.gz or .bin)
        alt Target Mismatch Response
            RX-->>PC: HTTP 200 {"status":"mismatch"}
            PC->>RX: POST /forceupdate (action=confirm)
        end
        RX-->>PC: HTTP 200 OK -> Reboot into Bridge AP
    end

    rect rgb(180, 83, 9)
        Note over PC,RX: STAGE 2 — Flash Verified Target Firmware
        PC->>RX: Connect to RX_OTA_BRIDGE_XXXXXX (192.168.4.1)
        PC->>RX: GET /info
        RX-->>PC: {"chip":"esp8285","bridgeVersion":"1.1.1","channel":1,"maxOtaSpace":...}
        Note over PC: Verify chip match + OTA space + DOUT (0x03)
        PC->>RX: POST /update (target.bin + X-FileSize + X-MD5)
        RX-->>PC: HTTP 200 OK -> Reboot & eboot flash copy
    end

    rect rgb(6, 95, 70)
        Note over PC,RX: STAGE 3 — Post-Flash Alive Check
        Note over PC: Wait for same BSSID on new non-bridge SSID
        PC->>RX: Connect to Booted ELRS AP (10.0.0.1)
        PC->>RX: GET /config (fallback: GET /)
        RX-->>PC: HTTP 200 OK (target, version, domain)
        Note over PC: Log to flashed_log.txt & mark BSSID done
    end
```

### Conveyor Loop & Manual Wi-Fi Fallback

```mermaid
flowchart TD
    A["Live Wi-Fi Scan (wlanapi.dll + netsh)"] --> B{"RX_OTA_BRIDGE* AP\neligible?"}
    B -- Yes --> C["STAGE 2: GET /info\nVerify chip & OTA space"]
    C --> D["POST /update target.bin\n(X-FileSize + X-MD5 + DOUT)"]
    D -- OK --> E["Wait eboot copy"]
    E --> F["STAGE 3: Wait same BSSID\nConnect & GET /config"]
    F -- Alive --> G["Log OK + add BSSID\nto flashed_bssids.txt"]
    F -- Still Bridge --> H["Log FAIL + Cooldown BSSID"]
    F -- Connect Fail / Timeout --> W["Log WARN + Quarantine BSSID\n(session only; press 'M' to re-flash)"]
    D -- Fail --> H

    B -- No --> I{"Stock or remembered\ncustom AP eligible?"}
    I -- Yes --> J["STAGE 1: POST /update bridge\n(auto /forceupdate on mismatch)"]
    J -- OK --> K["Wait reboot into Bridge AP"]
    J -- Fail --> H

    I -- No --> L{"Empty scans >= PromptAfterScans\nor 'M' pressed?"}
    L -- Yes --> M["List Visible Wi-Fi APs\nPick AP + Enter Password"]
    M -- Selected --> J
    M -- Rescan/Auto --> A
    L -- No --> A

    G --> A
    H --> A
    W --> A
    K --> A
```

### Multi-Chip Build & Project Flow

```mermaid
flowchart LR
    SRC["src/main.cpp\nsrc/board_config.h"] --> PIO["platformio.ini\n(esp8285 / esp32 / esp32c3 / esp32s3)"]
    PIO --> EXP["scripts/export_firmware.py"]
    EXP --> BR["firmware/{chip}/bridge/\nota_bridge.bin + .bin.gz"]
    TGT["firmware/{chip}/targets/\n*.bin / *.bin.gz"] --> CONV["auto_conv.ps1"]
    BR --> CONV
    CFG["chips.json\n(per-chip rules & limits)"] --> CONV
    CONV --> LOG["logs/{chip}/\nflashed_log.txt + flashed_bssids.txt"]
```

## Project Structure

Built bridge binaries, target firmwares, and logs are all kept inside this project directory, organized by chip:

```text
ota_bridge/
├── auto_conv.ps1               # Single-file Windows Wi-Fi OTA conveyor
├── fc_flash.ps1                # Single-file STM32/AT32 DFU + Betaflight CLI/MSP flasher
├── fc_flash.cfg.example        # Template configuration for fc_flash.ps1
├── platformio.ini              # Shared settings + per-chip PlatformIO environments
├── chips.json                  # Per-chip limits, flash-mode rules, and timing profiles
├── scripts/
│   └── export_firmware.py      # PlatformIO post-build hook -> firmware/<chip>/bridge/
├── src/
│   ├── board_config.h          # Chip-specific Wi-Fi (ch 1/6/11), OTA, and chip-ID helpers
│   └── main.cpp                # Shared HTTP OTA bridge server
├── tests/
│   ├── Run-Tests.ps1           # Zero-dependency PowerShell 5.1 test runner
│   ├── auto_conv.Tests.ps1     # Unit tests for auto_conv.ps1
│   ├── fc_flash.Tests.ps1      # Unit tests for fc_flash.ps1
│   └── test_export_firmware.py # Python unittest suite for scripts/export_firmware.py
├── firmware/
│   ├── esp8285/
│   │   ├── bridge/             # Auto-exported ota_bridge.bin & ota_bridge.bin.gz
│   │   └── targets/            # Place target ESP8285 .bin or .bin.gz images here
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
    ├── <chip>/                 # flashed_log.txt & flashed_bssids.txt (auto-created)
    └── fc_flash_<ts>.log       # Per-run log created by fc_flash.ps1 (skipped in -DryRun)
```

> Built binaries under `firmware/*/bridge/`, user firmwares under `firmware/*/targets/`, `logs/`, `fc_flash.cfg`, `dfu-util.exe`, and `tools/` are gitignored by default. Copying the project folder with prebuilt `firmware/<chip>/bridge/` files allows running on bench laptops without PlatformIO installed.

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

- `GET /info` — returns JSON with `chip`, `bridgeVersion`, `channel`, `chipId`, `mac`, `sketchSize`, `freeSketchSpace`, `maxOtaSpace`, and `flashSize`.
- `POST /update` — accepts a multipart upload of a raw ESP image (`0xE9`) or, on ESP8266/ESP8285, a gzip-compressed image (`0x1F 0x8B`, blocked on DOUT-required chips unless `X-Allow-Non-Dout` is set).
  - `X-FileSize` *(optional)* — expected HTTP upload size in bytes.
  - `X-MD5` *(optional)* — 32-character hex MD5 (case-insensitive) verified by `Updater` (decompressed image MD5 for gzip).
  - `X-Allow-Non-Dout` *(optional)* — set to `1` or `true` (case-insensitive) to bypass the ESP8285 DOUT (`0x03`) check on raw `.bin` uploads and allow gzip uploads on DOUT-required chips.

## Requirements

- Windows 10/11 with Wi-Fi support (`netsh.exe` and `curl.exe`, both built in)
- PowerShell 5.1+
- [PlatformIO](https://platformio.org/) CLI (`pio`) to build bridge firmware automatically — or prebuilt bridge files inside `firmware/<chip>/bridge/` (or passed via `-BridgeFirmware`)
- Target firmware `.bin` or `.bin.gz` compiled for the selected chip/receiver hardware

## Usage

### Interactive Mode

Drop one or more target `.bin` or `.bin.gz` files into `firmware/<chip>/targets/` (or pick any path on disk), then run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\auto_conv.ps1
```

The script guides you through:

1. Selecting the chip (`esp8285`, `esp32`, `esp32c3`, `esp32s3`, default `esp8285`)
2. Selecting a Wi-Fi adapter (only shown if multiple Wi-Fi adapters are detected)
3. Picking a `.bin` or `.bin.gz` from `firmware/<chip>/targets/`, pasting/dragging any path, or pressing `B` to browse
4. Confirming the Stage 1 Wi-Fi password (`Enter` keeps default `expresslrs`)

If no stock receiver AP matching `-SourcePattern` is found after a few scans (default `3`, configurable via `-PromptAfterScans`), or whenever you press `M` during scanning, the script lists the visible Wi-Fi networks it detected so you can pick one manually (e.g., a custom-named MILELRS AP) and enter its password. Once Stage 1 succeeds on a manually chosen network, that SSID and password are remembered for the rest of the session.

### Non-Interactive / CLI Mode

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\auto_conv.ps1 -Chip esp8285 -TargetSource ".\firmware\esp8285\targets\my_rx.bin.gz"
```

### Dry-Run Scan Mode

```powershell
.\auto_conv.ps1 -ScanOnly -SourcePattern "^(ExpressLRS|MILELRS)"
```

Stop the conveyor at any time with `Ctrl+C`.

## Parameters

| Parameter | Default | Description |
| --- | --- | --- |
| `-Chip` | *(prompted / `esp8285`)* | Chip profile name from `chips.json` |
| `-TargetSource` | *(prompted)* | Path to Stage 2 target `.bin` or `.bin.gz` (auto-decompressed & verified) |
| `-BridgeFirmware` | *(auto-built)* | Optional path to a prebuilt bridge `.bin` or `.bin.gz` |
| `-SourcePattern` | From `chips.json` | Regex matching Stage 1 receiver SSIDs |
| `-IgnorePattern` | *(empty)* | Regex excluding matching Stage 1 SSIDs |
| `-SourcePassword` | `expresslrs` | Wi-Fi password for protected Stage 1 networks |
| `-BridgePrefix` | `RX_OTA_BRIDGE` | SSID prefix for Stage 2 bridge networks |
| `-Stage1Ip` | From `chips.json` (`10.0.0.1`) | HTTP IP address of Stage 1 receivers |
| `-Stage2Ip` | From `chips.json` (`192.168.4.1`) | HTTP IP address of the Stage 2 bridge |
| `-VerifyIp` | Same as `-Stage1Ip` | HTTP IP address used for Stage 3 post-flash alive check |
| `-VerifyPassword` | Same as `-SourcePassword` | Wi-Fi password for the newly flashed receiver AP during Stage 3 |
| `-VerifyTimeoutSec` | `75` | Seconds to wait for the newly flashed receiver AP (press `S` to skip) |
| `-Interface` | *(auto/prompted)* | Windows Wi-Fi adapter name (useful for USB Wi-Fi dongles) |
| `-LogsDir` | `.\logs\<chip>` | Directory for `flashed_log.txt` and `flashed_bssids.txt` |
| `-EbootWaitSec` | From `chips.json` | Seconds to wait for Stage 2 flash copy |
| `-Stage1WaitSec` | From `chips.json` | Seconds to wait for Stage 1 reboot into the bridge |
| `-MaxRetries` | `3` | Consecutive failures per BSSID before cooldown |
| `-FailureCooldownSec` | `45` | Cooldown seconds after hitting `-MaxRetries` |
| `-PromptAfterScans` | `3` | Empty scans before prompting with visible Wi-Fi networks (`0` disables) |
| `-NoManualPrompt` | *(switch)* | Disable interactive manual Wi-Fi picker during scanning |
| `-SkipVerify` | *(switch)* | Skip Stage 3 post-flash Wi-Fi/HTTP alive check |
| `-AllowReflash` | *(switch)* | Allow flashing BSSIDs already listed in `flashed_bssids.txt` |
| `-ForceNonDout` | *(switch)* | Override the ESP8285 DOUT (`0x03`) flash-mode safety block |
| `-ScanOnly` | *(switch)* | Scan and display matching APs without connecting or flashing |

## Safety & Troubleshooting

- **Do not remove power during flash-copy windows** (Stage 1 or Stage 2). Power loss mid-copy can require UART/serial recovery (bridging GPIO0/BOOT to GND on power-up).
- **Cross-chip protection:** Stage 2 checks `chip` in `/info` and refuses to flash if the connected bridge does not match the selected `-Chip`.
- **Stage 1 `/forceupdate` bypass:** Stage 1 automatically confirms ExpressLRS target-mismatch prompts. Use `-ScanOnly` first to verify `-SourcePattern` and `-IgnorePattern`.
- **DOUT safety check (ESP8285):** Non-DOUT target images are blocked by default. Recompile for DOUT rather than using `-ForceNonDout` unless your hardware requires another flash mode.
- **Re-flashing a receiver:** Pass `-AllowReflash` or remove the receiver's BSSID from `logs\<chip>\flashed_bssids.txt`.

## FC Flasher (`fc_flash.ps1`)

A separate single-file script that takes a flight controller in **STM32/AT32 DFU boot mode** (`0483:df11` STM32, `2e3c:df11` AT32) all the way to a configured quad:

1. **DFU Flash:** Converts Intel `.hex` images (filling gaps up to 4 KB with `0xFF` and preserving multi-segment layouts such as external flash at `0x90000000`) into temporary raw `.bin` files in `%TEMP%`, maps each segment to its matching DFU `alt` setting, and flashes via `dfu-util` (`:mass-erase:force` once per alt by default, `:leave` on the final segment).
2. **VCP Wait & Dump Replay:** Waits for the Betaflight USB VCP COM port (`0483:5740` STM32 or `2e3c:*` AT32, verifying it is not stuck in DFU bootloader mode and can actually be opened; prompts to unplug and re-plug the USB cable if needed), replays a **Betaflight dump / `diff all`** through the CLI, and sends `save`.
3. **OSD Replay:** Reconnects after reboot, replays an **OSD CLI** file, and sends `save`.
4. **Accelerometer Calibration:** Connects over MSP v1, checks `MSP_STATUS` (101) to skip safely if no accelerometer is active or the FC is armed, sends `MSP_ACC_CALIBRATION` (205), and reads `MSP_ATTITUDE` (108) to report the resulting roll/pitch.

```mermaid
flowchart TD
    A["Resolve Config & Inputs\n(CLI > fc_flash.cfg > Dialog)"] --> B{"-SkipFlash?"}
    B -- No --> C["Parse .hex / .bin\nExport temp .bin segments"]
    C --> D["Wait DFU (0483:df11 / 2e3c:df11)\nFlash via dfu-util"]
    D --> E["Wait Betaflight VCP COM Port"]
    B -- Yes --> E
    E -- "Stuck in DFU / Port Busy" --> R["Prompt Unplug & Re-plug USB\n(without holding BOOT)"]
    R --> E
    E -- Ready --> F{"Dump file?"}
    F -- Yes --> G["CLI: version check + replay dump + save\nWait reboot"]
    F -- No --> H{"OSD CLI file?"}
    G --> H
    H -- Yes --> I["CLI: replay OSD + save\nWait reboot"]
    H -- No --> J{"-SkipAccCalib?"}
    I --> J
    J -- No --> K["MSP v1: MSP_STATUS ->\nMSP_ACC_CALIBRATION -> MSP_ATTITUDE"]
    J -- Yes --> L["Print Summary & Exit\n(or prompt next FC in -Loop)"]
    K --> L
```

Prerequisites: `scoop install dfu-util` (or drop `dfu-util.exe` into the repo root or `tools\`), a WinUSB driver for the `STM32 BOOTLOADER` device (installable via Zadig or ImpulseRC Driver Fixer), and Betaflight Configurator closed. Keep the FC flat and still when the script reaches the calibration step.

```powershell
# fully pre-configured
.\fc_flash.ps1 -Firmware "C:\fw\betaflight_4.5.4_STM32H743_MATEKH743.hex" -Dump ".\dump.txt" -OsdCli ".\osd.txt"

# pick files via dialogs, flash several FCs in a row
.\fc_flash.ps1 -Loop

# already flashed FC: only dump + OSD + calibration
.\fc_flash.ps1 -SkipFlash -Dump ".\dump.txt" -OsdCli ".\osd.txt"

# show what would happen without touching hardware
.\fc_flash.ps1 -Firmware fw.hex -Dump dump.txt -DryRun -NoDialogs
```

### Config file (`fc_flash.cfg`)

Copy [fc_flash.cfg.example](fc_flash.cfg.example) to `fc_flash.cfg` (gitignored) to pre-define paths and options next to the script (`-Config <file>` loads another one, `-Config none` or `-Config skip` ignores it). Uncomment a line and set a value to fix it; leave it commented (or empty) and the script opens a file picker **only for that path** when run interactively. `Dump = none` (or `skip`) and `OsdCli = none` (or `skip`) skip that stage without a dialog. Booleans accept `true`/`false`, `yes`/`no`, `1`/`0`, or `on`/`off`. Relative paths (including `LogsDir` and `DfuUtil`) are resolved from the config file's folder when set in the config file. Unknown keys log a warning and are ignored. Precedence: **command line > `fc_flash.cfg` > file dialog**.

```ini
Firmware = ..\firmware\betaflight_4.5.4_STM32F405_TARGET.hex
# Dump   = ..\backups\diff_all.txt   <- commented: you will be asked to pick it
OsdCli   = ..\backups\osd.txt
```

Cancel on the dump/OSD dialog = skip that stage.

| Parameter | Default | Description |
| --- | --- | --- |
| `-Config` | `fc_flash.cfg` (if present) | Config file path (`none` or `skip` ignores default `fc_flash.cfg`) |
| `-Firmware` | *(dialog)* | `.hex` or `.bin` firmware |
| `-Dump` / `-OsdCli` | *(dialog)* | CLI text files; `save`/`exit`/comments are filtered, `save` is sent once at the end |
| `-DfuUtil` | auto | Path to `dfu-util.exe` (script dir, `tools\`, `tools\dfu-util\`, `PATH`, Scoop) |
| `-BinAddress` | `0x08000000` | Flash address for raw `.bin` input |
| `-ComPort` | auto | Force a COM port (required in `-SkipFlash` mode if multiple Betaflight VCP ports are connected) |
| `-NoFullErase` | off | Disable full chip erase (`:mass-erase:force`) |
| `-SkipFlash` | off | Skip DFU flashing |
| `-SkipAccCalib` | off | Skip MSP accelerometer calibration |
| `-PromptBeforeCalib` | off | Ask for Enter before calibrating (type `s` to skip) |
| `-NoDialogs` | off | Never open file pickers |
| `-Loop` | off | Repeat for the next FC |
| `-DryRun` | off | Print the plan only (does not touch hardware or create a log file) |
| `-DfuWaitSec` / `-PortWaitSec` / `-ReplugWaitSec` / `-CmdTimeoutMs` | `120` / `35` / `120` / `3000` | Timeouts (`defaults` and `batch end` auto-extend to at least `10000 ms`) |
| `-AccSettleSec` / `-AccCalibWaitMs` | `2` / `2500` | Seconds to wait before accelerometer calibration / ms to wait for sampling and save |
| `-LogsDir` | `.\logs` | Where `fc_flash_<timestamp>.log` is written |

### Behavior & Troubleshooting (`fc_flash.ps1`)

- **Execution policy:** Run with `powershell -ExecutionPolicy Bypass -File .\fc_flash.ps1 ...` if script execution is restricted.
- **DFU driver check:** If Windows detects the DFU device (`STM32 BOOTLOADER`) but `dfu-util` cannot open it after 5 seconds, the script warns you to install WinUSB (via Zadig or ImpulseRC Driver Fixer) and close Betaflight Configurator.
- **Port recovery:** If the FC remains in DFU mode after flashing, or if the COM port cannot be opened (for example, held by Betaflight Configurator, WebSerial, VS Code/PlatformIO, or a slicer), the script prompts you to unplug and re-plug the USB cable without holding BOOT.
- **CLI checks & exit status:** Before replaying a dump, the script compares `version` against the dump header (`# Betaflight / ...`) and warns on target or version mismatch. It tracks `###ERROR`, `Invalid name`, `Invalid value`, `Unknown command`, `Parse error`, and line timeouts, lists them in the summary and log, and exits with code `1` if any CLI error, timeout, or accelerometer calibration failure occurs (in `-Loop` mode it logs the error and prompts for the next FC).
- **MSP calibration warnings:** Calibration is skipped if `MSP_STATUS` reports no accelerometer (`acc_hardware = NONE`) or an armed state. After calibration, the script warns if roll or pitch is more than `5 deg` from level.

## Running Tests

Run the Windows PowerShell 5.1 unit test suite (`auto_conv.Tests.ps1` and `fc_flash.Tests.ps1`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
```

Run the Python unit tests for `scripts/export_firmware.py`:

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```
