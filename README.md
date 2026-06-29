# steam_hwid_spoofer

A Steam Hardware ID spoofer written in C++17. Hooks into `steam.exe` at runtime via manual DLL mapping — no file is dropped on disk.

Steam collects hardware fingerprint data and hashes it into a machine ID sent to Valve servers. This tool intercepts every read path and substitutes randomized (or profile-pinned) values so the hash changes across sessions/accounts.

---

## What is spoofed

| Category | Values |
|---|---|
| **Machine GUID** | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` |
| **MAC address** | Primary NIC MAC (two internal Steam paths) |
| **Disk serial** | Win32_DiskDrive, Win32_PhysicalMedia, MSFT_PhysicalDisk (WMI) |
| **PC hostname** | `tier0_s64.dll!GetLocalHostname` |
| **Motherboard** | Win32_BaseBoard, Win32_ComputerSystem, Win32_ComputerSystemProduct (WMI) + SMBIOS type 1/2 via GetSystemFirmwareTable |
| **GPU** | Win32_VideoController (WMI) + DXGI GetDesc/GetDesc1 (name, VendorId, DeviceId, VRAM) |
| **RAM** | GlobalMemoryStatusEx + Win32_PhysicalMemory (WMI) |
| **Monitor** | Resolution via GetSystemMetrics, EnumDisplaySettingsW/Ex; refresh rate via GetDeviceCaps(VREFRESH) |
| **Storage type/size** | MSFT_PhysicalDisk MediaType (SSD=4/HDD=3) and Size |

---

## Profiles system

Values are **persistent per Steam account** — the same spoofed fingerprint is reused every session for a given account, so the hash sent to Steam is consistent.

- On first run for an account, random values are generated from a hardware pool of real GPU/board/monitor configs and saved to `profiles.json` next to `injector.exe`.
- On subsequent runs, the saved profile is loaded and reused.
- To reset an account to new random hardware: delete its entry from `profiles.json` (or use an external tool that integrates with the repository).

`profiles.json` example entry:

```json
{
    "accountname": {
        "machine_guid": "a3f1c209-84be-4d7a-b2e0-f91c3a7d5b08",
        "mac_address": "5E-FA-68-F2-DD-8E",
        "disk_serial": "0000_0000_0000_0001_6A8E_B6E1_FC5F_9003.",
        "pc_name": "DESKTOP-P4AXEIY",
        "gpu_name": "NVIDIA GeForce RTX 3070",
        "gpu_vendor_id": "0x10de",
        "gpu_device_id": "0x2484",
        "gpu_vram_mb": 8192,
        "board_model": "ROG STRIX B550-F GAMING",
        "board_manufacturer": "ASUSTeK COMPUTER INC.",
        "ram_mb": 16384,
        "monitor_width": 2560,
        "monitor_height": 1440,
        "monitor_refresh": 144,
        "storage_ssds": 1,
        "storage_ssd_size": "1000G",
        "storage_hdds": 0,
        "storage_hdd_size": ""
    }
}
```

---

## How it works

```
injector.exe
  ├── reads Steam AutoLoginUser from registry
  ├── loads/creates profile in profiles.json
  ├── publishes profile to Local\WareStoreHWID (named shared memory)
  └── manually maps hwid_spoofer_steam.dll into steam.exe

hwid_spoofer_steam.dll (inside steam.exe)
  ├── opens Local\WareStoreHWID, reads profile
  ├── installs MinHook hooks on Win32 APIs (GetSystemMetrics, GetDeviceCaps,
  │   GlobalMemoryStatusEx, GetSystemFirmwareTable, EnumDisplaySettingsW/Ex)
  ├── hooks CoCreateInstance → patches IWbemLocator::ConnectServer
  │   → patches IWbemServices::ExecQuery → patches IEnumWbemClassObject::Next
  ├── hooks CreateDXGIFactory* → patches IDXGIAdapter GetDesc/GetDesc1 vtable
  └── waits for LdrDllNotification on steamclient64.dll and tier0_s64.dll,
      then pattern-scans for GUID/MAC/disk-serial/hostname internal functions
```

The machine ID format Steam sends: `GUIDHASH + "BB3" + MACHASH + "FF2" + SERIALHASH + "3B3"` (from `FillInMachineIDInfo` in steamclient64.dll).

---

## Build

**Requirements:** Visual Studio 2022 (v143 toolset), Windows SDK 10.0, x64.

```powershell
# Build DLL + injector in one step (also embeds the compiled DLL into spoofer.h)
powershell -ExecutionPolicy Bypass -File .\update_spoofer.ps1
```

After changing DLL source, always run `update_spoofer.ps1` **twice**: the first run compiles the new DLL; the second embeds it into `injector/spoofer.h` and relinks the injector.

Output: `x64/Release/injector.exe` — self-contained, no separate DLL file needed at runtime.

---

## Hardware pool

`tools/hardware_pool.json` contains real GPU, motherboard, and monitor configurations sourced from the Steam Hardware Survey and PCI IDs database. `tools/build_hardware_pool.py` regenerates it.

---

## Usage

1. Build or use a pre-built `injector.exe`.
2. Place `injector.exe` and `hardware_pool.json` in the same directory. `profiles.json` will be created automatically.
3. Launch Steam, then run `injector.exe` as Administrator.
4. Check the console output for confirmation that all hooks installed.

> **Note:** Because Steam collects hardware data at launch, inject before or immediately after Steam starts. Reinjecting after a fresh Steam launch is needed when switching accounts.
