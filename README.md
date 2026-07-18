# steam_hwid_spoofer

A Steam Hardware ID spoofer written in C++17. Hooks into `steam.exe` at runtime via manual DLL mapping — no file is dropped on disk.

Steam collects hardware fingerprint data and hashes it into a machine ID sent to Valve servers. This tool intercepts every read path and substitutes randomized (or profile-pinned) values so the hash changes across sessions/accounts.

The machine ID format Steam sends internally: `GUIDHASH + "BB3" + MACHASH + "FF2" + SERIALHASH + "3B3"` (from `FillInMachineIDInfo` in `steamclient64.dll`, 1 xref).

---

## What is spoofed

| Category | Method |
|---|---|
| **Machine GUID** | MinHook on pattern-scanned address inside `steamclient64.dll` |
| **MAC address** | Two separate internal Steam paths, both pattern-scanned |
| **Disk serial** | Pattern-scanned path in `steamclient64.dll` + WMI (`Win32_DiskDrive`, `Win32_PhysicalMedia`, `MSFT_PhysicalDisk`) |
| **PC hostname** | `tier0_s64.dll!GetLocalHostname` export hook |
| **Motherboard** | WMI (`Win32_BaseBoard`, `Win32_ComputerSystem`, `Win32_ComputerSystemProduct`) + SMBIOS type 1/2 via `GetSystemFirmwareTable` |
| **GPU** | WMI (`Win32_VideoController`) + DXGI vtable patch (`IDXGIAdapter::GetDesc/GetDesc1` — name, VendorId, DeviceId, VRAM) |
| **RAM** | `GlobalMemoryStatusEx` + WMI (`Win32_PhysicalMemory`) |
| **Monitor resolution** | `GetSystemMetrics` (SM_CXSCREEN, SM_CYSCREEN, SM_CMONITORS, SM_C/XYVIRTUALSCREEN) + `EnumDisplaySettingsW/Ex` |
| **Monitor refresh rate** | `GetDeviceCaps(VREFRESH)` |
| **Storage type / size** | `MSFT_PhysicalDisk` WMI — `MediaType` (SSD=4, HDD=3) and `Size` |
| **Sound card** | WMI (`Win32_SoundDevice`) — `Name`, `Caption`, `Description` |
| **Display model** | WMI (`Win32_DesktopMonitor`) + `EnumDisplayDevicesW` — `Name`/`Caption`/`Description` and monitor `DeviceString` |

---

## Profiles system

Values are **persistent per Steam account** — the same spoofed fingerprint is reused every session for a given account, so the hash sent to Steam stays consistent.

- On first run for an account, random realistic values are drawn from `hardware_pool.json` (GPU, board, RAM, monitor, storage configs) and saved to `profiles.json` next to `injector.exe`.
- On subsequent runs for the same account, the saved profile is loaded and reused.
- To get new random hardware for an account, delete its entry from `profiles.json`.

`profiles.json` entry format:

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
        "board_manufacturer": "ASUSTeK Computer Inc.",
        "ram_mb": 16384,
        "monitor_width": 2560,
        "monitor_height": 1440,
        "monitor_refresh": 144,
        "storage_ssds": 1,
        "storage_ssd_size": "1000G",
        "storage_hdds": 0,
        "storage_hdd_size": "",
        "sound_card": "Realtek High Definition Audio",
        "display_model": "Dell S2721DGF"
    }
}
```

Sizes use vendor notation: `"500G"` = 500 GB, `"1000G"` = 1 TB, `"2T"` = 2 TB.

---

## How it works

```
injector.exe
  ├── reads HKCU\Software\Valve\Steam\AutoLoginUser to identify account
  ├── loads or creates a profile entry in profiles.json
  ├── publishes the profile to a named shared memory region
  └── manually maps hwid_spoofer_steam.dll into steam.exe (no file on disk)

hwid_spoofer_steam.dll (running inside steam.exe)
  ├── opens shared memory, reads the profile
  ├── MinHook: GetSystemMetrics, GetDeviceCaps, GlobalMemoryStatusEx,
  │            GetSystemFirmwareTable, EnumDisplaySettingsW/Ex
  ├── CoCreateInstance hook → IWbemLocator::ConnectServer vtable patch
  │   → IWbemServices::ExecQuery vtable patch
  │   → IEnumWbemClassObject::Next vtable patch  (intercepts all WMI results)
  ├── CreateDXGIFactory/1/2 hooks → IDXGIAdapter GetDesc/GetDesc1 vtable patch
  │   → IDXGIFactory EnumAdapters/EnumAdapters1 vtable patch (per COM class)
  └── LdrRegisterDllNotification: waits for steamclient64.dll and tier0_s64.dll
      to load, then pattern-scans for GUID / MAC / disk-serial / hostname fns
```

---

## Build

**Requirements:** Visual Studio 2022 (v143 toolset), Windows SDK 10.0, x64.

```powershell
# One-step: compile DLL + embed into injector + rebuild injector
powershell -ExecutionPolicy Bypass -File .\update_spoofer.ps1
```

> **Two-pass rule:** after changing DLL source, run `update_spoofer.ps1` **twice**.
> - Pass 1: compiles the new DLL (`hwid_spoofer_steam.dll`).
> - Pass 2: reads the new DLL, writes it into `injector/spoofer.h` as a byte array, relinks `injector.exe`.
>
> The injector embeds the DLL entirely in memory — no separate `.dll` file is needed at runtime.

Output: `x64/Release/injector.exe`

---

## Hardware pool

`tools/hardware_pool.json` is the source of randomized-but-realistic profile values. It contains:

| Section | Content |
|---|---|
| `gpus` | NVIDIA and AMD desktop GPUs — name, PCI vendor/device ID, VRAM |
| `boards` | Real motherboards from ASUS/MSI/Gigabyte/ASRock — model + manufacturer |
| `ram_mb` | Common RAM totals seen in the Steam Hardware Survey |
| `monitors` | Resolution + refresh combinations from the Steam Hardware Survey |
| `storage` | SSD/HDD count and size combinations |
| `sound_cards` | Common Windows audio device names |
| `display_models` | Real monitor model names from popular consumer brands (ASUS, Dell, LG, Samsung, Acer, BenQ, HP, MSI, ViewSonic, Philips, Iiyama, AOC) |

GPU entries come from the [PCI IDs database](https://pci-ids.ucw.cz/) filtered to device ID ranges that match real desktop cards. Boards are hand-curated from popular consumer models.

### Regenerating hardware_pool.json

```bash
cd tools
python build_hardware_pool.py
```

This fetches the latest PCI IDs list (~4 MB download) and rebuilds `hardware_pool.json` in place. Requires Python 3 and internet access. Run this when you want updated GPU entries or to add new boards/configs (edit `build_hardware_pool.py` directly to add entries to the board, monitor, or storage pools).

After regenerating, copy `hardware_pool.json` next to `injector.exe` before running.

---

## Usage

1. Build with `update_spoofer.ps1` (run twice if you changed source).
2. Place `injector.exe` and `hardware_pool.json` in the same directory. `profiles.json` is created automatically on first run.
3. Start Steam, then immediately run `injector.exe` as Administrator.
4. The console shows which hooks installed. Wait for the `[+]` confirmation lines before launching any game.

---

## Known limitations

### Display model spoofing — unknown if Steam actually reads this

It's unclear whether Steam reads monitor model names at all, or uses them in any fingerprint. `Win32_DesktopMonitor` and `EnumDisplayDevicesW` are hooked and will return the spoofed model if Steam ever queries them, but there's no confirmed evidence that this data contributes to the machine ID or ban detection. Included anyway — better safe than sorry.

### Monitor Refresh Rate shows real value in Steam System Info

`GetDeviceCaps(VREFRESH)` and `EnumDisplaySettingsExW` are hooked and fire correctly, but Steam's System Info still reports the real refresh rate. Steam reads and caches display mode information (via its own D3D initialization path) before or during injection, and the cached value is what gets displayed. The hook intercepts all future calls from that point onward but cannot retroactively change what was already read.

### Number of Logical Video Cards shows real count in Steam System Info

Patching `IDXGIFactory::EnumAdapters` and `IDXGIFactory1::EnumAdapters1` causes DXGI enumeration to return at most 1 adapter for all factory types. However, Steam's System Info card count appears to come from a value populated before injection reaches the relevant code path, so the displayed count doesn't change.

### Win32_DiskDrive size=0 for physical disks beyond the first

The profile's `storage_ssd_size` applies to disk index 0. Any additional physical disks (beyond what the profile describes) receive `Size=0` because the real size can't be known without querying the hardware — which would leak the true value. Steam reads SSD/HDD counts from `MSFT_PhysicalDisk` (which is correctly spoofed), so the storage counts in System Info are accurate; the `Size=0` entries are filtered out by Steam.

### Pattern signatures break on Steam updates

The GUID, MAC address, and disk serial hooks rely on byte patterns scanned against `steamclient64.dll`. Valve updates this DLL frequently. If spoofed values stop appearing after a Steam update, the patterns in `hwid_spoofer_steam/patterns.h` need to be re-derived via xref analysis (`FillInMachineIDInfo` → follow the three call sites).

**Quick check after a Steam update:**

```
python tools/verify_patterns.py
```

Reports which patterns still match and which need re-derivation. The current patterns were verified against `steamclient64.dll` 10.77.20.88 (2026-06-24). `patterns.h` has a comment with the last verified version.
