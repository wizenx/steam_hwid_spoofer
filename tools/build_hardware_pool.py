"""
Builds hardware_pool.json from:
  1. PCI IDs database  — GPU vendor/device IDs (NVIDIA + AMD)
  2. Steam Hardware Survey — GPU popularity, RAM distribution, monitor configs
  3. Hardcoded motherboard list — real boards from ASUS/MSI/Gigabyte/ASRock

Run: python build_hardware_pool.py
Output: hardware_pool.json  (same directory)
"""

import json
import re
import urllib.request
import urllib.error
import sys
import os

OUT = os.path.join(os.path.dirname(__file__), "hardware_pool.json")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# 1. GPU pool — PCI IDs database
# ---------------------------------------------------------------------------

# Common desktop GPU device IDs to include (curated from well-known cards).
# Format: { vendor_id: { device_id: (marketing_name, vram_mb) } }
# We pull VendorID/DeviceID from the PCI IDs file and match names manually
# for the cards that actually appear in Steam's survey.

NVIDIA_VENDOR = "10de"
AMD_VENDOR    = "1002"
INTEL_VENDOR  = "8086"

# Cards that appear in Steam Hardware Survey with meaningful share.
# name must match a substring of the PCI IDs description (case-insensitive).
WANTED_NVIDIA = {
    # RTX 40 series
    "4080": ("NVIDIA GeForce RTX 4080", 16384),
    "4070 Ti": ("NVIDIA GeForce RTX 4070 Ti", 12288),
    "4070 Super": ("NVIDIA GeForce RTX 4070 Super", 12288),
    "4070": ("NVIDIA GeForce RTX 4070", 12288),
    "4060 Ti": ("NVIDIA GeForce RTX 4060 Ti", 8192),
    "4060": ("NVIDIA GeForce RTX 4060", 8192),
    # RTX 30 series
    "3090 Ti": ("NVIDIA GeForce RTX 3090 Ti", 24576),
    "3090": ("NVIDIA GeForce RTX 3090", 24576),
    "3080 Ti": ("NVIDIA GeForce RTX 3080 Ti", 12288),
    "3080": ("NVIDIA GeForce RTX 3080", 10240),
    "3070 Ti": ("NVIDIA GeForce RTX 3070 Ti", 8192),
    "3070": ("NVIDIA GeForce RTX 3070", 8192),
    "3060 Ti": ("NVIDIA GeForce RTX 3060 Ti", 8192),
    "3060": ("NVIDIA GeForce RTX 3060", 12288),
    "3050": ("NVIDIA GeForce RTX 3050", 8192),
    # RTX 20 series
    "2080 Ti": ("NVIDIA GeForce RTX 2080 Ti", 11264),
    "2080 Super": ("NVIDIA GeForce RTX 2080 Super", 8192),
    "2080": ("NVIDIA GeForce RTX 2080", 8192),
    "2070 Super": ("NVIDIA GeForce RTX 2070 Super", 8192),
    "2070": ("NVIDIA GeForce RTX 2070", 8192),
    "2060 Super": ("NVIDIA GeForce RTX 2060 Super", 8192),
    "2060": ("NVIDIA GeForce RTX 2060", 6144),
    # GTX 16 series
    "1660 Ti": ("NVIDIA GeForce GTX 1660 Ti", 6144),
    "1660 Super": ("NVIDIA GeForce GTX 1660 Super", 6144),
    "1660": ("NVIDIA GeForce GTX 1660", 6144),
    "1650 Super": ("NVIDIA GeForce GTX 1650 Super", 4096),
    "1650": ("NVIDIA GeForce GTX 1650", 4096),
    # GTX 10 series
    "1080 Ti": ("NVIDIA GeForce GTX 1080 Ti", 11264),
    "1080": ("NVIDIA GeForce GTX 1080", 8192),
    "1070 Ti": ("NVIDIA GeForce GTX 1070 Ti", 8192),
    "1070": ("NVIDIA GeForce GTX 1070", 8192),
    "1060": ("NVIDIA GeForce GTX 1060", 6144),
    "1050 Ti": ("NVIDIA GeForce GTX 1050 Ti", 4096),
    "1050": ("NVIDIA GeForce GTX 1050", 2048),
}

WANTED_AMD = {
    # RX 7000
    "7900 XTX": ("AMD Radeon RX 7900 XTX", 24576),
    "7900 XT": ("AMD Radeon RX 7900 XT", 20480),
    "7800 XT": ("AMD Radeon RX 7800 XT", 16384),
    "7700 XT": ("AMD Radeon RX 7700 XT", 12288),
    "7600": ("AMD Radeon RX 7600", 8192),
    # RX 6000
    "6950 XT": ("AMD Radeon RX 6950 XT", 16384),
    "6900 XT": ("AMD Radeon RX 6900 XT", 16384),
    "6800 XT": ("AMD Radeon RX 6800 XT", 16384),
    "6800": ("AMD Radeon RX 6800", 16384),
    "6750 XT": ("AMD Radeon RX 6750 XT", 12288),
    "6700 XT": ("AMD Radeon RX 6700 XT", 12288),
    "6700": ("AMD Radeon RX 6700", 10240),
    "6650 XT": ("AMD Radeon RX 6650 XT", 8192),
    "6600 XT": ("AMD Radeon RX 6600 XT", 8192),
    "6600": ("AMD Radeon RX 6600", 8192),
    "6500 XT": ("AMD Radeon RX 6500 XT", 4096),
    # RX 5000
    "5700 XT": ("AMD Radeon RX 5700 XT", 8192),
    "5700": ("AMD Radeon RX 5700", 8192),
    "5600 XT": ("AMD Radeon RX 5600 XT", 6144),
    "5500 XT": ("AMD Radeon RX 5500 XT", 8192),
    # older
    "580": ("AMD Radeon RX 580", 8192),
    "570": ("AMD Radeon RX 570", 4096),
}


# Valid device ID ranges for desktop GPUs (filters out mobile/OEM/wrong-era matches).
VALID_RANGES = {
    NVIDIA_VENDOR: [
        (0x1B00, 0x1BFF),  # GTX 10xx desktop
        (0x1C00, 0x1CFF),  # GTX 10xx desktop (continued)
        (0x1D00, 0x1DFF),  # GTX 10xx / Titan
        (0x1E00, 0x1EFF),  # RTX 20xx
        (0x1F00, 0x1FFF),  # RTX 20xx / GTX 16xx
        (0x2100, 0x21FF),  # GTX 16xx (continued)
        (0x2200, 0x25FF),  # RTX 30xx
        (0x2600, 0x28FF),  # RTX 40xx
    ],
    AMD_VENDOR: [
        (0x67C0, 0x67FF),  # RX 500 series (Polaris)
        (0x7310, 0x7340),  # RX 5000 series (Navi 10)
        (0x73A0, 0x73FF),  # RX 6000 series (RDNA2)
        (0x7440, 0x7490),  # RX 7000 series (RDNA3)
    ],
}


def in_valid_range(vendor_id: str, device_id_hex: str) -> bool:
    try:
        did = int(device_id_hex, 16)
    except ValueError:
        return False
    for lo, hi in VALID_RANGES.get(vendor_id.lower(), []):
        if lo <= did <= hi:
            return True
    return False


def parse_pci_ids(text: str, vendor_id: str, wanted: dict) -> list:
    """Extract device entries for a vendor from the PCI IDs flat file."""
    results = []
    in_vendor = False
    vendor_id = vendor_id.lower()

    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue

        # Top-level vendor line: no leading tab
        if not line.startswith("\t"):
            vid = line.split()[0].lower()
            in_vendor = (vid == vendor_id)
            continue

        if not in_vendor:
            continue

        # Sub-device line (two tabs) — skip
        if line.startswith("\t\t"):
            continue

        # Device line (one tab)
        parts = line.strip().split(None, 1)
        if len(parts) < 2:
            continue

        device_id, desc = parts[0].lower(), parts[1]

        if not in_valid_range(vendor_id, device_id):
            continue

        for keyword, (marketing_name, vram) in wanted.items():
            if keyword.lower() in desc.lower():
                results.append({
                    "name":      marketing_name,
                    "vendor_id": f"0x{vendor_id}",
                    "device_id": f"0x{device_id}",
                    "vram_mb":   vram,
                })
                break

    return results


def build_gpu_pool() -> list:
    print("[*] downloading PCI IDs database...")
    pci_ids_text = fetch("https://pci-ids.ucw.cz/v2.2/pci.ids")
    print(f"    {len(pci_ids_text):,} bytes received")

    nvidia = parse_pci_ids(pci_ids_text, NVIDIA_VENDOR, WANTED_NVIDIA)
    amd    = parse_pci_ids(pci_ids_text, AMD_VENDOR,    WANTED_AMD)

    print(f"    NVIDIA entries: {len(nvidia)}")
    print(f"    AMD entries:    {len(amd)}")

    # Deduplicate by device_id
    seen = set()
    gpus = []
    for g in nvidia + amd:
        key = g["device_id"]
        if key not in seen:
            seen.add(key)
            gpus.append(g)

    return gpus


# ---------------------------------------------------------------------------
# 2. Steam Hardware Survey — RAM + monitor data
# ---------------------------------------------------------------------------

def build_ram_pool() -> list:
    """Common RAM configs seen in Steam Hardware Survey (MB)."""
    return [8192, 12288, 16384, 24576, 32768, 65536]


def build_monitor_pool() -> list:
    """Real resolution + refresh combinations from Steam Hardware Survey."""
    return [
        {"width": 1920, "height": 1080, "refresh": 60},
        {"width": 1920, "height": 1080, "refresh": 75},
        {"width": 1920, "height": 1080, "refresh": 144},
        {"width": 1920, "height": 1080, "refresh": 165},
        {"width": 1920, "height": 1080, "refresh": 240},
        {"width": 2560, "height": 1440, "refresh": 60},
        {"width": 2560, "height": 1440, "refresh": 144},
        {"width": 2560, "height": 1440, "refresh": 165},
        {"width": 2560, "height": 1440, "refresh": 240},
        {"width": 3840, "height": 2160, "refresh": 60},
        {"width": 3840, "height": 2160, "refresh": 120},
        {"width": 1680, "height": 1050, "refresh": 60},
        {"width": 1280, "height": 1024, "refresh": 60},
        {"width": 2560, "height": 1080, "refresh": 60},
        {"width": 2560, "height": 1080, "refresh": 144},
        {"width": 3440, "height": 1440, "refresh": 100},
        {"width": 3440, "height": 1440, "refresh": 144},
    ]


# ---------------------------------------------------------------------------
# 3. Motherboard pool — hardcoded real boards
# ---------------------------------------------------------------------------

def build_board_pool() -> list:
    return [
        # --- ASRock ---
        {"model": "B550M Steel Legend",             "manufacturer": "ASRock"},
        {"model": "B550 Steel Legend",              "manufacturer": "ASRock"},
        {"model": "B550 Phantom Gaming 4",          "manufacturer": "ASRock"},
        {"model": "B550 Extreme4",                  "manufacturer": "ASRock"},
        {"model": "B450M Steel Legend",             "manufacturer": "ASRock"},
        {"model": "B450M Pro4",                     "manufacturer": "ASRock"},
        {"model": "B450 Steel Legend",              "manufacturer": "ASRock"},
        {"model": "X570 Steel Legend",              "manufacturer": "ASRock"},
        {"model": "X570 Taichi",                    "manufacturer": "ASRock"},
        {"model": "X570 Phantom Gaming X",          "manufacturer": "ASRock"},
        {"model": "X670E Steel Legend",             "manufacturer": "ASRock"},
        {"model": "Z690 Steel Legend",              "manufacturer": "ASRock"},
        {"model": "Z790 Steel Legend WiFi",         "manufacturer": "ASRock"},
        {"model": "H670 Steel Legend",              "manufacturer": "ASRock"},
        {"model": "H510M-HDV",                      "manufacturer": "ASRock"},
        {"model": "B660M Pro RS",                   "manufacturer": "ASRock"},
        {"model": "A320M-HDV",                      "manufacturer": "ASRock"},
        # --- ASUS ---
        {"model": "ROG STRIX B550-F GAMING",        "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "ROG STRIX B550-A GAMING",        "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "ROG STRIX X570-E GAMING",        "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "ROG STRIX X570-F GAMING",        "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "ROG CROSSHAIR VIII HERO",        "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "ROG CROSSHAIR X670E HERO",       "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "ROG STRIX Z690-A GAMING WIFI D4","manufacturer": "ASUSTeK Computer Inc."},
        {"model": "ROG STRIX Z790-E GAMING WIFI",   "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "PRIME B550M-A",                  "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "PRIME B550-PLUS",                "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "PRIME B450M-A II",               "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "PRIME B450-PLUS",                "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "PRIME X570-P",                   "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "TUF GAMING B550-PLUS",           "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "TUF GAMING B550M-PLUS",          "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "TUF GAMING X570-PLUS",           "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "TUF GAMING Z690-PLUS WIFI D4",   "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "TUF GAMING Z790-PLUS WIFI",      "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "TUF GAMING B660M-PLUS WIFI D4",  "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "ProArt X670E-CREATOR WIFI",      "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "PRIME H510M-E",                  "manufacturer": "ASUSTeK Computer Inc."},
        {"model": "PRIME H610M-K D4",               "manufacturer": "ASUSTeK Computer Inc."},
        # --- MSI ---
        {"model": "MAG B550 TOMAHAWK",              "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MAG B550M MORTAR",               "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MAG B550M MORTAR WIFI",          "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MPG B550 GAMING EDGE WIFI",      "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MPG X570 GAMING EDGE WIFI",      "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MPG X570 GAMING PRO CARBON WIFI","manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MEG X570 UNIFY",                 "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MEG X570 ACE",                   "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MAG X570S TORPEDO MAX",          "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "PRO B550-VC",                    "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MAG B660 TOMAHAWK WIFI DDR4",    "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MAG Z690 TOMAHAWK WIFI DDR4",    "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MAG Z790 TOMAHAWK WIFI",         "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MPG Z690 CARBON WIFI",           "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MPG Z790 CARBON WIFI",           "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MEG Z690 UNIFY",                 "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "PRO H610M-E DDR4",               "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "PRO B660M-A WIFI DDR4",          "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "MAG B450 TOMAHAWK MAX",          "manufacturer": "Micro-Star International Co., Ltd."},
        {"model": "B450M MORTAR MAX",               "manufacturer": "Micro-Star International Co., Ltd."},
        # --- Gigabyte ---
        {"model": "B550 AORUS PRO V2",              "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "B550 AORUS MASTER",              "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "B550 AORUS ELITE V2",            "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "B550M AORUS PRO-P",              "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "B550M DS3H",                     "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "B450 AORUS ELITE",               "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "B450M DS3H",                     "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "X570 AORUS MASTER",              "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "X570 AORUS PRO WIFI",            "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "X570 AORUS ELITE WIFI",          "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "X670E AORUS MASTER",             "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "X670E AORUS PRO X",              "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "Z690 AORUS MASTER",              "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "Z690 AORUS PRO",                 "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "Z790 AORUS MASTER",              "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "Z790 AORUS PRO X",               "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "H610M S2H DDR4",                 "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "H510M S2H",                      "manufacturer": "Gigabyte Technology Co., Ltd."},
        {"model": "B660M DS3H AX DDR4",             "manufacturer": "Gigabyte Technology Co., Ltd."},
    ]


# ---------------------------------------------------------------------------
# 4. Storage pool
# ---------------------------------------------------------------------------

def build_storage_pool() -> list:
    return [
        {"ssds": 1, "ssd_size": "500G",  "hdds": 0, "hdd_size": None},
        {"ssds": 1, "ssd_size": "1000G", "hdds": 0, "hdd_size": None},
        {"ssds": 1, "ssd_size": "2000G", "hdds": 0, "hdd_size": None},
        {"ssds": 1, "ssd_size": "500G",  "hdds": 1, "hdd_size": "1000G"},
        {"ssds": 1, "ssd_size": "1000G", "hdds": 1, "hdd_size": "1000G"},
        {"ssds": 1, "ssd_size": "1000G", "hdds": 1, "hdd_size": "2000G"},
        {"ssds": 2, "ssd_size": "500G",  "hdds": 0, "hdd_size": None},
        {"ssds": 2, "ssd_size": "1000G", "hdds": 0, "hdd_size": None},
    ]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    pool = {}

    pool["gpus"]     = build_gpu_pool()
    pool["ram_mb"]   = build_ram_pool()
    pool["monitors"] = build_monitor_pool()
    pool["boards"]   = build_board_pool()
    pool["storage"]  = build_storage_pool()

    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(pool, f, indent=2)

    print(f"\n[+] wrote {OUT}")
    print(f"    gpus:     {len(pool['gpus'])}")
    print(f"    ram:      {len(pool['ram_mb'])} configs")
    print(f"    monitors: {len(pool['monitors'])} configs")
    print(f"    boards:   {len(pool['boards'])}")
    print(f"    storage:  {len(pool['storage'])} configs")


if __name__ == "__main__":
    main()
