"""
Verifies that all byte patterns in patterns.h still match the installed
steamclient64.dll.  Run this after any Steam update.

Usage:
    python verify_patterns.py
    python verify_patterns.py "C:\\path\\to\\steamclient64.dll"

Exit code: 0 = all patterns found, 1 = one or more missing.
"""

import os
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

PATTERNS_H = Path(__file__).parent.parent / "hwid_spoofer_steam" / "patterns.h"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def find_steam_dll() -> Path | None:
    """Find steamclient64.dll from the Steam registry key."""
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam")
        steam_path, _ = winreg.QueryValueEx(key, "SteamPath")
        winreg.CloseKey(key)
        p = Path(steam_path) / "steamclient64.dll"
        if p.exists():
            return p
    except Exception:
        pass
    # Common fallback
    fallback = Path(r"C:\Program Files (x86)\Steam\steamclient64.dll")
    if fallback.exists():
        return fallback
    return None


def pe_timestamp(data: bytes) -> int:
    """Return the PE TimeDateStamp field."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    return struct.unpack_from("<I", data, e_lfanew + 8)[0]


def pe_version(data: bytes) -> str:
    """Return FileVersion string from VS_VERSION_INFO, or empty string."""
    marker = b"V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00"
    pos = data.find(marker)
    if pos == -1:
        return ""
    # Fixed info is at offset +6 after the 3-WORD header
    base = pos - 6  # back up to the start of VS_VERSION_INFO block
    # dwSignature at offset 0 from FixedFileInfo (which is at +0x28 from VS_VERSION_INFO)
    fi = base + 0x28
    if fi + 52 > len(data):
        return ""
    sig = struct.unpack_from("<I", data, fi)[0]
    if sig != 0xFEEF04BD:
        return ""
    ms = struct.unpack_from("<I", data, fi + 8)[0]
    ls = struct.unpack_from("<I", data, fi + 12)[0]
    return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"


def parse_pattern(pattern_str: str) -> list[int | None]:
    """Parse 'E8 ? ? ? ? 0F B6' into a list of bytes (None = wildcard)."""
    result = []
    for token in pattern_str.split():
        if token == "?":
            result.append(None)
        else:
            result.append(int(token, 16))
    return result


def scan(data: bytes, pattern: list[int | None]) -> int:
    """Return first offset matching pattern, or -1."""
    plen = len(pattern)
    dlen = len(data)
    for i in range(dlen - plen):
        if all(pb is None or data[i + j] == pb for j, pb in enumerate(pattern)):
            return i
    return -1


def load_patterns_from_header(path: Path) -> dict[str, str]:
    """Extract name → pattern string from patterns.h."""
    text = path.read_text(encoding="utf-8", errors="replace")
    result = {}
    for m in re.finditer(
        r'inline\s+constexpr\s+char\s+(\w+)\s*\[\s*\]\s*=\s*"([^"]+)"', text
    ):
        result[m.group(1)] = m.group(2)
    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    if len(sys.argv) >= 2:
        dll_path = Path(sys.argv[1])
    else:
        dll_path = find_steam_dll()

    if not dll_path or not dll_path.exists():
        print("[-] steamclient64.dll not found. Pass the path as an argument.")
        return 1

    print(f"[*] DLL: {dll_path}")
    data = dll_path.read_bytes()

    ts = pe_timestamp(data)
    ver = pe_version(data)
    dt = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    print(f"[*] PE timestamp : 0x{ts:08X}  ({dt})")
    if ver:
        print(f"[*] File version : {ver}")
    print()

    if not PATTERNS_H.exists():
        print(f"[-] patterns.h not found at {PATTERNS_H}")
        return 1

    patterns = load_patterns_from_header(PATTERNS_H)
    if not patterns:
        print("[-] No patterns found in patterns.h")
        return 1

    all_ok = True
    for name, raw in patterns.items():
        compiled = parse_pattern(raw)
        offset = scan(data, compiled)
        if offset >= 0:
            print(f"  [+] {name:<26} found at 0x{offset:08X}")
        else:
            print(f"  [-] {name:<26} NOT FOUND — needs re-derivation")
            all_ok = False

    print()
    if all_ok:
        print("[+] All patterns match. No action needed.")
    else:
        print("[!] One or more patterns are broken.")
        print("    Open steamclient64.dll in IDA/Ghidra, find FillInMachineIDInfo,")
        print("    follow the call sites for GUID / MAC / disk serial, and update")
        print("    the byte sequences in hwid_spoofer_steam/patterns.h.")

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
