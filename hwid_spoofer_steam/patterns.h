#pragma once

// Last verified against steamclient64.dll 10.77.20.88 (PE timestamp 0x6A3C67C9, 2026-06-24)
// After a Steam update, run: python tools/verify_patterns.py
namespace patterns
{
	inline constexpr char machine_guid_call[] = "E8 ? ? ? ? 0F B6 4D ? 84 C0"; // string: SOFTWARE\\Microsoft\\Cryptography
	inline constexpr char mac_address_call[] = "E8 ? ? ? ? 4C 8B A4 24 ? ? ? ? 85 C0"; // string: System\\CurrentControlSet\\Control\\Class
	
	inline constexpr char mac_address_call_2[] = "E8 ? ? ? ? 85 C0 74 ? 48 85 DB 74 ? 48 83 7C 24";  // xref: FillInMachineIDInfo() -> second MAC address helper call,
	// mac_address_call_2 - string: FillInMachineIDInfo()
	// if ((uint32_t)sub_138E57E10(&v17) && (v13 = sub_138E580E0(&v17, 1)) != 0)
	// ex: sub_138E57E10 (first mac address call), sub_138E580E0 (2 mac address call).
	// {
	//     if (a3)
	//     {
	//         if (v17 || v18)
	//             *a3 = 7;
	//         else
	//             *a3 = 8;
	//     }
	//
	//     if (a4)
	//         *a4 = v13;
	// }

	inline constexpr char disk_serial_call[] = "E8 ? ? ? ? 48 8B B4 24 ? ? ? ? 48 8B 9C 24 ? ? ? ? 84 C0"; // string: SELECT * FROM Win32_DiskPartition
} 