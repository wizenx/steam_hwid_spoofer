#include <iostream>
#include <windows.h>

#include "manualmap.h"
#include "profiles.h"
#include "spoofer.h"
#include "utils.h"

int main() {
    std::vector<uint8_t> buffer;
    buffer.assign(spoofer, spoofer + sizeof(spoofer));
    if (buffer.empty() || buffer.size() <= 2 || buffer[0] != 'M' || buffer[1] != 'Z') {
        std::cerr << "[!] error: dll have invalid data or empty\n";
        std::system("pause");
        return 1;
    }

    // Resolve which account is being switched to and load (or create) its
    // persistent HWID profile.  The profile is published via named shared
    // memory so the DLL can pick it up instead of generating random values.
    std::string username = profiles::autologin_user();
    HANDLE ipc_handle = nullptr;
    if (username.empty()) {
        std::cout << "[!] AutoLoginUser not set — DLL will use random HWID values\n";
    } else {
        account_profile profile = profiles::load_or_create(username);
        std::cout << "[*] guid : " << profile.machine_guid       << "\n";
        std::cout << "[*] mac  : " << profile.mac_address        << "\n";
        std::cout << "[*] disk : " << profile.disk_serial        << "\n";
        std::cout << "[*] name : " << profile.pc_name            << "\n";
        std::cout << "[*] gpu  : " << profile.gpu.name           << " (" << profile.gpu.vendor_id << "/" << profile.gpu.device_id << ") " << profile.gpu.vram_mb << "MB\n";
        std::cout << "[*] board: " << profile.board.model        << " — " << profile.board.manufacturer << "\n";
        std::cout << "[*] ram  : " << profile.ram_mb             << "MB\n";
        std::cout << "[*] mon  : " << profile.monitor.width      << "x" << profile.monitor.height << "@" << profile.monitor.refresh << "Hz\n";
        std::cout << "[*] stor : " << profile.storage.ssds       << "x SSD " << profile.storage.ssd_size;
        if (profile.storage.hdds > 0)
            std::cout << ", " << profile.storage.hdds << "x HDD " << profile.storage.hdd_size;
        std::cout << "\n";
        ipc_handle = profiles::publish(profile);
        if (ipc_handle)
            std::cout << "[+] profile published to shared memory\n";
        else
            std::cout << "[!] failed to create shared memory — DLL will use random values\n";
    }

    utils::kill_steam();

    std::cout << "[*] waiting for steam.exe...\n";
    while (!utils::is_process_running("steam.exe")) {
        Sleep(500);
    }
    DWORD targetPid = utils::get_pid("steam.exe");
    std::cout << "[+] steam found! starting inject...\n";

    HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, targetPid);
    if (!hProc || hProc == INVALID_HANDLE_VALUE) {
        std::cerr << "[!] failed to open steam proc with all access. open this process as admin\n";
        if (ipc_handle) CloseHandle(ipc_handle);
        std::system("pause");
        return 1;
    }

    std::cout << "[*] starting inject...\n";
    bool result = ManualMapDll(hProc, buffer.data(), buffer.size(), true, true, true, true);

    if (result)
        std::cout << "[+] success!\n";
    else
        std::cerr << "[!] failed!\n";

    CloseHandle(hProc);

    // Keep shared memory alive until the DLL's MainThread has had time to
    // read it.  The pause below is the natural gate — the mapping is closed
    // when the process exits.
    if (ipc_handle) CloseHandle(ipc_handle);

    std::system("pause");
    return 0;
}
