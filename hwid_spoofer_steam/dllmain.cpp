#include <Windows.h>

#include "hooks.h"
#include "profile.h"
#include "utils.h"

#include "xorstr.hpp"

// Must stay in sync with injector/profiles.h spoofer_ipc.
struct spoofer_ipc {
    char    machine_guid[64];
    char    mac_address[24];
    char    disk_serial[48];
    char    pc_name[24];
    char    gpu_name[64];
    char    gpu_vendor_id[12];
    char    gpu_device_id[12];
    int32_t gpu_vram_mb;
    char    board_model[64];
    char    board_manufacturer[64];
    int32_t ram_mb;
    int32_t monitor_width;
    int32_t monitor_height;
    int32_t monitor_refresh;
    int32_t storage_ssds;
    char    storage_ssd_size[16];
    int32_t storage_hdds;
    char    storage_hdd_size[16];
    char    sound_card[64];
    char    display_model[64];
};

DWORD WINAPI MainThread(LPVOID)
{
    utils::initconsole();

    session_profile profile;

    HANDLE h = OpenFileMappingA(FILE_MAP_READ, FALSE, "Local\\WareStoreHWID");
    if (h) {
        const auto* ipc = static_cast<const spoofer_ipc*>(
            MapViewOfFile(h, FILE_MAP_READ, 0, 0, sizeof(spoofer_ipc)));
        if (ipc && ipc->machine_guid[0] != '\0') {
            profile.machine_guid        = ipc->machine_guid;
            profile.mac_address         = ipc->mac_address;
            profile.disk_serial         = ipc->disk_serial;
            profile.pc_name             = ipc->pc_name;
            profile.gpu_name            = ipc->gpu_name;
            profile.gpu_vendor_id       = ipc->gpu_vendor_id;
            profile.gpu_device_id       = ipc->gpu_device_id;
            profile.gpu_vram_mb         = ipc->gpu_vram_mb;
            profile.board_model         = ipc->board_model;
            profile.board_manufacturer  = ipc->board_manufacturer;
            profile.ram_mb              = ipc->ram_mb;
            profile.monitor_width       = ipc->monitor_width;
            profile.monitor_height      = ipc->monitor_height;
            profile.monitor_refresh     = ipc->monitor_refresh;
            profile.storage_ssds        = ipc->storage_ssds;
            profile.storage_ssd_size    = ipc->storage_ssd_size;
            profile.storage_hdds        = ipc->storage_hdds;
            profile.storage_hdd_size    = ipc->storage_hdd_size;
            profile.sound_card          = ipc->sound_card;
            profile.display_model       = ipc->display_model;
            UnmapViewOfFile(ipc);
            utils::logdbg("using persistent HWID profile from injector");
        } else {
            if (ipc) UnmapViewOfFile(ipc);
        }
        CloseHandle(h);
    }

    if (profile.machine_guid.empty()) {
        profile = utils::generate_session_profile();
        utils::logdbg("no injector profile found — using random HWID values");
    }

    utils::logdbg("guid : %s", profile.machine_guid.c_str());
    utils::logdbg("mac  : %s", profile.mac_address.c_str());
    utils::logdbg("disk : %s", profile.disk_serial.c_str());
    utils::logdbg("name : %s", profile.pc_name.c_str());
    utils::logdbg("gpu  : %s (%s / %s) %dMB", profile.gpu_name.c_str(),
        profile.gpu_vendor_id.c_str(), profile.gpu_device_id.c_str(), profile.gpu_vram_mb);
    utils::logdbg("board: %s — %s", profile.board_model.c_str(), profile.board_manufacturer.c_str());
    utils::logdbg("ram  : %dMB", profile.ram_mb);
    utils::logdbg("mon  : %dx%d@%dHz", profile.monitor_width, profile.monitor_height, profile.monitor_refresh);

    hooks::set_session_profile(profile);

    if (!hooks::init())
    {
        MessageBoxA(nullptr, "cant proceed hooks init :(", xorstr_("github.com/wizenx"), MB_OK | MB_ICONINFORMATION);
        return 1;
    }

    return 0;
}

BOOL APIENTRY DllMain(HMODULE module_handle, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(module_handle);

        HANDLE thread = CreateThread(nullptr, 0, MainThread, module_handle, 0, nullptr);
        if (thread != nullptr)
            CloseHandle(thread);
    }

    return TRUE;
}
