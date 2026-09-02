#pragma once
#include <Windows.h>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <random>
#include <sstream>
#include <string>
#include <vector>

// Fixed-size layout written to Local\WareStoreHWID shared memory.
// Keep in sync with dllmain.cpp's spoofer_ipc.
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

struct hw_gpu     { std::string name, vendor_id, device_id; int vram_mb = 0; };
struct hw_board   { std::string model, manufacturer; };
struct hw_monitor { int width = 0, height = 0, refresh = 0; };
struct hw_storage { int ssds = 0; std::string ssd_size; int hdds = 0; std::string hdd_size; };

struct account_profile {
    std::string machine_guid;
    std::string mac_address;
    std::string disk_serial;
    std::string pc_name;
    hw_gpu      gpu;
    hw_board    board;
    int         ram_mb = 0;
    hw_monitor  monitor;
    hw_storage  storage;
    std::string sound_card;
    std::string display_model;
};

namespace profiles {

// --- RNG ---

static std::mt19937 make_rng() {
    std::random_device rd;
    return std::mt19937(rd());
}

// --- random base HWID generators ---

static std::string rand_guid() {
    static constexpr char hex[] = "0123456789abcdef";
    auto eng = make_rng();
    std::uniform_int_distribution<> d(0, 15);
    std::string g = "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx";
    for (char& c : g) {
        if (c == 'x') c = hex[d(eng)];
        else if (c == 'y') c = hex[(d(eng) & 3) | 8];
    }
    return g;
}

static std::string rand_mac() {
    auto eng = make_rng();
    std::uniform_int_distribution<> d(0, 255);
    std::array<uint8_t, 6> m;
    for (auto& b : m) b = static_cast<uint8_t>(d(eng));
    m[0] = (m[0] & 0xFC) | 0x02;
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02X-%02X-%02X-%02X-%02X-%02X",
        m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

static std::string rand_disk() {
    static constexpr char hex[] = "0123456789ABCDEF";
    auto eng = make_rng();
    std::uniform_int_distribution<> d(0, 15);
    std::string s = "0000_0000_0000_0001_xxxx_xxxx_xxxx_xxxx.";
    for (char& c : s)
        if (c == 'x') c = hex[d(eng)];
    return s;
}

static std::string rand_pc_name() {
    static constexpr char alnum[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    auto eng = make_rng();
    std::uniform_int_distribution<> d(0, static_cast<int>(sizeof(alnum)) - 2);
    std::string name = "DESKTOP-";
    for (int i = 0; i < 7; ++i) name += alnum[d(eng)];
    return name;
}

// --- minimal JSON helpers ---

static std::string read_file(const std::string& path) {
    std::ifstream f(path);
    if (!f.is_open()) return {};
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

static std::string json_str(const std::string& json, const std::string& key) {
    auto p = json.find("\"" + key + "\"");
    if (p == std::string::npos) return {};
    p = json.find(':', p);
    if (p == std::string::npos) return {};
    p = json.find('"', p);
    if (p == std::string::npos) return {};
    ++p;
    auto e = json.find('"', p);
    if (e == std::string::npos) return {};
    return json.substr(p, e - p);
}

static int json_int(const std::string& json, const std::string& key) {
    auto p = json.find("\"" + key + "\"");
    if (p == std::string::npos) return 0;
    p = json.find(':', p);
    if (p == std::string::npos) return 0;
    ++p;
    while (p < json.size() && (json[p] == ' ' || json[p] == '\t')) ++p;
    if (p >= json.size() || !std::isdigit(static_cast<unsigned char>(json[p]))) return 0;
    return std::stoi(json.substr(p));
}

static std::vector<std::string> json_array_objects(const std::string& json, const std::string& key) {
    std::vector<std::string> result;
    auto p = json.find("\"" + key + "\"");
    if (p == std::string::npos) return result;
    p = json.find('[', p);
    if (p == std::string::npos) return result;
    ++p;
    while (p < json.size()) {
        while (p < json.size() && std::strchr(" \t\r\n,", json[p])) ++p;
        if (p >= json.size() || json[p] == ']') break;
        if (json[p] == '{') {
            int depth = 0;
            size_t start = p;
            for (size_t i = p; i < json.size(); ++i) {
                if (json[i] == '{') ++depth;
                else if (json[i] == '}' && --depth == 0) {
                    result.push_back(json.substr(start, i - start + 1));
                    p = i + 1;
                    break;
                }
            }
        } else { ++p; }
    }
    return result;
}

static std::vector<std::string> json_array_strings(const std::string& json, const std::string& key) {
    std::vector<std::string> result;
    auto p = json.find("\"" + key + "\"");
    if (p == std::string::npos) return result;
    p = json.find('[', p);
    if (p == std::string::npos) return result;
    ++p;
    while (p < json.size()) {
        while (p < json.size() && std::strchr(" \t\r\n,", json[p])) ++p;
        if (p >= json.size() || json[p] == ']') break;
        if (json[p] == '"') {
            ++p;
            auto e = json.find('"', p);
            if (e == std::string::npos) break;
            result.push_back(json.substr(p, e - p));
            p = e + 1;
        } else { ++p; }
    }
    return result;
}

static std::vector<int> json_array_ints(const std::string& json, const std::string& key) {
    std::vector<int> result;
    auto p = json.find("\"" + key + "\"");
    if (p == std::string::npos) return result;
    p = json.find('[', p);
    if (p == std::string::npos) return result;
    ++p;
    while (p < json.size()) {
        while (p < json.size() && std::strchr(" \t\r\n,", json[p])) ++p;
        if (p >= json.size() || json[p] == ']') break;
        if (std::isdigit(static_cast<unsigned char>(json[p]))) {
            result.push_back(std::stoi(json.substr(p)));
            while (p < json.size() && std::isdigit(static_cast<unsigned char>(json[p]))) ++p;
        } else { ++p; }
    }
    return result;
}

// --- hardware pool ---

struct hw_pool {
    std::vector<hw_gpu>     gpus;
    std::vector<hw_board>   boards;
    std::vector<int>        ram_mb;
    std::vector<hw_monitor> monitors;
    std::vector<hw_storage> storage;
    std::vector<std::string> sound_cards;
    std::vector<std::string> display_models;
    bool empty() const { return gpus.empty() && boards.empty(); }
};

static std::string pool_json_path() {
    char buf[MAX_PATH];
    GetModuleFileNameA(nullptr, buf, MAX_PATH);
    return (std::filesystem::path(buf).parent_path() / "hardware_pool.json").string();
}

static hw_pool load_pool() {
    hw_pool pool;
    std::string json = read_file(pool_json_path());
    if (json.empty()) return pool;

    for (const auto& obj : json_array_objects(json, "gpus")) {
        hw_gpu g;
        g.name      = json_str(obj, "name");
        g.vendor_id = json_str(obj, "vendor_id");
        g.device_id = json_str(obj, "device_id");
        g.vram_mb   = json_int(obj, "vram_mb");
        if (!g.name.empty()) pool.gpus.push_back(g);
    }
    for (const auto& obj : json_array_objects(json, "boards")) {
        hw_board b;
        b.model        = json_str(obj, "model");
        b.manufacturer = json_str(obj, "manufacturer");
        if (!b.model.empty()) pool.boards.push_back(b);
    }
    pool.ram_mb = json_array_ints(json, "ram_mb");
    for (const auto& obj : json_array_objects(json, "monitors")) {
        hw_monitor m;
        m.width   = json_int(obj, "width");
        m.height  = json_int(obj, "height");
        m.refresh = json_int(obj, "refresh");
        if (m.width > 0) pool.monitors.push_back(m);
    }
    for (const auto& obj : json_array_objects(json, "storage")) {
        hw_storage s;
        s.ssds     = json_int(obj, "ssds");
        s.ssd_size = json_str(obj, "ssd_size");
        s.hdds     = json_int(obj, "hdds");
        s.hdd_size = json_str(obj, "hdd_size");
        pool.storage.push_back(s);
    }
    pool.sound_cards    = json_array_strings(json, "sound_cards");
    pool.display_models = json_array_strings(json, "display_models");
    return pool;
}

template<typename T>
static const T& pool_pick(const std::vector<T>& v, std::mt19937& eng) {
    std::uniform_int_distribution<size_t> d(0, v.size() - 1);
    return v[d(eng)];
}

// --- profiles.json ---

using ProfileMap = std::map<std::string, account_profile>;

static ProfileMap load_all(const std::string& path) {
    ProfileMap result;
    std::string json = read_file(path);
    if (json.empty()) return result;

    auto outer = json.find('{');
    if (outer == std::string::npos) return result;
    size_t pos = outer + 1;

    while (pos < json.size()) {
        auto kstart = json.find('"', pos);
        if (kstart == std::string::npos) break;
        auto kend = json.find('"', kstart + 1);
        if (kend == std::string::npos) break;

        size_t after = kend + 1;
        while (after < json.size() && (json[after] == ' ' || json[after] == '\t')) ++after;
        if (after >= json.size() || json[after] != ':') { pos = kend + 1; continue; }

        std::string key = json.substr(kstart + 1, kend - kstart - 1);
        auto open = json.find('{', after);
        if (open == std::string::npos) break;

        int depth = 0;
        size_t close = open;
        for (size_t i = open; i < json.size(); ++i) {
            if (json[i] == '{') ++depth;
            else if (json[i] == '}' && --depth == 0) { close = i; break; }
        }

        std::string block = json.substr(open, close - open + 1);
        account_profile p;
        p.machine_guid          = json_str(block, "machine_guid");
        p.mac_address           = json_str(block, "mac_address");
        p.disk_serial           = json_str(block, "disk_serial");
        p.pc_name               = json_str(block, "pc_name");
        p.gpu.name              = json_str(block, "gpu_name");
        p.gpu.vendor_id         = json_str(block, "gpu_vendor_id");
        p.gpu.device_id         = json_str(block, "gpu_device_id");
        p.gpu.vram_mb           = json_int(block, "gpu_vram_mb");
        p.board.model           = json_str(block, "board_model");
        p.board.manufacturer    = json_str(block, "board_manufacturer");
        p.ram_mb                = json_int(block, "ram_mb");
        p.monitor.width         = json_int(block, "monitor_width");
        p.monitor.height        = json_int(block, "monitor_height");
        p.monitor.refresh       = json_int(block, "monitor_refresh");
        p.storage.ssds          = json_int(block, "storage_ssds");
        p.storage.ssd_size      = json_str(block, "storage_ssd_size");
        p.storage.hdds          = json_int(block, "storage_hdds");
        p.storage.hdd_size      = json_str(block, "storage_hdd_size");
        p.sound_card            = json_str(block, "sound_card");
        p.display_model         = json_str(block, "display_model");

        if (!p.machine_guid.empty()) result[key] = p;
        pos = close + 1;
    }
    return result;
}

static void save_all(const std::string& path, const ProfileMap& pm) {
    std::ofstream f(path);
    f << "{\n";
    bool first = true;
    for (const auto& [username, p] : pm) {
        if (!first) f << ",\n";
        first = false;
        f << "    \"" << username << "\": {\n"
          << "        \"machine_guid\": \""       << p.machine_guid          << "\",\n"
          << "        \"mac_address\": \""         << p.mac_address           << "\",\n"
          << "        \"disk_serial\": \""         << p.disk_serial           << "\",\n"
          << "        \"pc_name\": \""             << p.pc_name               << "\",\n"
          << "        \"gpu_name\": \""            << p.gpu.name              << "\",\n"
          << "        \"gpu_vendor_id\": \""       << p.gpu.vendor_id         << "\",\n"
          << "        \"gpu_device_id\": \""       << p.gpu.device_id         << "\",\n"
          << "        \"gpu_vram_mb\": "           << p.gpu.vram_mb           << ",\n"
          << "        \"board_model\": \""         << p.board.model           << "\",\n"
          << "        \"board_manufacturer\": \""  << p.board.manufacturer    << "\",\n"
          << "        \"ram_mb\": "                << p.ram_mb                << ",\n"
          << "        \"monitor_width\": "         << p.monitor.width         << ",\n"
          << "        \"monitor_height\": "        << p.monitor.height        << ",\n"
          << "        \"monitor_refresh\": "       << p.monitor.refresh       << ",\n"
          << "        \"storage_ssds\": "          << p.storage.ssds          << ",\n"
          << "        \"storage_ssd_size\": \""    << p.storage.ssd_size      << "\",\n"
          << "        \"storage_hdds\": "          << p.storage.hdds          << ",\n"
          << "        \"storage_hdd_size\": \""    << p.storage.hdd_size      << "\",\n"
          << "        \"sound_card\": \""          << p.sound_card             << "\",\n"
          << "        \"display_model\": \""       << p.display_model          << "\"\n"
          << "    }";
    }
    f << "\n}\n";
}

// --- path helpers ---

static std::string profiles_json_path() {
    char buf[MAX_PATH];
    GetModuleFileNameA(nullptr, buf, MAX_PATH);
    return (std::filesystem::path(buf).parent_path() / "profiles.json").string();
}

// --- registry ---

static std::string autologin_user() {
    HKEY key;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Valve\\Steam", 0,
                      KEY_READ, &key) != ERROR_SUCCESS)
        return {};
    char val[256] = {};
    DWORD size = sizeof(val);
    RegQueryValueExA(key, "AutoLoginUser", nullptr, nullptr,
                     reinterpret_cast<LPBYTE>(val), &size);
    RegCloseKey(key);
    return val;
}

// --- public API ---

static account_profile load_or_create(const std::string& username) {
    std::string path = profiles_json_path();
    auto all = load_all(path);
    auto it = all.find(username);

    if (it != all.end()) {
        account_profile& p = it->second;
        // Backfill hardware fields that are missing (profile predates pool support)
        bool needs_hw = p.gpu.name.empty() || p.ram_mb == 0 || p.sound_card.empty() || p.display_model.empty();
        if (needs_hw) {
            hw_pool pool = load_pool();
            auto eng = make_rng();
            if (!pool.gpus.empty()        && p.gpu.name.empty())      p.gpu        = pool_pick(pool.gpus,        eng);
            if (!pool.boards.empty()      && p.board.model.empty())   p.board      = pool_pick(pool.boards,      eng);
            if (!pool.ram_mb.empty()      && p.ram_mb == 0)           p.ram_mb     = pool_pick(pool.ram_mb,      eng);
            if (!pool.monitors.empty()    && p.monitor.width == 0)    p.monitor    = pool_pick(pool.monitors,    eng);
            if (!pool.storage.empty()     && p.storage.ssds == 0)     p.storage    = pool_pick(pool.storage,     eng);
            if (!pool.sound_cards.empty()    && p.sound_card.empty())    p.sound_card    = pool_pick(pool.sound_cards,    eng);
            if (!pool.display_models.empty() && p.display_model.empty()) p.display_model = pool_pick(pool.display_models, eng);
            save_all(path, all);
            std::cout << "[*] backfilled hardware for: " << username << "\n";
        } else {
            std::cout << "[*] loaded HWID profile for: " << username << "\n";
        }
        return p;
    }

    hw_pool pool = load_pool();
    auto eng = make_rng();

    account_profile p;
    p.machine_guid = rand_guid();
    p.mac_address  = rand_mac();
    p.disk_serial  = rand_disk();
    p.pc_name      = rand_pc_name();

    if (!pool.gpus.empty())        p.gpu        = pool_pick(pool.gpus,        eng);
    if (!pool.boards.empty())      p.board      = pool_pick(pool.boards,      eng);
    if (!pool.ram_mb.empty())      p.ram_mb     = pool_pick(pool.ram_mb,      eng);
    if (!pool.monitors.empty())    p.monitor    = pool_pick(pool.monitors,    eng);
    if (!pool.storage.empty())     p.storage    = pool_pick(pool.storage,     eng);
    if (!pool.sound_cards.empty())    p.sound_card    = pool_pick(pool.sound_cards,    eng);
    if (!pool.display_models.empty()) p.display_model = pool_pick(pool.display_models, eng);

    if (pool.empty())
        std::cout << "[!] hardware_pool.json not found — hardware fields will be empty\n";
    else
        std::cout << "[*] pool: " << pool.gpus.size() << " GPUs, "
                  << pool.boards.size() << " boards loaded\n";

    all[username] = p;
    save_all(path, all);
    std::cout << "[*] generated HWID profile for: " << username << "\n";
    return p;
}

static HANDLE publish(const account_profile& p) {
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
                                  0, sizeof(spoofer_ipc), "Local\\WareStoreHWID");
    if (!h) return nullptr;
    auto* ipc = static_cast<spoofer_ipc*>(
        MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, sizeof(spoofer_ipc)));
    if (!ipc) { CloseHandle(h); return nullptr; }

    strncpy_s(ipc->machine_guid,        p.machine_guid.c_str(),       sizeof(ipc->machine_guid)        - 1);
    strncpy_s(ipc->mac_address,         p.mac_address.c_str(),        sizeof(ipc->mac_address)         - 1);
    strncpy_s(ipc->disk_serial,         p.disk_serial.c_str(),        sizeof(ipc->disk_serial)         - 1);
    strncpy_s(ipc->pc_name,             p.pc_name.c_str(),            sizeof(ipc->pc_name)             - 1);
    strncpy_s(ipc->gpu_name,            p.gpu.name.c_str(),           sizeof(ipc->gpu_name)            - 1);
    strncpy_s(ipc->gpu_vendor_id,       p.gpu.vendor_id.c_str(),      sizeof(ipc->gpu_vendor_id)       - 1);
    strncpy_s(ipc->gpu_device_id,       p.gpu.device_id.c_str(),      sizeof(ipc->gpu_device_id)       - 1);
    ipc->gpu_vram_mb     = p.gpu.vram_mb;
    strncpy_s(ipc->board_model,         p.board.model.c_str(),        sizeof(ipc->board_model)         - 1);
    strncpy_s(ipc->board_manufacturer,  p.board.manufacturer.c_str(), sizeof(ipc->board_manufacturer)  - 1);
    ipc->ram_mb          = p.ram_mb;
    ipc->monitor_width   = p.monitor.width;
    ipc->monitor_height  = p.monitor.height;
    ipc->monitor_refresh = p.monitor.refresh;
    ipc->storage_ssds    = p.storage.ssds;
    strncpy_s(ipc->storage_ssd_size,    p.storage.ssd_size.c_str(),   sizeof(ipc->storage_ssd_size)    - 1);
    ipc->storage_hdds    = p.storage.hdds;
    strncpy_s(ipc->storage_hdd_size,    p.storage.hdd_size.c_str(),   sizeof(ipc->storage_hdd_size)    - 1);
    strncpy_s(ipc->sound_card,          p.sound_card.c_str(),         sizeof(ipc->sound_card)          - 1);
    strncpy_s(ipc->display_model,       p.display_model.c_str(),      sizeof(ipc->display_model)       - 1);

    UnmapViewOfFile(ipc);
    return h;
}

} // namespace profiles
