#include "hooks.h"

#include <Windows.h>
#include <winternl.h>
#include <Wbemidl.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

#include <cstdio>
#include <cstring>
#include <string>
#include <algorithm>
#include <mutex>
#include <map>
#include <cstdint>

#include <minhook/MinHook.h>
#include "patterns.h"
#include "utils.h"
#include "xorstr.hpp"

static session_profile session;

static hooks::get_machine_guid_fn orig_get_machine_guid = nullptr;
static hooks::get_mac_address_fn orig_get_mac_address = nullptr;
static hooks::get_mac_wmi_fn orig_get_mac_address_two = nullptr;
static hooks::get_disk_serial_fn orig_get_disk_serial = nullptr;


static hooks::get_local_hostname_fn orig_get_local_hostname = nullptr;

static PVOID g_dll_notify_cookie = nullptr;
static bool steam_hooks_placed = false;
static bool tier0_hooks_placed = false;

bool install_hook(LPVOID target, LPVOID detour, LPVOID* original, const char* success_message, const char* error_message)
{
    if (target == nullptr)
    {
        utils::logdbg("[-] %s", error_message);
        return false;
    }

    if (MH_CreateHook(target, detour, original) != MH_OK)
    {
        utils::logdbg("[-] failed to create hook: %s", error_message);
        MessageBoxA(nullptr, "failed to create hook for spoof. data can be exposed", "Error", MB_OK | MB_ICONERROR);
        ExitProcess(1);
        return false;
    }

    if (MH_EnableHook(target) != MH_OK)
    {
        utils::logdbg("[-] failed to enable hook: %s", error_message);
        return false;
    }

    utils::logdbg("[+] %s", success_message);
    return true;
}

char __fastcall hook_get_machine_guid(unsigned char* buf, DWORD size)
{
    const char result = orig_get_machine_guid(buf, size);
    if (result != 0)
    {
        const std::string old = reinterpret_cast<const char*>(buf);
        strcpy_s(reinterpret_cast<char*>(buf), size, session.machine_guid.c_str( ));
        utils::logdbg("[*] guid: %s -> %s", old.c_str( ), session.machine_guid.c_str( ));
    }
    return result;
}

DWORD __fastcall hook_get_mac_address(unsigned long long* a1)
{
    const DWORD result = orig_get_mac_address(a1);

    if (a1 != nullptr)
    {
        const std::string old_mac_str = utils::fmt_mac(a1);

        int bytes[6];
        if (std::sscanf(session.mac_address.c_str( ), "%02x-%02x-%02x-%02x-%02x-%02x",
            &bytes[0], &bytes[1], &bytes[2], &bytes[3], &bytes[4], &bytes[5]) == 6)
        {
            unsigned char mac_bin[6];
            for (int i = 0; i < 6; ++i)
                mac_bin[i] = static_cast<unsigned char>(bytes[i]);

            *a1 = 0; 
            std::memcpy(a1, mac_bin, 6); 

            utils::logdbg("[*] mac 1: %s -> %s",
                old_mac_str.c_str( ),
                session.mac_address.c_str( ));
        }
    }
    return result;
}

__int64 __fastcall hook_get_mac_two(unsigned __int64* a1, char a2)
{
    __int64 result = orig_get_mac_address_two(a1, a2);

    if (a1 != nullptr)
    {
        const std::string old_mac_str = utils::fmt_mac(a1);

        int bytes[6];
        if (std::sscanf(session.mac_address.c_str( ), "%02x-%02x-%02x-%02x-%02x-%02x",
            &bytes[0], &bytes[1], &bytes[2], &bytes[3], &bytes[4], &bytes[5]) == 6)
        {
            unsigned char mac_bin[6];
            for (int i = 0; i < 6; ++i)
                mac_bin[i] = static_cast<unsigned char>(bytes[i]);

            *a1 = 0;
            std::memcpy(a1, mac_bin, 6);

            utils::logdbg("[*] mac 2: %s -> %s",
                old_mac_str.c_str( ),
                session.mac_address.c_str( ));
        }
    }
    return result;
}

bool __fastcall hook_get_disk_serial(unsigned char* buf, int a2)
{
    const bool result = orig_get_disk_serial(buf, a2);
    if (result)
    {
        const std::string old = reinterpret_cast<const char*>(buf);
        strcpy_s(reinterpret_cast<char*>(buf), 256, session.disk_serial.c_str( ));
        utils::logdbg("[*] disk: %s -> %s", old.c_str( ), session.disk_serial.c_str( ));

    }
    return result;
}

const char* __fastcall hook_get_local_hostname()
{
    const char* o_tier0_buffer = orig_get_local_hostname( );

    std::string real_name = "unknown";
    if (o_tier0_buffer != nullptr && o_tier0_buffer[0] != '\0')
    {
        real_name = o_tier0_buffer;
    }

    utils::logdbg("[*] getlocalhostname: %s -> %s",
        real_name.c_str( ),
        session.pc_name.c_str( )
    );

    return session.pc_name.c_str( );
}

// ─── Shared helpers (used by both DXGI and WMI hooks) ─────────────────────

static std::wstring s_to_wstr(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring ws(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, ws.data(), n);
    return ws;
}

// Swap vtable[idx] with fn and return the original pointer.
static void* vtable_swap(void* obj, int idx, void* fn) {
    auto** vtbl = *reinterpret_cast<void***>(obj);
    void* old = vtbl[idx];
    DWORD old_prot;
    VirtualProtect(&vtbl[idx], sizeof(void*), PAGE_READWRITE, &old_prot);
    vtbl[idx] = fn;
    VirtualProtect(&vtbl[idx], sizeof(void*), old_prot, &old_prot);
    return old;
}

// ─── DXGI hooks ───────────────────────────────────────────────────────────

// Minimal DXGI structs — avoids header dependency / dxgi.lib link
struct k_DXGI_ADAPTER_DESC {
    WCHAR  Description[128];
    UINT   VendorId, DeviceId, SubSysId, Revision;
    SIZE_T DedicatedVideoMemory, DedicatedSystemMemory, SharedSystemMemory;
    LUID   AdapterLuid;
};
struct k_DXGI_ADAPTER_DESC1 {
    WCHAR  Description[128];
    UINT   VendorId, DeviceId, SubSysId, Revision;
    SIZE_T DedicatedVideoMemory, DedicatedSystemMemory, SharedSystemMemory;
    LUID   AdapterLuid;
    UINT   Flags;
};

static constexpr int VTIDX_DXGI_EnumAdapters  = 7;  // IDXGIFactory::EnumAdapters
static constexpr int VTIDX_DXGI_EnumAdapters1 = 12; // IDXGIFactory1::EnumAdapters1
static constexpr int VTIDX_DXGI_GetDesc        = 8;  // IDXGIAdapter
static constexpr int VTIDX_DXGI_GetDesc1       = 10; // IDXGIAdapter1

static constexpr HRESULT DXGI_ERROR_NOT_FOUND_ = static_cast<HRESULT>(0x887A0002);

using CreateDXGIFactory_fn   = HRESULT(WINAPI*)(REFIID, void**);
using CreateDXGIFactory2_fn  = HRESULT(WINAPI*)(UINT, REFIID, void**);
using DXGI_EnumAdapters_fn   = HRESULT(__stdcall*)(void*, UINT, void**);
using DXGI_GetDesc_fn        = HRESULT(__stdcall*)(void*, k_DXGI_ADAPTER_DESC*);
using DXGI_GetDesc1_fn       = HRESULT(__stdcall*)(void*, k_DXGI_ADAPTER_DESC1*);
using GetSystemMetrics_fn    = int(WINAPI*)(int);

static CreateDXGIFactory_fn  orig_CreateDXGIFactory   = nullptr;
static CreateDXGIFactory_fn  orig_CreateDXGIFactory1  = nullptr;
static CreateDXGIFactory2_fn orig_CreateDXGIFactory2  = nullptr;
static DXGI_EnumAdapters_fn  orig_DXGI_EnumAdapters   = nullptr;
static DXGI_EnumAdapters_fn  orig_DXGI_EnumAdapters1  = nullptr;
static DXGI_GetDesc_fn       orig_DXGI_GetDesc        = nullptr;
static DXGI_GetDesc1_fn      orig_DXGI_GetDesc1       = nullptr;
static GetSystemMetrics_fn   orig_GetSystemMetrics    = nullptr;

static bool        g_dxgi_patched         = false;
static void**      g_dxgi_enum_vtbls[4]  = {};
static int         g_dxgi_enum_vtbl_n    = 0;
static std::mutex  g_dxgi_mtx;

static HRESULT __stdcall hooked_DXGI_GetDesc(void* self, k_DXGI_ADAPTER_DESC* pDesc) {
    HRESULT hr = orig_DXGI_GetDesc(self, pDesc);
    if (SUCCEEDED(hr) && pDesc && !session.gpu_name.empty()) {
        std::wstring wn = s_to_wstr(session.gpu_name);
        wcsncpy_s(pDesc->Description, 128, wn.c_str(), _TRUNCATE);
        if (!session.gpu_vendor_id.empty())
            try { pDesc->VendorId = static_cast<UINT>(std::stoul(session.gpu_vendor_id, nullptr, 16)); } catch (...) {}
        if (!session.gpu_device_id.empty())
            try { pDesc->DeviceId = static_cast<UINT>(std::stoul(session.gpu_device_id, nullptr, 16)); } catch (...) {}
        pDesc->DedicatedVideoMemory =
            static_cast<SIZE_T>(session.gpu_vram_mb) * 1024ULL * 1024ULL;
        utils::logdbg("[*] dxgi GetDesc: %s VEN=%04X DEV=%04X VRAM=%lluMB",
            session.gpu_name.c_str(), pDesc->VendorId, pDesc->DeviceId,
            static_cast<unsigned long long>(pDesc->DedicatedVideoMemory >> 20));
    }
    return hr;
}

static HRESULT __stdcall hooked_DXGI_GetDesc1(void* self, k_DXGI_ADAPTER_DESC1* pDesc) {
    HRESULT hr = orig_DXGI_GetDesc1(self, pDesc);
    if (SUCCEEDED(hr) && pDesc && !session.gpu_name.empty()) {
        std::wstring wn = s_to_wstr(session.gpu_name);
        wcsncpy_s(pDesc->Description, 128, wn.c_str(), _TRUNCATE);
        if (!session.gpu_vendor_id.empty())
            try { pDesc->VendorId = static_cast<UINT>(std::stoul(session.gpu_vendor_id, nullptr, 16)); } catch (...) {}
        if (!session.gpu_device_id.empty())
            try { pDesc->DeviceId = static_cast<UINT>(std::stoul(session.gpu_device_id, nullptr, 16)); } catch (...) {}
        pDesc->DedicatedVideoMemory =
            static_cast<SIZE_T>(session.gpu_vram_mb) * 1024ULL * 1024ULL;
        utils::logdbg("[*] dxgi GetDesc1: %s", session.gpu_name.c_str());
    }
    return hr;
}

// Limit adapter enumeration to index 0 so Steam reports 1 logical video card.
static HRESULT __stdcall hooked_DXGI_EnumAdapters(void* self, UINT idx, void** ppAdapter) {
    if (idx > 0) { if (ppAdapter) *ppAdapter = nullptr; return DXGI_ERROR_NOT_FOUND_; }
    return orig_DXGI_EnumAdapters(self, idx, ppAdapter);
}
static HRESULT __stdcall hooked_DXGI_EnumAdapters1(void* self, UINT idx, void** ppAdapter) {
    if (idx > 0) { if (ppAdapter) *ppAdapter = nullptr; return DXGI_ERROR_NOT_FOUND_; }
    return orig_DXGI_EnumAdapters1(self, idx, ppAdapter);
}

static void patch_dxgi_factory(void* factory) {
    if (!factory) return;
    auto** vtbl = *reinterpret_cast<void***>(factory);

    bool patched_enum = false;
    bool patched_desc = false;
    DXGI_EnumAdapters_fn local_enum = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_dxgi_mtx);
        bool enum_already = false;
        for (int i = 0; i < g_dxgi_enum_vtbl_n; i++)
            if (g_dxgi_enum_vtbls[i] == vtbl) { enum_already = true; break; }
        if (!enum_already) {
            if (g_dxgi_enum_vtbl_n < 4)
                g_dxgi_enum_vtbls[g_dxgi_enum_vtbl_n++] = vtbl;
            orig_DXGI_EnumAdapters = reinterpret_cast<DXGI_EnumAdapters_fn>(
                vtable_swap(factory, VTIDX_DXGI_EnumAdapters,
                            reinterpret_cast<void*>(&hooked_DXGI_EnumAdapters)));
            orig_DXGI_EnumAdapters1 = reinterpret_cast<DXGI_EnumAdapters_fn>(
                vtable_swap(factory, VTIDX_DXGI_EnumAdapters1,
                            reinterpret_cast<void*>(&hooked_DXGI_EnumAdapters1)));
            patched_enum = true;
        }
        if (!g_dxgi_patched) {
            g_dxgi_patched = true;
            patched_desc   = true;
        }
        local_enum = orig_DXGI_EnumAdapters;
    }

    if (patched_enum)
        utils::logdbg("[+] DXGI adapter enum limited (vtbl=%p)", static_cast<void*>(vtbl));

    if (!patched_desc || !local_enum) return;

    void* adapter = nullptr;
    if (FAILED(local_enum(factory, 0, &adapter)) || !adapter) return;

    orig_DXGI_GetDesc = reinterpret_cast<DXGI_GetDesc_fn>(
        vtable_swap(adapter, VTIDX_DXGI_GetDesc,  reinterpret_cast<void*>(&hooked_DXGI_GetDesc)));
    orig_DXGI_GetDesc1 = reinterpret_cast<DXGI_GetDesc1_fn>(
        vtable_swap(adapter, VTIDX_DXGI_GetDesc1, reinterpret_cast<void*>(&hooked_DXGI_GetDesc1)));
    reinterpret_cast<ULONG(__stdcall*)(void*)>((*reinterpret_cast<void***>(adapter))[2])(adapter);
    utils::logdbg("[+] DXGI GetDesc/GetDesc1 patched");
}

static HRESULT WINAPI hooked_CreateDXGIFactory(REFIID riid, void** ppFactory) {
    HRESULT hr = orig_CreateDXGIFactory(riid, ppFactory);
    if (SUCCEEDED(hr) && ppFactory && *ppFactory) patch_dxgi_factory(*ppFactory);
    return hr;
}

static HRESULT WINAPI hooked_CreateDXGIFactory1(REFIID riid, void** ppFactory) {
    HRESULT hr = orig_CreateDXGIFactory1(riid, ppFactory);
    if (SUCCEEDED(hr) && ppFactory && *ppFactory) patch_dxgi_factory(*ppFactory);
    return hr;
}

static HRESULT WINAPI hooked_CreateDXGIFactory2(UINT flags, REFIID riid, void** ppFactory) {
    HRESULT hr = orig_CreateDXGIFactory2(flags, riid, ppFactory);
    if (SUCCEEDED(hr) && ppFactory && *ppFactory) patch_dxgi_factory(*ppFactory);
    return hr;
}

// ─── D3D9 hooks ───────────────────────────────────────────────────────────
// Steam reads "Monitor Refresh Rate" from IDirect3D9::GetAdapterDisplayMode and
// "Number of Logical Video Cards" from IDirect3D9::GetAdapterCount.

struct k_D3DDISPLAYMODE { UINT Width, Height, RefreshRate, Format; };

using Direct3DCreate9_fn             = void*(__stdcall*)(UINT);
using D3D9_GetAdapterCount_fn        = UINT(__stdcall*)(void*);
using D3D9_GetAdapterDisplayMode_fn  = HRESULT(__stdcall*)(void*, UINT, k_D3DDISPLAYMODE*);

static D3D9_GetAdapterCount_fn       orig_D3D9_GetAdapterCount       = nullptr;
static D3D9_GetAdapterDisplayMode_fn orig_D3D9_GetAdapterDisplayMode = nullptr;
static bool g_d3d9_patched = false;

static UINT __stdcall hooked_D3D9_GetAdapterCount(void* self) {
    return 1;
}

static HRESULT __stdcall hooked_D3D9_GetAdapterDisplayMode(void* self, UINT Adapter,
    k_D3DDISPLAYMODE* pMode)
{
    HRESULT hr = orig_D3D9_GetAdapterDisplayMode(self, Adapter, pMode);
    if (SUCCEEDED(hr) && pMode && session.monitor_refresh > 0)
        pMode->RefreshRate = static_cast<UINT>(session.monitor_refresh);
    return hr;
}

static void patch_d3d9(void* d3d9) {
    if (g_d3d9_patched || !d3d9) return;
    g_d3d9_patched = true;
    // IDirect3D9 vtable: slot 4 = GetAdapterCount, slot 8 = GetAdapterDisplayMode
    orig_D3D9_GetAdapterCount = reinterpret_cast<D3D9_GetAdapterCount_fn>(
        vtable_swap(d3d9, 4, reinterpret_cast<void*>(&hooked_D3D9_GetAdapterCount)));
    orig_D3D9_GetAdapterDisplayMode = reinterpret_cast<D3D9_GetAdapterDisplayMode_fn>(
        vtable_swap(d3d9, 8, reinterpret_cast<void*>(&hooked_D3D9_GetAdapterDisplayMode)));
    utils::logdbg("[+] D3D9 GetAdapterCount/GetAdapterDisplayMode patched");
}

static int WINAPI hooked_GetSystemMetrics(int nIndex) {
    if (session.monitor_width > 0) {
        if (nIndex == SM_CXSCREEN)        return session.monitor_width;
        if (nIndex == SM_CYSCREEN)        return session.monitor_height;
        if (nIndex == SM_CXVIRTUALSCREEN) return session.monitor_width;
        if (nIndex == SM_CYVIRTUALSCREEN) return session.monitor_height;
        if (nIndex == SM_XVIRTUALSCREEN)  return 0;
        if (nIndex == SM_YVIRTUALSCREEN)  return 0;
        if (nIndex == SM_CMONITORS)       return 1;
    }
    return orig_GetSystemMetrics(nIndex);
}

// ─── WMI / display / RAM hooks ────────────────────────────────────────────

// CLSID_WbemLocator / IID_IWbemLocator defined inline to avoid linking wbemuuid.lib
static const CLSID kCLSID_WbemLocator = {
    0x4590F811, 0x1D3A, 0x11D0, {0x89,0x1F,0x00,0xAA,0x00,0x4B,0x2E,0x24}};
static const IID kIID_IWbemLocator = {
    0xdc12a687, 0x737f, 0x11cf, {0x88,0x4d,0x00,0xaa,0x00,0x4b,0x2e,0x24}};

// vtable slot indices (IUnknown occupies 0-2)
static constexpr int VTIDX_LOCATOR_ConnectServer = 3;
static constexpr int VTIDX_SERVICES_ExecQuery    = 20;
static constexpr int VTIDX_ENUM_Next             = 4;

using CoCreateInstance_fn     = HRESULT(WINAPI*)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
using ConnectServer_fn        = HRESULT(__stdcall*)(IWbemLocator*, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, IWbemContext*, IWbemServices**);
using ExecQuery_fn            = HRESULT(__stdcall*)(IWbemServices*, BSTR, BSTR, LONG, IWbemContext*, IEnumWbemClassObject**);
using Enum_Next_fn            = HRESULT(__stdcall*)(IEnumWbemClassObject*, LONG, ULONG, IWbemClassObject**, ULONG*);
using EnumDisplaySettingsW_fn    = BOOL(WINAPI*)(LPCWSTR, DWORD, DEVMODEW*);
using EnumDisplaySettingsExW_fn  = BOOL(WINAPI*)(LPCWSTR, DWORD, DEVMODEW*, DWORD);
using EnumDisplayDevicesW_fn     = BOOL(WINAPI*)(LPCWSTR, DWORD, PDISPLAY_DEVICEW, DWORD);
using GlobalMemoryStatusEx_fn   = BOOL(WINAPI*)(LPMEMORYSTATUSEX);
using GetDeviceCaps_fn          = int(WINAPI*)(HDC, int);

static CoCreateInstance_fn      orig_CoCreateInstance     = nullptr;
static ConnectServer_fn         orig_ConnectServer        = nullptr;
static ExecQuery_fn             orig_ExecQuery            = nullptr;
static Enum_Next_fn             orig_Enum_Next            = nullptr;
static EnumDisplaySettingsW_fn   orig_EnumDisplaySettings   = nullptr;
static EnumDisplaySettingsExW_fn orig_EnumDisplaySettingsEx = nullptr;
static EnumDisplayDevicesW_fn    orig_EnumDisplayDevicesW   = nullptr;
static GlobalMemoryStatusEx_fn  orig_GlobalMemoryStatusEx = nullptr;
static GetDeviceCaps_fn         orig_GetDeviceCaps        = nullptr;

static bool   g_wmi_services_patched      = false;
static void** g_wmi_enum_vtbls[8]        = {};
static int    g_wmi_enum_vtbl_n          = 0;

static std::mutex              g_wmi_mtx;
static std::map<void*, std::wstring> g_enum_queries;  // enumerator ptr -> WQL query string
static std::map<void*, ULONG>        g_enum_obj_idx;  // enumerator ptr -> objects returned so far

static void wmi_put_str(IWbemClassObject* obj, LPCWSTR prop, const std::wstring& val) {
    VARIANT v; VariantInit(&v);
    V_VT(&v) = VT_BSTR;
    V_BSTR(&v) = SysAllocString(val.c_str());
    obj->Put(prop, 0, &v, 0);
    VariantClear(&v);
}

static void wmi_put_u32(IWbemClassObject* obj, LPCWSTR prop, DWORD val) {
    VARIANT v; VariantInit(&v);
    V_VT(&v) = VT_I4;
    V_I4(&v) = static_cast<LONG>(val);
    obj->Put(prop, 0, &v, 0);
    VariantClear(&v);
}

// Parse "1000G" / "500G" / "2T" etc. to bytes (1000-base, matching disk vendor sizing)
static uint64_t parse_size_bytes(const std::string& s) {
    uint64_t v = 0;
    size_t i = 0;
    while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])))
        v = v * 10 + static_cast<uint64_t>(s[i++] - '0');
    if (i < s.size()) {
        char u = static_cast<char>(std::toupper(static_cast<unsigned char>(s[i])));
        if      (u == 'T') v *= 1000000000000ULL;
        else if (u == 'G') v *= 1000000000ULL;
        else if (u == 'M') v *= 1000000ULL;
    }
    return v;
}

static HRESULT __stdcall hooked_Enum_Next(IEnumWbemClassObject* self, LONG lTimeout, ULONG uCount,
    IWbemClassObject** apObjects, ULONG* puReturned)
{
    HRESULT hr = orig_Enum_Next(self, lTimeout, uCount, apObjects, puReturned);
    if (FAILED(hr) || !apObjects || !puReturned || *puReturned == 0)
        return hr;

    std::wstring query;
    ULONG obj_start = 0;
    {
        std::lock_guard<std::mutex> lk(g_wmi_mtx);
        auto it = g_enum_queries.find(self);
        if (it != g_enum_queries.end()) query = it->second;
        obj_start = g_enum_obj_idx[self];
        g_enum_obj_idx[self] = obj_start + *puReturned;
    }
    if (query.empty()) return hr;

    std::wstring ql(query.size(), L'\0');
    std::transform(query.begin(), query.end(), ql.begin(), ::towlower);

    for (ULONG i = 0; i < *puReturned; ++i) {
        IWbemClassObject* obj = apObjects[i];
        if (!obj) continue;

        if (ql.find(L"win32_baseboard") != std::wstring::npos) {
            wmi_put_str(obj, L"Product",      s_to_wstr(session.board_model));
            wmi_put_str(obj, L"Manufacturer", s_to_wstr(session.board_manufacturer));
            wmi_put_str(obj, L"Model",        s_to_wstr(session.board_model));
            utils::logdbg("[*] wmi baseboard: %s / %s",
                session.board_model.c_str(), session.board_manufacturer.c_str());
        }
        else if (ql.find(L"win32_computersystemproduct") != std::wstring::npos) {
            wmi_put_str(obj, L"Name",   s_to_wstr(session.board_model));
            wmi_put_str(obj, L"Vendor", s_to_wstr(session.board_manufacturer));
            utils::logdbg("[*] wmi sysproduct: %s / %s",
                session.board_model.c_str(), session.board_manufacturer.c_str());
        }
        else if (ql.find(L"win32_computersystem") != std::wstring::npos) {
            wmi_put_str(obj, L"Model",        s_to_wstr(session.board_model));
            wmi_put_str(obj, L"Manufacturer", s_to_wstr(session.board_manufacturer));
            utils::logdbg("[*] wmi computersystem: %s / %s",
                session.board_model.c_str(), session.board_manufacturer.c_str());
        }
        else if (ql.find(L"win32_videocontroller") != std::wstring::npos) {
            wmi_put_str(obj, L"Name",        s_to_wstr(session.gpu_name));
            wmi_put_str(obj, L"Caption",     s_to_wstr(session.gpu_name));
            wmi_put_str(obj, L"Description", s_to_wstr(session.gpu_name));
            {
                uint64_t vram_bytes = static_cast<uint64_t>(session.gpu_vram_mb) * 1024ULL * 1024ULL;
                wmi_put_u32(obj, L"AdapterRAM",
                    vram_bytes > 0xFFFFFFFFULL ? 0xFFFFFFFFu : static_cast<DWORD>(vram_bytes));
            }
            // build PNPDeviceID: PCI\VEN_10DE&DEV_2484&SUBSYS_00000000&REV_A1
            auto strip_0x_upper = [](const std::string& s) {
                std::string h = (s.size() > 2 && (s[1] == 'x' || s[1] == 'X')) ? s.substr(2) : s;
                for (auto& c : h) c = static_cast<char>(toupper(static_cast<unsigned char>(c)));
                return h;
            };
            std::string pnp = "PCI\\VEN_" + strip_0x_upper(session.gpu_vendor_id)
                            + "&DEV_" + strip_0x_upper(session.gpu_device_id)
                            + "&SUBSYS_00000000&REV_A1";
            wmi_put_str(obj, L"PNPDeviceID", s_to_wstr(pnp));
            utils::logdbg("[*] wmi gpu: %s %s", session.gpu_name.c_str(), pnp.c_str());
        }
        else if (ql.find(L"win32_physicalmemory") != std::wstring::npos) {
            // Capacity is per-stick; WMI uint64 is stored as a BSTR decimal string
            uint64_t cap = (static_cast<uint64_t>(session.ram_mb) * 1024ULL * 1024ULL) / *puReturned;
            wmi_put_str(obj, L"Capacity", std::to_wstring(cap));
            utils::logdbg("[*] wmi ram stick: %lluMB", static_cast<unsigned long long>(cap >> 20));
        }
        else if (ql.find(L"win32_sounddevice") != std::wstring::npos) {
            if (!session.sound_card.empty()) {
                wmi_put_str(obj, L"Name",        s_to_wstr(session.sound_card));
                wmi_put_str(obj, L"Caption",     s_to_wstr(session.sound_card));
                wmi_put_str(obj, L"Description", s_to_wstr(session.sound_card));
                utils::logdbg("[*] wmi sound: %s", session.sound_card.c_str());
            }
        }
        else if (ql.find(L"win32_desktopmonitor") != std::wstring::npos) {
            if (!session.display_model.empty()) {
                wmi_put_str(obj, L"Name",        s_to_wstr(session.display_model));
                wmi_put_str(obj, L"Caption",     s_to_wstr(session.display_model));
                wmi_put_str(obj, L"Description", s_to_wstr(session.display_model));
                utils::logdbg("[*] wmi monitor: %s", session.display_model.c_str());
            }
        }
        else if (ql.find(L"win32_diskdrive") != std::wstring::npos) {
            ULONG disk_idx = obj_start + i;
            uint64_t sz = (disk_idx < static_cast<ULONG>(session.storage_ssds))
                ? parse_size_bytes(session.storage_ssd_size)
                : parse_size_bytes(session.storage_hdd_size);
            wmi_put_str(obj, L"SerialNumber", s_to_wstr(session.disk_serial));
            wmi_put_str(obj, L"Size",         std::to_wstring(sz));
            utils::logdbg("[*] wmi diskdrive[%lu]: serial=%s size=%llu",
                disk_idx, session.disk_serial.c_str(), static_cast<unsigned long long>(sz));
        }
        else if (ql.find(L"win32_physicalmedia") != std::wstring::npos) {
            wmi_put_str(obj, L"SerialNumber", s_to_wstr(session.disk_serial));
            utils::logdbg("[*] wmi physicalmedia serial: %s", session.disk_serial.c_str());
        }
        else if (ql.find(L"msft_physicaldisk") != std::wstring::npos) {
            ULONG disk_idx = obj_start + i;
            // MediaType: 3=HDD, 4=SSD
            bool is_ssd = (disk_idx < static_cast<ULONG>(session.storage_ssds));
            uint64_t sz = is_ssd
                ? parse_size_bytes(session.storage_ssd_size)
                : parse_size_bytes(session.storage_hdd_size);
            wmi_put_str(obj, L"SerialNumber", s_to_wstr(session.disk_serial));
            wmi_put_u32(obj, L"MediaType",    is_ssd ? 4 : 3);
            wmi_put_str(obj, L"Size",         std::to_wstring(sz));
            utils::logdbg("[*] wmi msft_physicaldisk[%lu]: %s sz=%llu",
                disk_idx, is_ssd ? "SSD" : "HDD", static_cast<unsigned long long>(sz));
        }
    }
    return hr;
}

static HRESULT __stdcall hooked_ExecQuery(IWbemServices* self, BSTR strQueryLanguage, BSTR strQuery,
    LONG lFlags, IWbemContext* pCtx, IEnumWbemClassObject** ppEnum)
{
    HRESULT hr = orig_ExecQuery(self, strQueryLanguage, strQuery, lFlags, pCtx, ppEnum);
    if (FAILED(hr) || !ppEnum || !*ppEnum) return hr;

    bool new_vtbl = false;
    {
        std::lock_guard<std::mutex> lk(g_wmi_mtx);
        auto** vtbl = *reinterpret_cast<void***>(*ppEnum);
        bool already = false;
        for (int i = 0; i < g_wmi_enum_vtbl_n; i++)
            if (g_wmi_enum_vtbls[i] == vtbl) { already = true; break; }
        if (!already) {
            if (g_wmi_enum_vtbl_n < 8)
                g_wmi_enum_vtbls[g_wmi_enum_vtbl_n++] = vtbl;
            orig_Enum_Next = reinterpret_cast<Enum_Next_fn>(
                vtable_swap(*ppEnum, VTIDX_ENUM_Next, reinterpret_cast<void*>(&hooked_Enum_Next)));
            new_vtbl = true;
        }
        if (strQuery) {
            g_enum_queries[*ppEnum] = std::wstring(strQuery);
            g_enum_obj_idx[*ppEnum] = 0;
        }
    }
    if (new_vtbl)
        utils::logdbg("[+] IEnumWbemClassObject::Next patched");
    if (strQuery) {
        std::wstring wq(strQuery);
        std::string nq(wq.begin(), wq.end());
        utils::logdbg("[?] wmi: %s", nq.c_str());
    }
    return hr;
}

static HRESULT __stdcall hooked_ConnectServer(IWbemLocator* self, BSTR net, BSTR user,
    BSTR pwd, BSTR locale, LONG flags, BSTR authority,
    IWbemContext* pCtx, IWbemServices** ppNamespace)
{
    HRESULT hr = orig_ConnectServer(self, net, user, pwd, locale, flags, authority, pCtx, ppNamespace);
    if (FAILED(hr) || !ppNamespace || !*ppNamespace) return hr;

    bool patched_services = false;
    {
        std::lock_guard<std::mutex> lk(g_wmi_mtx);
        if (!g_wmi_services_patched) {
            g_wmi_services_patched = true;
            orig_ExecQuery = reinterpret_cast<ExecQuery_fn>(
                vtable_swap(*ppNamespace, VTIDX_SERVICES_ExecQuery,
                            reinterpret_cast<void*>(&hooked_ExecQuery)));
            patched_services = true;
        }
    }
    if (patched_services)
        utils::logdbg("[+] IWbemServices::ExecQuery patched");
    return hr;
}

static HRESULT WINAPI hooked_CoCreateInstance(REFCLSID rclsid, LPUNKNOWN pOuter,
    DWORD dwCls, REFIID riid, LPVOID* ppv)
{
    HRESULT hr = orig_CoCreateInstance(rclsid, pOuter, dwCls, riid, ppv);
    if (FAILED(hr) || !ppv || !*ppv) return hr;

    if (IsEqualCLSID(rclsid, kCLSID_WbemLocator) && IsEqualIID(riid, kIID_IWbemLocator)) {
        if (!orig_ConnectServer) {
            orig_ConnectServer = reinterpret_cast<ConnectServer_fn>(
                vtable_swap(*ppv, VTIDX_LOCATOR_ConnectServer,
                            reinterpret_cast<void*>(&hooked_ConnectServer)));
            utils::logdbg("[+] IWbemLocator::ConnectServer patched");
        }
    }
    return hr;
}

static void apply_display_mode(DEVMODEW* lpDevMode) {
    lpDevMode->dmPelsWidth        = static_cast<DWORD>(session.monitor_width);
    lpDevMode->dmPelsHeight       = static_cast<DWORD>(session.monitor_height);
    lpDevMode->dmDisplayFrequency = static_cast<DWORD>(session.monitor_refresh);
}

static BOOL WINAPI hooked_EnumDisplaySettings(LPCWSTR lpDevice, DWORD iModeNum, DEVMODEW* lpDevMode) {
    BOOL ok = orig_EnumDisplaySettings(lpDevice, iModeNum, lpDevMode);
    if (ok && lpDevMode && session.monitor_width > 0
        && (iModeNum == ENUM_CURRENT_SETTINGS || iModeNum == ENUM_REGISTRY_SETTINGS)) {
        apply_display_mode(lpDevMode);
        utils::logdbg("[*] display: %dx%d@%dHz",
            session.monitor_width, session.monitor_height, session.monitor_refresh);
    }
    return ok;
}

static BOOL WINAPI hooked_EnumDisplaySettingsExW(LPCWSTR lpDevice, DWORD iModeNum, DEVMODEW* lpDevMode, DWORD dwFlags) {
    BOOL ok = orig_EnumDisplaySettingsEx(lpDevice, iModeNum, lpDevMode, dwFlags);
    if (ok && lpDevMode && session.monitor_width > 0
        && (iModeNum == ENUM_CURRENT_SETTINGS || iModeNum == ENUM_REGISTRY_SETTINGS)) {
        apply_display_mode(lpDevMode);
    }
    return ok;
}

static BOOL WINAPI hooked_EnumDisplayDevicesW(LPCWSTR lpDevice, DWORD iDevNum,
    PDISPLAY_DEVICEW lpDisplayDevice, DWORD dwFlags)
{
    BOOL ok = orig_EnumDisplayDevicesW(lpDevice, iDevNum, lpDisplayDevice, dwFlags);
    if (ok && lpDisplayDevice && lpDevice && !session.display_model.empty()) {
        std::wstring devid(lpDisplayDevice->DeviceID);
        if (devid.find(L"MONITOR\\") != std::wstring::npos ||
            devid.find(L"DISPLAY\\") != std::wstring::npos) {
            std::wstring wm = s_to_wstr(session.display_model);
            wcsncpy_s(lpDisplayDevice->DeviceString, 128, wm.c_str(), _TRUNCATE);
            utils::logdbg("[*] EnumDisplayDevicesW monitor: %s", session.display_model.c_str());
        }
    }
    return ok;
}

static int WINAPI hooked_GetDeviceCaps(HDC hdc, int nIndex) {
    int val = orig_GetDeviceCaps(hdc, nIndex);
    // VREFRESH = 116
    if (nIndex == 116 && session.monitor_refresh > 0)
        return session.monitor_refresh;
    return val;
}

static BOOL WINAPI hooked_GlobalMemoryStatusEx(LPMEMORYSTATUSEX lpBuf) {
    BOOL ok = orig_GlobalMemoryStatusEx(lpBuf);
    if (ok && lpBuf && session.ram_mb > 0) {
        const uint64_t bytes = static_cast<uint64_t>(session.ram_mb) * 1024ULL * 1024ULL;
        lpBuf->ullTotalPhys = bytes;
        if (lpBuf->ullAvailPhys > bytes)
            lpBuf->ullAvailPhys = bytes / 4;
        utils::logdbg("[*] ram: %dMB total", session.ram_mb);
    }
    return ok;
}

// ─── SMBIOS (GetSystemFirmwareTable) hook ─────────────────────────────────

using GetSystemFirmwareTable_fn = DWORD(WINAPI*)(DWORD, DWORD, PVOID, DWORD);
static GetSystemFirmwareTable_fn orig_GetSystemFirmwareTable = nullptr;

// In-place replacement of a 1-based indexed string within an SMBIOS string section.
// Shorter replacement: shifts remaining strings left, zeros tail.
// Longer replacement: truncates to original length.
static void smbios_set_string(BYTE* sec, size_t sec_size, BYTE idx, const char* val) {
    if (!sec || sec_size == 0 || idx == 0 || !val) return;
    BYTE* end = sec + sec_size;
    BYTE* p = sec;
    for (BYTE i = 1; i < idx; ++i) {
        while (p < end && *p) ++p;
        if (p < end) ++p;
    }
    if (p >= end) return;
    BYTE* s0 = p;
    while (p < end && *p) ++p;
    if (p >= end) return;
    size_t old_len = static_cast<size_t>(p - s0);
    size_t new_len = strlen(val);
    if (new_len <= old_len) {
        memcpy(s0, val, new_len);
        s0[new_len] = 0;
        BYTE* src = s0 + old_len + 1;
        BYTE* dst = s0 + new_len + 1;
        size_t tail = static_cast<size_t>(end - src);
        if (src > dst && tail > 0) {
            memmove(dst, src, tail);
            memset(dst + tail, 0, static_cast<size_t>(src - dst));
        }
    } else {
        memcpy(s0, val, old_len); // truncate
    }
}

static DWORD WINAPI hooked_GetSystemFirmwareTable(DWORD sig, DWORD id, PVOID buf, DWORD sz) {
    DWORD result = orig_GetSystemFirmwareTable(sig, id, buf, sz);
    // Only modify RSMB (raw SMBIOS) when a buffer was actually filled
    if (sig != 'RSMB' || buf == nullptr || sz < 8 || result < 8
        || session.board_model.empty()) return result;

    // RawSMBIOSData: 4 bytes header + DWORD Length + table bytes
    DWORD table_len = *reinterpret_cast<DWORD*>(static_cast<BYTE*>(buf) + 4);
    BYTE* table     = static_cast<BYTE*>(buf) + 8;
    table_len = (table_len < result - 8) ? table_len : result - 8;
    BYTE* table_end = table + table_len;

    for (BYTE* p = table; p + 4 <= table_end; ) {
        BYTE type   = p[0];
        BYTE hdrlen = p[1];
        if (type == 127) break; // end-of-table
        if (p + hdrlen > table_end) break;

        // Locate end of string section (double-null terminator)
        BYTE* str0 = p + hdrlen;
        BYTE* q    = str0;
        while (q + 1 < table_end && !(q[0] == 0 && q[1] == 0)) ++q;
        BYTE* struct_end = (q + 2 <= table_end) ? q + 2 : table_end;
        size_t sec_sz = static_cast<size_t>(struct_end - str0);

        if ((type == 1 || type == 2) && hdrlen > 5) {
            BYTE mfr_idx  = p[4]; // Manufacturer string index
            BYTE prod_idx = p[5]; // Product / ProductName string index
            if (mfr_idx)
                smbios_set_string(str0, sec_sz, mfr_idx, session.board_manufacturer.c_str());
            if (prod_idx)
                smbios_set_string(str0, sec_sz, prod_idx, session.board_model.c_str());
            utils::logdbg("[*] smbios type%d: %s / %s", type,
                session.board_manufacturer.c_str(), session.board_model.c_str());
        }
        p = struct_end;
    }
    return result;
}

// ──────────────────────────────────────────────────────────────────────────

static void setup_system_hooks() {
    HMODULE ole32    = GetModuleHandleW(L"ole32.dll");
    if (!ole32) ole32 = LoadLibraryW(L"ole32.dll");
    HMODULE user32   = GetModuleHandleW(L"user32.dll");
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    if (!kernel32) kernel32 = GetModuleHandleW(L"kernelbase.dll");
    HMODULE dxgi     = GetModuleHandleW(L"dxgi.dll");
    if (!dxgi) dxgi  = LoadLibraryW(L"dxgi.dll");

    if (ole32)
        install_hook(GetProcAddress(ole32, "CoCreateInstance"),
            reinterpret_cast<LPVOID>(&hooked_CoCreateInstance),
            reinterpret_cast<LPVOID*>(&orig_CoCreateInstance),
            "CoCreateInstance hook installed.", "could not find CoCreateInstance.");

    if (dxgi) {
        if (auto f = GetProcAddress(dxgi, "CreateDXGIFactory"))
            install_hook(f,
                reinterpret_cast<LPVOID>(&hooked_CreateDXGIFactory),
                reinterpret_cast<LPVOID*>(&orig_CreateDXGIFactory),
                "CreateDXGIFactory hook installed.", "could not find CreateDXGIFactory.");
        if (auto f = GetProcAddress(dxgi, "CreateDXGIFactory1"))
            install_hook(f,
                reinterpret_cast<LPVOID>(&hooked_CreateDXGIFactory1),
                reinterpret_cast<LPVOID*>(&orig_CreateDXGIFactory1),
                "CreateDXGIFactory1 hook installed.", "could not find CreateDXGIFactory1.");
        if (auto f = GetProcAddress(dxgi, "CreateDXGIFactory2"))
            install_hook(f,
                reinterpret_cast<LPVOID>(&hooked_CreateDXGIFactory2),
                reinterpret_cast<LPVOID*>(&orig_CreateDXGIFactory2),
                "CreateDXGIFactory2 hook installed.", "could not find CreateDXGIFactory2.");
    }

    if (user32) {
        install_hook(GetProcAddress(user32, "EnumDisplaySettingsW"),
            reinterpret_cast<LPVOID>(&hooked_EnumDisplaySettings),
            reinterpret_cast<LPVOID*>(&orig_EnumDisplaySettings),
            "EnumDisplaySettingsW hook installed.", "could not find EnumDisplaySettingsW.");
        install_hook(GetProcAddress(user32, "EnumDisplaySettingsExW"),
            reinterpret_cast<LPVOID>(&hooked_EnumDisplaySettingsExW),
            reinterpret_cast<LPVOID*>(&orig_EnumDisplaySettingsEx),
            "EnumDisplaySettingsExW hook installed.", "could not find EnumDisplaySettingsExW.");
        install_hook(GetProcAddress(user32, "GetSystemMetrics"),
            reinterpret_cast<LPVOID>(&hooked_GetSystemMetrics),
            reinterpret_cast<LPVOID*>(&orig_GetSystemMetrics),
            "GetSystemMetrics hook installed.", "could not find GetSystemMetrics.");
        install_hook(GetProcAddress(user32, "EnumDisplayDevicesW"),
            reinterpret_cast<LPVOID>(&hooked_EnumDisplayDevicesW),
            reinterpret_cast<LPVOID*>(&orig_EnumDisplayDevicesW),
            "EnumDisplayDevicesW hook installed.", "could not find EnumDisplayDevicesW.");
    }

    // GetDeviceCaps(VREFRESH) — used by Steam for refresh rate in System Info
    {
        HMODULE gdi32 = GetModuleHandleW(L"gdi32.dll");
        if (!gdi32) gdi32 = LoadLibraryW(L"gdi32.dll");
        if (gdi32)
            install_hook(GetProcAddress(gdi32, "GetDeviceCaps"),
                reinterpret_cast<LPVOID>(&hooked_GetDeviceCaps),
                reinterpret_cast<LPVOID*>(&orig_GetDeviceCaps),
                "GetDeviceCaps hook installed.", "could not find GetDeviceCaps.");
    }

    if (kernel32) {
        install_hook(GetProcAddress(kernel32, "GlobalMemoryStatusEx"),
            reinterpret_cast<LPVOID>(&hooked_GlobalMemoryStatusEx),
            reinterpret_cast<LPVOID*>(&orig_GlobalMemoryStatusEx),
            "GlobalMemoryStatusEx hook installed.", "could not find GlobalMemoryStatusEx.");
    }

    // GetSystemFirmwareTable lives in kernelbase.dll on Win10+ (kernel32 just forwards)
    {
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        if (!kb) kb = LoadLibraryW(L"kernelbase.dll");
        LPVOID fn_gsft = kb ? GetProcAddress(kb, "GetSystemFirmwareTable") : nullptr;
        if (!fn_gsft && kernel32)
            fn_gsft = GetProcAddress(kernel32, "GetSystemFirmwareTable");
        utils::logdbg("[*] GetSystemFirmwareTable addr: %p (kb=%p)", fn_gsft, kb);
        install_hook(fn_gsft,
            reinterpret_cast<LPVOID>(&hooked_GetSystemFirmwareTable),
            reinterpret_cast<LPVOID*>(&orig_GetSystemFirmwareTable),
            "GetSystemFirmwareTable hook installed.", "could not find GetSystemFirmwareTable.");
    }

    // D3D9: patch IDirect3D9 vtable for GetAdapterCount (→1) and GetAdapterDisplayMode (→refresh)
    // All IDirect3D9 objects share the same vtable, so patching one temp instance covers all.
    {
        HMODULE d3d9dll = GetModuleHandleW(L"d3d9.dll");
        if (!d3d9dll) d3d9dll = LoadLibraryW(L"d3d9.dll");
        if (d3d9dll) {
            auto create9 = reinterpret_cast<Direct3DCreate9_fn>(
                GetProcAddress(d3d9dll, "Direct3DCreate9"));
            if (create9) {
                void* tmp = create9(32); // D3D_SDK_VERSION = 32
                if (tmp) {
                    patch_d3d9(tmp);
                    using release_fn = ULONG(__stdcall*)(void*);
                    reinterpret_cast<release_fn>((*reinterpret_cast<void***>(tmp))[2])(tmp);
                } else {
                    utils::logdbg("[-] Direct3DCreate9 returned null");
                }
            } else {
                utils::logdbg("[-] Direct3DCreate9 not found in d3d9.dll");
            }
        } else {
            utils::logdbg("[-] d3d9.dll not available");
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────

void setup_steam_hooks(HMODULE steamclient_handle)
{
    utils::logdbg("[*] steamclient64.dll found. hooks processing");

    const uintptr_t machine_guid_target = utils::get_absolute_address(
        utils::find_pattern(xorstr_("steamclient64.dll"), patterns::machine_guid_call));
    const uintptr_t mac_address_target = utils::get_absolute_address(
        utils::find_pattern(xorstr_("steamclient64.dll"), patterns::mac_address_call));
    const uintptr_t mac_address_target_two = utils::get_absolute_address(
		utils::find_pattern(xorstr_("steamclient64.dll"), patterns::mac_address_call_2));
    const uintptr_t disk_serial_target = utils::get_absolute_address(
        utils::find_pattern(xorstr_("steamclient64.dll"), patterns::disk_serial_call));


    install_hook(reinterpret_cast<LPVOID>(machine_guid_target), reinterpret_cast<LPVOID>(&hook_get_machine_guid), reinterpret_cast<LPVOID*>(&orig_get_machine_guid), "machine guid hook installed.", "could not resolve machine guid target.");
    install_hook(reinterpret_cast<LPVOID>(mac_address_target), reinterpret_cast<LPVOID>(&hook_get_mac_address), reinterpret_cast<LPVOID*>(&orig_get_mac_address), "mac address hook installed.", "could not resolve mac address target.");
    install_hook(reinterpret_cast<LPVOID>(mac_address_target_two), reinterpret_cast<LPVOID>(&hook_get_mac_two), reinterpret_cast<LPVOID*>(&orig_get_mac_address_two), "mac address 2 hook installed.", "could not resolve mac address 2 target.");
    install_hook(reinterpret_cast<LPVOID>(disk_serial_target), reinterpret_cast<LPVOID>(&hook_get_disk_serial), reinterpret_cast<LPVOID*>(&orig_get_disk_serial), "disk serial hook installed.", "could not resolve disk serial target.");
    
}

void setup_tier0_hooks(HMODULE tier0_handle)
{
    utils::logdbg("[*] tier0_s64.dll found. hooks processing");

    LPVOID local_hostname_target = reinterpret_cast<LPVOID>(
        GetProcAddress(tier0_handle, "GetLocalHostname")
        );

    utils::logdbg("[*] GetLocalHostname addr: %p", local_hostname_target);

    install_hook(
        local_hostname_target,
        reinterpret_cast<LPVOID>(&hook_get_local_hostname),
        reinterpret_cast<LPVOID*>(&orig_get_local_hostname),
        "pc name hook installed",
        "could not find GetLocalHostname export"
    );
}

void CALLBACK dll_notification_callback(ULONG reason, const LDR_DLL_NOTIFICATION_DATA* data, PVOID context)
{
    if (reason != LDR_DLL_NOTIFICATION_REASON_LOADED)
        return;

    if (!data || !data->Loaded.BaseDllName || !data->Loaded.BaseDllName->Buffer)
        return;

    std::wstring dll_name(
        data->Loaded.BaseDllName->Buffer,
        data->Loaded.BaseDllName->Length / sizeof(wchar_t)
    );

    dll_name = utils::to_lower(dll_name);

    if (!tier0_hooks_placed && dll_name == xorstr_(L"tier0_s64.dll"))
    {
        tier0_hooks_placed = true;
        HMODULE tier0 = reinterpret_cast<HMODULE>(data->Loaded.DllBase);
        setup_tier0_hooks(tier0);
    }

    if (!steam_hooks_placed && dll_name == xorstr_(L"steamclient64.dll"))
    {
        steam_hooks_placed = true;
        HMODULE steamclient = reinterpret_cast<HMODULE>(data->Loaded.DllBase);
        setup_steam_hooks(steamclient);
    }
}

void hooks::set_session_profile(const session_profile& profile)
{
    session = profile;
}

bool hooks::init( )
{
    utils::logdbg("[*] initializing hooks...");

    if (MH_Initialize( ) != MH_OK)
    {
        utils::logdbg("[-] hook init failed.");
        return false;
    }

    setup_system_hooks();

    auto ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
    {
        utils::logdbg("[-] failed to get ntdll.dll");
        return false;
    }

    auto LdrRegisterDllNotification = reinterpret_cast<LdrRegisterDllNotification_t>(
        GetProcAddress(ntdll, "LdrRegisterDllNotification")
        );

    if (!LdrRegisterDllNotification)
    {
        utils::logdbg("[-] failed to resolve LdrRegisterDllNotification.");
        return false;
    }

    NTSTATUS status = LdrRegisterDllNotification(
        0,
        dll_notification_callback,
        nullptr,
        &g_dll_notify_cookie
    );

    if (status >= 0)
    {
        utils::logdbg("[+] LdrRegisterDllNotification success!");


        if (HMODULE tier0 = GetModuleHandleW(L"tier0_s64.dll"))
        {
            if (!tier0_hooks_placed)
            {
                tier0_hooks_placed = true;
                CreateThread(nullptr, 0, [](LPVOID lpParam) -> DWORD {
                    setup_tier0_hooks(static_cast<HMODULE>(lpParam));
                    return 0;
                    }, tier0, 0, nullptr);
            }
        }

        if (HMODULE steamclient = GetModuleHandleW(L"steamclient64.dll"))
        {
            if (!steam_hooks_placed)
            {
                steam_hooks_placed = true;
                CreateThread(nullptr, 0, [](LPVOID lpParam) -> DWORD {
                    setup_steam_hooks(static_cast<HMODULE>(lpParam));
                    return 0;
                    }, steamclient, 0, nullptr);
            }
        }

        return true;
    }

    utils::logdbg("[-] LdrRegisterDllNotification failed.");
    return false;
}