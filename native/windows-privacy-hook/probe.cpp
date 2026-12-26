#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#ifndef DISABLE_NLS_DEPRECATION
#define DISABLE_NLS_DEPRECATION
#endif

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ole2.h>
#include <locationapi.h>
#include <wlanapi.h>
#include <activation.h>
#include <roapi.h>
#include <winstring.h>
#include <winnls.h>
#include <winreg.h>
#include <winuser.h>
#include <shellapi.h>
#include <winhttp.h>
#include <windows.foundation.h>
#include <windows.devices.geolocation.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <new>
#include <string>
#include <vector>

namespace {

namespace WDG = ABI::Windows::Devices::Geolocation;
namespace WF = ABI::Windows::Foundation;

using AccessOperation = WF::IAsyncOperation<WDG::GeolocationAccessStatus>;
using AccessCompletedHandler = WF::IAsyncOperationCompletedHandler<WDG::GeolocationAccessStatus>;
using GeopositionOperation = WF::IAsyncOperation<WDG::Geoposition*>;
using GeopositionCompletedHandler = WF::IAsyncOperationCompletedHandler<WDG::Geoposition*>;
using PositionChangedHandler = WF::ITypedEventHandler<WDG::Geolocator*, WDG::PositionChangedEventArgs*>;
using StatusChangedHandler = WF::ITypedEventHandler<WDG::Geolocator*, WDG::StatusChangedEventArgs*>;

const wchar_t kGeolocatorClass[] = L"Windows.Devices.Geolocation.Geolocator";

std::string Narrow(const wchar_t* text) {
    if (!text || !text[0]) return std::string();
    int needed = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return std::string();
    std::string output(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, output.data(), needed, nullptr, nullptr);
    output.resize(static_cast<size_t>(needed - 1));
    return output;
}

struct ProbeOptions {
    bool child = false;
    bool help = false;
    std::wstring loadDllPath;
    std::wstring dnsHost;
    bool hasLinkUrl = false;
    std::wstring linkUrl;
};

std::wstring QuoteWindowsArgument(const std::wstring& value) {
    if (value.empty()) return std::wstring(2, L'\x22');
    bool needsQuotes = false;
    for (wchar_t ch : value) {
        if (ch == L' ' || ch == L'\t' || ch == L'"') {
            needsQuotes = true;
            break;
        }
    }
    if (!needsQuotes) return value;

    std::wstring quoted;
    quoted.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t ch : value) {
        if (ch == L'\\') {
            ++backslashes;
            continue;
        }
        if (ch == L'"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted.push_back(L'"');
            backslashes = 0;
            continue;
        }
        if (backslashes > 0) {
            quoted.append(backslashes, L'\\');
            backslashes = 0;
        }
        quoted.push_back(ch);
    }
    if (backslashes > 0) quoted.append(backslashes * 2, L'\\');
    quoted.push_back(L'"');
    return quoted;
}

bool ParseProbeOptions(int argc, wchar_t** argv, ProbeOptions* options) {
    for (int index = 1; index < argc; ++index) {
        std::wstring arg = argv[index];
        if (arg == L"--child") {
            options->child = true;
        } else if (arg == L"--help" || arg == L"-h" || arg == L"/?") {
            options->help = true;
        } else if (arg == L"--load" || arg == L"--dns-host" || arg == L"--link-url") {
            if (index + 1 >= argc) return false;
            const std::wstring value = argv[++index];
            if (arg == L"--load") {
                options->loadDllPath = value;
            } else if (arg == L"--dns-host") {
                options->dnsHost = value;
            } else {
                options->hasLinkUrl = true;
                options->linkUrl = value;
            }
        } else if (arg.rfind(L"--load=", 0) == 0) {
            options->loadDllPath = arg.substr(7);
        } else if (arg.rfind(L"--dns-host=", 0) == 0) {
            options->dnsHost = arg.substr(11);
        } else if (arg.rfind(L"--link-url=", 0) == 0) {
            options->hasLinkUrl = true;
            options->linkUrl = arg.substr(11);
        }
    }
    return true;
}

std::wstring ReadEnvironmentVariable(const wchar_t* name) {
    if (!name || !name[0]) return std::wstring();
    DWORD length = GetEnvironmentVariableW(name, nullptr, 0);
    if (length == 0) return std::wstring();
    std::wstring value(length, L'\0');
    DWORD copied = GetEnvironmentVariableW(name, value.data(), length);
    if (copied == 0 || copied >= length) return std::wstring();
    value.resize(copied);
    return value;
}

std::wstring ResolveDnsHost(const ProbeOptions& options) {
    if (!options.dnsHost.empty()) return options.dnsHost;
    return ReadEnvironmentVariable(L"ENVARA_PROBE_DNS_HOST");
}

void CheckProxyHiding() {
    DWORD proxyEnable = 0;
    bool hasProxyEnable = false;
    bool hasProxyServer = false;
    std::string proxyServer;

    HKEY settingsKey = nullptr;
    LONG openResult = RegOpenKeyExW(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
        0,
        KEY_QUERY_VALUE,
        &settingsKey);
    if (openResult == ERROR_SUCCESS && settingsKey) {
        DWORD proxyEnableType = 0;
        DWORD proxyEnableSize = sizeof(proxyEnable);
        LONG proxyEnableResult = RegQueryValueExW(
            settingsKey,
            L"ProxyEnable",
            nullptr,
            &proxyEnableType,
            reinterpret_cast<LPBYTE>(&proxyEnable),
            &proxyEnableSize);
        if (proxyEnableResult == ERROR_SUCCESS &&
            proxyEnableType == REG_DWORD &&
            proxyEnableSize == sizeof(DWORD)) {
            hasProxyEnable = true;
        }

        DWORD proxyServerType = 0;
        DWORD proxyServerSize = 0;
        LONG proxyServerSizeResult = RegQueryValueExW(
            settingsKey,
            L"ProxyServer",
            nullptr,
            &proxyServerType,
            nullptr,
            &proxyServerSize);
        if (proxyServerSizeResult == ERROR_SUCCESS &&
            (proxyServerType == REG_SZ || proxyServerType == REG_EXPAND_SZ)) {
            std::vector<wchar_t> proxyServerBuffer(
                proxyServerSize / sizeof(wchar_t) + 2,
                L'\0');
            DWORD proxyServerDataSize = proxyServerSize;
            LONG proxyServerResult = RegQueryValueExW(
                settingsKey,
                L"ProxyServer",
                nullptr,
                &proxyServerType,
                reinterpret_cast<LPBYTE>(proxyServerBuffer.data()),
                &proxyServerDataSize);
            if (proxyServerResult == ERROR_SUCCESS) {
                proxyServerBuffer.back() = L'\0';
                hasProxyServer = true;
                proxyServer = Narrow(proxyServerBuffer.data());
            }
        }
        RegCloseKey(settingsKey);
    }

    if (hasProxyEnable) {
        std::printf("proxy_enable=%lu\n", static_cast<unsigned long>(proxyEnable));
    } else {
        std::printf("proxy_enable=missing\n");
    }
    if (hasProxyServer) {
        std::printf("proxy_server=%s\n", proxyServer.c_str());
    } else {
        std::printf("proxy_server=missing\n");
    }

    std::string winhttpProxy = "none";
    int autoDetect = 0;
    HMODULE winhttp = LoadLibraryW(L"winhttp.dll");
    if (winhttp) {
        using WinHttpGetIEProxyConfigForCurrentUserFn =
            BOOL (WINAPI *)(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG*);
        SetLastError(0);
        WinHttpGetIEProxyConfigForCurrentUserFn getIEProxyConfig =
            reinterpret_cast<WinHttpGetIEProxyConfigForCurrentUserFn>(
                reinterpret_cast<void*>(
                    GetProcAddress(winhttp, "WinHttpGetIEProxyConfigForCurrentUser")));
        if (getIEProxyConfig) {
            WINHTTP_CURRENT_USER_IE_PROXY_CONFIG config{};
            BOOL gotConfig = getIEProxyConfig(&config);
            if (gotConfig) {
                autoDetect = config.fAutoDetect ? 1 : 0;
                if (config.lpszProxy && config.lpszProxy[0]) {
                    winhttpProxy = Narrow(config.lpszProxy);
                }
            }
            if (config.lpszProxy) GlobalFree(config.lpszProxy);
            if (config.lpszProxyBypass) GlobalFree(config.lpszProxyBypass);
            if (config.lpszAutoConfigUrl) GlobalFree(config.lpszAutoConfigUrl);
        }
        FreeLibrary(winhttp);
    }
    std::printf("winhttp_ie_proxy=%s auto=%d\n", winhttpProxy.c_str(), autoDetect);
}

void CheckLinkUrl(const ProbeOptions& options) {
    bool executed = false;
    int instance = 0;
    DWORD linkError = 0;

    HMODULE shell32 = LoadLibraryW(L"shell32.dll");
    if (!shell32) {
        linkError = GetLastError();
    } else {
        using ShellExecuteExWFn = BOOL (WINAPI *)(SHELLEXECUTEINFOW*);
        SetLastError(0);
        ShellExecuteExWFn shellExecuteExW =
            reinterpret_cast<ShellExecuteExWFn>(
                reinterpret_cast<void*>(GetProcAddress(shell32, "ShellExecuteExW")));
        if (!shellExecuteExW) {
            linkError = GetLastError();
            if (linkError == 0) linkError = ERROR_PROC_NOT_FOUND;
        } else {
            SHELLEXECUTEINFOW execInfo{};
            execInfo.cbSize = sizeof(execInfo);
            execInfo.fMask = SEE_MASK_NOASYNC;
            execInfo.hwnd = nullptr;
            execInfo.lpVerb = L"open";
            execInfo.lpFile = options.linkUrl.c_str();
            execInfo.nShow = SW_SHOWNORMAL;
            SetLastError(0);
            BOOL result = shellExecuteExW(&execInfo);
            instance = static_cast<int>(
                reinterpret_cast<INT_PTR>(execInfo.hInstApp));
            if (result) {
                executed = true;
                linkError = 0;
            } else {
                linkError = GetLastError();
            }
        }
        FreeLibrary(shell32);
    }

    std::printf(
        "link_exec_ok=%d link_inst=%d link_err=%lu\n",
        executed ? 1 : 0,
        instance,
        static_cast<unsigned long>(linkError));
}

template <typename TResult>
class FlagCompletedHandler final : public WF::IAsyncOperationCompletedHandler<TResult> {
public:
    explicit FlagCompletedHandler(std::atomic<bool>* completed) : m_completed(completed) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) ||
            IsEqualIID(riid, __uuidof(WF::IAsyncOperationCompletedHandler<TResult>))) {
            *ppvObject = static_cast<WF::IAsyncOperationCompletedHandler<TResult>*>(this);
            AddRef();
            return S_OK;
        }
        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE Invoke(WF::IAsyncOperation<TResult>*, WF::AsyncStatus status) override {
        if (m_completed) m_completed->store(status == WF::AsyncStatus::Completed);
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
    std::atomic<bool>* m_completed;
};

struct PositionSample {
    bool hasValue = false;
    double latitude = 0.0;
    double longitude = 0.0;
    double accuracy = 0.0;
};

bool ReadGeoposition(WDG::IGeoposition* position, double* latitude, double* longitude, double* accuracy) {
    if (!position || !latitude || !longitude || !accuracy) return false;
    WDG::IGeocoordinate* coordinate = nullptr;
    if (FAILED(position->get_Coordinate(&coordinate)) || !coordinate) return false;
    double lat = 0.0;
    double lon = 0.0;
    double acc = 0.0;
    HRESULT hrLat = coordinate->get_Latitude(&lat);
    HRESULT hrLon = coordinate->get_Longitude(&lon);
    HRESULT hrAcc = coordinate->get_Accuracy(&acc);
    coordinate->Release();
    if (FAILED(hrLat) || FAILED(hrLon) || FAILED(hrAcc)) return false;
    *latitude = lat;
    *longitude = lon;
    *accuracy = acc;
    return true;
}

class ProbePositionChangedHandler final : public PositionChangedHandler {
public:
    ProbePositionChangedHandler(HANDLE readyEvent, PositionSample* sample)
        : m_readyEvent(readyEvent), m_sample(sample) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) ||
            IsEqualIID(riid, __uuidof(PositionChangedHandler))) {
            *ppvObject = static_cast<PositionChangedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE Invoke(WDG::IGeolocator*, WDG::IPositionChangedEventArgs* args) override {
        if (args && m_sample) {
            WDG::IGeoposition* position = nullptr;
            if (SUCCEEDED(args->get_Position(&position)) && position) {
                double lat = 0.0;
                double lon = 0.0;
                double acc = 0.0;
                if (ReadGeoposition(position, &lat, &lon, &acc)) {
                    m_sample->latitude = lat;
                    m_sample->longitude = lon;
                    m_sample->accuracy = acc;
                    m_sample->hasValue = true;
                }
                position->Release();
            }
        }
        if (m_readyEvent) SetEvent(m_readyEvent);
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
    HANDLE m_readyEvent;
    PositionSample* m_sample;
};

class ProbeStatusChangedHandler final : public StatusChangedHandler {
public:
    explicit ProbeStatusChangedHandler(std::atomic<int>* status) : m_status(status) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override {
        if (!ppvObject) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) ||
            IsEqualIID(riid, __uuidof(StatusChangedHandler))) {
            *ppvObject = static_cast<StatusChangedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return m_ref.fetch_add(1) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = m_ref.fetch_sub(1) - 1;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE Invoke(WDG::IGeolocator*, WDG::IStatusChangedEventArgs* args) override {
        if (args && m_status) {
            WDG::PositionStatus status = WDG::PositionStatus_NotInitialized;
            if (SUCCEEDED(args->get_Status(&status))) {
                m_status->store(static_cast<int>(status));
            }
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> m_ref{1};
    std::atomic<int>* m_status;
};

void CheckWlan() {
    DWORD negotiated = 0;
    HANDLE handle = nullptr;
    DWORD result = WlanOpenHandle(2, nullptr, &negotiated, &handle);
    if (result == ERROR_SUCCESS) {
        std::printf("wlan_open=allowed\n");
        if (handle) WlanCloseHandle(handle, nullptr);
    } else {
        std::printf("wlan_open=blocked error=%lu\n", static_cast<unsigned long>(result));
    }
}

void CheckTimeZone() {
    DYNAMIC_TIME_ZONE_INFORMATION timeZone{};
    DWORD id = GetDynamicTimeZoneInformation(&timeZone);
    std::printf("tz_key=%s bias=%ld tz_id=%lu\n",
        Narrow(timeZone.TimeZoneKeyName).c_str(),
        static_cast<long>(timeZone.Bias),
        static_cast<unsigned long>(id));
}

void CheckGeoId() {
    GEOID geoid = GetUserGeoID(GEOCLASS_NATION);
    wchar_t geoName[64] = {};
    int length = GetUserDefaultGeoName(geoName, static_cast<int>(sizeof(geoName) / sizeof(geoName[0])));
    std::printf("geoid=%ld geo_iso2=%s\n",
        static_cast<long>(geoid),
        length > 0 ? Narrow(geoName).c_str() : "");
}

std::string ReadMachineGuid() {
    wchar_t value[128] = {};
    DWORD size = static_cast<DWORD>(sizeof(value));
    LONG status = RegGetValueW(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Cryptography",
        L"MachineGuid",
        RRF_RT_REG_SZ,
        nullptr,
        value,
        &size);
    if (status != ERROR_SUCCESS) return "fail";
    if (size >= sizeof(wchar_t) && size <= sizeof(value)) {
        value[(size / sizeof(wchar_t)) - 1] = L'\0';
    }
    return Narrow(value);
}

std::string ReadFirstPhysicalMac() {
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG size = 0;
    ULONG result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &size);
    if (size == 0 || (result != NO_ERROR && result != ERROR_BUFFER_OVERFLOW)) return "fail";
    std::vector<unsigned char> buffer(size);
    PIP_ADAPTER_ADDRESSES addresses = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
    result = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, addresses, &size);
    if (result != NO_ERROR) return "fail";

    for (PIP_ADAPTER_ADDRESSES adapter = addresses; adapter; adapter = adapter->Next) {
        if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (adapter->PhysicalAddressLength != 6) continue;
        char output[18] = {};
        std::snprintf(
            output,
            sizeof(output),
            "%02x:%02x:%02x:%02x:%02x:%02x",
            static_cast<unsigned>(adapter->PhysicalAddress[0]),
            static_cast<unsigned>(adapter->PhysicalAddress[1]),
            static_cast<unsigned>(adapter->PhysicalAddress[2]),
            static_cast<unsigned>(adapter->PhysicalAddress[3]),
            static_cast<unsigned>(adapter->PhysicalAddress[4]),
            static_cast<unsigned>(adapter->PhysicalAddress[5]));
        return std::string(output);
    }
    return "fail";
}

void CheckIdentity() {
    const std::string machineGuid = ReadMachineGuid();
    const std::string mac = ReadFirstPhysicalMac();
    std::printf("machine_guid=%s\n", machineGuid.c_str());
    std::printf("mac=%s\n", mac.c_str());

    wchar_t locale[LOCALE_NAME_MAX_LENGTH] = {};
    const int localeLength = GetUserDefaultLocaleName(locale, LOCALE_NAME_MAX_LENGTH);
    const std::string localeValue = localeLength > 0 ? Narrow(locale) : std::string("fail");

    wchar_t keyboard[KL_NAMELENGTH] = {};
    const bool keyboardOk = GetKeyboardLayoutNameW(keyboard) != FALSE;
    const std::string keyboardValue = keyboardOk ? Narrow(keyboard) : std::string("fail");

    std::printf(
        "locale=%s lcid=0x%04lX kbd=%s\n",
        localeValue.c_str(),
        static_cast<unsigned long>(GetUserDefaultLCID()),
        keyboardValue.c_str());

    wchar_t computer[256] = {};
    DWORD computerLength = static_cast<DWORD>(sizeof(computer) / sizeof(computer[0]));
    const bool computerOk = GetComputerNameW(computer, &computerLength) != FALSE;
    const std::string computerValue = computerOk ? Narrow(computer) : std::string("fail");

    wchar_t user[256] = {};
    DWORD userLength = static_cast<DWORD>(sizeof(user) / sizeof(user[0]));
    const bool userOk = GetUserNameW(user, &userLength) != FALSE;
    const std::string userValue = userOk ? Narrow(user) : std::string("fail");

    std::printf("computer=%s user=%s\n", computerValue.c_str(), userValue.c_str());
}

void CheckDns(const std::wstring& dnsHost) {
    if (dnsHost.empty()) return;
    const std::string host = Narrow(dnsHost.c_str());
    std::string ips;
    WSADATA wsaData{};
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0) {
        ADDRINFOW hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        PADDRINFOW result = nullptr;
        if (GetAddrInfoW(dnsHost.c_str(), nullptr, &hints, &result) == 0 && result) {
            for (PADDRINFOW entry = result; entry; entry = entry->ai_next) {
                if (entry->ai_family != AF_INET ||
                    !entry->ai_addr ||
                    entry->ai_addrlen < sizeof(sockaddr_in)) {
                    continue;
                }
                const sockaddr_in* address = reinterpret_cast<const sockaddr_in*>(entry->ai_addr);
                wchar_t ip[INET_ADDRSTRLEN] = {};
                if (!InetNtopW(AF_INET, &address->sin_addr, ip, INET_ADDRSTRLEN)) continue;
                if (!ips.empty()) ips.push_back(',');
                ips += Narrow(ip);
            }
            FreeAddrInfoW(result);
        }
        WSACleanup();
    }
    if (ips.empty()) ips = "fail";
    std::printf("dns_host=%s dns_ips=%s\n", host.c_str(), ips.c_str());
    std::fflush(stdout);
}

void CheckComLocation() {
    ILocation* location = nullptr;
    HRESULT hr = CoCreateInstance(
        CLSID_Location,
        nullptr,
        CLSCTX_INPROC_SERVER,
        IID_ILocation,
        reinterpret_cast<void**>(&location));
    if (FAILED(hr) || !location) {
        std::printf("com_location=create_fail hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return;
    }

    ILocationReport* report = nullptr;
    hr = location->GetReport(IID_ILatLongReport, &report);
    ILatLongReport* latLong = nullptr;
    if (SUCCEEDED(hr) && report) {
        hr = report->QueryInterface(IID_ILatLongReport, reinterpret_cast<void**>(&latLong));
        report->Release();
    }
    if (SUCCEEDED(hr) && latLong) {
        DOUBLE lat = 0.0;
        DOUBLE lon = 0.0;
        DOUBLE acc = 0.0;
        HRESULT hrLat = latLong->GetLatitude(&lat);
        HRESULT hrLon = latLong->GetLongitude(&lon);
        HRESULT hrAcc = latLong->GetErrorRadius(&acc);
        if (SUCCEEDED(hrLat) && SUCCEEDED(hrLon) && SUCCEEDED(hrAcc)) {
            std::printf("com_location lat=%.6f lon=%.6f acc=%.2f\n", lat, lon, acc);
        } else {
            HRESULT failure = FAILED(hrLat) ? hrLat : (FAILED(hrLon) ? hrLon : hrAcc);
            std::printf("com_location=read_fail hr=0x%08lX\n", static_cast<unsigned long>(failure));
        }
        latLong->Release();
    } else {
        std::printf("com_location=get_report_fail hr=0x%08lX\n", static_cast<unsigned long>(hr));
    }
    location->Release();
}

void CheckWinRt() {
    HSTRING classId = nullptr;
    HRESULT hr = WindowsCreateString(
        kGeolocatorClass,
        static_cast<UINT32>(wcslen(kGeolocatorClass)),
        &classId);
    if (FAILED(hr) || !classId) {
        std::printf("winrt=create_string_fail hr=0x%08lX\n", static_cast<unsigned long>(hr));
        return;
    }

    WDG::IGeolocatorStatics* statics = nullptr;
    hr = RoGetActivationFactory(
        classId,
        __uuidof(WDG::IGeolocatorStatics),
        reinterpret_cast<void**>(&statics));
    if (SUCCEEDED(hr) && statics) {
        AccessOperation* accessOperation = nullptr;
        HRESULT accessHr = statics->RequestAccessAsync(&accessOperation);
        if (SUCCEEDED(accessHr) && accessOperation) {
            std::atomic<bool> completed{false};
            AccessCompletedHandler* handler =
                new (std::nothrow) FlagCompletedHandler<WDG::GeolocationAccessStatus>(&completed);
            if (handler) {
                accessOperation->put_Completed(handler);
                handler->Release();
            }
            WDG::GeolocationAccessStatus accessStatus = WDG::GeolocationAccessStatus_Unspecified;
            HRESULT resultHr = accessOperation->GetResults(&accessStatus);
            const char* label = accessStatus == WDG::GeolocationAccessStatus_Allowed
                ? "allowed"
                : (accessStatus == WDG::GeolocationAccessStatus_Denied ? "denied" : "unknown");
            std::printf("winrt_access=%s completed=%d hr=0x%08lX\n",
                label,
                completed.load() ? 1 : 0,
                static_cast<unsigned long>(resultHr));
            accessOperation->Release();
        } else {
            std::printf("winrt_access=request_fail hr=0x%08lX\n", static_cast<unsigned long>(accessHr));
        }
        statics->Release();
    } else {
        std::printf("winrt_statics=fail hr=0x%08lX\n", static_cast<unsigned long>(hr));
    }

    IInspectable* inspectable = nullptr;
    hr = RoActivateInstance(classId, &inspectable);
    WDG::IGeolocator* geolocator = nullptr;
    if (SUCCEEDED(hr) && inspectable) {
        hr = inspectable->QueryInterface(
            __uuidof(WDG::IGeolocator),
            reinterpret_cast<void**>(&geolocator));
        inspectable->Release();
    }
    if (FAILED(hr) || !geolocator) {
        std::printf("winrt_activate=fail hr=0x%08lX\n", static_cast<unsigned long>(hr));
        WindowsDeleteString(classId);
        return;
    }

    WDG::PositionStatus locationStatus = WDG::PositionStatus_NotInitialized;
    HRESULT statusHr = geolocator->get_LocationStatus(&locationStatus);
    std::printf("winrt_location_status=%s hr=0x%08lX\n",
        locationStatus == WDG::PositionStatus_Ready ? "ready" : "other",
        static_cast<unsigned long>(statusHr));

    GeopositionOperation* operation = nullptr;
    hr = geolocator->GetGeopositionAsync(&operation);
    if (SUCCEEDED(hr) && operation) {
        std::atomic<bool> completed{false};
        GeopositionCompletedHandler* handler =
            new (std::nothrow) FlagCompletedHandler<WDG::Geoposition*>(&completed);
        if (handler) {
            operation->put_Completed(handler);
            handler->Release();
        }
        WDG::IGeoposition* position = nullptr;
        HRESULT resultHr = operation->GetResults(&position);
        double lat = 0.0;
        double lon = 0.0;
        double acc = 0.0;
        if (SUCCEEDED(resultHr) && position && ReadGeoposition(position, &lat, &lon, &acc)) {
            std::printf("winrt_geoposition lat=%.6f lon=%.6f acc=%.2f completed=%d\n",
                lat, lon, acc, completed.load() ? 1 : 0);
        } else {
            std::printf("winrt_geoposition=fail hr=0x%08lX completed=%d\n",
                static_cast<unsigned long>(resultHr),
                completed.load() ? 1 : 0);
        }
        if (position) position->Release();
        operation->Release();
    } else {
        std::printf("winrt_geoposition_async=fail hr=0x%08lX\n", static_cast<unsigned long>(hr));
    }

    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    PositionSample sample;
    ProbePositionChangedHandler* positionHandler =
        new (std::nothrow) ProbePositionChangedHandler(event, &sample);
    if (positionHandler) {
        EventRegistrationToken token{};
        hr = geolocator->add_PositionChanged(positionHandler, &token);
        if (SUCCEEDED(hr)) {
            DWORD wait = event ? WaitForSingleObject(event, 5000) : WAIT_FAILED;
            if (wait == WAIT_OBJECT_0 && sample.hasValue) {
                std::printf("winrt_position_changed lat=%.6f lon=%.6f acc=%.2f\n",
                    sample.latitude, sample.longitude, sample.accuracy);
            } else {
                std::printf("winrt_position_changed=timeout wait=%lu\n", static_cast<unsigned long>(wait));
            }
            geolocator->remove_PositionChanged(token);
        } else {
            std::printf("winrt_position_changed=fail hr=0x%08lX\n", static_cast<unsigned long>(hr));
        }
        positionHandler->Release();
    }
    if (event) CloseHandle(event);

    std::atomic<int> changedStatus{-1};
    ProbeStatusChangedHandler* statusHandler =
        new (std::nothrow) ProbeStatusChangedHandler(&changedStatus);
    if (statusHandler) {
        EventRegistrationToken token{};
        hr = geolocator->add_StatusChanged(statusHandler, &token);
        if (SUCCEEDED(hr)) {
            const int status = changedStatus.load();
            std::printf("winrt_status_changed=%s\n",
                status == static_cast<int>(WDG::PositionStatus_Ready) ? "ready" : "other");
            geolocator->remove_StatusChanged(token);
        } else {
            std::printf("winrt_status_changed=fail hr=0x%08lX\n", static_cast<unsigned long>(hr));
        }
        statusHandler->Release();
    }

    geolocator->Release();
    WindowsDeleteString(classId);
}

int RunChild(const ProbeOptions& options) {
    HRESULT initHr = RoInitialize(RO_INIT_MULTITHREADED);
    if (FAILED(initHr)) {
        std::printf("roinit=fail hr=0x%08lX\n", static_cast<unsigned long>(initHr));
    }
    CheckIdentity();
    CheckDns(ResolveDnsHost(options));
    CheckProxyHiding();
    CheckWlan();
    CheckTimeZone();
    CheckGeoId();
    CheckComLocation();
    CheckWinRt();
    if (options.hasLinkUrl) CheckLinkUrl(options);
    std::fflush(stdout);
    if (SUCCEEDED(initHr)) RoUninitialize();
    return 0;
}

int RunParent(const ProbeOptions& options) {
    CheckIdentity();
    CheckDns(ResolveDnsHost(options));
    CheckProxyHiding();
    std::fflush(stdout);

    wchar_t exePath[MAX_PATH] = {};
    DWORD length = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        std::printf("parent=error exe_path error=%lu\n", static_cast<unsigned long>(GetLastError()));
        return 1;
    }

    std::wstring commandLine = QuoteWindowsArgument(exePath);
    commandLine += L" --child";
    if (!options.loadDllPath.empty()) {
        commandLine += L" --load ";
        commandLine += QuoteWindowsArgument(options.loadDllPath);
    }
    if (!options.dnsHost.empty()) {
        commandLine += L" --dns-host ";
        commandLine += QuoteWindowsArgument(options.dnsHost);
    }
    if (options.hasLinkUrl) {
        commandLine += L" --link-url ";
        commandLine += QuoteWindowsArgument(options.linkUrl);
    }

    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.bInheritHandle = TRUE;
    HANDLE readPipe = nullptr;
    HANDLE writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &attributes, 0)) {
        std::printf("parent=error create_pipe error=%lu\n", static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = writePipe;
    startup.hStdError = writePipe;

    PROCESS_INFORMATION process{};
    BOOL created = CreateProcessW(
        exePath,
        &commandLine[0],
        nullptr,
        nullptr,
        TRUE,
        0,
        nullptr,
        nullptr,
        &startup,
        &process);
    CloseHandle(writePipe);
    if (!created) {
        std::printf("parent=error create_process error=%lu\n", static_cast<unsigned long>(GetLastError()));
        CloseHandle(readPipe);
        return 1;
    }

    std::string output;
    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(readPipe, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
        output.append(buffer, read);
    }
    CloseHandle(readPipe);
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exitCode = 1;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    std::printf("=== child output ===\n");
    if (!output.empty()) std::fwrite(output.data(), 1, output.size(), stdout);
    if (!output.empty() && output.back() != '\n') std::printf("\n");
    std::printf("=== child exit=%lu ===\n", static_cast<unsigned long>(exitCode));
    std::fflush(stdout);
    return static_cast<int>(exitCode);
}

}

int wmain(int argc, wchar_t** argv) {
    ProbeOptions options;
    if (!ParseProbeOptions(argc, argv, &options)) {
        std::printf("usage: probe [--child] [--load <dllPath>] [--dns-host <domain>] [--link-url <url>]\n");
        return 2;
    }
    if (options.help) {
        std::printf("usage: probe [--child] [--load <dllPath>] [--dns-host <domain>] [--link-url <url>]\n");
        return 0;
    }
    if (!options.loadDllPath.empty()) {
        HMODULE loaded = LoadLibraryW(options.loadDllPath.c_str());
        if (!loaded) {
            DWORD error = GetLastError();
            std::fprintf(stderr, "load=fail error=%lu\n", static_cast<unsigned long>(error));
        }
    }
    if (options.child) return RunChild(options);
    return RunParent(options);
}
