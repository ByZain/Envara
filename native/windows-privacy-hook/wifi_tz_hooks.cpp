#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#include "wifi_tz_hooks.h"
#include "hook_config.h"
#include "iat_hook.h"
#include "tz_map.h"
#include <wlanapi.h>
#include <cstdlib>
#include <cwchar>

#pragma comment(lib, "advapi32.lib")

namespace {

struct EnvaraRegTzi {
    LONG Bias;
    LONG StandardBias;
    LONG DaylightBias;
    SYSTEMTIME StandardDate;
    SYSTEMTIME DaylightDate;
};

static_assert(sizeof(EnvaraRegTzi) == 44, "REG_TZI_FORMAT must be 44 bytes");

struct TimeZoneData {
    bool valid;
    bool hasDaylight;
    wchar_t windowsName[128];
    wchar_t standardName[32];
    wchar_t daylightName[32];
    LONG bias;
    LONG standardBias;
    LONG daylightBias;
    SYSTEMTIME standardDate;
    SYSTEMTIME daylightDate;
};

TimeZoneData g_timeZone = {};
INIT_ONCE g_timeZoneInitOnce = INIT_ONCE_STATIC_INIT;

void* g_origGetTimeZoneInformation = nullptr;
void* g_origGetDynamicTimeZoneInformation = nullptr;
void* g_origGetTimeZoneInformationForYear = nullptr;
void* g_origGetUserGeoID = nullptr;
void* g_origGetUserDefaultGeoName = nullptr;
void* g_origGetGeoInfoW = nullptr;
void* g_origCreateProcessW = nullptr;
void* g_origCreateProcessA = nullptr;

template <typename Fn>
void* FunctionToVoid(Fn function)
{
    union {
        Fn function;
        void* pointer;
    } conversion;
    conversion.function = function;
    return conversion.pointer;
}

template <typename Fn>
Fn VoidToFunction(void* pointer)
{
    union {
        void* pointer;
        Fn function;
    } conversion;
    conversion.pointer = pointer;
    return conversion.function;
}

void CopyWide(wchar_t* destination, size_t destinationCount, const wchar_t* source)
{
    if (!destination || destinationCount == 0) {
        return;
    }

    size_t index = 0;
    if (source) {
        for (; source[index] && index + 1 < destinationCount; ++index) {
            destination[index] = source[index];
        }
    }
    destination[index] = L'\0';
}

bool ReadRegistryString(HKEY key, const wchar_t* valueName, wchar_t* output, size_t outputCount)
{
    if (!output || outputCount == 0) {
        return false;
    }
    output[0] = L'\0';

    wchar_t buffer[256] = {};
    DWORD byteCount = sizeof(buffer);
    DWORD type = 0;
    LONG status = RegQueryValueExW(
        key, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buffer), &byteCount);
    if (status != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) ||
        byteCount < sizeof(wchar_t) ||
        (byteCount % sizeof(wchar_t)) != 0) {
        return false;
    }

    size_t charCount = byteCount / sizeof(wchar_t);
    const size_t bufferCount = sizeof(buffer) / sizeof(buffer[0]);
    if (charCount > bufferCount) {
        charCount = bufferCount;
    }
    if (charCount > 0) {
        buffer[charCount - 1] = L'\0';
    }
    CopyWide(output, outputCount, buffer);
    return output[0] != L'\0';
}

bool IsValidTransitionRule(const SYSTEMTIME& rule)
{
    return rule.wMonth >= 1 && rule.wMonth <= 12 &&
           rule.wDayOfWeek <= 6 &&
           rule.wDay >= 1 && rule.wDay <= 5 &&
           rule.wHour <= 23 &&
           rule.wMinute <= 59 &&
           rule.wSecond <= 59 &&
           rule.wMilliseconds <= 999;
}

void FillTimeZoneInformation(const TimeZoneData& data, LPTIME_ZONE_INFORMATION output)
{
    output->Bias = data.bias;
    CopyWide(output->StandardName, 32, data.standardName);
    output->StandardDate = data.standardDate;
    output->StandardBias = data.standardBias;
    CopyWide(output->DaylightName, 32, data.daylightName);
    output->DaylightDate = data.daylightDate;
    output->DaylightBias = data.daylightBias;
}

void FillDynamicTimeZoneInformation(const TimeZoneData& data, PDYNAMIC_TIME_ZONE_INFORMATION output)
{
    output->Bias = data.bias;
    CopyWide(output->StandardName, 32, data.standardName);
    output->StandardDate = data.standardDate;
    output->StandardBias = data.standardBias;
    CopyWide(output->DaylightName, 32, data.daylightName);
    output->DaylightDate = data.daylightDate;
    output->DaylightBias = data.daylightBias;
    CopyWide(output->TimeZoneKeyName, 128, data.windowsName);
    output->DynamicDaylightTimeDisabled = FALSE;
}

BOOL CALLBACK LoadTimeZoneOnce(PINIT_ONCE, PVOID, PVOID*)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.ianaTz[0] == L'\0') {
        return TRUE;
    }

    const wchar_t* windowsName = EnvaraFindWindowsTimeZone(config.ianaTz);
    if (!windowsName || !windowsName[0]) {
        return TRUE;
    }

    const wchar_t basePath[] =
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones";
    wchar_t keyPath[256];
    CopyWide(keyPath, sizeof(keyPath) / sizeof(keyPath[0]), basePath);
    size_t pathLength = wcslen(keyPath);
    keyPath[pathLength++] = static_cast<wchar_t>(92);
    keyPath[pathLength] = L'\0';
    CopyWide(
        keyPath + pathLength,
        (sizeof(keyPath) / sizeof(keyPath[0])) - pathLength,
        windowsName);

    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, keyPath, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return TRUE;
    }

    EnvaraRegTzi tzi = {};
    DWORD tziSize = sizeof(tzi);
    DWORD tziType = 0;
    LONG queryStatus = RegQueryValueExW(
        key, L"TZI", nullptr, &tziType, reinterpret_cast<LPBYTE>(&tzi), &tziSize);
    if (queryStatus != ERROR_SUCCESS || tziType != REG_BINARY || tziSize < sizeof(EnvaraRegTzi)) {
        RegCloseKey(key);
        return TRUE;
    }

    TimeZoneData data = {};
    data.bias = tzi.Bias;
    data.standardBias = tzi.StandardBias;
    data.daylightBias = tzi.DaylightBias;
    data.standardDate = tzi.StandardDate;
    data.daylightDate = tzi.DaylightDate;
    ReadRegistryString(key, L"Std", data.standardName, sizeof(data.standardName) / sizeof(data.standardName[0]));
    ReadRegistryString(key, L"Dlt", data.daylightName, sizeof(data.daylightName) / sizeof(data.daylightName[0]));
    if (!data.standardName[0]) {
        CopyWide(data.standardName, sizeof(data.standardName) / sizeof(data.standardName[0]), windowsName);
    }
    if (!data.daylightName[0]) {
        CopyWide(data.daylightName, sizeof(data.daylightName) / sizeof(data.daylightName[0]), windowsName);
    }
    CopyWide(data.windowsName, sizeof(data.windowsName) / sizeof(data.windowsName[0]), windowsName);
    data.hasDaylight =
        IsValidTransitionRule(data.standardDate) && IsValidTransitionRule(data.daylightDate);
    data.valid = true;
    g_timeZone = data;

    RegCloseKey(key);
    return TRUE;
}

void EnsureTimeZoneLoaded()
{
    if (GetEnvaraPrivacyConfig().ianaTz[0] == L'\0') {
        return;
    }
    InitOnceExecuteOnce(&g_timeZoneInitOnce, LoadTimeZoneOnce, nullptr, nullptr);
}

const TimeZoneData* GetConfiguredTimeZone()
{
    EnsureTimeZoneLoaded();
    return g_timeZone.valid ? &g_timeZone : nullptr;
}

int DaysInMonth(WORD year, WORD month)
{
    static const BYTE kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (month < 1 || month > 12) {
        return 0;
    }
    int days = kDays[month - 1];
    if (month == 2) {
        bool leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
        if (leap) {
            ++days;
        }
    }
    return days;
}

bool MakeTransitionLocal(const SYSTEMTIME& rule, WORD year, SYSTEMTIME* output)
{
    if (!output || !IsValidTransitionRule(rule)) {
        return false;
    }

    SYSTEMTIME firstDay = {};
    firstDay.wYear = year;
    firstDay.wMonth = rule.wMonth;
    firstDay.wDay = 1;
    FILETIME firstFileTime = {};
    if (!SystemTimeToFileTime(&firstDay, &firstFileTime)) {
        return false;
    }

    ULARGE_INTEGER firstTicks = {};
    firstTicks.LowPart = firstFileTime.dwLowDateTime;
    firstTicks.HighPart = firstFileTime.dwHighDateTime;
    ULONGLONG daysSince1601 = firstTicks.QuadPart / 864000000000ULL;
    int firstDayOfWeek = static_cast<int>((daysSince1601 + 1ULL) % 7ULL);
    int targetDayOfWeek = static_cast<int>(rule.wDayOfWeek);
    int occurrence = static_cast<int>(rule.wDay);
    int day = 1 + ((targetDayOfWeek - firstDayOfWeek + 7) % 7) + (occurrence - 1) * 7;
    int maximumDay = DaysInMonth(year, rule.wMonth);
    if (day > maximumDay) {
        day -= 7;
    }
    if (day < 1 || day > maximumDay) {
        return false;
    }

    SYSTEMTIME result = {};
    result.wYear = year;
    result.wMonth = rule.wMonth;
    result.wDayOfWeek = rule.wDayOfWeek;
    result.wDay = static_cast<WORD>(day);
    result.wHour = rule.wHour;
    result.wMinute = rule.wMinute;
    result.wSecond = rule.wSecond;
    result.wMilliseconds = rule.wMilliseconds;
    *output = result;
    return true;
}

bool MakeTransitionUtc(
    const SYSTEMTIME& rule,
    WORD year,
    LONG bias,
    LONG biasAdjustment,
    ULONGLONG* outputTicks)
{
    if (!outputTicks) {
        return false;
    }

    SYSTEMTIME local = {};
    if (!MakeTransitionLocal(rule, year, &local)) {
        return false;
    }

    FILETIME localFileTime = {};
    if (!SystemTimeToFileTime(&local, &localFileTime)) {
        return false;
    }

    ULARGE_INTEGER ticks = {};
    ticks.LowPart = localFileTime.dwLowDateTime;
    ticks.HighPart = localFileTime.dwHighDateTime;
    LONGLONG totalBiasMinutes =
        static_cast<LONGLONG>(bias) + static_cast<LONGLONG>(biasAdjustment);
    LONGLONG deltaTicks = totalBiasMinutes * 60LL * 10000000LL;
    LONGLONG utcTicks = static_cast<LONGLONG>(ticks.QuadPart) + deltaTicks;
    if (utcTicks < 0) {
        return false;
    }
    *outputTicks = static_cast<ULONGLONG>(utcTicks);
    return true;
}

DWORD ComputeTimeZoneId(const TimeZoneData& data)
{
    if (!data.hasDaylight) {
        return TIME_ZONE_ID_UNKNOWN;
    }

    FILETIME nowFileTime = {};
    GetSystemTimeAsFileTime(&nowFileTime);
    SYSTEMTIME nowUtc = {};
    if (!FileTimeToSystemTime(&nowFileTime, &nowUtc)) {
        return TIME_ZONE_ID_UNKNOWN;
    }
    ULARGE_INTEGER nowValue = {};
    nowValue.LowPart = nowFileTime.dwLowDateTime;
    nowValue.HighPart = nowFileTime.dwHighDateTime;

    bool haveDaylight = false;
    bool haveStandard = false;
    ULONGLONG latestDaylight = 0;
    ULONGLONG latestStandard = 0;
    int currentYear = static_cast<int>(nowUtc.wYear);
    for (int offset = -1; offset <= 1; ++offset) {
        int candidateYear = currentYear + offset;
        if (candidateYear < 1601 || candidateYear > 30827) {
            continue;
        }
        WORD year = static_cast<WORD>(candidateYear);

        ULONGLONG daylightUtc = 0;
        if (MakeTransitionUtc(
                data.daylightDate, year, data.bias, data.standardBias, &daylightUtc) &&
            daylightUtc <= nowValue.QuadPart &&
            (!haveDaylight || daylightUtc > latestDaylight)) {
            haveDaylight = true;
            latestDaylight = daylightUtc;
        }

        ULONGLONG standardUtc = 0;
        if (MakeTransitionUtc(
                data.standardDate, year, data.bias, data.daylightBias, &standardUtc) &&
            standardUtc <= nowValue.QuadPart &&
            (!haveStandard || standardUtc > latestStandard)) {
            haveStandard = true;
            latestStandard = standardUtc;
        }
    }

    if (!haveDaylight || !haveStandard) {
        return TIME_ZONE_ID_STANDARD;
    }
    return latestDaylight > latestStandard ? TIME_ZONE_ID_DAYLIGHT : TIME_ZONE_ID_STANDARD;
}

using GetTimeZoneInformationFn = DWORD (WINAPI *)(LPTIME_ZONE_INFORMATION);
using GetDynamicTimeZoneInformationFn = DWORD (WINAPI *)(PDYNAMIC_TIME_ZONE_INFORMATION);
using GetTimeZoneInformationForYearFn =
    BOOL (WINAPI *)(USHORT, PDYNAMIC_TIME_ZONE_INFORMATION, LPTIME_ZONE_INFORMATION);

DWORD WINAPI HookGetTimeZoneInformation(LPTIME_ZONE_INFORMATION output)
{
    const TimeZoneData* data = GetConfiguredTimeZone();
    if (!data || !output) {
        GetTimeZoneInformationFn original =
            VoidToFunction<GetTimeZoneInformationFn>(g_origGetTimeZoneInformation);
        return original ? original(output) : TIME_ZONE_ID_INVALID;
    }
    FillTimeZoneInformation(*data, output);
    return ComputeTimeZoneId(*data);
}

DWORD WINAPI HookGetDynamicTimeZoneInformation(PDYNAMIC_TIME_ZONE_INFORMATION output)
{
    const TimeZoneData* data = GetConfiguredTimeZone();
    if (!data || !output) {
        GetDynamicTimeZoneInformationFn original =
            VoidToFunction<GetDynamicTimeZoneInformationFn>(g_origGetDynamicTimeZoneInformation);
        return original ? original(output) : TIME_ZONE_ID_INVALID;
    }
    FillDynamicTimeZoneInformation(*data, output);
    return ComputeTimeZoneId(*data);
}

BOOL WINAPI HookGetTimeZoneInformationForYear(
    USHORT year,
    PDYNAMIC_TIME_ZONE_INFORMATION dynamicInput,
    LPTIME_ZONE_INFORMATION output)
{
    const TimeZoneData* data = GetConfiguredTimeZone();
    if (!data || !output) {
        GetTimeZoneInformationForYearFn original =
            VoidToFunction<GetTimeZoneInformationForYearFn>(g_origGetTimeZoneInformationForYear);
        return original ? original(year, dynamicInput, output) : FALSE;
    }
    FillTimeZoneInformation(*data, output);
    return TRUE;
}

using GetUserGeoIDFn = GEOID (WINAPI *)(GEOCLASS);
using GetUserDefaultGeoNameFn = int (WINAPI *)(LPWSTR, int);
using GetGeoInfoWFn = int (WINAPI *)(GEOID, GEOTYPE, LPWSTR, int, LANGID);

int CopyGeoString(const wchar_t* source, LPWSTR output, int outputCount)
{
    if (!source) {
        return 0;
    }

    size_t length = wcslen(source);
    size_t required = length + 1;
    if (!output || outputCount == 0) {
        return static_cast<int>(required);
    }
    if (outputCount < 0 || static_cast<size_t>(outputCount) < required) {
        output[0] = L'\0';
        return 0;
    }

    for (size_t index = 0; index <= length; ++index) {
        output[index] = source[index];
    }
    return static_cast<int>(required);
}

GEOID WINAPI HookGetUserGeoID(GEOCLASS geoClass)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (geoClass == GEOCLASS_NATION && config.countryCode[0] != L'\0') {
        return EnvaraFindGeoId(config.countryCode);
    }

    GetUserGeoIDFn original = VoidToFunction<GetUserGeoIDFn>(g_origGetUserGeoID);
    return original ? original(geoClass) : 0;
}

int WINAPI HookGetUserDefaultGeoName(LPWSTR geoName, int geoNameCount)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.countryCode[0] != L'\0') {
        return CopyGeoString(config.countryCode, geoName, geoNameCount);
    }

    GetUserDefaultGeoNameFn original =
        VoidToFunction<GetUserDefaultGeoNameFn>(g_origGetUserDefaultGeoName);
    return original ? original(geoName, geoNameCount) : 0;
}

int WINAPI HookGetGeoInfoW(
    GEOID location,
    GEOTYPE geoType,
    LPWSTR geoData,
    int geoDataCount,
    LANGID language)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (geoType == GEO_ISO2 && config.countryCode[0] != L'\0') {
        return CopyGeoString(config.countryCode, geoData, geoDataCount);
    }

    GetGeoInfoWFn original = VoidToFunction<GetGeoInfoWFn>(g_origGetGeoInfoW);
    return original ? original(location, geoType, geoData, geoDataCount, language) : 0;
}

DWORD WINAPI HookWlanOpenHandle(DWORD, PVOID, PDWORD, PHANDLE)
{
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI HookWlanEnumInterfaces(HANDLE, PVOID, PWLAN_INTERFACE_INFO_LIST*)
{
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI HookWlanGetNetworkBssList(
    HANDLE,
    const GUID*,
    const PDOT11_SSID,
    DOT11_BSS_TYPE,
    BOOL,
    PVOID,
    PWLAN_BSS_LIST*)
{
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI HookWlanGetAvailableNetworkList(
    HANDLE,
    const GUID*,
    DWORD,
    PVOID,
    PWLAN_AVAILABLE_NETWORK_LIST*)
{
    return ERROR_NOT_SUPPORTED;
}

DWORD WINAPI HookWlanScan(
    HANDLE,
    const GUID*,
    const PDOT11_SSID,
    const PWLAN_RAW_DATA,
    PVOID)
{
    return ERROR_NOT_SUPPORTED;
}

using CreateProcessWFn = BOOL (WINAPI *)(
    LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD,
    LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using CreateProcessAFn = BOOL (WINAPI *)(
    LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD,
    LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

thread_local bool inCreateProcess = false;

struct CreateProcessGuard {
    bool previous;

    CreateProcessGuard() : previous(inCreateProcess)
    {
        inCreateProcess = true;
    }

    ~CreateProcessGuard()
    {
        inCreateProcess = previous;
    }
};

void InjectDllIntoChild(HANDLE process, HANDLE thread, const wchar_t* dllPath)
{
    if (!process || !thread || thread == INVALID_HANDLE_VALUE || !dllPath || !dllPath[0]) {
        return;
    }

    BOOL isWow64 = FALSE;
    if (IsWow64Process(process, &isWow64) && isWow64) {
        return;
    }

    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC loadLibraryProc = kernel32 ? GetProcAddress(kernel32, "LoadLibraryW") : nullptr;
    if (!loadLibraryProc) {
        return;
    }

    SIZE_T pathBytes = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    void* remotePath = VirtualAllocEx(
        process, nullptr, pathBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remotePath) {
        return;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(process, remotePath, dllPath, pathBytes, &written) ||
        written != pathBytes) {
        VirtualFreeEx(process, remotePath, 0, MEM_RELEASE);
        return;
    }

    if (!QueueUserAPC(
            reinterpret_cast<PAPCFUNC>(loadLibraryProc),
            thread,
            reinterpret_cast<ULONG_PTR>(remotePath))) {
        VirtualFreeEx(process, remotePath, 0, MEM_RELEASE);
        return;
    }
}

BOOL WINAPI HookCreateProcessW(
    LPCWSTR applicationName,
    LPWSTR commandLine,
    LPSECURITY_ATTRIBUTES processAttributes,
    LPSECURITY_ATTRIBUTES threadAttributes,
    BOOL inheritHandles,
    DWORD creationFlags,
    LPVOID environment,
    LPCWSTR currentDirectory,
    LPSTARTUPINFOW startupInfo,
    LPPROCESS_INFORMATION processInformation)
{
    CreateProcessWFn original = VoidToFunction<CreateProcessWFn>(g_origCreateProcessW);
    if (!original) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    if (inCreateProcess) {
        return original(
            applicationName, commandLine, processAttributes, threadAttributes, inheritHandles,
            creationFlags, environment, currentDirectory, startupInfo, processInformation);
    }

    CreateProcessGuard guard;
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.selfDllPath[0] == L'\0') {
        return original(
            applicationName, commandLine, processAttributes, threadAttributes, inheritHandles,
            creationFlags, environment, currentDirectory, startupInfo, processInformation);
    }

    DWORD suspendFlags = creationFlags | CREATE_SUSPENDED;
    BOOL result = original(
        applicationName, commandLine, processAttributes, threadAttributes, inheritHandles,
        suspendFlags, environment, currentDirectory, startupInfo, processInformation);
    if (result && processInformation) {
        InjectDllIntoChild(
            processInformation->hProcess,
            processInformation->hThread,
            config.selfDllPath);
        if ((creationFlags & CREATE_SUSPENDED) == 0 &&
            processInformation->hThread &&
            processInformation->hThread != INVALID_HANDLE_VALUE) {
            ResumeThread(processInformation->hThread);
        }
    }
    return result;
}

BOOL WINAPI HookCreateProcessA(
    LPCSTR applicationName,
    LPSTR commandLine,
    LPSECURITY_ATTRIBUTES processAttributes,
    LPSECURITY_ATTRIBUTES threadAttributes,
    BOOL inheritHandles,
    DWORD creationFlags,
    LPVOID environment,
    LPCSTR currentDirectory,
    LPSTARTUPINFOA startupInfo,
    LPPROCESS_INFORMATION processInformation)
{
    CreateProcessAFn original = VoidToFunction<CreateProcessAFn>(g_origCreateProcessA);
    if (!original) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    if (inCreateProcess) {
        return original(
            applicationName, commandLine, processAttributes, threadAttributes, inheritHandles,
            creationFlags, environment, currentDirectory, startupInfo, processInformation);
    }

    CreateProcessGuard guard;
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.selfDllPath[0] == L'\0') {
        return original(
            applicationName, commandLine, processAttributes, threadAttributes, inheritHandles,
            creationFlags, environment, currentDirectory, startupInfo, processInformation);
    }

    DWORD suspendFlags = creationFlags | CREATE_SUSPENDED;
    BOOL result = original(
        applicationName, commandLine, processAttributes, threadAttributes, inheritHandles,
        suspendFlags, environment, currentDirectory, startupInfo, processInformation);
    if (result && processInformation) {
        InjectDllIntoChild(
            processInformation->hProcess,
            processInformation->hThread,
            config.selfDllPath);
        if ((creationFlags & CREATE_SUSPENDED) == 0 &&
            processInformation->hThread &&
            processInformation->hThread != INVALID_HANDLE_VALUE) {
            ResumeThread(processInformation->hThread);
        }
    }
    return result;
}

template <typename Fn>
void RegisterKernelHook(const char* functionName, Fn detour, void** originalOut)
{
    void* detourPointer = FunctionToVoid(detour);
    RegisterApiHook("kernel32.dll", functionName, detourPointer, originalOut);
    RegisterApiHook("kernelbase.dll", functionName, detourPointer, originalOut);
}

}

void RegisterWifiTzAndProcessHooks()
{
    EnsureTimeZoneLoaded();

    RegisterApiHook("wlanapi.dll", "WlanOpenHandle", FunctionToVoid(&HookWlanOpenHandle), nullptr);
    RegisterApiHook("wlanapi.dll", "WlanEnumInterfaces", FunctionToVoid(&HookWlanEnumInterfaces), nullptr);
    RegisterApiHook("wlanapi.dll", "WlanGetNetworkBssList", FunctionToVoid(&HookWlanGetNetworkBssList), nullptr);
    RegisterApiHook("wlanapi.dll", "WlanGetAvailableNetworkList", FunctionToVoid(&HookWlanGetAvailableNetworkList), nullptr);
    RegisterApiHook("wlanapi.dll", "WlanScan", FunctionToVoid(&HookWlanScan), nullptr);

    RegisterKernelHook(
        "GetTimeZoneInformation",
        &HookGetTimeZoneInformation,
        &g_origGetTimeZoneInformation);
    RegisterKernelHook(
        "GetDynamicTimeZoneInformation",
        &HookGetDynamicTimeZoneInformation,
        &g_origGetDynamicTimeZoneInformation);
    RegisterKernelHook(
        "GetTimeZoneInformationForYear",
        &HookGetTimeZoneInformationForYear,
        &g_origGetTimeZoneInformationForYear);

    RegisterKernelHook("GetUserGeoID", &HookGetUserGeoID, &g_origGetUserGeoID);
    RegisterKernelHook(
        "GetUserDefaultGeoName",
        &HookGetUserDefaultGeoName,
        &g_origGetUserDefaultGeoName);
    RegisterKernelHook("GetGeoInfoW", &HookGetGeoInfoW, &g_origGetGeoInfoW);

    RegisterKernelHook("CreateProcessW", &HookCreateProcessW, &g_origCreateProcessW);
    RegisterKernelHook("CreateProcessA", &HookCreateProcessA, &g_origCreateProcessA);
}
