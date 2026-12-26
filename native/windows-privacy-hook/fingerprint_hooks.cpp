#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <iphlpapi.h>
#include <windows.h>
#include "fingerprint_hooks.h"
#include "hook_config.h"
#include "iat_hook.h"
#include <string.h>

namespace {

void* g_origRegQueryValueExW = nullptr;
void* g_origRegQueryValueExA = nullptr;
void* g_origRegGetValueW = nullptr;
void* g_origRegGetValueA = nullptr;
void* g_origGetAdaptersAddresses = nullptr;
void* g_origGetAdaptersInfo = nullptr;

using RegQueryValueExWFn = LSTATUS (WINAPI *)(
    HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
using RegQueryValueExAFn = LSTATUS (WINAPI *)(
    HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
using RegGetValueWFn = LSTATUS (WINAPI *)(
    HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
using RegGetValueAFn = LSTATUS (WINAPI *)(
    HKEY, LPCSTR, LPCSTR, DWORD, LPDWORD, PVOID, LPDWORD);
using GetAdaptersAddressesFn = ULONG (WINAPI *)(
    ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
using GetAdaptersInfoFn = ULONG (WINAPI *)(PIP_ADAPTER_INFO, PULONG);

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

bool EqualsIgnoreCaseW(const wchar_t* left, const wchar_t* right)
{
    if (!left || !right) {
        return left == right;
    }

    while (*left && *right) {
        wchar_t leftChar = *left++;
        wchar_t rightChar = *right++;
        if (leftChar >= L'A' && leftChar <= L'Z') {
            leftChar = static_cast<wchar_t>(leftChar + (L'a' - L'A'));
        }
        if (rightChar >= L'A' && rightChar <= L'Z') {
            rightChar = static_cast<wchar_t>(rightChar + (L'a' - L'A'));
        }
        if (leftChar != rightChar) {
            return false;
        }
    }

    return *left == *right;
}

bool EqualsIgnoreCaseA(const char* left, const char* right)
{
    if (!left || !right) {
        return left == right;
    }

    while (*left && *right) {
        char leftChar = *left++;
        char rightChar = *right++;
        if (leftChar >= 'A' && leftChar <= 'Z') {
            leftChar = static_cast<char>(leftChar + ('a' - 'A'));
        }
        if (rightChar >= 'A' && rightChar <= 'Z') {
            rightChar = static_cast<char>(rightChar + ('a' - 'A'));
        }
        if (leftChar != rightChar) {
            return false;
        }
    }

    return *left == *right;
}

enum class ProxyKeyKind {
    None,
    InternetSettings,
    InternetSettingsConnections,
};

struct EnvaraWinHttpIEProxyConfig {
    BOOL fAutoDetect;
    LPWSTR lpszAutoConfigUrl;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
};

struct EnvaraWinHttpProxyInfo {
    DWORD dwAccessType;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
};

struct EnvaraKeyNameInformation {
    ULONG NameLength;
    WCHAR Name[1];
};

using NtQueryKeyFn = LONG (NTAPI *)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using WinHttpGetIEProxyConfigForCurrentUserFn =
    BOOL (WINAPI *)(EnvaraWinHttpIEProxyConfig*);
using WinHttpGetDefaultProxyConfigurationFn =
    BOOL (WINAPI *)(EnvaraWinHttpProxyInfo*);

void* g_ntQueryKey = nullptr;
void* g_origWinHttpGetIEProxyConfigForCurrentUser = nullptr;
void* g_origWinHttpGetDefaultProxyConfiguration = nullptr;

const ULONG kKeyNameInformation = 3;
const LONG kStatusBufferTooSmall = static_cast<LONG>(0xC0000023u);
const LONG kStatusBufferOverflow = static_cast<LONG>(0x80000005u);
const LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004u);

size_t WideStringLength(const wchar_t* value)
{
    if (!value) {
        return 0;
    }

    size_t length = 0;
    while (value[length] != L'\0') {
        ++length;
    }
    return length;
}

size_t AnsiStringLength(const char* value)
{
    if (!value) {
        return 0;
    }

    size_t length = 0;
    while (value[length] != '\0') {
        ++length;
    }
    return length;
}

wchar_t LowerAsciiW(wchar_t value)
{
    if (value >= L'A' && value <= L'Z') {
        return static_cast<wchar_t>(value + (L'a' - L'A'));
    }
    return value;
}

wchar_t AnsiByteToWide(char value)
{
    const unsigned char byte = static_cast<unsigned char>(value);
    if (byte <= 0x7F) {
        return static_cast<wchar_t>(byte);
    }
    return static_cast<wchar_t>(0x100);
}

bool EndsWithIgnoreCaseJoinW(
    const wchar_t* base,
    size_t baseLength,
    const wchar_t* subKey,
    const wchar_t* suffix)
{
    const size_t safeBaseLength = base ? baseLength : 0;
    const size_t subKeyLength = WideStringLength(subKey);
    const size_t suffixLength = WideStringLength(suffix);
    if (suffixLength == 0) {
        return false;
    }

    const bool addSeparator =
        base && safeBaseLength > 0 && subKey && subKeyLength > 0 && subKey[0] != L'\\';
    const size_t totalLength =
        safeBaseLength + (addSeparator ? 1 : 0) + subKeyLength;
    if (totalLength < suffixLength) {
        return false;
    }

    const size_t suffixStart = totalLength - suffixLength;
    for (size_t index = 0; index < suffixLength; ++index) {
        const size_t position = suffixStart + index;
        wchar_t actual;
        if (position < safeBaseLength) {
            actual = base[position];
        } else {
            size_t remainder = position - safeBaseLength;
            if (addSeparator) {
                if (remainder == 0) {
                    actual = L'\\';
                } else {
                    actual = subKey[remainder - 1];
                }
            } else {
                actual = subKey[remainder];
            }
        }
        if (LowerAsciiW(actual) != LowerAsciiW(suffix[index])) {
            return false;
        }
    }
    return true;
}

bool EndsWithIgnoreCaseJoinWideBaseA(
    const wchar_t* base,
    size_t baseLength,
    const char* subKey,
    const wchar_t* suffix)
{
    const size_t safeBaseLength = base ? baseLength : 0;
    const size_t subKeyLength = AnsiStringLength(subKey);
    const size_t suffixLength = WideStringLength(suffix);
    if (suffixLength == 0) {
        return false;
    }

    const bool addSeparator =
        base && safeBaseLength > 0 && subKey && subKeyLength > 0 && subKey[0] != '\\';
    const size_t totalLength =
        safeBaseLength + (addSeparator ? 1 : 0) + subKeyLength;
    if (totalLength < suffixLength) {
        return false;
    }

    const size_t suffixStart = totalLength - suffixLength;
    for (size_t index = 0; index < suffixLength; ++index) {
        const size_t position = suffixStart + index;
        wchar_t actual;
        if (position < safeBaseLength) {
            actual = base[position];
        } else {
            size_t remainder = position - safeBaseLength;
            if (addSeparator) {
                if (remainder == 0) {
                    actual = L'\\';
                } else {
                    actual = AnsiByteToWide(subKey[remainder - 1]);
                }
            } else {
                actual = AnsiByteToWide(subKey[remainder]);
            }
        }
        if (LowerAsciiW(actual) != LowerAsciiW(suffix[index])) {
            return false;
        }
    }
    return true;
}

ProxyKeyKind ClassifyProxyPath(
    const wchar_t* base,
    size_t baseLength,
    const wchar_t* subKeyW,
    const char* subKeyA)
{
    const wchar_t* internetSettingsSuffix =
        L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    const wchar_t* connectionsSuffix =
        L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections";

    const bool isConnections = subKeyA
        ? EndsWithIgnoreCaseJoinWideBaseA(
            base,
            baseLength,
            subKeyA,
            connectionsSuffix)
        : EndsWithIgnoreCaseJoinW(
            base,
            baseLength,
            subKeyW,
            connectionsSuffix);
    if (isConnections) {
        return ProxyKeyKind::InternetSettingsConnections;
    }

    const bool isInternetSettings = subKeyA
        ? EndsWithIgnoreCaseJoinWideBaseA(
            base,
            baseLength,
            subKeyA,
            internetSettingsSuffix)
        : EndsWithIgnoreCaseJoinW(
            base,
            baseLength,
            subKeyW,
            internetSettingsSuffix);
    if (isInternetSettings) {
        return ProxyKeyKind::InternetSettings;
    }

    return ProxyKeyKind::None;
}

const wchar_t* PredefinedRegistryRootName(HKEY key)
{
    if (key == HKEY_CLASSES_ROOT) {
        return L"HKEY_CLASSES_ROOT";
    }
    if (key == HKEY_CURRENT_USER) {
        return L"HKEY_CURRENT_USER";
    }
    if (key == HKEY_LOCAL_MACHINE) {
        return L"HKEY_LOCAL_MACHINE";
    }
    if (key == HKEY_USERS) {
        return L"HKEY_USERS";
    }
    if (key == HKEY_PERFORMANCE_DATA) {
        return L"HKEY_PERFORMANCE_DATA";
    }
    if (key == HKEY_CURRENT_CONFIG) {
        return L"HKEY_CURRENT_CONFIG";
    }
#ifdef HKEY_DYN_DATA
    if (key == HKEY_DYN_DATA) {
        return L"HKEY_DYN_DATA";
    }
#endif
#ifdef HKEY_CURRENT_USER_LOCAL_SETTINGS
    if (key == HKEY_CURRENT_USER_LOCAL_SETTINGS) {
        return L"HKEY_CURRENT_USER_LOCAL_SETTINGS";
    }
#endif
    return nullptr;
}

NtQueryKeyFn ResolveNtQueryKey()
{
    void* cached = InterlockedCompareExchangePointer(&g_ntQueryKey, nullptr, nullptr);
    if (cached) {
        return VoidToFunction<NtQueryKeyFn>(cached);
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        return nullptr;
    }

    FARPROC proc = GetProcAddress(ntdll, "NtQueryKey");
    void* resolved = FunctionToVoid(proc);
    if (!resolved) {
        return nullptr;
    }

    InterlockedCompareExchangePointer(&g_ntQueryKey, resolved, nullptr);
    return VoidToFunction<NtQueryKeyFn>(g_ntQueryKey);
}

ProxyKeyKind ClassifyOpenedRegistryKey(
    HKEY key,
    const wchar_t* subKeyW,
    const char* subKeyA)
{
    NtQueryKeyFn ntQueryKey = ResolveNtQueryKey();
    if (!ntQueryKey) {
        return ProxyKeyKind::None;
    }

    ULONG stackStorage[(sizeof(ULONG) + 512 * sizeof(WCHAR)) / sizeof(ULONG)] = {};
    BYTE* stackBuffer = reinterpret_cast<BYTE*>(stackStorage);
    const ULONG stackBufferSize = static_cast<ULONG>(sizeof(stackStorage));

    BYTE* buffer = stackBuffer;
    ULONG bufferSize = stackBufferSize;
    ULONG resultLength = 0;
    LONG status = ntQueryKey(
        reinterpret_cast<HANDLE>(key),
        kKeyNameInformation,
        buffer,
        bufferSize,
        &resultLength);

    if ((status == kStatusBufferTooSmall ||
         status == kStatusBufferOverflow ||
         status == kStatusInfoLengthMismatch) &&
        resultLength > bufferSize) {
        BYTE* allocated = static_cast<BYTE*>(
            HeapAlloc(GetProcessHeap(), 0, resultLength));
        if (!allocated) {
            return ProxyKeyKind::None;
        }
        buffer = allocated;
        bufferSize = resultLength;
        status = ntQueryKey(
            reinterpret_cast<HANDLE>(key),
            kKeyNameInformation,
            buffer,
            bufferSize,
            &resultLength);
    }

    ProxyKeyKind result = ProxyKeyKind::None;
    const bool hasResult =
        status >= 0 ||
        (status == kStatusBufferOverflow && resultLength <= bufferSize);
    if (hasResult && bufferSize >= sizeof(ULONG)) {
        const EnvaraKeyNameInformation* info =
            reinterpret_cast<const EnvaraKeyNameInformation*>(buffer);
        ULONG nameBytes = info->NameLength;
        const ULONG availableBytes = bufferSize - sizeof(ULONG);
        if (nameBytes > availableBytes) {
            nameBytes = availableBytes;
        }

        size_t nameLength = nameBytes / sizeof(WCHAR);
        while (nameLength > 0 && info->Name[nameLength - 1] == L'\0') {
            --nameLength;
        }
        result = ClassifyProxyPath(info->Name, nameLength, subKeyW, subKeyA);
    }

    if (buffer != stackBuffer) {
        HeapFree(GetProcessHeap(), 0, buffer);
    }
    return result;
}

ProxyKeyKind ClassifyProxyRegistryKey(
    HKEY hKey,
    const wchar_t* subKeyW,
    const char* subKeyA)
{
    const wchar_t* rootName = PredefinedRegistryRootName(hKey);
    if (rootName) {
        return ClassifyProxyPath(
            rootName,
            WideStringLength(rootName),
            subKeyW,
            subKeyA);
    }

    if (!hKey) {
        return ProxyKeyKind::None;
    }
    return ClassifyOpenedRegistryKey(hKey, subKeyW, subKeyA);
}

LSTATUS WriteProxyDwordZero(
    LPDWORD typeOutput,
    PVOID data,
    LPDWORD dataSize)
{
    if (typeOutput) {
        *typeOutput = REG_DWORD;
    }

    const DWORD zero = 0;
    if (!data) {
        if (dataSize) {
            *dataSize = sizeof(DWORD);
        }
        return ERROR_SUCCESS;
    }
    if (!dataSize) {
        return ERROR_INVALID_PARAMETER;
    }
    if (*dataSize < sizeof(DWORD)) {
        *dataSize = sizeof(DWORD);
        return ERROR_MORE_DATA;
    }

    memcpy(data, &zero, sizeof(DWORD));
    *dataSize = sizeof(DWORD);
    return ERROR_SUCCESS;
}

bool ApplyProxyRegistryPolicyW(
    ProxyKeyKind kind,
    LPCWSTR valueName,
    LPDWORD typeOutput,
    PVOID data,
    LPDWORD dataSize,
    LSTATUS* result)
{
    if (!result || !valueName || kind == ProxyKeyKind::None) {
        return false;
    }

    if (kind == ProxyKeyKind::InternetSettings) {
        if (EqualsIgnoreCaseW(valueName, L"ProxyEnable") ||
            EqualsIgnoreCaseW(valueName, L"AutoDetect")) {
            *result = WriteProxyDwordZero(typeOutput, data, dataSize);
            return true;
        }
        if (EqualsIgnoreCaseW(valueName, L"ProxyServer") ||
            EqualsIgnoreCaseW(valueName, L"AutoConfigURL") ||
            EqualsIgnoreCaseW(valueName, L"ProxyOverride")) {
            *result = ERROR_FILE_NOT_FOUND;
            return true;
        }
        return false;
    }

    if (kind == ProxyKeyKind::InternetSettingsConnections &&
        (EqualsIgnoreCaseW(valueName, L"DefaultConnectionSettings") ||
         EqualsIgnoreCaseW(valueName, L"SavedLegacySettings"))) {
        *result = ERROR_FILE_NOT_FOUND;
        return true;
    }

    return false;
}

bool ApplyProxyRegistryPolicyA(
    ProxyKeyKind kind,
    LPCSTR valueName,
    LPDWORD typeOutput,
    PVOID data,
    LPDWORD dataSize,
    LSTATUS* result)
{
    if (!result || !valueName || kind == ProxyKeyKind::None) {
        return false;
    }

    if (kind == ProxyKeyKind::InternetSettings) {
        if (EqualsIgnoreCaseA(valueName, "ProxyEnable") ||
            EqualsIgnoreCaseA(valueName, "AutoDetect")) {
            *result = WriteProxyDwordZero(typeOutput, data, dataSize);
            return true;
        }
        if (EqualsIgnoreCaseA(valueName, "ProxyServer") ||
            EqualsIgnoreCaseA(valueName, "AutoConfigURL") ||
            EqualsIgnoreCaseA(valueName, "ProxyOverride")) {
            *result = ERROR_FILE_NOT_FOUND;
            return true;
        }
        return false;
    }

    if (kind == ProxyKeyKind::InternetSettingsConnections &&
        (EqualsIgnoreCaseA(valueName, "DefaultConnectionSettings") ||
         EqualsIgnoreCaseA(valueName, "SavedLegacySettings"))) {
        *result = ERROR_FILE_NOT_FOUND;
        return true;
    }

    return false;
}

BOOL WINAPI HookWinHttpGetIEProxyConfigForCurrentUser(
    EnvaraWinHttpIEProxyConfig* proxyConfig)
{
    if (!proxyConfig) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    proxyConfig->fAutoDetect = FALSE;
    proxyConfig->lpszAutoConfigUrl = nullptr;
    proxyConfig->lpszProxy = nullptr;
    proxyConfig->lpszProxyBypass = nullptr;
    return TRUE;
}

BOOL WINAPI HookWinHttpGetDefaultProxyConfiguration(
    EnvaraWinHttpProxyInfo* proxyInfo)
{
    if (!proxyInfo) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    proxyInfo->dwAccessType = 1;
    proxyInfo->lpszProxy = nullptr;
    proxyInfo->lpszProxyBypass = nullptr;
    return TRUE;
}

size_t MachineGuidLength(const EnvaraPrivacyConfig& config)
{
    const size_t capacity = sizeof(config.machineGuid) / sizeof(config.machineGuid[0]);
    size_t length = 0;
    while (length + 1 < capacity && config.machineGuid[length] != L'\0') {
        ++length;
    }
    return length;
}

LSTATUS WriteRegistryValue(
    const void* source,
    DWORD requiredBytes,
    LPDWORD typeOutput,
    PVOID data,
    LPDWORD dataSize)
{
    if (typeOutput) {
        *typeOutput = REG_SZ;
    }
    if (!data) {
        if (dataSize) {
            *dataSize = requiredBytes;
        }
        return ERROR_SUCCESS;
    }
    if (!dataSize) {
        return ERROR_INVALID_PARAMETER;
    }
    if (*dataSize < requiredBytes) {
        *dataSize = requiredBytes;
        return ERROR_MORE_DATA;
    }

    if (source && requiredBytes > 0) {
        memcpy(data, source, requiredBytes);
    }
    *dataSize = requiredBytes;
    return ERROR_SUCCESS;
}

LSTATUS WriteMachineGuidW(
    const EnvaraPrivacyConfig& config,
    LPDWORD typeOutput,
    PVOID data,
    LPDWORD dataSize)
{
    const size_t length = MachineGuidLength(config);
    const DWORD requiredBytes = static_cast<DWORD>((length + 1) * sizeof(wchar_t));

    if (typeOutput) {
        *typeOutput = REG_SZ;
    }
    if (!data) {
        if (dataSize) {
            *dataSize = requiredBytes;
        }
        return ERROR_SUCCESS;
    }
    if (!dataSize) {
        return ERROR_INVALID_PARAMETER;
    }
    if (*dataSize < requiredBytes) {
        *dataSize = requiredBytes;
        return ERROR_MORE_DATA;
    }

    BYTE* output = static_cast<BYTE*>(data);
    if (length > 0) {
        memcpy(output, config.machineGuid, length * sizeof(wchar_t));
    }
    const wchar_t terminator = L'\0';
    memcpy(output + (length * sizeof(wchar_t)), &terminator, sizeof(terminator));
    *dataSize = requiredBytes;
    return ERROR_SUCCESS;
}

LSTATUS WriteMachineGuidA(
    const EnvaraPrivacyConfig& config,
    LPDWORD typeOutput,
    PVOID data,
    LPDWORD dataSize)
{
    const size_t length = MachineGuidLength(config);
    char ansiGuid[256] = {};
    int converted = WideCharToMultiByte(
        CP_ACP,
        0,
        config.machineGuid,
        static_cast<int>(length),
        ansiGuid,
        static_cast<int>(sizeof(ansiGuid) - 1),
        nullptr,
        nullptr);
    if (converted <= 0) {
        return ERROR_INVALID_DATA;
    }

    ansiGuid[converted] = '\0';
    return WriteRegistryValue(
        ansiGuid,
        static_cast<DWORD>(converted + 1),
        typeOutput,
        data,
        dataSize);
}

LSTATUS WINAPI HookRegQueryValueExW(
    HKEY key,
    LPCWSTR valueName,
    LPDWORD reserved,
    LPDWORD typeOutput,
    LPBYTE data,
    LPDWORD dataSize)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (valueName && config.machineGuid[0] != L'\0' &&
        EqualsIgnoreCaseW(valueName, L"MachineGuid")) {
        return WriteMachineGuidW(config, typeOutput, data, dataSize);
    }

    if (GetEnvaraPrivacyConfig().enabled) {
        LSTATUS proxyResult = ERROR_SUCCESS;
        if (ApplyProxyRegistryPolicyW(
                ClassifyProxyRegistryKey(key, nullptr, nullptr),
                valueName,
                typeOutput,
                data,
                dataSize,
                &proxyResult)) {
            return proxyResult;
        }
    }

    RegQueryValueExWFn original = VoidToFunction<RegQueryValueExWFn>(g_origRegQueryValueExW);
    if (!original) {
        return ERROR_PROC_NOT_FOUND;
    }
    return original(key, valueName, reserved, typeOutput, data, dataSize);
}

LSTATUS WINAPI HookRegQueryValueExA(
    HKEY key,
    LPCSTR valueName,
    LPDWORD reserved,
    LPDWORD typeOutput,
    LPBYTE data,
    LPDWORD dataSize)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (valueName && config.machineGuid[0] != L'\0' &&
        EqualsIgnoreCaseA(valueName, "MachineGuid")) {
        return WriteMachineGuidA(config, typeOutput, data, dataSize);
    }

    if (GetEnvaraPrivacyConfig().enabled) {
        LSTATUS proxyResult = ERROR_SUCCESS;
        if (ApplyProxyRegistryPolicyA(
                ClassifyProxyRegistryKey(key, nullptr, nullptr),
                valueName,
                typeOutput,
                data,
                dataSize,
                &proxyResult)) {
            return proxyResult;
        }
    }

    RegQueryValueExAFn original = VoidToFunction<RegQueryValueExAFn>(g_origRegQueryValueExA);
    if (!original) {
        return ERROR_PROC_NOT_FOUND;
    }
    return original(key, valueName, reserved, typeOutput, data, dataSize);
}

LSTATUS WINAPI HookRegGetValueW(
    HKEY key,
    LPCWSTR subKey,
    LPCWSTR valueName,
    DWORD flags,
    LPDWORD typeOutput,
    PVOID data,
    LPDWORD dataSize)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (valueName && config.machineGuid[0] != L'\0' &&
        EqualsIgnoreCaseW(valueName, L"MachineGuid")) {
        return WriteMachineGuidW(config, typeOutput, data, dataSize);
    }

    if (GetEnvaraPrivacyConfig().enabled) {
        LSTATUS proxyResult = ERROR_SUCCESS;
        if (ApplyProxyRegistryPolicyW(
                ClassifyProxyRegistryKey(key, subKey, nullptr),
                valueName,
                typeOutput,
                data,
                dataSize,
                &proxyResult)) {
            return proxyResult;
        }
    }

    RegGetValueWFn original = VoidToFunction<RegGetValueWFn>(g_origRegGetValueW);
    if (!original) {
        return ERROR_PROC_NOT_FOUND;
    }
    return original(key, subKey, valueName, flags, typeOutput, data, dataSize);
}

LSTATUS WINAPI HookRegGetValueA(
    HKEY key,
    LPCSTR subKey,
    LPCSTR valueName,
    DWORD flags,
    LPDWORD typeOutput,
    PVOID data,
    LPDWORD dataSize)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (valueName && config.machineGuid[0] != L'\0' &&
        EqualsIgnoreCaseA(valueName, "MachineGuid")) {
        return WriteMachineGuidA(config, typeOutput, data, dataSize);
    }

    if (GetEnvaraPrivacyConfig().enabled) {
        LSTATUS proxyResult = ERROR_SUCCESS;
        if (ApplyProxyRegistryPolicyA(
                ClassifyProxyRegistryKey(key, nullptr, subKey),
                valueName,
                typeOutput,
                data,
                dataSize,
                &proxyResult)) {
            return proxyResult;
        }
    }

    RegGetValueAFn original = VoidToFunction<RegGetValueAFn>(g_origRegGetValueA);
    if (!original) {
        return ERROR_PROC_NOT_FOUND;
    }
    return original(key, subKey, valueName, flags, typeOutput, data, dataSize);
}

void ApplyFakeMac(BYTE* address, const BYTE source[6], ULONG adapterIndex)
{
    if (!address || !source) {
        return;
    }

    for (size_t index = 0; index < 6; ++index) {
        address[index] = source[index];
    }
    address[0] = static_cast<BYTE>((address[0] & 0xFEu) | 0x02u);
    address[5] = static_cast<BYTE>(address[5] ^ static_cast<BYTE>(adapterIndex));
}

ULONG WINAPI HookGetAdaptersAddresses(
    ULONG family,
    ULONG flags,
    PVOID reserved,
    PIP_ADAPTER_ADDRESSES adapters,
    PULONG sizePointer)
{
    GetAdaptersAddressesFn original =
        VoidToFunction<GetAdaptersAddressesFn>(g_origGetAdaptersAddresses);
    if (!original) {
        return ERROR_PROC_NOT_FOUND;
    }

    ULONG status = original(family, flags, reserved, adapters, sizePointer);
    if (status != ERROR_SUCCESS) {
        return status;
    }

    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (!config.hasMac || !adapters) {
        return status;
    }

    for (PIP_ADAPTER_ADDRESSES adapter = adapters; adapter; adapter = adapter->Next) {
        if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            adapter->PhysicalAddressLength != 6) {
            continue;
        }
        ApplyFakeMac(adapter->PhysicalAddress, config.macBytes, adapter->IfIndex);
    }

    return status;
}

ULONG WINAPI HookGetAdaptersInfo(
    PIP_ADAPTER_INFO adapters,
    PULONG sizePointer)
{
    GetAdaptersInfoFn original = VoidToFunction<GetAdaptersInfoFn>(g_origGetAdaptersInfo);
    if (!original) {
        return ERROR_PROC_NOT_FOUND;
    }

    ULONG status = original(adapters, sizePointer);
    if (status != ERROR_SUCCESS) {
        return status;
    }

    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (!config.hasMac || !adapters) {
        return status;
    }

    for (PIP_ADAPTER_INFO adapter = adapters; adapter; adapter = adapter->Next) {
        if (adapter->AddressLength != 6) {
            continue;
        }
        ApplyFakeMac(adapter->Address, config.macBytes, adapter->Index);
    }

    return status;
}

template <typename Fn>
void RegisterRegistryHook(const char* functionName, Fn detour, void** originalOut)
{
    void* detourPointer = FunctionToVoid(detour);
    RegisterApiHook("advapi32.dll", functionName, detourPointer, originalOut);
    RegisterApiHook("kernelbase.dll", functionName, detourPointer, originalOut);
    RegisterApiHook(
        "api-ms-win-core-registry-l1-1-0.dll",
        functionName,
        detourPointer,
        originalOut);
}

}

void RegisterFingerprintHooks()
{
    RegisterRegistryHook(
        "RegQueryValueExW",
        &HookRegQueryValueExW,
        &g_origRegQueryValueExW);
    RegisterRegistryHook(
        "RegQueryValueExA",
        &HookRegQueryValueExA,
        &g_origRegQueryValueExA);
    RegisterRegistryHook(
        "RegGetValueW",
        &HookRegGetValueW,
        &g_origRegGetValueW);
    RegisterRegistryHook(
        "RegGetValueA",
        &HookRegGetValueA,
        &g_origRegGetValueA);

    RegisterApiHook(
        "iphlpapi.dll",
        "GetAdaptersAddresses",
        FunctionToVoid(&HookGetAdaptersAddresses),
        &g_origGetAdaptersAddresses);
    RegisterApiHook(
        "iphlpapi.dll",
        "GetAdaptersInfo",
        FunctionToVoid(&HookGetAdaptersInfo),
        &g_origGetAdaptersInfo);

    RegisterApiHook(
        "winhttp.dll",
        "WinHttpGetIEProxyConfigForCurrentUser",
        FunctionToVoid(&HookWinHttpGetIEProxyConfigForCurrentUser),
        &g_origWinHttpGetIEProxyConfigForCurrentUser);
    RegisterApiHook(
        "winhttp.dll",
        "WinHttpGetDefaultProxyConfiguration",
        FunctionToVoid(&HookWinHttpGetDefaultProxyConfiguration),
        &g_origWinHttpGetDefaultProxyConfiguration);
}
