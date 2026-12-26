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
}
