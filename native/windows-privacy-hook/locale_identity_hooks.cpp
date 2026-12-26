#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif

#include "locale_identity_hooks.h"
#include "hook_config.h"
#include "iat_hook.h"

#include <windows.h>
#include <cstddef>
#include <cstdint>

namespace {

using GetLocaleNameFn = int (WINAPI *)(LPWSTR, int);
using GetLcidFn = LCID (WINAPI *)();
using GetLangIdFn = LANGID (WINAPI *)();
using GetKeyboardLayoutListFn = int (WINAPI *)(int, HKL*);
using GetKeyboardLayoutFn = HKL (WINAPI *)(DWORD);
using GetKeyboardLayoutNameWFn = BOOL (WINAPI *)(LPWSTR);
using GetComputerNameWFn = BOOL (WINAPI *)(LPWSTR, LPDWORD);
using GetComputerNameAFn = BOOL (WINAPI *)(LPSTR, LPDWORD);
using GetComputerNameExWFn = BOOL (WINAPI *)(COMPUTER_NAME_FORMAT, LPWSTR, LPDWORD);
using GetComputerNameExAFn = BOOL (WINAPI *)(COMPUTER_NAME_FORMAT, LPSTR, LPDWORD);
using GetUserNameWFn = BOOL (WINAPI *)(LPWSTR, LPDWORD);
using GetUserNameAFn = BOOL (WINAPI *)(LPSTR, LPDWORD);

void* g_origGetUserDefaultLocaleName = nullptr;
void* g_origGetSystemDefaultLocaleName = nullptr;
void* g_origGetUserDefaultLCID = nullptr;
void* g_origGetSystemDefaultLCID = nullptr;
void* g_origGetUserDefaultUILanguage = nullptr;
void* g_origGetSystemDefaultUILanguage = nullptr;
void* g_origGetUserDefaultLangID = nullptr;
void* g_origGetKeyboardLayoutList = nullptr;
void* g_origGetKeyboardLayout = nullptr;
void* g_origGetKeyboardLayoutNameW = nullptr;
void* g_origGetComputerNameW = nullptr;
void* g_origGetComputerNameA = nullptr;
void* g_origGetComputerNameExW = nullptr;
void* g_origGetComputerNameExA = nullptr;
void* g_origGetUserNameW = nullptr;
void* g_origGetUserNameA = nullptr;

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

size_t BoundedWideLength(const wchar_t* value, size_t capacity)
{
    if (!value || capacity == 0) {
        return 0;
    }

    size_t length = 0;
    while (length < capacity && value[length] != L'\0') {
        ++length;
    }
    return length;
}

wchar_t LowerAsciiWide(wchar_t value)
{
    if (value >= L'A' && value <= L'Z') {
        return static_cast<wchar_t>(value + (L'a' - L'A'));
    }
    return value;
}

bool EqualsLocaleName(const wchar_t* left, const wchar_t* right)
{
    if (!left || !right) {
        return false;
    }

    while (*left && *right) {
        if (LowerAsciiWide(*left) != LowerAsciiWide(*right)) {
            return false;
        }
        ++left;
        ++right;
    }

    return *left == L'\0' && *right == L'\0';
}

struct LocaleLcidMapping {
    const wchar_t* locale;
    LCID lcid;
};

constexpr LocaleLcidMapping kLocaleLcids[] = {
    { L"en-US", 0x0409 },
    { L"en-GB", 0x0809 },
    { L"en-AU", 0x0C09 },
    { L"en-CA", 0x1009 },
    { L"en-SG", 0x4809 },
    { L"ja-JP", 0x0411 },
    { L"ko-KR", 0x0412 },
    { L"de-DE", 0x0407 },
    { L"fr-FR", 0x040C },
    { L"es-ES", 0x0C0A },
    { L"it-IT", 0x0410 },
    { L"nl-NL", 0x0413 },
    { L"pt-BR", 0x0416 },
    { L"zh-TW", 0x0404 },
    { L"zh-HK", 0x0C04 },
    { L"zh-CN", 0x0804 },
};

LCID FakeLcidFromLocale(const wchar_t* locale)
{
    if (locale) {
        for (const LocaleLcidMapping& mapping : kLocaleLcids) {
            if (EqualsLocaleName(locale, mapping.locale)) {
                return mapping.lcid;
            }
        }
    }
    return 0x0409;
}

int WriteLocaleName(
    const wchar_t* locale,
    size_t localeCapacity,
    LPWSTR output,
    int outputCount)
{
    const size_t length = BoundedWideLength(locale, localeCapacity);
    const size_t required = length + 1;
    if (!output || outputCount <= 0 || static_cast<size_t>(outputCount) < required) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }

    for (size_t index = 0; index < length; ++index) {
        output[index] = locale[index];
    }
    output[length] = L'\0';
    return static_cast<int>(required);
}

HKL BuildConfiguredKeyboardLayout(const EnvaraPrivacyConfig& config)
{
    const LANGID langId = LANGIDFROMLCID(FakeLcidFromLocale(config.locale));
    const std::uintptr_t value =
        (static_cast<std::uintptr_t>(langId) << 16) | static_cast<std::uintptr_t>(langId);
    return reinterpret_cast<HKL>(value);
}

void FormatKeyboardLayoutName(LANGID langId, LPWSTR output)
{
    constexpr wchar_t kHexDigits[] = L"0123456789ABCDEF";
    std::uint32_t value = static_cast<std::uint32_t>(langId);
    for (int index = 7; index >= 0; --index) {
        output[index] = kHexDigits[value & 0x0Fu];
        value >>= 4;
    }
    output[8] = L'\0';
}

int RequiredAnsiLength(const wchar_t* name, size_t nameLength)
{
    return WideCharToMultiByte(
        CP_ACP,
        0,
        name,
        static_cast<int>(nameLength + 1),
        nullptr,
        0,
        nullptr,
        nullptr);
}

BOOL WriteComputerNameWide(
    const wchar_t* name,
    size_t nameLength,
    LPWSTR buffer,
    LPDWORD bufferSize,
    DWORD overflowError)
{
    if (!bufferSize) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const size_t required = nameLength + 1;
    if (!buffer || static_cast<size_t>(*bufferSize) < required) {
        *bufferSize = static_cast<DWORD>(required);
        SetLastError(overflowError);
        return FALSE;
    }

    for (size_t index = 0; index < nameLength; ++index) {
        buffer[index] = name[index];
    }
    buffer[nameLength] = L'\0';
    *bufferSize = static_cast<DWORD>(nameLength);
    return TRUE;
}

BOOL WriteComputerNameAnsi(
    const wchar_t* name,
    size_t nameLength,
    LPSTR buffer,
    LPDWORD bufferSize,
    DWORD overflowError)
{
    if (!bufferSize) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const int required = RequiredAnsiLength(name, nameLength);
    if (required <= 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!buffer || *bufferSize < static_cast<DWORD>(required)) {
        *bufferSize = static_cast<DWORD>(required);
        SetLastError(overflowError);
        return FALSE;
    }

    const int written = WideCharToMultiByte(
        CP_ACP,
        0,
        name,
        static_cast<int>(nameLength + 1),
        buffer,
        required,
        nullptr,
        nullptr);
    if (written <= 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *bufferSize = static_cast<DWORD>(written - 1);
    return TRUE;
}

BOOL WriteUserNameWide(
    const wchar_t* name,
    size_t nameLength,
    LPWSTR buffer,
    LPDWORD bufferSize)
{
    if (!bufferSize) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const size_t required = nameLength + 1;
    if (!buffer || static_cast<size_t>(*bufferSize) < required) {
        *bufferSize = static_cast<DWORD>(required);
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    for (size_t index = 0; index < nameLength; ++index) {
        buffer[index] = name[index];
    }
    buffer[nameLength] = L'\0';
    *bufferSize = static_cast<DWORD>(required);
    return TRUE;
}

BOOL WriteUserNameAnsi(
    const wchar_t* name,
    size_t nameLength,
    LPSTR buffer,
    LPDWORD bufferSize)
{
    if (!bufferSize) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const int required = RequiredAnsiLength(name, nameLength);
    if (required <= 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!buffer || *bufferSize < static_cast<DWORD>(required)) {
        *bufferSize = static_cast<DWORD>(required);
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }

    const int written = WideCharToMultiByte(
        CP_ACP,
        0,
        name,
        static_cast<int>(nameLength + 1),
        buffer,
        required,
        nullptr,
        nullptr);
    if (written <= 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *bufferSize = static_cast<DWORD>(written);
    return TRUE;
}

int WINAPI HookGetUserDefaultLocaleName(LPWSTR localeName, int localeNameCount)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        return WriteLocaleName(
            config.locale,
            sizeof(config.locale) / sizeof(config.locale[0]),
            localeName,
            localeNameCount);
    }

    GetLocaleNameFn original = VoidToFunction<GetLocaleNameFn>(g_origGetUserDefaultLocaleName);
    if (original) {
        return original(localeName, localeNameCount);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

int WINAPI HookGetSystemDefaultLocaleName(LPWSTR localeName, int localeNameCount)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        return WriteLocaleName(
            config.locale,
            sizeof(config.locale) / sizeof(config.locale[0]),
            localeName,
            localeNameCount);
    }

    GetLocaleNameFn original = VoidToFunction<GetLocaleNameFn>(g_origGetSystemDefaultLocaleName);
    if (original) {
        return original(localeName, localeNameCount);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

LCID WINAPI HookGetUserDefaultLCID()
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        return FakeLcidFromLocale(config.locale);
    }

    GetLcidFn original = VoidToFunction<GetLcidFn>(g_origGetUserDefaultLCID);
    if (original) {
        return original();
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

LCID WINAPI HookGetSystemDefaultLCID()
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        return FakeLcidFromLocale(config.locale);
    }

    GetLcidFn original = VoidToFunction<GetLcidFn>(g_origGetSystemDefaultLCID);
    if (original) {
        return original();
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

LANGID WINAPI HookGetUserDefaultUILanguage()
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        return LANGIDFROMLCID(FakeLcidFromLocale(config.locale));
    }

    GetLangIdFn original = VoidToFunction<GetLangIdFn>(g_origGetUserDefaultUILanguage);
    if (original) {
        return original();
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

LANGID WINAPI HookGetSystemDefaultUILanguage()
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        return LANGIDFROMLCID(FakeLcidFromLocale(config.locale));
    }

    GetLangIdFn original = VoidToFunction<GetLangIdFn>(g_origGetSystemDefaultUILanguage);
    if (original) {
        return original();
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

LANGID WINAPI HookGetUserDefaultLangID()
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        return LANGIDFROMLCID(FakeLcidFromLocale(config.locale));
    }

    GetLangIdFn original = VoidToFunction<GetLangIdFn>(g_origGetUserDefaultLangID);
    if (original) {
        return original();
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

int WINAPI HookGetKeyboardLayoutList(int nBuff, HKL* lpList)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        if (nBuff <= 0 || !lpList) {
            return 1;
        }
        lpList[0] = BuildConfiguredKeyboardLayout(config);
        return 1;
    }

    GetKeyboardLayoutListFn original =
        VoidToFunction<GetKeyboardLayoutListFn>(g_origGetKeyboardLayoutList);
    if (original) {
        return original(nBuff, lpList);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

HKL WINAPI HookGetKeyboardLayout(DWORD idThread)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        return BuildConfiguredKeyboardLayout(config);
    }

    GetKeyboardLayoutFn original = VoidToFunction<GetKeyboardLayoutFn>(g_origGetKeyboardLayout);
    if (original) {
        return original(idThread);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return nullptr;
}

BOOL WINAPI HookGetKeyboardLayoutNameW(LPWSTR pwszKLID)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.locale[0] != L'\0') {
        if (!pwszKLID) {
            SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        const LANGID langId = LANGIDFROMLCID(FakeLcidFromLocale(config.locale));
        FormatKeyboardLayoutName(langId, pwszKLID);
        return TRUE;
    }

    GetKeyboardLayoutNameWFn original =
        VoidToFunction<GetKeyboardLayoutNameWFn>(g_origGetKeyboardLayoutNameW);
    if (original) {
        return original(pwszKLID);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
}

BOOL WINAPI HookGetComputerNameW(LPWSTR lpBuffer, LPDWORD nSize)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.computerName[0] != L'\0') {
        const size_t length = BoundedWideLength(
            config.computerName,
            sizeof(config.computerName) / sizeof(config.computerName[0]));
        return WriteComputerNameWide(
            config.computerName,
            length,
            lpBuffer,
            nSize,
            ERROR_BUFFER_OVERFLOW);
    }

    GetComputerNameWFn original = VoidToFunction<GetComputerNameWFn>(g_origGetComputerNameW);
    if (original) {
        return original(lpBuffer, nSize);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
}

BOOL WINAPI HookGetComputerNameA(LPSTR lpBuffer, LPDWORD nSize)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.computerName[0] != L'\0') {
        const size_t length = BoundedWideLength(
            config.computerName,
            sizeof(config.computerName) / sizeof(config.computerName[0]));
        return WriteComputerNameAnsi(
            config.computerName,
            length,
            lpBuffer,
            nSize,
            ERROR_BUFFER_OVERFLOW);
    }

    GetComputerNameAFn original = VoidToFunction<GetComputerNameAFn>(g_origGetComputerNameA);
    if (original) {
        return original(lpBuffer, nSize);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
}

BOOL WINAPI HookGetComputerNameExW(
    COMPUTER_NAME_FORMAT nameType,
    LPWSTR lpBuffer,
    LPDWORD nSize)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.computerName[0] != L'\0') {
        const size_t length = BoundedWideLength(
            config.computerName,
            sizeof(config.computerName) / sizeof(config.computerName[0]));
        return WriteComputerNameWide(
            config.computerName,
            length,
            lpBuffer,
            nSize,
            ERROR_MORE_DATA);
    }

    GetComputerNameExWFn original =
        VoidToFunction<GetComputerNameExWFn>(g_origGetComputerNameExW);
    if (original) {
        return original(nameType, lpBuffer, nSize);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
}

BOOL WINAPI HookGetComputerNameExA(
    COMPUTER_NAME_FORMAT nameType,
    LPSTR lpBuffer,
    LPDWORD nSize)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.computerName[0] != L'\0') {
        const size_t length = BoundedWideLength(
            config.computerName,
            sizeof(config.computerName) / sizeof(config.computerName[0]));
        return WriteComputerNameAnsi(
            config.computerName,
            length,
            lpBuffer,
            nSize,
            ERROR_MORE_DATA);
    }

    GetComputerNameExAFn original =
        VoidToFunction<GetComputerNameExAFn>(g_origGetComputerNameExA);
    if (original) {
        return original(nameType, lpBuffer, nSize);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
}

BOOL WINAPI HookGetUserNameW(LPWSTR lpBuffer, LPDWORD pcbBuffer)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.userName[0] != L'\0') {
        const size_t length = BoundedWideLength(
            config.userName,
            sizeof(config.userName) / sizeof(config.userName[0]));
        return WriteUserNameWide(config.userName, length, lpBuffer, pcbBuffer);
    }

    GetUserNameWFn original = VoidToFunction<GetUserNameWFn>(g_origGetUserNameW);
    if (original) {
        return original(lpBuffer, pcbBuffer);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
}

BOOL WINAPI HookGetUserNameA(LPSTR lpBuffer, LPDWORD pcbBuffer)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();
    if (config.userName[0] != L'\0') {
        const size_t length = BoundedWideLength(
            config.userName,
            sizeof(config.userName) / sizeof(config.userName[0]));
        return WriteUserNameAnsi(config.userName, length, lpBuffer, pcbBuffer);
    }

    GetUserNameAFn original = VoidToFunction<GetUserNameAFn>(g_origGetUserNameA);
    if (original) {
        return original(lpBuffer, pcbBuffer);
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
}

const char* const kLocaleModules[] = {
    "kernel32.dll",
    "kernelbase.dll",
    "api-ms-win-core-localization-l1-2-0.dll",
};

const char* const kComputerNameModules[] = {
    "kernel32.dll",
    "kernelbase.dll",
    "api-ms-win-core-sysinfo-l1-1-0.dll",
};

}

void RegisterLocaleAndIdentityHooks()
{
    for (const char* moduleName : kLocaleModules) {
        RegisterApiHook(
            moduleName,
            "GetUserDefaultLocaleName",
            FunctionToVoid(&HookGetUserDefaultLocaleName),
            &g_origGetUserDefaultLocaleName);
        RegisterApiHook(
            moduleName,
            "GetSystemDefaultLocaleName",
            FunctionToVoid(&HookGetSystemDefaultLocaleName),
            &g_origGetSystemDefaultLocaleName);
        RegisterApiHook(
            moduleName,
            "GetUserDefaultLCID",
            FunctionToVoid(&HookGetUserDefaultLCID),
            &g_origGetUserDefaultLCID);
        RegisterApiHook(
            moduleName,
            "GetSystemDefaultLCID",
            FunctionToVoid(&HookGetSystemDefaultLCID),
            &g_origGetSystemDefaultLCID);
        RegisterApiHook(
            moduleName,
            "GetUserDefaultUILanguage",
            FunctionToVoid(&HookGetUserDefaultUILanguage),
            &g_origGetUserDefaultUILanguage);
        RegisterApiHook(
            moduleName,
            "GetSystemDefaultUILanguage",
            FunctionToVoid(&HookGetSystemDefaultUILanguage),
            &g_origGetSystemDefaultUILanguage);
        RegisterApiHook(
            moduleName,
            "GetUserDefaultLangID",
            FunctionToVoid(&HookGetUserDefaultLangID),
            &g_origGetUserDefaultLangID);
    }

    RegisterApiHook(
        "user32.dll",
        "GetKeyboardLayoutList",
        FunctionToVoid(&HookGetKeyboardLayoutList),
        &g_origGetKeyboardLayoutList);
    RegisterApiHook(
        "user32.dll",
        "GetKeyboardLayout",
        FunctionToVoid(&HookGetKeyboardLayout),
        &g_origGetKeyboardLayout);
    RegisterApiHook(
        "user32.dll",
        "GetKeyboardLayoutNameW",
        FunctionToVoid(&HookGetKeyboardLayoutNameW),
        &g_origGetKeyboardLayoutNameW);

    for (const char* moduleName : kComputerNameModules) {
        RegisterApiHook(
            moduleName,
            "GetComputerNameW",
            FunctionToVoid(&HookGetComputerNameW),
            &g_origGetComputerNameW);
        RegisterApiHook(
            moduleName,
            "GetComputerNameA",
            FunctionToVoid(&HookGetComputerNameA),
            &g_origGetComputerNameA);
        RegisterApiHook(
            moduleName,
            "GetComputerNameExW",
            FunctionToVoid(&HookGetComputerNameExW),
            &g_origGetComputerNameExW);
        RegisterApiHook(
            moduleName,
            "GetComputerNameExA",
            FunctionToVoid(&HookGetComputerNameExA),
            &g_origGetComputerNameExA);
    }

    RegisterApiHook(
        "advapi32.dll",
        "GetUserNameW",
        FunctionToVoid(&HookGetUserNameW),
        &g_origGetUserNameW);
    RegisterApiHook(
        "advapi32.dll",
        "GetUserNameA",
        FunctionToVoid(&HookGetUserNameA),
        &g_origGetUserNameA);
}
