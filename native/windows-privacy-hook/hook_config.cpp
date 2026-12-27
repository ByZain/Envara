#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#include "hook_config.h"
#include <cmath>
#include <cstdlib>
#include <cwchar>

namespace {

EnvaraPrivacyConfig g_config = {
    false,
    false,
    0.0,
    0.0,
    50000.0,
    {},
    {},
    {},
    {},
    {},
    false,
    {},
    {},
    {},
    {},
    {},
    {},
    {},
    {},
    {},
    {},
    false
};

bool ReadEnvStringW(const wchar_t* name, wchar_t* out, DWORD count)
{
    if (!out || count == 0) {
        return false;
    }

    out[0] = L'\0';
    DWORD length = GetEnvironmentVariableW(name, out, count);
    if (length == 0 || length >= count) {
        out[0] = L'\0';
        return false;
    }

    return true;
}

bool ReadEnvBoolW(const wchar_t* name)
{
    wchar_t buffer[16];
    if (!ReadEnvStringW(name, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])))) {
        return false;
    }

    return wcscmp(buffer, L"1") == 0 || wcscmp(buffer, L"true") == 0;
}

bool ReadEnvDoubleW(const wchar_t* name, double* out)
{
    wchar_t buffer[128];
    if (!out || !ReadEnvStringW(name, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])))) {
        return false;
    }

    wchar_t* end = nullptr;
    double value = wcstod(buffer, &end);
    if (end == buffer) {
        return false;
    }

    while (*end == L' ' || *end == L'\t' || *end == L'\r' || *end == L'\n' ||
           *end == L'\v' || *end == L'\f') {
        ++end;
    }

    if (*end != L'\0' || !std::isfinite(value)) {
        return false;
    }

    *out = value;
    return true;
}

void UppercaseAscii(wchar_t* value)
{
    if (!value) {
        return;
    }

    for (; *value; ++value) {
        if (*value >= L'a' && *value <= L'z') {
            *value = static_cast<wchar_t>(*value - (L'a' - L'A'));
        }
    }
}

bool ReadEnvStringUtf8(const wchar_t* name, char* out, DWORD count)
{
    if (!out || count == 0) {
        return false;
    }

    out[0] = '\0';
    wchar_t buffer[1024];
    if (!ReadEnvStringW(name, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])))) {
        return false;
    }

    int written = WideCharToMultiByte(
        CP_UTF8, 0, buffer, -1, out, static_cast<int>(count), nullptr, nullptr);
    if (written <= 0) {
        out[0] = '\0';
        return false;
    }

    return true;
}

int HexDigit(wchar_t value)
{
    if (value >= L'0' && value <= L'9') {
        return static_cast<int>(value - L'0');
    }
    if (value >= L'a' && value <= L'f') {
        return static_cast<int>(value - L'a') + 10;
    }
    if (value >= L'A' && value <= L'F') {
        return static_cast<int>(value - L'A') + 10;
    }
    return -1;
}

bool ParseMacAddress(const wchar_t* text, BYTE out[6])
{
    if (!text || !out) {
        return false;
    }

    BYTE parsed[6] = {};
    const wchar_t* cursor = text;
    wchar_t separator = L'\0';
    for (int index = 0; index < 6; ++index) {
        int high = HexDigit(*cursor++);
        int low = HexDigit(*cursor++);
        if (high < 0 || low < 0) {
            return false;
        }
        parsed[index] = static_cast<BYTE>((high << 4) | low);
        if (index < 5) {
            wchar_t current = *cursor++;
            if (current != L':' && current != L'-') {
                return false;
            }
            if (separator == L'\0') {
                separator = current;
            } else if (current != separator) {
                return false;
            }
        }
    }

    if (*cursor != L'\0') {
        return false;
    }

    for (int index = 0; index < 6; ++index) {
        out[index] = parsed[index];
    }
    return true;
}

}

const EnvaraPrivacyConfig& GetEnvaraPrivacyConfig()
{
    return g_config;
}

void InitEnvaraPrivacyConfig(HMODULE selfModule)
{
    EnvaraPrivacyConfig config = {};
    config.accuracyMeters = 50000.0;

    if (selfModule) {
        DWORD length = GetModuleFileNameW(selfModule, config.selfDllPath, MAX_PATH);
        if (length == 0 || length >= MAX_PATH) {
            config.selfDllPath[0] = L'\0';
        }
    }

    if (config.selfDllPath[0] == L'\0') {
        DWORD length = GetEnvironmentVariableW(L"ENVARA_PRIVACY_HOOK_DLL", config.selfDllPath, MAX_PATH);
        if (length == 0 || length >= MAX_PATH) {
            config.selfDllPath[0] = L'\0';
        }
    }

    double latitude = 0.0;
    double longitude = 0.0;
    if (ReadEnvDoubleW(L"ENVARA_FAKE_LAT", &latitude) &&
        ReadEnvDoubleW(L"ENVARA_FAKE_LON", &longitude) &&
        latitude >= -90.0 && latitude <= 90.0 &&
        longitude >= -180.0 && longitude <= 180.0) {
        config.hasGeo = true;
        config.latitude = latitude;
        config.longitude = longitude;
    }

    double accuracy = 0.0;
    if (ReadEnvDoubleW(L"ENVARA_FAKE_ACC", &accuracy) && accuracy >= 0.0) {
        config.accuracyMeters = accuracy;
    }

    ReadEnvStringW(L"ENVARA_FAKE_TZ", config.ianaTz, static_cast<DWORD>(sizeof(config.ianaTz) / sizeof(config.ianaTz[0])));
    ReadEnvStringW(L"ENVARA_FAKE_COUNTRY", config.countryCode, static_cast<DWORD>(sizeof(config.countryCode) / sizeof(config.countryCode[0])));
    UppercaseAscii(config.countryCode);
    ReadEnvStringW(L"ENVARA_FAKE_LOCALE", config.locale, static_cast<DWORD>(sizeof(config.locale) / sizeof(config.locale[0])));

    ReadEnvStringW(
        L"ENVARA_FAKE_MACHINE_GUID",
        config.machineGuid,
        static_cast<DWORD>(sizeof(config.machineGuid) / sizeof(config.machineGuid[0])));

    wchar_t macText[32];
    if (ReadEnvStringW(
            L"ENVARA_FAKE_MAC",
            macText,
            static_cast<DWORD>(sizeof(macText) / sizeof(macText[0]))) &&
        ParseMacAddress(macText, config.macBytes)) {
        config.hasMac = true;
    }

    ReadEnvStringW(
        L"ENVARA_FAKE_COMPUTERNAME",
        config.computerName,
        static_cast<DWORD>(sizeof(config.computerName) / sizeof(config.computerName[0])));
    ReadEnvStringW(
        L"ENVARA_FAKE_USERNAME",
        config.userName,
        static_cast<DWORD>(sizeof(config.userName) / sizeof(config.userName[0])));
    ReadEnvStringW(
        L"ENVARA_DNS_PIPE",
        config.dnsPipe,
        static_cast<DWORD>(sizeof(config.dnsPipe) / sizeof(config.dnsPipe[0])));
    ReadEnvStringUtf8(
        L"ENVARA_DNS_TOKEN",
        config.dnsToken,
        static_cast<DWORD>(sizeof(config.dnsToken)));
    ReadEnvStringUtf8(
        L"ENVARA_DNS_SESSION",
        config.dnsSessionId,
        static_cast<DWORD>(sizeof(config.dnsSessionId)));
    ReadEnvStringW(
        L"ENVARA_LINK_PIPE",
        config.linkPipe,
        static_cast<DWORD>(sizeof(config.linkPipe) / sizeof(config.linkPipe[0])));
    ReadEnvStringUtf8(
        L"ENVARA_LINK_TOKEN",
        config.linkToken,
        static_cast<DWORD>(sizeof(config.linkToken)));
    ReadEnvStringUtf8(
        L"ENVARA_PROFILE_ID",
        config.profileId,
        static_cast<DWORD>(sizeof(config.profileId)));
    ReadEnvStringUtf8(
        L"ENVARA_APPLICATION_ID",
        config.applicationId,
        static_cast<DWORD>(sizeof(config.applicationId)));

    config.protocolGuardOnly = ReadEnvBoolW(L"ENVARA_PROTOCOL_GUARD_ONLY");

    config.enabled =
        config.protocolGuardOnly ||
        config.hasGeo ||
        config.ianaTz[0] != L'\0' ||
        config.countryCode[0] != L'\0' ||
        config.locale[0] != L'\0' ||
        config.machineGuid[0] != L'\0' ||
        config.hasMac ||
        config.computerName[0] != L'\0' ||
        config.userName[0] != L'\0' ||
        config.dnsPipe[0] != L'\0' ||
        config.linkPipe[0] != L'\0';
    g_config = config;
}
