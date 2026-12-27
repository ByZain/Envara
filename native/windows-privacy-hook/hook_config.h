#pragma once
#include <windows.h>
struct EnvaraPrivacyConfig {
    bool enabled;
    bool hasGeo;
    double latitude;
    double longitude;
    double accuracyMeters;
    wchar_t ianaTz[128];
    wchar_t countryCode[16];
    wchar_t locale[32];
    wchar_t selfDllPath[MAX_PATH];
    wchar_t machineGuid[64];
    bool hasMac;
    BYTE macBytes[6];
    wchar_t computerName[64];
    wchar_t userName[64];
    wchar_t dnsPipe[256];
    char dnsToken[128];
    char dnsSessionId[160];
    wchar_t linkPipe[256];
    char linkToken[128];
    char profileId[160];
    char applicationId[160];
    bool protocolGuardOnly;
};
const EnvaraPrivacyConfig& GetEnvaraPrivacyConfig();
void InitEnvaraPrivacyConfig(HMODULE selfModule);
