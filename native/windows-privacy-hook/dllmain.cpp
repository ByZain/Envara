#include <windows.h>

#include "dns_hooks.h"
#include "fingerprint_hooks.h"
#include "geo_com_winrt.h"
#include "hook_config.h"
#include "iat_hook.h"
#include "link_hooks.h"
#include "locale_identity_hooks.h"
#include "wifi_tz_hooks.h"

BOOL WINAPI DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        InitEnvaraPrivacyConfig(hModule);
        if (GetEnvaraPrivacyConfig().enabled) {
            if (GetEnvaraPrivacyConfig().protocolGuardOnly) {
                RegisterLinkHooks();
                InstallAllApiHooks();
            } else {
                RegisterFingerprintHooks();
                RegisterLocaleAndIdentityHooks();
                RegisterSplitDnsHooks();
                RegisterLinkHooks();
                RegisterWifiTzAndProcessHooks();
                RegisterGeoComAndWinRtHooks();
                InstallAllApiHooks();
            }
        }
    }
    return TRUE;
}
