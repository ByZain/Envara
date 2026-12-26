#pragma once
#include <windows.h>
void RegisterApiHook(const char* moduleName, const char* funcName, void* detour, void** originalOut);
void* ResolveRealApiProc(const char* moduleName, const char* funcName);
void InstallAllApiHooks();
