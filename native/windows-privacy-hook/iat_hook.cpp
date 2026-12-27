#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#include "iat_hook.h"
#include "hook_config.h"
#if defined(_M_X64) || defined(_M_IX86)
#include <intrin.h>
#endif
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace {

constexpr int kMaxHooks = 256;
constexpr size_t kMaxModuleName = 128;
constexpr size_t kMaxFuncName = 128;
constexpr int kMaxLoadedModuleHandles = 4096;
constexpr size_t kModuleHookCacheSize = 256;
constexpr uint32_t kHookModuleBitCount = 31;
constexpr uint32_t kModuleMaskOverflow = 1u << 31;
constexpr ULONG kLdrDllNotificationLoaded = 1;
constexpr ULONG kLdrDllNotificationUnloaded = 2;

struct ApiHookEntry {
    char moduleName[kMaxModuleName];
    char funcName[kMaxFuncName];
    void* detour;
    void** originalOut;
    uint32_t moduleBit;
};

struct LocalHook {
    char moduleName[kMaxModuleName];
    char funcName[kMaxFuncName];
    void* detour;
    void** originalOut;
};

struct ImportHook {
    char funcName[kMaxFuncName];
    void* detour;
    void** originalOut;
};

struct HookMatch {
    void* detour;
    void** originalOut;
};

struct ModuleHookCacheEntry {
    HMODULE module;
    uint32_t moduleMask;
};

struct EnvaraUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct EnvaraDelayLoadDescriptor {
    DWORD AllAttributes;
    DWORD DllNameRVA;
    DWORD ModuleHandleRVA;
    DWORD ImportAddressTableRVA;
    DWORD ImportNameTableRVA;
    DWORD BoundImportAddressTableRVA;
    DWORD UnloadInformationTableRVA;
    DWORD TimeDateStamp;
};

ApiHookEntry g_hooks[kMaxHooks];
int g_hookCount = 0;
int g_hookModuleBitCount = 0;
bool g_hookModuleBitsOverflow = false;
SRWLOCK g_hooksLock = SRWLOCK_INIT;
ModuleHookCacheEntry g_moduleHookCache[kModuleHookCacheSize];
SRWLOCK g_moduleHookCacheLock = SRWLOCK_INIT;
void* g_rawGetProcAddress = nullptr;
HMODULE g_selfModule = nullptr;
SRWLOCK g_notifyLock = SRWLOCK_INIT;
bool g_dllNotificationRegistered = false;
SRWLOCK g_patchLock = SRWLOCK_INIT;

using EnvaraGetProcAddressFn = FARPROC (WINAPI *)(HMODULE, LPCSTR);
using EnvaraEnumProcessModulesFn = BOOL (WINAPI *)(HANDLE, HMODULE*, DWORD, LPDWORD);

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

char LowerAscii(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value + ('a' - 'A'));
    }
    return value;
}

void CopyCharString(const char* source, char* destination, size_t destinationSize)
{
    if (!destination || destinationSize == 0) {
        return;
    }

    size_t index = 0;
    if (source) {
        for (; source[index] && index + 1 < destinationSize; ++index) {
            destination[index] = source[index];
        }
    }
    destination[index] = '\0';
}

bool EqualsIgnoreCaseAscii(const char* left, const char* right)
{
    if (!left || !right) {
        return left == right;
    }

    while (*left && *right) {
        if (LowerAscii(*left) != LowerAscii(*right)) {
            return false;
        }
        ++left;
        ++right;
    }

    return *left == *right;
}

void NormalizeModuleNameA(const char* name, size_t length, char* output, size_t outputSize)
{
    if (!output || outputSize == 0) {
        return;
    }

    output[0] = '\0';
    if (!name || length == 0) {
        return;
    }

    size_t start = 0;
    for (size_t index = 0; index < length; ++index) {
        if (name[index] == '\\' || name[index] == '/') {
            start = index + 1;
        }
    }

    size_t position = 0;
    for (size_t index = start; index < length && position + 1 < outputSize; ++index) {
        output[position++] = LowerAscii(name[index]);
    }
    output[position] = '\0';

    if (position >= 4 && output[position - 4] == '.' && output[position - 3] == 'd' &&
        output[position - 2] == 'l' && output[position - 1] == 'l') {
        output[position - 4] = '\0';
    }
}

void NormalizeModuleNameW(const wchar_t* name, size_t length, char* output, size_t outputSize)
{
    if (!output || outputSize == 0) {
        return;
    }

    output[0] = '\0';
    if (!name || length == 0) {
        return;
    }

    size_t start = 0;
    for (size_t index = 0; index < length; ++index) {
        if (name[index] == L'\\' || name[index] == L'/') {
            start = index + 1;
        }
    }

    size_t position = 0;
    for (size_t index = start; index < length && position + 1 < outputSize; ++index) {
        wchar_t value = name[index];
        if (value >= L'A' && value <= L'Z') {
            value = static_cast<wchar_t>(value + (L'a' - L'A'));
        }
        output[position++] = value <= 0x7F ? static_cast<char>(value) : '?';
    }
    output[position] = '\0';

    if (position >= 4 && output[position - 4] == '.' && output[position - 3] == 'd' &&
        output[position - 2] == 'l' && output[position - 1] == 'l') {
        output[position - 4] = '\0';
    }
}

bool GetModuleNormalizedBaseNameA(HMODULE module, char* output, size_t outputSize)
{
    if (!output || outputSize == 0) {
        return false;
    }
    output[0] = '\0';
    if (!module) {
        return false;
    }

    char path[512];
    DWORD length = GetModuleFileNameA(module, path, static_cast<DWORD>(sizeof(path)));
    if (length > 0 && length < sizeof(path)) {
        NormalizeModuleNameA(path, length, output, outputSize);
        return output[0] != '\0';
    }

    if (module == GetModuleHandleA("kernel32.dll")) {
        NormalizeModuleNameA("kernel32.dll", 12, output, outputSize);
        return output[0] != '\0';
    }
    if (module == GetModuleHandleA("kernelbase.dll")) {
        NormalizeModuleNameA("kernelbase.dll", 14, output, outputSize);
        return output[0] != '\0';
    }
    if (module == GetModuleHandleA("combase.dll")) {
        NormalizeModuleNameA("combase.dll", 11, output, outputSize);
        return output[0] != '\0';
    }
    return false;
}

bool StartsWith(const char* value, const char* prefix)
{
    if (!value || !prefix) {
        return false;
    }
    while (*prefix) {
        if (*value != *prefix) {
            return false;
        }
        ++value;
        ++prefix;
    }
    return true;
}

enum ModuleFamily {
    kModuleOther = 0,
    kModuleKernel,
    kModuleCombase
};

ModuleFamily GetModuleFamily(const char* name)
{
    if (!name) {
        return kModuleOther;
    }

    if (strcmp(name, "kernel32") == 0 || strcmp(name, "kernelbase") == 0 ||
        StartsWith(name, "api-ms-win-core-timezone-") ||
        StartsWith(name, "api-ms-win-core-localization-") ||
        StartsWith(name, "api-ms-win-core-processthreads-") ||
        StartsWith(name, "api-ms-win-core-libraryloader-")) {
        return kModuleKernel;
    }

    if (strcmp(name, "combase") == 0 || StartsWith(name, "api-ms-win-core-winrt-")) {
        return kModuleCombase;
    }

    return kModuleOther;
}

bool WildcardMatch(const char* pattern, const char* text)
{
    const char* star = nullptr;
    const char* starText = nullptr;
    while (*text) {
        if (*pattern == '?' || *pattern == *text) {
            ++pattern;
            ++text;
        } else if (*pattern == '*') {
            star = pattern++;
            starText = text;
        } else if (star) {
            pattern = star + 1;
            text = ++starText;
        } else {
            return false;
        }
    }
    while (*pattern == '*') {
        ++pattern;
    }
    return *pattern == '\0';
}

bool ModuleNamesMatch(const char* left, const char* right)
{
    if (!left || !right) {
        return left == right;
    }

    ModuleFamily leftFamily = GetModuleFamily(left);
    ModuleFamily rightFamily = GetModuleFamily(right);
    if (leftFamily != kModuleOther || rightFamily != kModuleOther) {
        return leftFamily != kModuleOther && leftFamily == rightFamily;
    }

    if (strchr(left, '*') || strchr(left, '?') || strchr(right, '*') || strchr(right, '?')) {
        return WildcardMatch(left, right) || WildcardMatch(right, left);
    }

    return strcmp(left, right) == 0;
}

size_t HashModuleHandle(HMODULE module)
{
    uint32_t mixed = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(module));
    mixed ^= mixed >> 16;
    mixed *= 0x7feb352dU;
    mixed ^= mixed >> 15;
    return static_cast<size_t>(mixed) & (kModuleHookCacheSize - 1);
}

size_t FindModuleHookCacheSlotLocked(HMODULE module)
{
    size_t slot = HashModuleHandle(module);
    for (size_t probe = 0; probe < kModuleHookCacheSize; ++probe) {
        const ModuleHookCacheEntry& entry = g_moduleHookCache[slot];
        if (!entry.module || entry.module == module) {
            return slot;
        }
        slot = (slot + 1) & (kModuleHookCacheSize - 1);
    }
    return kModuleHookCacheSize;
}

void RemoveModuleHookCacheSlotLocked(size_t slot)
{
    g_moduleHookCache[slot].module = nullptr;
    g_moduleHookCache[slot].moduleMask = 0;

    size_t next = (slot + 1) & (kModuleHookCacheSize - 1);
    for (size_t movedCount = 0; movedCount + 1 < kModuleHookCacheSize; ++movedCount) {
        if (!g_moduleHookCache[next].module) {
            break;
        }
        ModuleHookCacheEntry moved = g_moduleHookCache[next];
        g_moduleHookCache[next].module = nullptr;
        g_moduleHookCache[next].moduleMask = 0;

        size_t target = HashModuleHandle(moved.module);
        while (g_moduleHookCache[target].module) {
            target = (target + 1) & (kModuleHookCacheSize - 1);
        }
        g_moduleHookCache[target] = moved;
        next = (next + 1) & (kModuleHookCacheSize - 1);
    }
}

void InsertModuleHookCacheEntryLocked(HMODULE module, uint32_t moduleMask)
{
    size_t slot = FindModuleHookCacheSlotLocked(module);
    if (slot == kModuleHookCacheSize) {
        RemoveModuleHookCacheSlotLocked(HashModuleHandle(module));
        slot = FindModuleHookCacheSlotLocked(module);
    }
    if (slot < kModuleHookCacheSize) {
        g_moduleHookCache[slot].module = module;
        g_moduleHookCache[slot].moduleMask = moduleMask;
    }
}

void ClearModuleHookCache()
{
    AcquireSRWLockExclusive(&g_moduleHookCacheLock);
    memset(g_moduleHookCache, 0, sizeof(g_moduleHookCache));
    ReleaseSRWLockExclusive(&g_moduleHookCacheLock);
}

void InvalidateCachedModuleMask(HMODULE module)
{
    if (!module) {
        return;
    }

    AcquireSRWLockExclusive(&g_moduleHookCacheLock);
    size_t slot = FindModuleHookCacheSlotLocked(module);
    if (slot < kModuleHookCacheSize && g_moduleHookCache[slot].module == module) {
        RemoveModuleHookCacheSlotLocked(slot);
    }
    ReleaseSRWLockExclusive(&g_moduleHookCacheLock);
}

bool TryGetCachedModuleMask(HMODULE module, uint32_t* moduleMask)
{
    if (!module || !moduleMask) {
        return false;
    }

    AcquireSRWLockShared(&g_moduleHookCacheLock);
    size_t slot = FindModuleHookCacheSlotLocked(module);
    bool found = slot < kModuleHookCacheSize && g_moduleHookCache[slot].module == module;
    if (found) {
        *moduleMask = g_moduleHookCache[slot].moduleMask;
    }
    ReleaseSRWLockShared(&g_moduleHookCacheLock);
    return found;
}

uint32_t ComputeModuleMaskLocked(const char* moduleName)
{
    if (g_hookModuleBitsOverflow) {
        return kModuleMaskOverflow;
    }

    uint32_t mask = 0;
    for (int index = 0; index < g_hookCount; ++index) {
        const ApiHookEntry& entry = g_hooks[index];
        if (!entry.detour || !entry.moduleBit || (mask & entry.moduleBit)) {
            continue;
        }
        if (ModuleNamesMatch(entry.moduleName, moduleName)) {
            mask |= entry.moduleBit;
        }
    }
    return mask;
}

uint32_t GetOrCacheModuleMask(HMODULE module, const char* moduleName)
{
    AcquireSRWLockShared(&g_hooksLock);
    uint32_t computedMask = ComputeModuleMaskLocked(moduleName);

    AcquireSRWLockExclusive(&g_moduleHookCacheLock);
    size_t slot = FindModuleHookCacheSlotLocked(module);
    if (slot < kModuleHookCacheSize && g_moduleHookCache[slot].module == module) {
        uint32_t cachedMask = g_moduleHookCache[slot].moduleMask;
        ReleaseSRWLockExclusive(&g_moduleHookCacheLock);
        ReleaseSRWLockShared(&g_hooksLock);
        return cachedMask;
    }
    InsertModuleHookCacheEntryLocked(module, computedMask);
    ReleaseSRWLockExclusive(&g_moduleHookCacheLock);
    ReleaseSRWLockShared(&g_hooksLock);
    return computedMask;
}

EnvaraGetProcAddressFn GetRawGetProcAddress()
{
    void* cached = InterlockedCompareExchangePointer(
        reinterpret_cast<PVOID volatile*>(&g_rawGetProcAddress), nullptr, nullptr);
    if (cached) {
        return VoidToFunction<EnvaraGetProcAddressFn>(cached);
    }

    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    FARPROC proc = kernel32 ? ::GetProcAddress(kernel32, "GetProcAddress") : nullptr;
    if (!proc) {
        HMODULE kernelbase = GetModuleHandleA("kernelbase.dll");
        proc = kernelbase ? ::GetProcAddress(kernelbase, "GetProcAddress") : nullptr;
    }

    if (proc) {
        void* pointer = FunctionToVoid(proc);
        InterlockedCompareExchangePointer(
            reinterpret_cast<PVOID volatile*>(&g_rawGetProcAddress), pointer, nullptr);
    }

    return VoidToFunction<EnvaraGetProcAddressFn>(g_rawGetProcAddress);
}

HMODULE GetSelfModule()
{
    HMODULE cached = reinterpret_cast<HMODULE>(InterlockedCompareExchangePointer(
        reinterpret_cast<PVOID volatile*>(&g_selfModule), nullptr, nullptr));
    if (cached) {
        return cached;
    }

    HMODULE module = nullptr;
    if (GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&InstallAllApiHooks), &module) && module) {
        InterlockedCompareExchangePointer(
            reinterpret_cast<PVOID volatile*>(&g_selfModule), module, nullptr);
        return module;
    }

    return nullptr;
}

void RegisterHookInternal(const char* moduleName, const char* funcName, void* detour, void** originalOut)
{
    if (!moduleName || !funcName || !funcName[0] || !detour) {
        return;
    }

    char normalizedModule[kMaxModuleName];
    NormalizeModuleNameA(moduleName, strlen(moduleName), normalizedModule, sizeof(normalizedModule));
    if (!normalizedModule[0]) {
        return;
    }

    char normalizedFunction[kMaxFuncName];
    CopyCharString(funcName, normalizedFunction, sizeof(normalizedFunction));
    if (!normalizedFunction[0]) {
        return;
    }

    AcquireSRWLockExclusive(&g_hooksLock);
    int existingIndex = -1;
    uint32_t moduleBit = 0;
    for (int index = 0; index < g_hookCount; ++index) {
        if (strcmp(g_hooks[index].moduleName, normalizedModule) != 0) {
            continue;
        }
        moduleBit = g_hooks[index].moduleBit;
        if (strcmp(g_hooks[index].funcName, normalizedFunction) == 0) {
            existingIndex = index;
            break;
        }
    }
    if (existingIndex >= 0) {
        g_hooks[existingIndex].detour = detour;
        g_hooks[existingIndex].originalOut = originalOut;
        ClearModuleHookCache();
        ReleaseSRWLockExclusive(&g_hooksLock);
        return;
    }

    if (g_hookCount < kMaxHooks) {
        if (moduleBit == 0) {
            if (g_hookModuleBitCount < static_cast<int>(kHookModuleBitCount)) {
                moduleBit = 1u << g_hookModuleBitCount;
                ++g_hookModuleBitCount;
            } else {
                g_hookModuleBitsOverflow = true;
            }
        }
        ApiHookEntry& entry = g_hooks[g_hookCount++];
        CopyCharString(normalizedModule, entry.moduleName, sizeof(entry.moduleName));
        CopyCharString(normalizedFunction, entry.funcName, sizeof(entry.funcName));
        entry.detour = detour;
        entry.originalOut = originalOut;
        entry.moduleBit = moduleBit;
        ClearModuleHookCache();
    }
    ReleaseSRWLockExclusive(&g_hooksLock);
}

bool SnapshotHook(int index, LocalHook* output)
{
    if (!output) {
        return false;
    }

    bool found = false;
    AcquireSRWLockShared(&g_hooksLock);
    if (index >= 0 && index < g_hookCount) {
        const ApiHookEntry& entry = g_hooks[index];
        CopyCharString(entry.moduleName, output->moduleName, sizeof(output->moduleName));
        CopyCharString(entry.funcName, output->funcName, sizeof(output->funcName));
        output->detour = entry.detour;
        output->originalOut = entry.originalOut;
        found = true;
    }
    ReleaseSRWLockShared(&g_hooksLock);
    return found;
}

void AddCandidate(char candidates[][kMaxModuleName + 8], int* count, int capacity, const char* value)
{
    if (!candidates || !count || !value || !value[0] || *count >= capacity) {
        return;
    }
    for (int index = 0; index < *count; ++index) {
        if (EqualsIgnoreCaseAscii(candidates[index], value)) {
            return;
        }
    }

    CopyCharString(value, candidates[*count], kMaxModuleName + 8);
    ++(*count);
}

void ResolveOriginalForLocalHook(const LocalHook& hook)
{
    if (!hook.originalOut || *hook.originalOut) {
        return;
    }

    EnvaraGetProcAddressFn raw = GetRawGetProcAddress();
    if (!raw) {
        return;
    }

    char candidates[4][kMaxModuleName + 8];
    int candidateCount = 0;
    if (!strchr(hook.moduleName, '*') && !strchr(hook.moduleName, '?')) {
        AddCandidate(candidates, &candidateCount, 4, hook.moduleName);
        if (!strchr(hook.moduleName, '.')) {
            char withExtension[kMaxModuleName + 8];
            CopyCharString(hook.moduleName, withExtension, sizeof(withExtension) - 5);
            size_t length = strlen(withExtension);
            CopyCharString(".dll", withExtension + length, sizeof(withExtension) - length);
            AddCandidate(candidates, &candidateCount, 4, withExtension);
        }
    }

    ModuleFamily family = GetModuleFamily(hook.moduleName);
    if (family == kModuleKernel) {
        AddCandidate(candidates, &candidateCount, 4, "kernel32.dll");
        AddCandidate(candidates, &candidateCount, 4, "kernelbase.dll");
    } else if (family == kModuleCombase) {
        AddCandidate(candidates, &candidateCount, 4, "combase.dll");
    }

    for (int index = 0; index < candidateCount; ++index) {
        HMODULE module = GetModuleHandleA(candidates[index]);
        if (!module) {
            continue;
        }
        FARPROC proc = raw(module, hook.funcName);
        if (proc) {
            InterlockedCompareExchangePointer(
                reinterpret_cast<PVOID volatile*>(hook.originalOut), FunctionToVoid(proc), nullptr);
            return;
        }
    }
}

void ResolveRegisteredOriginals()
{
    for (int index = 0;; ++index) {
        LocalHook hook;
        if (!SnapshotHook(index, &hook)) {
            break;
        }
        ResolveOriginalForLocalHook(hook);
    }
}

int SnapshotMatchingHooks(
    const char* moduleName,
    const char* funcName,
    HookMatch* matches,
    int maxMatches,
    void** chosenDetour)
{
    int count = 0;
    AcquireSRWLockShared(&g_hooksLock);
    for (int index = 0; index < g_hookCount; ++index) {
        const ApiHookEntry& entry = g_hooks[index];
        if (!entry.detour || !ModuleNamesMatch(entry.moduleName, moduleName) ||
            strcmp(entry.funcName, funcName) != 0) {
            continue;
        }
        if (chosenDetour) {
            *chosenDetour = entry.detour;
        }
        if (matches && count < maxMatches) {
            matches[count].detour = entry.detour;
            matches[count].originalOut = entry.originalOut;
            ++count;
        }
    }
    ReleaseSRWLockShared(&g_hooksLock);
    return count;
}

int SnapshotMatchingHooksByMask(
    uint32_t moduleMask,
    const char* funcName,
    HookMatch* matches,
    int maxMatches,
    void** chosenDetour)
{
    int count = 0;
    AcquireSRWLockShared(&g_hooksLock);
    for (int index = 0; index < g_hookCount; ++index) {
        const ApiHookEntry& entry = g_hooks[index];
        if (!entry.detour || !entry.moduleBit || !(entry.moduleBit & moduleMask) ||
            strcmp(entry.funcName, funcName) != 0) {
            continue;
        }
        if (chosenDetour) {
            *chosenDetour = entry.detour;
        }
        if (matches && count < maxMatches) {
            matches[count].detour = entry.detour;
            matches[count].originalOut = entry.originalOut;
            ++count;
        }
    }
    ReleaseSRWLockShared(&g_hooksLock);
    return count;
}

FARPROC WINAPI HookGetProcAddress(HMODULE module, LPCSTR procName)
{
    EnvaraGetProcAddressFn raw = GetRawGetProcAddress();
    if (!raw) {
        return nullptr;
    }
    static thread_local bool inHook = false;
    if (inHook || !module || !procName) {
        return raw(module, procName);
    }
    if ((reinterpret_cast<uintptr_t>(procName) >> 16) == 0) {
        return raw(module, procName);
    }
    inHook = true;
    struct Guard { bool& f; ~Guard() { f = false; } } guard{inHook};

    uint32_t moduleMask = 0;
    if (!TryGetCachedModuleMask(module, &moduleMask)) {
        char moduleName[kMaxModuleName];
        if (!GetModuleNormalizedBaseNameA(module, moduleName, sizeof(moduleName))) {
            return raw(module, procName);
        }
        moduleMask = GetOrCacheModuleMask(module, moduleName);
    }
    if (moduleMask == 0) {
        return raw(module, procName);
    }

    HookMatch matches[64];
    void* detour = nullptr;
    int matchCount = 0;
    if (moduleMask == kModuleMaskOverflow) {
        char moduleName[kMaxModuleName];
        if (!GetModuleNormalizedBaseNameA(module, moduleName, sizeof(moduleName))) {
            return raw(module, procName);
        }
        matchCount = SnapshotMatchingHooks(
            moduleName, procName, matches, static_cast<int>(sizeof(matches) / sizeof(matches[0])), &detour);
    } else {
        matchCount = SnapshotMatchingHooksByMask(
            moduleMask, procName, matches, static_cast<int>(sizeof(matches) / sizeof(matches[0])), &detour);
    }
    if (!detour) {
        return raw(module, procName);
    }

    FARPROC realProc = raw(module, procName);
    if (!realProc) {
        return nullptr;
    }
    for (int index = 0; index < matchCount; ++index) {
        if (matches[index].originalOut && !*matches[index].originalOut) {
            InterlockedCompareExchangePointer(
                reinterpret_cast<PVOID volatile*>(matches[index].originalOut),
                FunctionToVoid(realProc), nullptr);
        }
    }

    return VoidToFunction<FARPROC>(detour);
}

int SnapshotImportHooks(const char* moduleName, ImportHook* output, int maxOutput)
{
    if (!output || maxOutput <= 0) {
        return 0;
    }

    int count = 0;
    AcquireSRWLockShared(&g_hooksLock);
    for (int index = 0; index < g_hookCount && count < maxOutput; ++index) {
        const ApiHookEntry& entry = g_hooks[index];
        if (!entry.detour || !ModuleNamesMatch(entry.moduleName, moduleName)) {
            continue;
        }
        CopyCharString(entry.funcName, output[count].funcName, sizeof(output[count].funcName));
        output[count].detour = entry.detour;
        output[count].originalOut = entry.originalOut;
        ++count;
    }
    ReleaseSRWLockShared(&g_hooksLock);
    return count;
}

void CaptureOriginalsForLoadedModule(HMODULE module, const char* moduleName)
{
    if (!module || !moduleName || !moduleName[0]) {
        return;
    }
    EnvaraGetProcAddressFn raw = GetRawGetProcAddress();
    if (!raw) {
        return;
    }

    for (int index = 0;; ++index) {
        LocalHook hook;
        if (!SnapshotHook(index, &hook)) {
            break;
        }
        if (!hook.originalOut || *hook.originalOut || !ModuleNamesMatch(hook.moduleName, moduleName)) {
            continue;
        }
        FARPROC proc = raw(module, hook.funcName);
        if (proc) {
            InterlockedCompareExchangePointer(
                reinterpret_cast<PVOID volatile*>(hook.originalOut), FunctionToVoid(proc), nullptr);
        }
    }
}

bool ShouldSkipPatchingModule(HMODULE module)
{
    if (!module || module == GetSelfModule()) {
        return true;
    }

    char path[512];
    DWORD pathLength = GetModuleFileNameA(module, path, static_cast<DWORD>(sizeof(path)));
    if (pathLength > 0 && pathLength < sizeof(path)) {
        for (DWORD index = 0; index < pathLength; ++index) {
            path[index] = LowerAscii(path[index]);
        }
        path[pathLength] = '\0';
        if ((pathLength >= 4 && strcmp(path + pathLength - 4, ".ime") == 0) ||
            strstr(path, "\\ime\\") != nullptr ||
            strstr(path, "/ime/") != nullptr) {
            return true;
        }
    }

    char baseName[kMaxModuleName];
    if (!GetModuleNormalizedBaseNameA(module, baseName, sizeof(baseName))) {
        return false;
    }
    // Never patch low-level Windows loader / CRT / RPC / IME / TSF internals:
    // our own hooks call into them, so patching their internal IATs causes
    // re-entrant loops, loader-lock faults or IME crashes.
    static const char* const kSkip[] = {
        "ntdll", "kernel32", "kernelbase", "sechost", "rpcrt4",
        "ucrtbase", "ucrtbased", "msvcrt", "vcruntime140", "vcruntime140_1",
        "msvcp140", "bcrypt", "bcryptprimitives", "cryptbase", "sspicli",
        "advapi32", "combase", "ole32", "ws2_32", "iphlpapi", "wlanapi",
        "user32", "win32u", "gdi32", "gdi32full",
        "msctf", "msctfp", "imm32", "textinputframework", "inputhost",
        "coremessaging", "coreuicomponents", "tiptsf", "ctfmon",
        "chsime", "chtsk", "imjp", "imkr", "sogoupy", "wetype", "qqpy", "baidupy",
    };
    for (size_t i = 0; i < sizeof(kSkip) / sizeof(kSkip[0]); ++i) {
        if (strcmp(baseName, kSkip[i]) == 0) {
            return true;
        }
    }
    if (StartsWith(baseName, "api-ms-win-") || StartsWith(baseName, "ext-ms-win-")) {
        return true;
    }
    return false;
}

void PatchModuleIatUnsafe(HMODULE module, ImportHook* localHooks)
{
    const BYTE* base = reinterpret_cast<const BYTE*>(module);
    const IMAGE_DOS_HEADER* dosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
        return;
    }
    if (dosHeader->e_lfanew <= 0 || dosHeader->e_lfanew > 0x10000000) {
        return;
    }

#ifdef _WIN64
    constexpr WORD kExpectedOptionalMagic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
    constexpr WORD kExpectedOptionalMagic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif

    const IMAGE_NT_HEADERS* ntHeaders =
        reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dosHeader->e_lfanew);
    if (ntHeaders->Signature != IMAGE_NT_SIGNATURE ||
        ntHeaders->OptionalHeader.Magic != kExpectedOptionalMagic) {
        return;
    }

    const DWORD imageSize = ntHeaders->OptionalHeader.SizeOfImage;
    if (static_cast<size_t>(dosHeader->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > imageSize) {
        return;
    }

    const IMAGE_DATA_DIRECTORY& importDirectory =
        ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (importDirectory.VirtualAddress != 0 && importDirectory.VirtualAddress < imageSize) {
        const IMAGE_IMPORT_DESCRIPTOR* descriptor =
            reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + importDirectory.VirtualAddress);
        for (DWORD descriptorIndex = 0; descriptorIndex < 4096; ++descriptorIndex, ++descriptor) {
            size_t descriptorOffset = reinterpret_cast<const BYTE*>(descriptor) - base;
            if (descriptorOffset + sizeof(IMAGE_IMPORT_DESCRIPTOR) > imageSize) {
                break;
            }
            if (descriptor->Name == 0) {
                break;
            }
            if (descriptor->Name >= imageSize ||
                descriptor->OriginalFirstThunk >= imageSize || descriptor->FirstThunk == 0 ||
                descriptor->FirstThunk >= imageSize) {
                continue;
            }

            const char* importedDllName = reinterpret_cast<const char*>(base + descriptor->Name);
            size_t dllNameLimit = static_cast<size_t>(imageSize) - descriptor->Name;
            size_t dllNameLength = 0;
            while (dllNameLength < dllNameLimit && importedDllName[dllNameLength] != '\0') {
                ++dllNameLength;
            }
            if (dllNameLength == 0 || dllNameLength == dllNameLimit) {
                continue;
            }

            char normalizedDllName[kMaxModuleName];
            NormalizeModuleNameA(importedDllName, dllNameLength, normalizedDllName, sizeof(normalizedDllName));
            if (!normalizedDllName[0]) {
                continue;
            }

            int localHookCount = SnapshotImportHooks(normalizedDllName, localHooks, kMaxHooks);
            if (localHookCount == 0) {
                continue;
            }

            DWORD lookupRva = descriptor->OriginalFirstThunk != 0
                ? descriptor->OriginalFirstThunk
                : descriptor->FirstThunk;
            const IMAGE_THUNK_DATA* lookupThunk =
                reinterpret_cast<const IMAGE_THUNK_DATA*>(base + lookupRva);
            IMAGE_THUNK_DATA* iatThunk =
                reinterpret_cast<IMAGE_THUNK_DATA*>(const_cast<BYTE*>(base + descriptor->FirstThunk));

            for (DWORD thunkIndex = 0; thunkIndex < 65536; ++thunkIndex) {
                const BYTE* lookupPointer = reinterpret_cast<const BYTE*>(&lookupThunk[thunkIndex]);
                BYTE* iatPointer = reinterpret_cast<BYTE*>(&iatThunk[thunkIndex]);
                size_t lookupOffset = static_cast<size_t>(lookupPointer - base);
                size_t iatOffset = static_cast<size_t>(iatPointer - base);
                if (lookupOffset + sizeof(IMAGE_THUNK_DATA) > imageSize ||
                    iatOffset + sizeof(IMAGE_THUNK_DATA) > imageSize) {
                    break;
                }

                ULONG_PTR lookupValue = lookupThunk[thunkIndex].u1.AddressOfData;
                if (lookupValue == 0) {
                    break;
                }
                if (IMAGE_SNAP_BY_ORDINAL(lookupValue)) {
                    continue;
                }
                if (lookupValue >= static_cast<ULONG_PTR>(imageSize)) {
                    continue;
                }

                const size_t importNameOffset = offsetof(IMAGE_IMPORT_BY_NAME, Name);
                size_t importValue = static_cast<size_t>(lookupValue);
                if (imageSize - importValue <= importNameOffset) {
                    continue;
                }

                const IMAGE_IMPORT_BY_NAME* importByName =
                    reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + importValue);
                const char* funcName = reinterpret_cast<const char*>(importByName->Name);
                size_t funcNameLimit = static_cast<size_t>(imageSize) - importValue - importNameOffset;
                size_t funcNameLength = 0;
                while (funcNameLength < funcNameLimit && funcName[funcNameLength] != '\0') {
                    ++funcNameLength;
                }
                if (funcNameLength == 0 || funcNameLength == funcNameLimit) {
                    continue;
                }

                ImportHook* chosen = nullptr;
                for (int hookIndex = localHookCount - 1; hookIndex >= 0; --hookIndex) {
                    const char* candidate = localHooks[hookIndex].funcName;
                    if (strlen(candidate) == funcNameLength &&
                        memcmp(candidate, funcName, funcNameLength) == 0) {
                        chosen = &localHooks[hookIndex];
                        break;
                    }
                }
                if (!chosen || !chosen->detour) {
                    continue;
                }

                void** slot = reinterpret_cast<void**>(&iatThunk[thunkIndex].u1.Function);
                void* existing = *slot;
                if (existing == chosen->detour) {
                    continue;
                }
                if (chosen->originalOut && *chosen->originalOut == nullptr && existing) {
                    InterlockedCompareExchangePointer(
                        reinterpret_cast<PVOID volatile*>(chosen->originalOut), existing, nullptr);
                }

                DWORD oldProtect = 0;
                if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProtect)) {
                    continue;
                }
                InterlockedExchangePointer(
                    reinterpret_cast<PVOID volatile*>(slot), chosen->detour);
                DWORD restoredProtect = 0;
                VirtualProtect(slot, sizeof(void*), oldProtect, &restoredProtect);
            }
        }
    }

    const IMAGE_DATA_DIRECTORY& delayImportDirectory =
        ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (delayImportDirectory.VirtualAddress != 0 && delayImportDirectory.VirtualAddress < imageSize) {
        const uintptr_t moduleBaseAddress = reinterpret_cast<uintptr_t>(base);
        const uintptr_t moduleEndAddress = moduleBaseAddress + imageSize;
        const EnvaraDelayLoadDescriptor* delayDescriptor =
            reinterpret_cast<const EnvaraDelayLoadDescriptor*>(
                base + delayImportDirectory.VirtualAddress);
        for (DWORD descriptorIndex = 0; descriptorIndex < 4096; ++descriptorIndex, ++delayDescriptor) {
            size_t descriptorOffset = reinterpret_cast<const BYTE*>(delayDescriptor) - base;
            if (descriptorOffset + sizeof(EnvaraDelayLoadDescriptor) > imageSize) {
                break;
            }
            if (delayDescriptor->DllNameRVA == 0) {
                break;
            }
            if ((delayDescriptor->AllAttributes & 1) == 0) {
                continue;
            }
            if (delayDescriptor->DllNameRVA >= imageSize ||
                delayDescriptor->ImportAddressTableRVA == 0 ||
                delayDescriptor->ImportAddressTableRVA >= imageSize ||
                delayDescriptor->ImportNameTableRVA == 0 ||
                delayDescriptor->ImportNameTableRVA >= imageSize) {
                continue;
            }

            const char* importedDllName =
                reinterpret_cast<const char*>(base + delayDescriptor->DllNameRVA);
            size_t dllNameLimit = static_cast<size_t>(imageSize) - delayDescriptor->DllNameRVA;
            size_t dllNameLength = 0;
            while (dllNameLength < dllNameLimit && importedDllName[dllNameLength] != '\0') {
                ++dllNameLength;
            }
            if (dllNameLength == 0 || dllNameLength == dllNameLimit) {
                continue;
            }

            char normalizedDllName[kMaxModuleName];
            NormalizeModuleNameA(importedDllName, dllNameLength, normalizedDllName, sizeof(normalizedDllName));
            if (!normalizedDllName[0]) {
                continue;
            }

            int localHookCount = SnapshotImportHooks(normalizedDllName, localHooks, kMaxHooks);
            if (localHookCount == 0) {
                continue;
            }

            const IMAGE_THUNK_DATA* lookupThunk = reinterpret_cast<const IMAGE_THUNK_DATA*>(
                base + delayDescriptor->ImportNameTableRVA);
            IMAGE_THUNK_DATA* iatThunk = reinterpret_cast<IMAGE_THUNK_DATA*>(
                const_cast<BYTE*>(base + delayDescriptor->ImportAddressTableRVA));

            for (DWORD thunkIndex = 0; thunkIndex < 65536; ++thunkIndex) {
                const BYTE* lookupPointer = reinterpret_cast<const BYTE*>(&lookupThunk[thunkIndex]);
                BYTE* iatPointer = reinterpret_cast<BYTE*>(&iatThunk[thunkIndex]);
                size_t lookupOffset = static_cast<size_t>(lookupPointer - base);
                size_t iatOffset = static_cast<size_t>(iatPointer - base);
                if (lookupOffset + sizeof(IMAGE_THUNK_DATA) > imageSize ||
                    iatOffset + sizeof(IMAGE_THUNK_DATA) > imageSize) {
                    break;
                }

                ULONG_PTR lookupValue = lookupThunk[thunkIndex].u1.AddressOfData;
                if (lookupValue == 0) {
                    break;
                }
                if (IMAGE_SNAP_BY_ORDINAL(lookupValue)) {
                    continue;
                }
                if (lookupValue >= static_cast<ULONG_PTR>(imageSize)) {
                    continue;
                }

                const size_t importNameOffset = offsetof(IMAGE_IMPORT_BY_NAME, Name);
                size_t importValue = static_cast<size_t>(lookupValue);
                if (imageSize - importValue <= importNameOffset) {
                    continue;
                }

                const IMAGE_IMPORT_BY_NAME* importByName =
                    reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + importValue);
                const char* funcName = reinterpret_cast<const char*>(importByName->Name);
                size_t funcNameLimit = static_cast<size_t>(imageSize) - importValue - importNameOffset;
                size_t funcNameLength = 0;
                while (funcNameLength < funcNameLimit && funcName[funcNameLength] != '\0') {
                    ++funcNameLength;
                }
                if (funcNameLength == 0 || funcNameLength == funcNameLimit) {
                    continue;
                }

                ImportHook* chosen = nullptr;
                for (int hookIndex = localHookCount - 1; hookIndex >= 0; --hookIndex) {
                    const char* candidate = localHooks[hookIndex].funcName;
                    if (strlen(candidate) == funcNameLength &&
                        memcmp(candidate, funcName, funcNameLength) == 0) {
                        chosen = &localHooks[hookIndex];
                        break;
                    }
                }
                if (!chosen || !chosen->detour) {
                    continue;
                }

                void** slot = reinterpret_cast<void**>(&iatThunk[thunkIndex].u1.Function);
                void* existing = *slot;
                if (existing == chosen->detour) {
                    continue;
                }
                const uintptr_t existingAddress = reinterpret_cast<uintptr_t>(existing);
                if (chosen->originalOut && *chosen->originalOut == nullptr && existing &&
                    (existingAddress < moduleBaseAddress || existingAddress >= moduleEndAddress)) {
                    InterlockedCompareExchangePointer(
                        reinterpret_cast<PVOID volatile*>(chosen->originalOut), existing, nullptr);
                }

                DWORD oldProtect = 0;
                if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProtect)) {
                    continue;
                }
                InterlockedExchangePointer(
                    reinterpret_cast<PVOID volatile*>(slot), chosen->detour);
                DWORD restoredProtect = 0;
                VirtualProtect(slot, sizeof(void*), oldProtect, &restoredProtect);
            }
        }
    }
}

void PatchModuleIatSeh(HMODULE module, ImportHook* localHooks)
{
    __try {
        PatchModuleIatUnsafe(module, localHooks);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

void PatchModuleIat(HMODULE module)
{
    if (ShouldSkipPatchingModule(module)) {
        return;
    }
    AcquireSRWLockExclusive(&g_patchLock);
    ImportHook* localHooks = static_cast<ImportHook*>(
        HeapAlloc(GetProcessHeap(), 0, sizeof(ImportHook) * kMaxHooks));
    if (localHooks) {
        PatchModuleIatSeh(module, localHooks);
        HeapFree(GetProcessHeap(), 0, localHooks);
    }
    ReleaseSRWLockExclusive(&g_patchLock);
}

struct EnvaraPebLdrData {
    ULONG Length;
    BOOLEAN Initialized;
    HANDLE SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
};

struct EnvaraLdrDataTableEntry {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    EnvaraUnicodeString FullDllName;
    EnvaraUnicodeString BaseDllName;
};

struct EnvaraPeb {
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    BOOLEAN BitField;
    HANDLE Mutant;
    PVOID ImageBaseAddress;
    EnvaraPebLdrData* Ldr;
};

EnvaraPeb* GetCurrentPeb()
{
#if defined(_M_X64)
    return reinterpret_cast<EnvaraPeb*>(__readgsqword(0x60));
#elif defined(_M_IX86)
    return reinterpret_cast<EnvaraPeb*>(__readfsdword(0x30));
#else
    return nullptr;
#endif
}

void PatchAllLoadedModulesViaPeb(HMODULE selfModule)
{
    EnvaraPeb* peb = GetCurrentPeb();
    if (!peb || !peb->Ldr) {
        return;
    }

    LIST_ENTRY* head = &peb->Ldr->InLoadOrderModuleList;
    int visited = 0;
    for (LIST_ENTRY* current = head->Flink;
         current && current != head && visited < 8192;
         current = current->Flink, ++visited) {
        EnvaraLdrDataTableEntry* entry =
            CONTAINING_RECORD(current, EnvaraLdrDataTableEntry, InLoadOrderLinks);
        HMODULE module = reinterpret_cast<HMODULE>(entry->DllBase);
        if (!module || module == selfModule) {
            continue;
        }
        PatchModuleIat(module);
    }
}

void PatchAllLoadedModules()
{
    HMODULE selfModule = GetSelfModule();
    EnvaraGetProcAddressFn raw = GetRawGetProcAddress();
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    EnvaraEnumProcessModulesFn enumProcessModules = nullptr;
    if (raw && kernel32) {
        FARPROC proc = raw(kernel32, "K32EnumProcessModules");
        if (proc) {
            enumProcessModules = VoidToFunction<EnvaraEnumProcessModulesFn>(FunctionToVoid(proc));
        }
    }

    if (enumProcessModules) {
        HMODULE* modules = static_cast<HMODULE*>(
            HeapAlloc(GetProcessHeap(), 0, sizeof(HMODULE) * kMaxLoadedModuleHandles));
        DWORD needed = 0;
        if (modules && enumProcessModules(GetCurrentProcess(), modules,
                static_cast<DWORD>(sizeof(HMODULE) * kMaxLoadedModuleHandles), &needed) &&
            needed > 0 && needed <= sizeof(HMODULE) * kMaxLoadedModuleHandles) {
            DWORD moduleCount = needed / sizeof(HMODULE);
            for (DWORD index = 0; index < moduleCount; ++index) {
                if (modules[index] && modules[index] != selfModule) {
                    PatchModuleIat(modules[index]);
                }
            }
            HeapFree(GetProcessHeap(), 0, modules);
            return;
        }
        if (modules) {
            HeapFree(GetProcessHeap(), 0, modules);
        }
    }

    PatchAllLoadedModulesViaPeb(selfModule);
}

struct EnvaraLdrDllNotificationData {
    ULONG Flags;
    const EnvaraUnicodeString* FullDllName;
    const EnvaraUnicodeString* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};

using EnvaraLdrNotificationCallback =
    VOID (CALLBACK *)(ULONG, const EnvaraLdrDllNotificationData*, PVOID);
using EnvaraLdrRegisterDllNotificationFn =
    LONG (WINAPI *)(ULONG, EnvaraLdrNotificationCallback, PVOID, PVOID*);

bool IsProtocolGuardOnlyMode()
{
    return GetEnvaraPrivacyConfig().protocolGuardOnly;
}

bool IsProtocolGuardMainExePatchModule(const char* moduleName)
{
    return EqualsIgnoreCaseAscii(moduleName, "shell32") ||
        EqualsIgnoreCaseAscii(moduleName, "kernel32") ||
        EqualsIgnoreCaseAscii(moduleName, "kernelbase");
}

void CALLBACK DllNotificationCallback(
    ULONG reason,
    const EnvaraLdrDllNotificationData* data,
    PVOID context)
{
    UNREFERENCED_PARAMETER(context);
    if (!data || !data->DllBase) {
        return;
    }

    HMODULE module = reinterpret_cast<HMODULE>(data->DllBase);
    if (reason == kLdrDllNotificationUnloaded) {
        InvalidateCachedModuleMask(module);
        return;
    }
    if (reason != kLdrDllNotificationLoaded) {
        return;
    }
    if (module == GetSelfModule()) {
        return;
    }
    InvalidateCachedModuleMask(module);

    char moduleName[kMaxModuleName];
    moduleName[0] = '\0';
    if (data->BaseDllName && data->BaseDllName->Buffer && data->BaseDllName->Length > 0) {
        NormalizeModuleNameW(
            data->BaseDllName->Buffer,
            data->BaseDllName->Length / sizeof(wchar_t),
            moduleName,
            sizeof(moduleName));
    }
    if (!moduleName[0]) {
        GetModuleNormalizedBaseNameA(module, moduleName, sizeof(moduleName));
    }

    CaptureOriginalsForLoadedModule(module, moduleName);
    PatchModuleIat(module);

    ImportHook moduleHooks[1];
    const bool moduleHasHooks = SnapshotImportHooks(moduleName, moduleHooks, 1) > 0;
    HMODULE mainExe = GetModuleHandleW(nullptr);
    if (moduleHasHooks && mainExe && mainExe != module &&
        (!IsProtocolGuardOnlyMode() || IsProtocolGuardMainExePatchModule(moduleName))) {
        PatchModuleIat(mainExe);
    }
}

void EnsureDllNotificationRegistered()
{
    AcquireSRWLockExclusive(&g_notifyLock);
    if (g_dllNotificationRegistered) {
        ReleaseSRWLockExclusive(&g_notifyLock);
        return;
    }

    EnvaraGetProcAddressFn raw = GetRawGetProcAddress();
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (raw && ntdll) {
        FARPROC proc = raw(ntdll, "LdrRegisterDllNotification");
        if (proc) {
            EnvaraLdrRegisterDllNotificationFn registerNotification =
                VoidToFunction<EnvaraLdrRegisterDllNotificationFn>(FunctionToVoid(proc));
            HMODULE pinnedModule = nullptr;
            if (GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                    reinterpret_cast<LPCWSTR>(&InstallAllApiHooks),
                    &pinnedModule) && pinnedModule) {
                PVOID cookie = nullptr;
                LONG status = registerNotification(0, &DllNotificationCallback, nullptr, &cookie);
                if (status >= 0) {
                    g_dllNotificationRegistered = true;
                }
            }
        }
    }

    ReleaseSRWLockExclusive(&g_notifyLock);
}

}

void RegisterApiHook(const char* moduleName, const char* funcName, void* detour, void** originalOut)
{
    RegisterHookInternal(moduleName, funcName, detour, originalOut);
}

void* ResolveRealApiProc(const char* moduleName, const char* funcName)
{
    if (!moduleName || !funcName) {
        return nullptr;
    }

    EnvaraGetProcAddressFn raw = GetRawGetProcAddress();
    if (!raw) {
        return nullptr;
    }

    HMODULE mod = GetModuleHandleA(moduleName);
    if (!mod) {
        mod = LoadLibraryA(moduleName);
    }
    if (!mod) {
        return nullptr;
    }

    FARPROC proc = raw(mod, funcName);
    return proc ? FunctionToVoid(proc) : nullptr;
}

void InstallAllApiHooks()
{
    GetSelfModule();
    GetRawGetProcAddress();
    RegisterHookInternal(
        "kernel32.dll",
        "GetProcAddress",
        FunctionToVoid(&HookGetProcAddress),
        &g_rawGetProcAddress);
    EnsureDllNotificationRegistered();
    ResolveRegisteredOriginals();
    PatchAllLoadedModules();
}
