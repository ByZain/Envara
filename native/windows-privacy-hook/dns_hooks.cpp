#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "dns_hooks.h"
#include "hook_config.h"
#include "iat_hook.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace {

using GetAddrInfoFn = int (WSAAPI *)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
using FreeAddrInfoFn = void (WSAAPI *)(PADDRINFOA);
using GetAddrInfoWFn = int (WSAAPI *)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
using FreeAddrInfoWFn = void (WSAAPI *)(PADDRINFOW);
using GetAddrInfoExWFn = int (WSAAPI *)(
    PCWSTR,
    PCWSTR,
    DWORD,
    LPGUID,
    const ADDRINFOEXW*,
    PADDRINFOEXW*,
    struct timeval*,
    LPOVERLAPPED,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE,
    LPHANDLE);
using FreeAddrInfoExWFn = void (WSAAPI *)(PADDRINFOEXW);

void* g_origGetAddrInfo = nullptr;
void* g_origFreeAddrInfo = nullptr;
void* g_origGetAddrInfoW = nullptr;
void* g_origFreeAddrInfoW = nullptr;
void* g_origGetAddrInfoExW = nullptr;
void* g_origFreeAddrInfoExW = nullptr;

struct SyntheticPtrTable {
    static constexpr size_t kCapacity = 4096;
    static constexpr size_t kMask = kCapacity - 1;
    static constexpr size_t kMaxOccupied = 3584;
    static constexpr size_t kRehashLoad = 3072;

    enum State : uint8_t {
        Empty = 0,
        Occupied = 1,
        Tombstone = 2,
    };

    struct Slot {
        void* key = nullptr;
        uint8_t state = Empty;
    };

    SRWLOCK lock = SRWLOCK_INIT;
    Slot slots[kCapacity]{};
    Slot scratch[kCapacity]{};
    size_t occupied = 0;
    size_t tombstones = 0;

    static size_t HashPtr(void* p) noexcept
    {
        uintptr_t v = reinterpret_cast<uintptr_t>(p);
        v >>= 4;
        v ^= v >> 16;
        v *= 0x45d9f3bu;
        v ^= v >> 16;
        return static_cast<size_t>(v) & kMask;
    }

    void CompactUnlocked() noexcept
    {
        for (size_t i = 0; i < kCapacity; ++i) {
            scratch[i].key = nullptr;
            scratch[i].state = Empty;
        }
        for (size_t i = 0; i < kCapacity; ++i) {
            if (slots[i].state != Occupied) {
                continue;
            }
            size_t idx = HashPtr(slots[i].key);
            while (scratch[idx].state == Occupied) {
                idx = (idx + 1) & kMask;
            }
            scratch[idx].key = slots[i].key;
            scratch[idx].state = Occupied;
        }
        for (size_t i = 0; i < kCapacity; ++i) {
            slots[i] = scratch[i];
        }
        tombstones = 0;
    }

    bool Insert(void* key) noexcept
    {
        if (!key) {
            return false;
        }
        AcquireSRWLockExclusive(&lock);
        if (occupied >= kMaxOccupied) {
            ReleaseSRWLockExclusive(&lock);
            return false;
        }
        if (tombstones > 0 && (occupied + tombstones) >= kRehashLoad) {
            CompactUnlocked();
        }
        size_t idx = HashPtr(key);
        size_t firstTombstone = kCapacity;
        for (size_t probe = 0; probe < kCapacity; ++probe) {
            Slot& s = slots[idx];
            if (s.state == Empty) {
                const size_t target = (firstTombstone < kCapacity) ? firstTombstone : idx;
                if (slots[target].state == Tombstone && tombstones > 0) {
                    --tombstones;
                }
                slots[target].key = key;
                slots[target].state = Occupied;
                ++occupied;
                ReleaseSRWLockExclusive(&lock);
                return true;
            }
            if (s.state == Occupied && s.key == key) {
                ReleaseSRWLockExclusive(&lock);
                return true;
            }
            if (s.state == Tombstone && firstTombstone == kCapacity) {
                firstTombstone = idx;
            }
            idx = (idx + 1) & kMask;
        }
        ReleaseSRWLockExclusive(&lock);
        return false;
    }

    bool Erase(void* key) noexcept
    {
        if (!key) {
            return false;
        }
        AcquireSRWLockExclusive(&lock);
        if (occupied == 0) {
            ReleaseSRWLockExclusive(&lock);
            return false;
        }
        size_t idx = HashPtr(key);
        for (size_t probe = 0; probe < kCapacity; ++probe) {
            Slot& s = slots[idx];
            if (s.state == Empty) {
                ReleaseSRWLockExclusive(&lock);
                return false;
            }
            if (s.state == Occupied && s.key == key) {
                s.key = nullptr;
                s.state = Tombstone;
                --occupied;
                ++tombstones;
                if (occupied == 0) {
                    for (size_t i = 0; i < kCapacity; ++i) {
                        slots[i].key = nullptr;
                        slots[i].state = Empty;
                    }
                    tombstones = 0;
                } else if (tombstones >= 1024 && (occupied + tombstones) >= kRehashLoad) {
                    CompactUnlocked();
                }
                ReleaseSRWLockExclusive(&lock);
                return true;
            }
            idx = (idx + 1) & kMask;
        }
        ReleaseSRWLockExclusive(&lock);
        return false;
    }
};

SyntheticPtrTable g_syntheticA;
SyntheticPtrTable g_syntheticW;
SyntheticPtrTable g_syntheticExW;

thread_local bool inDnsHook = false;

constexpr size_t kMaxDnsResponseBytes = 16 * 1024;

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

struct DnsHookScope {
    DnsHookScope()
        : previous_(inDnsHook)
    {
        inDnsHook = true;
    }

    ~DnsHookScope()
    {
        inDnsHook = previous_;
    }

    bool previous_;
};

struct ScopedPipeHandle {
    explicit ScopedPipeHandle(HANDLE handle)
        : handle_(handle)
    {
    }

    ~ScopedPipeHandle()
    {
        Reset();
    }

    ScopedPipeHandle(const ScopedPipeHandle&) = delete;
    ScopedPipeHandle& operator=(const ScopedPipeHandle&) = delete;

    bool Valid() const
    {
        return handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr;
    }

    HANDLE Get() const
    {
        return handle_;
    }

    void Reset()
    {
        if (Valid()) {
            CloseHandle(handle_);
        }
        handle_ = INVALID_HANDLE_VALUE;
    }

    HANDLE handle_;
};

char LowerAscii(char value)
{
    if (value >= 'A' && value <= 'Z') {
        return static_cast<char>(value + ('a' - 'A'));
    }
    return value;
}

bool HasSplitDnsConfig(const EnvaraPrivacyConfig& cfg)
{
    return cfg.dnsPipe[0] != L'\0' &&
        cfg.dnsToken[0] != '\0' &&
        cfg.dnsSessionId[0] != '\0';
}

bool EndsWith(const std::string& value, const char* suffix)
{
    const size_t suffixLength = std::strlen(suffix);
    if (value.size() < suffixLength) {
        return false;
    }

    return value.compare(value.size() - suffixLength, suffixLength, suffix) == 0;
}

bool ShouldBypassSplitDns(const std::string& host)
{
    const EnvaraPrivacyConfig& cfg = GetEnvaraPrivacyConfig();
    if (!HasSplitDnsConfig(cfg)) {
        return true;
    }
    if (host.empty()) {
        return true;
    }

    std::string lower = host;
    for (char& value : lower) {
        value = LowerAscii(value);
    }

    if (lower == "localhost" || EndsWith(lower, ".localhost") || EndsWith(lower, ".local")) {
        return true;
    }
    if (host.find('.') == std::string::npos) {
        return true;
    }

    in_addr ipv4 = {};
    in6_addr ipv6 = {};
    if (inet_pton(AF_INET, host.c_str(), &ipv4) == 1) {
        return true;
    }
    if (inet_pton(AF_INET6, host.c_str(), &ipv6) == 1) {
        return true;
    }
    return false;
}

enum class HintPolicy {
    SplitDns,
    Bypass,
    FailClosed,
};

HintPolicy ClassifyHints(int family, int flags)
{
    if ((flags & AI_NUMERICHOST) != 0) {
        return HintPolicy::Bypass;
    }
    if (family == AF_INET6) {
        return HintPolicy::FailClosed;
    }
    if (family != AF_UNSPEC && family != AF_INET) {
        return HintPolicy::Bypass;
    }
    return HintPolicy::SplitDns;
}

template <typename CharT>
bool EqualsLiteralIgnoreCase(const CharT* value, const char* literal)
{
    if (!value) {
        return false;
    }

    for (; *literal; ++literal, ++value) {
        CharT current = *value;
        if (current >= static_cast<CharT>('A') && current <= static_cast<CharT>('Z')) {
            current = static_cast<CharT>(current + (static_cast<CharT>('a') - static_cast<CharT>('A')));
        }
        if (current != static_cast<CharT>(*literal)) {
            return false;
        }
    }
    return *value == static_cast<CharT>('\0');
}

template <typename CharT>
uint16_t ResolveServicePort(const CharT* service)
{
    if (!service || service[0] == static_cast<CharT>('\0')) {
        return 0;
    }

    unsigned int numeric = 0;
    bool allDigits = true;
    for (const CharT* cursor = service; *cursor; ++cursor) {
        if (*cursor < static_cast<CharT>('0') || *cursor > static_cast<CharT>('9')) {
            allDigits = false;
            break;
        }
        numeric = numeric * 10u + static_cast<unsigned int>(*cursor - static_cast<CharT>('0'));
        if (numeric > 65535u) {
            return 0;
        }
    }
    if (allDigits) {
        return static_cast<uint16_t>(numeric);
    }

    if (EqualsLiteralIgnoreCase(service, "http")) {
        return 80;
    }
    if (EqualsLiteralIgnoreCase(service, "https")) {
        return 443;
    }
    if (EqualsLiteralIgnoreCase(service, "ws")) {
        return 80;
    }
    if (EqualsLiteralIgnoreCase(service, "wss")) {
        return 443;
    }
    if (EqualsLiteralIgnoreCase(service, "ssh")) {
        return 22;
    }
    return 0;
}

bool WideToUtf8(PCWSTR value, std::string& output)
{
    output.clear();
    if (!value || value[0] == L'\0') {
        return true;
    }

    const int required = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value, -1, nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        return false;
    }

    output.resize(static_cast<size_t>(required));
    const int written = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        value,
        -1,
        output.data(),
        required,
        nullptr,
        nullptr);
    if (written != required) {
        output.clear();
        return false;
    }

    if (!output.empty() && output.back() == '\0') {
        output.pop_back();
    }
    return true;
}

std::string BoundedString(const char* value, size_t capacity)
{
    if (!value || capacity == 0) {
        return std::string();
    }

    size_t length = 0;
    while (length < capacity && value[length] != '\0') {
        ++length;
    }
    return std::string(value, length);
}

void AppendJsonEscaped(const std::string& value, std::string& output)
{
    static constexpr char kHexDigits[] = "0123456789abcdef";
    for (unsigned char current : value) {
        switch (current) {
        case '"':
            output += "\\\"";
            break;
        case '\\':
            output += "\\\\";
            break;
        case '\b':
            output += "\\b";
            break;
        case '\f':
            output += "\\f";
            break;
        case '\n':
            output += "\\n";
            break;
        case '\r':
            output += "\\r";
            break;
        case '\t':
            output += "\\t";
            break;
        default:
            if (current < 0x20) {
                output += "\\u00";
                output.push_back(kHexDigits[(current >> 4) & 0x0F]);
                output.push_back(kHexDigits[current & 0x0F]);
            } else {
                output.push_back(static_cast<char>(current));
            }
            break;
        }
    }
}

std::string BuildDnsRequest(const std::string& host, const EnvaraPrivacyConfig& cfg)
{
    const std::string token = BoundedString(cfg.dnsToken, sizeof(cfg.dnsToken));
    const std::string sessionId = BoundedString(cfg.dnsSessionId, sizeof(cfg.dnsSessionId));

    std::string request;
    request.reserve(token.size() + sessionId.size() + host.size() + 64);
    request += "{\"token\":\"";
    AppendJsonEscaped(token, request);
    request += "\",\"sessionId\":\"";
    AppendJsonEscaped(sessionId, request);
    request += "\",\"host\":\"";
    AppendJsonEscaped(host, request);
    request += "\"}\n";
    return request;
}

HANDLE OpenDnsPipe(const wchar_t* pipeName)
{
    HANDLE pipe = CreateFileW(
        pipeName,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (pipe == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY) {
        if (WaitNamedPipeW(pipeName, 3000)) {
            pipe = CreateFileW(
                pipeName,
                GENERIC_READ | GENERIC_WRITE,
                0,
                nullptr,
                OPEN_EXISTING,
                0,
                nullptr);
        }
    }
    return pipe;
}

bool WritePipeRequest(HANDLE pipe, const std::string& request)
{
    size_t offset = 0;
    while (offset < request.size()) {
        const size_t remaining = request.size() - offset;
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(remaining, static_cast<size_t>(0x7FFFFFFFu)));
        DWORD written = 0;
        if (!WriteFile(pipe, request.data() + offset, chunk, &written, nullptr) || written == 0) {
            return false;
        }
        offset += static_cast<size_t>(written);
    }
    return true;
}

bool ReadPipeResponseLine(HANDLE pipe, std::string& response)
{
    response.clear();
    char buffer[kMaxDnsResponseBytes];

    while (response.size() < kMaxDnsResponseBytes) {
        const DWORD available = static_cast<DWORD>(kMaxDnsResponseBytes - response.size());
        DWORD bytesRead = 0;
        const BOOL ok = ReadFile(pipe, buffer, available, &bytesRead, nullptr);
        const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
        if (bytesRead > available) {
            return false;
        }

        const size_t chunk = static_cast<size_t>(bytesRead);
        size_t newline = std::string::npos;
        for (size_t index = 0; index < chunk; ++index) {
            if (buffer[index] == '\n') {
                newline = index;
                break;
            }
        }
        if (newline != std::string::npos) {
            response.append(buffer, newline);
            return true;
        }

        response.append(buffer, chunk);
        if (!ok) {
            if (error == ERROR_MORE_DATA && chunk > 0) {
                continue;
            }
            return false;
        }
        if (chunk == 0) {
            return false;
        }
    }
    return false;
}

bool IsJsonWhitespace(char value)
{
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

int HexDigitValue(char value)
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

void AppendUtf8(uint32_t codePoint, std::string& output)
{
    if (codePoint <= 0x7F) {
        output.push_back(static_cast<char>(codePoint));
    } else if (codePoint <= 0x7FF) {
        output.push_back(static_cast<char>(0xC0 | ((codePoint >> 6) & 0x1F)));
        output.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    } else if (codePoint <= 0xFFFF) {
        output.push_back(static_cast<char>(0xE0 | ((codePoint >> 12) & 0x0F)));
        output.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    } else {
        output.push_back(static_cast<char>(0xF0 | ((codePoint >> 18) & 0x07)));
        output.push_back(static_cast<char>(0x80 | ((codePoint >> 12) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    }
}

class JsonReader {
public:
    JsonReader(const char* data, size_t size)
        : data_(data)
        , size_(size)
        , pos_(0)
    {
    }

    void SkipWhitespace()
    {
        while (pos_ < size_ && IsJsonWhitespace(data_[pos_])) {
            ++pos_;
        }
    }

    bool Consume(char expected)
    {
        SkipWhitespace();
        if (pos_ < size_ && data_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool AtEnd() const
    {
        return pos_ >= size_;
    }

    bool ParseString(std::string& output)
    {
        SkipWhitespace();
        if (pos_ >= size_ || data_[pos_] != '"') {
            return false;
        }
        ++pos_;
        output.clear();

        while (pos_ < size_) {
            const unsigned char current = static_cast<unsigned char>(data_[pos_++]);
            if (current == '"') {
                return true;
            }
            if (current < 0x20) {
                return false;
            }
            if (current != '\\') {
                output.push_back(static_cast<char>(current));
                continue;
            }
            if (pos_ >= size_) {
                return false;
            }

            const char escape = data_[pos_++];
            switch (escape) {
            case '"':
                output.push_back('"');
                break;
            case '\\':
                output.push_back('\\');
                break;
            case '/':
                output.push_back('/');
                break;
            case 'b':
                output.push_back('\b');
                break;
            case 'f':
                output.push_back('\f');
                break;
            case 'n':
                output.push_back('\n');
                break;
            case 'r':
                output.push_back('\r');
                break;
            case 't':
                output.push_back('\t');
                break;
            case 'u': {
                uint32_t codePoint = 0;
                if (!ParseHex4(&codePoint)) {
                    return false;
                }
                if (codePoint >= 0xD800 && codePoint <= 0xDBFF) {
                    if (pos_ + 2 > size_ || data_[pos_] != '\\' || data_[pos_ + 1] != 'u') {
                        return false;
                    }
                    pos_ += 2;
                    uint32_t low = 0;
                    if (!ParseHex4(&low) || low < 0xDC00 || low > 0xDFFF) {
                        return false;
                    }
                    codePoint = 0x10000u +
                        ((codePoint - 0xD800u) << 10) +
                        (low - 0xDC00u);
                } else if (codePoint >= 0xDC00 && codePoint <= 0xDFFF) {
                    return false;
                }
                AppendUtf8(codePoint, output);
                break;
            }
            default:
                return false;
            }
        }
        return false;
    }

    bool ParseStringArray(std::vector<std::string>& values)
    {
        if (!Consume('[')) {
            return false;
        }
        if (Consume(']')) {
            return true;
        }

        while (true) {
            std::string value;
            if (!ParseString(value)) {
                return false;
            }
            values.push_back(std::move(value));
            if (Consume(']')) {
                return true;
            }
            if (!Consume(',')) {
                return false;
            }
        }
    }

    bool SkipValue(int depth)
    {
        if (depth > 32) {
            return false;
        }
        SkipWhitespace();
        if (pos_ >= size_) {
            return false;
        }

        const char current = data_[pos_];
        if (current == '"') {
            std::string ignored;
            return ParseString(ignored);
        }
        if (current == '{') {
            ++pos_;
            if (Consume('}')) {
                return true;
            }
            while (true) {
                std::string key;
                if (!ParseString(key) || !Consume(':') || !SkipValue(depth + 1)) {
                    return false;
                }
                if (Consume('}')) {
                    return true;
                }
                if (!Consume(',')) {
                    return false;
                }
            }
        }
        if (current == '[') {
            ++pos_;
            if (Consume(']')) {
                return true;
            }
            while (true) {
                if (!SkipValue(depth + 1)) {
                    return false;
                }
                if (Consume(']')) {
                    return true;
                }
                if (!Consume(',')) {
                    return false;
                }
            }
        }
        if (MatchLiteral("true") || MatchLiteral("false") || MatchLiteral("null")) {
            return true;
        }
        return SkipNumber();
    }

private:
    bool ParseHex4(uint32_t* value)
    {
        if (pos_ + 4 > size_) {
            return false;
        }
        uint32_t result = 0;
        for (int index = 0; index < 4; ++index) {
            const int digit = HexDigitValue(data_[pos_++]);
            if (digit < 0) {
                return false;
            }
            result = (result << 4) | static_cast<uint32_t>(digit);
        }
        *value = result;
        return true;
    }

    bool MatchLiteral(const char* literal)
    {
        const size_t length = std::strlen(literal);
        if (pos_ + length > size_ ||
            std::memcmp(data_ + pos_, literal, length) != 0) {
            return false;
        }
        pos_ += length;
        return true;
    }

    bool SkipNumber()
    {
        SkipWhitespace();
        if (pos_ >= size_) {
            return false;
        }
        if (data_[pos_] == '-') {
            ++pos_;
            if (pos_ >= size_) {
                return false;
            }
        }

        if (data_[pos_] == '0') {
            ++pos_;
        } else if (data_[pos_] >= '1' && data_[pos_] <= '9') {
            ++pos_;
            while (pos_ < size_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
                ++pos_;
            }
        } else {
            return false;
        }

        if (pos_ < size_ && data_[pos_] == '.') {
            ++pos_;
            if (pos_ >= size_ || data_[pos_] < '0' || data_[pos_] > '9') {
                return false;
            }
            while (pos_ < size_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
                ++pos_;
            }
        }

        if (pos_ < size_ && (data_[pos_] == 'e' || data_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < size_ && (data_[pos_] == '+' || data_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= size_ || data_[pos_] < '0' || data_[pos_] > '9') {
                return false;
            }
            while (pos_ < size_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
                ++pos_;
            }
        }
        return true;
    }

    const char* data_;
    size_t size_;
    size_t pos_;
};

enum class DnsReplyKind {
    Failed,
    Local,
    Resolved,
};

struct DnsReply {
    DnsReplyKind kind = DnsReplyKind::Failed;
    std::vector<in_addr> addresses;
};

DnsReply ParseDnsResponse(const std::string& body)
{
    DnsReply reply;
    JsonReader reader(body.data(), body.size());
    if (!reader.Consume('{')) {
        return reply;
    }

    bool hasAction = false;
    bool hasIps = false;
    std::string action;
    std::vector<std::string> ips;

    if (reader.Consume('}')) {
        return reply;
    }

    while (true) {
        std::string key;
        if (!reader.ParseString(key) || !reader.Consume(':')) {
            return reply;
        }

        if (key == "action") {
            if (!reader.ParseString(action)) {
                return reply;
            }
            hasAction = true;
        } else if (key == "ips") {
            ips.clear();
            if (!reader.ParseStringArray(ips)) {
                return reply;
            }
            hasIps = true;
        } else if (!reader.SkipValue(0)) {
            return reply;
        }

        if (reader.Consume('}')) {
            break;
        }
        if (!reader.Consume(',')) {
            return reply;
        }
    }

    reader.SkipWhitespace();
    if (!reader.AtEnd() || !hasAction) {
        return reply;
    }

    if (action == "local") {
        reply.kind = DnsReplyKind::Local;
        return reply;
    }
    if (action != "resolved" || !hasIps) {
        return reply;
    }

    for (const std::string& text : ips) {
        if (text.empty() || text.find('\0') != std::string::npos) {
            continue;
        }
        in_addr address = {};
        if (inet_pton(AF_INET, text.c_str(), &address) == 1) {
            reply.addresses.push_back(address);
        }
    }
    if (!reply.addresses.empty()) {
        reply.kind = DnsReplyKind::Resolved;
    }
    return reply;
}

DnsReply QuerySplitDns(const std::string& host, const EnvaraPrivacyConfig& cfg)
{
    DnsReply reply;
    if (!HasSplitDnsConfig(cfg)) {
        return reply;
    }

    const std::string request = BuildDnsRequest(host, cfg);
    ScopedPipeHandle pipe(OpenDnsPipe(cfg.dnsPipe));
    if (!pipe.Valid()) {
        return reply;
    }
    if (!WritePipeRequest(pipe.Get(), request)) {
        return reply;
    }

    std::string response;
    if (!ReadPipeResponseLine(pipe.Get(), response)) {
        return reply;
    }
    pipe.Reset();
    return ParseDnsResponse(response);
}

template <typename Node>
void FreeSyntheticNodes(Node* head)
{
    while (head) {
        Node* next = head->ai_next;
        delete reinterpret_cast<sockaddr_in*>(head->ai_addr);
        delete head;
        head = next;
    }
}

template <typename Node>
bool BuildSyntheticList(
    const std::vector<in_addr>& addresses,
    int sockType,
    int protocol,
    uint16_t port,
    Node** output)
{
    if (!output || addresses.empty()) {
        return false;
    }

    Node* head = nullptr;
    Node** tail = &head;
    for (const in_addr& ip : addresses) {
        Node* node = new (std::nothrow) Node{};
        if (!node) {
            FreeSyntheticNodes(head);
            return false;
        }

        sockaddr_in* address = new (std::nothrow) sockaddr_in{};
        if (!address) {
            delete node;
            FreeSyntheticNodes(head);
            return false;
        }

        address->sin_family = AF_INET;
        address->sin_port = htons(static_cast<u_short>(port));
        address->sin_addr = ip;

        node->ai_flags = 0;
        node->ai_family = AF_INET;
        node->ai_socktype = sockType;
        node->ai_protocol = protocol;
        node->ai_addrlen = sizeof(sockaddr_in);
        node->ai_canonname = nullptr;
        node->ai_addr = reinterpret_cast<sockaddr*>(address);
        node->ai_next = nullptr;

        *tail = node;
        tail = &node->ai_next;
    }
    *output = head;
    return head != nullptr;
}

bool TrackSynthetic(SyntheticPtrTable& tracked, void* head) noexcept
{
    return tracked.Insert(head);
}

bool UntrackSynthetic(SyntheticPtrTable& tracked, void* head) noexcept
{
    return tracked.Erase(head);
}

int WSAAPI HookGetAddrInfo(
    PCSTR pNodeName,
    PCSTR pServiceName,
    const ADDRINFOA* pHints,
    PADDRINFOA* ppResult)
{
    const GetAddrInfoFn original = VoidToFunction<GetAddrInfoFn>(g_origGetAddrInfo);
    if (!original) {
        if (ppResult) {
            *ppResult = nullptr;
        }
        return WSAHOST_NOT_FOUND;
    }
    if (inDnsHook) {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }

    DnsHookScope scope;
    if (ppResult) {
        *ppResult = nullptr;
    }
    if (!HasSplitDnsConfig(GetEnvaraPrivacyConfig()) || !pNodeName || pNodeName[0] == '\0') {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }

    const std::string host(pNodeName);
    if (ShouldBypassSplitDns(host)) {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }

    const HintPolicy policy = ClassifyHints(
        pHints ? pHints->ai_family : AF_UNSPEC,
        pHints ? pHints->ai_flags : 0);
    if (policy == HintPolicy::Bypass) {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }
    if (policy == HintPolicy::FailClosed || !ppResult) {
        return WSAHOST_NOT_FOUND;
    }

    const DnsReply reply = QuerySplitDns(host, GetEnvaraPrivacyConfig());
    if (reply.kind == DnsReplyKind::Local) {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }
    if (reply.kind != DnsReplyKind::Resolved || reply.addresses.empty()) {
        return WSAHOST_NOT_FOUND;
    }

    PADDRINFOA head = nullptr;
    if (!BuildSyntheticList(
            reply.addresses,
            pHints ? pHints->ai_socktype : SOCK_STREAM,
            pHints ? pHints->ai_protocol : IPPROTO_TCP,
            ResolveServicePort(pServiceName),
            &head)) {
        return WSAHOST_NOT_FOUND;
    }
    if (!TrackSynthetic(g_syntheticA, head)) {
        FreeSyntheticNodes(head);
        return WSA_NOT_ENOUGH_MEMORY;
    }
    *ppResult = head;
    return 0;
}

void WSAAPI HookFreeAddrInfo(PADDRINFOA info)
{
    if (!info) {
        return;
    }
    if (UntrackSynthetic(g_syntheticA, info)) {
        FreeSyntheticNodes(info);
        return;
    }

    const FreeAddrInfoFn original = VoidToFunction<FreeAddrInfoFn>(g_origFreeAddrInfo);
    if (original) {
        original(info);
    }
}

int WSAAPI HookGetAddrInfoW(
    PCWSTR pNodeName,
    PCWSTR pServiceName,
    const ADDRINFOW* pHints,
    PADDRINFOW* ppResult)
{
    const GetAddrInfoWFn original = VoidToFunction<GetAddrInfoWFn>(g_origGetAddrInfoW);
    if (!original) {
        if (ppResult) {
            *ppResult = nullptr;
        }
        return WSAHOST_NOT_FOUND;
    }
    if (inDnsHook) {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }

    DnsHookScope scope;
    if (ppResult) {
        *ppResult = nullptr;
    }
    if (!HasSplitDnsConfig(GetEnvaraPrivacyConfig()) || !pNodeName || pNodeName[0] == L'\0') {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }

    std::string host;
    if (!WideToUtf8(pNodeName, host)) {
        return WSAHOST_NOT_FOUND;
    }
    if (ShouldBypassSplitDns(host)) {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }

    const HintPolicy policy = ClassifyHints(
        pHints ? pHints->ai_family : AF_UNSPEC,
        pHints ? pHints->ai_flags : 0);
    if (policy == HintPolicy::Bypass) {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }
    if (policy == HintPolicy::FailClosed || !ppResult) {
        return WSAHOST_NOT_FOUND;
    }

    const DnsReply reply = QuerySplitDns(host, GetEnvaraPrivacyConfig());
    if (reply.kind == DnsReplyKind::Local) {
        return original(pNodeName, pServiceName, pHints, ppResult);
    }
    if (reply.kind != DnsReplyKind::Resolved || reply.addresses.empty()) {
        return WSAHOST_NOT_FOUND;
    }

    PADDRINFOW head = nullptr;
    if (!BuildSyntheticList(
            reply.addresses,
            pHints ? pHints->ai_socktype : SOCK_STREAM,
            pHints ? pHints->ai_protocol : IPPROTO_TCP,
            ResolveServicePort(pServiceName),
            &head)) {
        return WSAHOST_NOT_FOUND;
    }
    if (!TrackSynthetic(g_syntheticW, head)) {
        FreeSyntheticNodes(head);
        return WSA_NOT_ENOUGH_MEMORY;
    }
    *ppResult = head;
    return 0;
}

void WSAAPI HookFreeAddrInfoW(PADDRINFOW info)
{
    if (!info) {
        return;
    }
    if (UntrackSynthetic(g_syntheticW, info)) {
        FreeSyntheticNodes(info);
        return;
    }

    const FreeAddrInfoWFn original = VoidToFunction<FreeAddrInfoWFn>(g_origFreeAddrInfoW);
    if (original) {
        original(info);
    }
}

int WSAAPI HookGetAddrInfoExW(
    PCWSTR pName,
    PCWSTR pServiceName,
    DWORD dwNameSpace,
    LPGUID lpNspId,
    const ADDRINFOEXW* pHints,
    PADDRINFOEXW* ppResult,
    struct timeval* timeout,
    LPOVERLAPPED lpOverlapped,
    LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine,
    LPHANDLE lpNameHandle)
{
    const GetAddrInfoExWFn original = VoidToFunction<GetAddrInfoExWFn>(g_origGetAddrInfoExW);
    if (!original) {
        if (ppResult) {
            *ppResult = nullptr;
        }
        return WSAHOST_NOT_FOUND;
    }
    if (inDnsHook) {
        return original(
            pName,
            pServiceName,
            dwNameSpace,
            lpNspId,
            pHints,
            ppResult,
            timeout,
            lpOverlapped,
            lpCompletionRoutine,
            lpNameHandle);
    }

    DnsHookScope scope;
    if (ppResult) {
        *ppResult = nullptr;
    }
    if (!HasSplitDnsConfig(GetEnvaraPrivacyConfig()) || !pName || pName[0] == L'\0') {
        return original(
            pName,
            pServiceName,
            dwNameSpace,
            lpNspId,
            pHints,
            ppResult,
            timeout,
            lpOverlapped,
            lpCompletionRoutine,
            lpNameHandle);
    }

    std::string host;
    if (!WideToUtf8(pName, host)) {
        return WSAHOST_NOT_FOUND;
    }
    if (ShouldBypassSplitDns(host)) {
        return original(
            pName,
            pServiceName,
            dwNameSpace,
            lpNspId,
            pHints,
            ppResult,
            timeout,
            lpOverlapped,
            lpCompletionRoutine,
            lpNameHandle);
    }

    const HintPolicy policy = ClassifyHints(
        pHints ? pHints->ai_family : AF_UNSPEC,
        pHints ? pHints->ai_flags : 0);
    if (policy == HintPolicy::Bypass) {
        return original(
            pName,
            pServiceName,
            dwNameSpace,
            lpNspId,
            pHints,
            ppResult,
            timeout,
            lpOverlapped,
            lpCompletionRoutine,
            lpNameHandle);
    }
    if (policy == HintPolicy::FailClosed || !ppResult) {
        return WSAHOST_NOT_FOUND;
    }

    const DnsReply reply = QuerySplitDns(host, GetEnvaraPrivacyConfig());
    if (reply.kind == DnsReplyKind::Local) {
        return original(
            pName,
            pServiceName,
            dwNameSpace,
            lpNspId,
            pHints,
            ppResult,
            timeout,
            lpOverlapped,
            lpCompletionRoutine,
            lpNameHandle);
    }
    if (reply.kind != DnsReplyKind::Resolved || reply.addresses.empty()) {
        return WSAHOST_NOT_FOUND;
    }

    PADDRINFOEXW head = nullptr;
    if (!BuildSyntheticList(
            reply.addresses,
            pHints ? pHints->ai_socktype : SOCK_STREAM,
            pHints ? pHints->ai_protocol : IPPROTO_TCP,
            ResolveServicePort(pServiceName),
            &head)) {
        return WSAHOST_NOT_FOUND;
    }
    if (!TrackSynthetic(g_syntheticExW, head)) {
        FreeSyntheticNodes(head);
        return WSA_NOT_ENOUGH_MEMORY;
    }
    *ppResult = head;
    return 0;
}

void WSAAPI HookFreeAddrInfoExW(PADDRINFOEXW info)
{
    if (!info) {
        return;
    }
    if (UntrackSynthetic(g_syntheticExW, info)) {
        FreeSyntheticNodes(info);
        return;
    }

    const FreeAddrInfoExWFn original = VoidToFunction<FreeAddrInfoExWFn>(g_origFreeAddrInfoExW);
    if (original) {
        original(info);
    }
}

}

void RegisterSplitDnsHooks()
{
    RegisterApiHook(
        "ws2_32.dll",
        "getaddrinfo",
        FunctionToVoid(&HookGetAddrInfo),
        &g_origGetAddrInfo);
    RegisterApiHook(
        "ws2_32.dll",
        "freeaddrinfo",
        FunctionToVoid(&HookFreeAddrInfo),
        &g_origFreeAddrInfo);
    RegisterApiHook(
        "ws2_32.dll",
        "GetAddrInfoW",
        FunctionToVoid(&HookGetAddrInfoW),
        &g_origGetAddrInfoW);
    RegisterApiHook(
        "ws2_32.dll",
        "FreeAddrInfoW",
        FunctionToVoid(&HookFreeAddrInfoW),
        &g_origFreeAddrInfoW);
    RegisterApiHook(
        "ws2_32.dll",
        "GetAddrInfoExW",
        FunctionToVoid(&HookGetAddrInfoExW),
        &g_origGetAddrInfoExW);
    RegisterApiHook(
        "ws2_32.dll",
        "FreeAddrInfoExW",
        FunctionToVoid(&HookFreeAddrInfoExW),
        &g_origFreeAddrInfoExW);
}
