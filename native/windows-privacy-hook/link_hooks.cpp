#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif

#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include "link_hooks.h"
#include "hook_config.h"
#include "iat_hook.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace {

constexpr size_t kMaxLinkUrlLength = 32768;
constexpr size_t kMaxLinkReplyBytes = 4096;

using ShellExecuteAFn = HINSTANCE (WINAPI *)(
    HWND,
    LPCSTR,
    LPCSTR,
    LPCSTR,
    LPCSTR,
    INT);
using ShellExecuteWFn = HINSTANCE (WINAPI *)(
    HWND,
    LPCWSTR,
    LPCWSTR,
    LPCWSTR,
    LPCWSTR,
    INT);
using ShellExecuteExAFn = BOOL (WINAPI *)(LPSHELLEXECUTEINFOA);
using ShellExecuteExWFn = BOOL (WINAPI *)(LPSHELLEXECUTEINFOW);

void* g_origShellExecuteA = nullptr;
void* g_origShellExecuteW = nullptr;
void* g_origShellExecuteExA = nullptr;
void* g_origShellExecuteExW = nullptr;

thread_local bool inLinkHook = false;

enum class LinkDecision {
    PassThrough,
    Handled,
    FailClosed,
};

enum class LinkReplyAction {
    Invalid,
    Handled,
    Passthrough,
};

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

struct LinkHookScope {
    LinkHookScope()
        : previous_(inLinkHook)
    {
        inLinkHook = true;
    }

    ~LinkHookScope()
    {
        inLinkHook = previous_;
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

std::string BuildLinkRequest(const std::string& url, const EnvaraPrivacyConfig& config)
{
    const std::string token = BoundedString(config.linkToken, sizeof(config.linkToken));
    const std::string applicationId =
        BoundedString(config.applicationId, sizeof(config.applicationId));
    const std::string profileId = BoundedString(config.profileId, sizeof(config.profileId));

    std::string request;
    request.reserve(
        token.size() + applicationId.size() + profileId.size() + url.size() + 96);
    request += "{\"token\":\"";
    AppendJsonEscaped(token, request);
    request += "\",\"applicationId\":\"";
    AppendJsonEscaped(applicationId, request);
    request += "\",\"profileId\":\"";
    AppendJsonEscaped(profileId, request);
    request += "\",\"url\":\"";
    AppendJsonEscaped(url, request);
    request += "\"}\n";
    return request;
}

std::string BuildProtocolCallbackRequest(const std::string& url, const EnvaraPrivacyConfig& config)
{
    const std::string token = BoundedString(config.linkToken, sizeof(config.linkToken));
    const std::string profileId = BoundedString(config.profileId, sizeof(config.profileId));

    std::string request;
    request.reserve(token.size() + profileId.size() + url.size() + 64);
    request += "{\"token\":\"";
    AppendJsonEscaped(token, request);
    request += "\",\"kind\":\"protocol-callback\",\"profileId\":\"";
    AppendJsonEscaped(profileId, request);
    request += "\",\"url\":\"";
    AppendJsonEscaped(url, request);
    request += "\"}\n";
    return request;
}

wchar_t LowerWideAscii(wchar_t value)
{
    if (value >= L'A' && value <= L'Z') {
        return static_cast<wchar_t>(value + (L'a' - L'A'));
    }
    return value;
}

bool StartsWithIgnoreCaseWide(const wchar_t* value, const wchar_t* prefix)
{
    if (!value || !prefix) {
        return false;
    }
    while (*prefix != L'\0') {
        if (*value == L'\0' || LowerWideAscii(*value) != *prefix) {
            return false;
        }
        ++value;
        ++prefix;
    }
    return true;
}

bool IsWideSpace(wchar_t value)
{
    return value == L' ' || value == L'\t' || value == L'\r' || value == L'\n';
}

// Chromium and Electron wrap lpFile in double quotes (for example
// L"\"https://example.com/\""). Strip surrounding whitespace and matching
// quote pairs before classifying the target so quoted URLs are intercepted.
std::wstring NormalizeShellArgument(const wchar_t* value, bool* truncated = nullptr)
{
    if (truncated) {
        *truncated = false;
    }
    if (!value) {
        return std::wstring();
    }

    constexpr size_t kMaxArgumentScan = kMaxLinkUrlLength + 64;
    size_t length = 0;
    while (length <= kMaxArgumentScan && value[length] != L'\0') {
        ++length;
    }
    if (length == 0) {
        return std::wstring();
    }

    const bool wasTruncated = length > kMaxArgumentScan;
    if (wasTruncated) {
        if (truncated) {
            *truncated = true;
        }
        length = kMaxArgumentScan;
    }

    const wchar_t* start = value;
    const wchar_t* end = value + length;
    while (start < end && IsWideSpace(*start)) {
        ++start;
    }
    if (wasTruncated) {
        while (start < end && *start == L'"') {
            ++start;
            while (start < end && IsWideSpace(*start)) {
                ++start;
            }
        }
    } else {
        while (end > start && IsWideSpace(*(end - 1))) {
            --end;
        }
        while (end - start >= 2 && *start == L'"' && *(end - 1) == L'"') {
            ++start;
            --end;
            while (start < end && IsWideSpace(*start)) {
                ++start;
            }
            while (end > start && IsWideSpace(*(end - 1))) {
                --end;
            }
        }
    }

    return std::wstring(start, static_cast<size_t>(end - start));
}

bool IsDefaultOpenVerb(const wchar_t* verb)
{
    if (!verb || verb[0] == L'\0') {
        return true;
    }

    static constexpr wchar_t kOpenVerb[] = L"open";
    for (size_t index = 0; index < 4; ++index) {
        if (verb[index] == L'\0' || LowerWideAscii(verb[index]) != kOpenVerb[index]) {
            return false;
        }
    }
    return verb[4] == L'\0';
}

enum class LinkUrlStatus {
    Unsupported,
    Supported,
    TooLong,
};

bool IsWithinLinkUrlLength(const wchar_t* file)
{
    if (!file) {
        return false;
    }

    size_t length = 0;
    while (length <= kMaxLinkUrlLength && file[length] != L'\0') {
        ++length;
    }
    return length > 0 && length <= kMaxLinkUrlLength;
}

LinkUrlStatus ClassifyHttpUrl(const wchar_t* file, bool truncated = false)
{
    if (!file ||
        (!StartsWithIgnoreCaseWide(file, L"http://") &&
         !StartsWithIgnoreCaseWide(file, L"https://"))) {
        return LinkUrlStatus::Unsupported;
    }
    if (truncated || !IsWithinLinkUrlLength(file)) {
        return LinkUrlStatus::TooLong;
    }
    return LinkUrlStatus::Supported;
}

LinkUrlStatus ClassifyManagedCallbackUrl(const wchar_t* file, bool truncated = false)
{
    if (!file) {
        return LinkUrlStatus::Unsupported;
    }

    static constexpr const wchar_t* kManagedCallbackPrefixes[] = {
        L"claude://",
        L"vscode://",
        L"vscode-insiders://",
        L"cursor://",
        L"notion://",
        L"obsidian://",
    };
    bool matchesPrefix = false;
    for (const wchar_t* prefix : kManagedCallbackPrefixes) {
        if (StartsWithIgnoreCaseWide(file, prefix)) {
            matchesPrefix = true;
            break;
        }
    }
    if (!matchesPrefix) {
        return LinkUrlStatus::Unsupported;
    }
    if (truncated || !IsWithinLinkUrlLength(file)) {
        return LinkUrlStatus::TooLong;
    }
    return LinkUrlStatus::Supported;
}

bool ShouldInterceptLink(
    const EnvaraPrivacyConfig& config,
    const wchar_t* verb,
    const wchar_t* file)
{
    return config.linkPipe[0] != L'\0' &&
        config.linkToken[0] != '\0' &&
        IsDefaultOpenVerb(verb) &&
        ClassifyHttpUrl(file) == LinkUrlStatus::Supported;
}

bool WideToUtf8(const wchar_t* value, std::string& output)
{
    output.clear();
    if (!value) {
        return false;
    }
    if (value[0] == L'\0') {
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

bool AcpToWide(const char* value, std::wstring& output)
{
    output.clear();
    if (!value || value[0] == '\0') {
        return true;
    }

    const int required = MultiByteToWideChar(CP_ACP, 0, value, -1, nullptr, 0);
    if (required <= 0) {
        return false;
    }

    output.resize(static_cast<size_t>(required));
    const int written = MultiByteToWideChar(
        CP_ACP, 0, value, -1, output.data(), required);
    if (written != required) {
        output.clear();
        return false;
    }

    if (!output.empty() && output.back() == L'\0') {
        output.pop_back();
    }
    return true;
}

HANDLE OpenLinkPipe(const EnvaraPrivacyConfig& config)
{
    HANDLE pipe = CreateFileW(
        config.linkPipe,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (pipe == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY) {
        if (WaitNamedPipeW(config.linkPipe, 1500)) {
            pipe = CreateFileW(
                config.linkPipe,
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
        const size_t maxChunk = 0x7FFFFFFFu;
        const DWORD chunk = static_cast<DWORD>(remaining > maxChunk ? maxChunk : remaining);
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
    char buffer[kMaxLinkReplyBytes];

    while (response.size() < kMaxLinkReplyBytes) {
        const DWORD available =
            static_cast<DWORD>(kMaxLinkReplyBytes - response.size());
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

LinkReplyAction ParseLinkReplyAction(const std::string& body)
{
    JsonReader reader(body.data(), body.size());
    if (!reader.Consume('{') || reader.Consume('}')) {
        return LinkReplyAction::Invalid;
    }

    bool hasAction = false;
    std::string action;
    while (true) {
        std::string key;
        if (!reader.ParseString(key) || !reader.Consume(':')) {
            return LinkReplyAction::Invalid;
        }

        if (key == "action") {
            if (hasAction || !reader.ParseString(action)) {
                return LinkReplyAction::Invalid;
            }
            hasAction = true;
        } else if (!reader.SkipValue(0)) {
            return LinkReplyAction::Invalid;
        }

        if (reader.Consume('}')) {
            break;
        }
        if (!reader.Consume(',')) {
            return LinkReplyAction::Invalid;
        }
    }

    reader.SkipWhitespace();
    if (!reader.AtEnd() || !hasAction) {
        return LinkReplyAction::Invalid;
    }

    if (action == "handled") {
        return LinkReplyAction::Handled;
    }
    if (action == "passthrough") {
        return LinkReplyAction::Passthrough;
    }
    return LinkReplyAction::Invalid;
}

LinkDecision EvaluateLink(const wchar_t* verb, const wchar_t* file)
{
    const EnvaraPrivacyConfig& config = GetEnvaraPrivacyConfig();

    try {
        const std::wstring normalizedVerb = NormalizeShellArgument(verb);
        bool fileTruncated = false;
        const std::wstring normalizedFile = NormalizeShellArgument(file, &fileTruncated);
        const bool defaultOpenVerb = IsDefaultOpenVerb(normalizedVerb.c_str());

        if (config.protocolGuardOnly) {
            if (!defaultOpenVerb) {
                return LinkDecision::PassThrough;
            }
            const LinkUrlStatus managedCallback =
                ClassifyManagedCallbackUrl(normalizedFile.c_str(), fileTruncated);
            if (managedCallback == LinkUrlStatus::TooLong) {
                return LinkDecision::FailClosed;
            }
            if (managedCallback != LinkUrlStatus::Supported) {
                return LinkDecision::PassThrough;
            }

            if (config.linkPipe[0] != L'\0' && config.linkToken[0] != '\0') {
                try {
                    std::string url;
                    if (WideToUtf8(normalizedFile.c_str(), url)) {
                        const std::string request =
                            BuildProtocolCallbackRequest(url, config);
                        ScopedPipeHandle pipe(OpenLinkPipe(config));
                        if (pipe.Valid() && WritePipeRequest(pipe.Get(), request)) {
                            std::string response;
                            ReadPipeResponseLine(pipe.Get(), response);
                            pipe.Reset();
                        }
                    }
                } catch (...) {
                }
            }

            return LinkDecision::Handled;
        }

        if (defaultOpenVerb &&
            ClassifyHttpUrl(normalizedFile.c_str(), fileTruncated) == LinkUrlStatus::TooLong) {
            return LinkDecision::FailClosed;
        }

        if (!ShouldInterceptLink(config, normalizedVerb.c_str(), normalizedFile.c_str())) {
            return LinkDecision::PassThrough;
        }

        std::string url;
        if (!WideToUtf8(normalizedFile.c_str(), url)) {
            return LinkDecision::FailClosed;
        }

        const std::string request = BuildLinkRequest(url, config);
        ScopedPipeHandle pipe(OpenLinkPipe(config));
        if (!pipe.Valid()) {
            return LinkDecision::FailClosed;
        }
        if (!WritePipeRequest(pipe.Get(), request)) {
            return LinkDecision::FailClosed;
        }

        std::string response;
        if (!ReadPipeResponseLine(pipe.Get(), response)) {
            return LinkDecision::FailClosed;
        }
        pipe.Reset();

        const LinkReplyAction action = ParseLinkReplyAction(response);
        if (action == LinkReplyAction::Handled) {
            return LinkDecision::Handled;
        }
        if (action == LinkReplyAction::Passthrough) {
            return LinkDecision::PassThrough;
        }
        return LinkDecision::FailClosed;
    } catch (...) {
        return LinkDecision::FailClosed;
    }
}

HINSTANCE CallOriginalShellExecuteA(
    HWND hwnd,
    LPCSTR lpOperation,
    LPCSTR lpFile,
    LPCSTR lpParameters,
    LPCSTR lpDirectory,
    INT nShowCmd)
{
    void* originalPointer = InterlockedCompareExchangePointer(
        reinterpret_cast<PVOID volatile*>(&g_origShellExecuteA), nullptr, nullptr);
    if (!originalPointer) {
        originalPointer = ResolveRealApiProc("shell32.dll", "ShellExecuteA");
        if (originalPointer) {
            void* existing = InterlockedCompareExchangePointer(
                reinterpret_cast<PVOID volatile*>(&g_origShellExecuteA),
                originalPointer,
                nullptr);
            if (existing) {
                originalPointer = existing;
            }
        }
    }

    const ShellExecuteAFn original = VoidToFunction<ShellExecuteAFn>(originalPointer);
    if (!original) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return nullptr;
    }
    return original(hwnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd);
}

HINSTANCE CallOriginalShellExecuteW(
    HWND hwnd,
    LPCWSTR lpOperation,
    LPCWSTR lpFile,
    LPCWSTR lpParameters,
    LPCWSTR lpDirectory,
    INT nShowCmd)
{
    void* originalPointer = InterlockedCompareExchangePointer(
        reinterpret_cast<PVOID volatile*>(&g_origShellExecuteW), nullptr, nullptr);
    if (!originalPointer) {
        originalPointer = ResolveRealApiProc("shell32.dll", "ShellExecuteW");
        if (originalPointer) {
            void* existing = InterlockedCompareExchangePointer(
                reinterpret_cast<PVOID volatile*>(&g_origShellExecuteW),
                originalPointer,
                nullptr);
            if (existing) {
                originalPointer = existing;
            }
        }
    }

    const ShellExecuteWFn original = VoidToFunction<ShellExecuteWFn>(originalPointer);
    if (!original) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return nullptr;
    }
    return original(hwnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd);
}

BOOL CallOriginalShellExecuteExA(LPSHELLEXECUTEINFOA pExecInfo)
{
    void* originalPointer = InterlockedCompareExchangePointer(
        reinterpret_cast<PVOID volatile*>(&g_origShellExecuteExA), nullptr, nullptr);
    if (!originalPointer) {
        originalPointer = ResolveRealApiProc("shell32.dll", "ShellExecuteExA");
        if (originalPointer) {
            void* existing = InterlockedCompareExchangePointer(
                reinterpret_cast<PVOID volatile*>(&g_origShellExecuteExA),
                originalPointer,
                nullptr);
            if (existing) {
                originalPointer = existing;
            }
        }
    }

    const ShellExecuteExAFn original =
        VoidToFunction<ShellExecuteExAFn>(originalPointer);
    if (!original) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    return original(pExecInfo);
}

BOOL CallOriginalShellExecuteExW(LPSHELLEXECUTEINFOW pExecInfo)
{
    void* originalPointer = InterlockedCompareExchangePointer(
        reinterpret_cast<PVOID volatile*>(&g_origShellExecuteExW), nullptr, nullptr);
    if (!originalPointer) {
        originalPointer = ResolveRealApiProc("shell32.dll", "ShellExecuteExW");
        if (originalPointer) {
            void* existing = InterlockedCompareExchangePointer(
                reinterpret_cast<PVOID volatile*>(&g_origShellExecuteExW),
                originalPointer,
                nullptr);
            if (existing) {
                originalPointer = existing;
            }
        }
    }

    const ShellExecuteExWFn original =
        VoidToFunction<ShellExecuteExWFn>(originalPointer);
    if (!original) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    return original(pExecInfo);
}

HINSTANCE WINAPI HookShellExecuteA(
    HWND hwnd,
    LPCSTR lpOperation,
    LPCSTR lpFile,
    LPCSTR lpParameters,
    LPCSTR lpDirectory,
    INT nShowCmd)
{
    if (inLinkHook) {
        return CallOriginalShellExecuteA(
            hwnd,
            lpOperation,
            lpFile,
            lpParameters,
            lpDirectory,
            nShowCmd);
    }

    LinkHookScope scope;
    std::wstring operation;
    std::wstring file;
    if (!AcpToWide(lpOperation, operation) || !AcpToWide(lpFile, file)) {
        SetLastError(ERROR_NO_UNICODE_TRANSLATION);
        return reinterpret_cast<HINSTANCE>(5);
    }

    const LinkDecision decision = EvaluateLink(operation.c_str(), file.c_str());
    if (decision == LinkDecision::Handled) {
        return reinterpret_cast<HINSTANCE>(42);
    }
    if (decision == LinkDecision::FailClosed) {
        SetLastError(ERROR_ACCESS_DENIED);
        return reinterpret_cast<HINSTANCE>(5);
    }
    return CallOriginalShellExecuteA(
        hwnd,
        lpOperation,
        lpFile,
        lpParameters,
        lpDirectory,
        nShowCmd);
}

HINSTANCE WINAPI HookShellExecuteW(
    HWND hwnd,
    LPCWSTR lpOperation,
    LPCWSTR lpFile,
    LPCWSTR lpParameters,
    LPCWSTR lpDirectory,
    INT nShowCmd)
{
    if (inLinkHook) {
        return CallOriginalShellExecuteW(
            hwnd,
            lpOperation,
            lpFile,
            lpParameters,
            lpDirectory,
            nShowCmd);
    }

    LinkHookScope scope;
    const LinkDecision decision = EvaluateLink(lpOperation, lpFile);
    if (decision == LinkDecision::Handled) {
        return reinterpret_cast<HINSTANCE>(42);
    }
    if (decision == LinkDecision::FailClosed) {
        SetLastError(ERROR_ACCESS_DENIED);
        return reinterpret_cast<HINSTANCE>(5);
    }
    return CallOriginalShellExecuteW(
        hwnd,
        lpOperation,
        lpFile,
        lpParameters,
        lpDirectory,
        nShowCmd);
}

BOOL WINAPI HookShellExecuteExA(LPSHELLEXECUTEINFOA pExecInfo)
{
    if (!pExecInfo) {
        return CallOriginalShellExecuteExA(pExecInfo);
    }
    if (inLinkHook) {
        return CallOriginalShellExecuteExA(pExecInfo);
    }

    LinkHookScope scope;
    std::wstring operation;
    std::wstring file;
    if (!AcpToWide(pExecInfo->lpVerb, operation) ||
        !AcpToWide(pExecInfo->lpFile, file)) {
        SetLastError(ERROR_NO_UNICODE_TRANSLATION);
        pExecInfo->hInstApp = reinterpret_cast<HINSTANCE>(5);
        pExecInfo->hProcess = nullptr;
        return FALSE;
    }

    const LinkDecision decision = EvaluateLink(operation.c_str(), file.c_str());
    if (decision == LinkDecision::Handled) {
        pExecInfo->hInstApp = reinterpret_cast<HINSTANCE>(42);
        pExecInfo->hProcess = nullptr;
        return TRUE;
    }
    if (decision == LinkDecision::FailClosed) {
        SetLastError(ERROR_ACCESS_DENIED);
        pExecInfo->hInstApp = reinterpret_cast<HINSTANCE>(5);
        pExecInfo->hProcess = nullptr;
        return FALSE;
    }
    return CallOriginalShellExecuteExA(pExecInfo);
}

BOOL WINAPI HookShellExecuteExW(LPSHELLEXECUTEINFOW pExecInfo)
{
    if (!pExecInfo) {
        return CallOriginalShellExecuteExW(pExecInfo);
    }
    if (inLinkHook) {
        return CallOriginalShellExecuteExW(pExecInfo);
    }

    LinkHookScope scope;
    const LinkDecision decision = EvaluateLink(pExecInfo->lpVerb, pExecInfo->lpFile);

    if (decision == LinkDecision::Handled) {
        pExecInfo->hInstApp = reinterpret_cast<HINSTANCE>(42);
        pExecInfo->hProcess = nullptr;
        return TRUE;
    }
    if (decision == LinkDecision::FailClosed) {
        SetLastError(ERROR_ACCESS_DENIED);
        pExecInfo->hInstApp = reinterpret_cast<HINSTANCE>(5);
        pExecInfo->hProcess = nullptr;
        return FALSE;
    }
    return CallOriginalShellExecuteExW(pExecInfo);
}

}

void RegisterLinkHooks()
{
    RegisterApiHook(
        "shell32.dll",
        "ShellExecuteA",
        FunctionToVoid(&HookShellExecuteA),
        &g_origShellExecuteA);
    RegisterApiHook(
        "shell32.dll",
        "ShellExecuteW",
        FunctionToVoid(&HookShellExecuteW),
        &g_origShellExecuteW);
    RegisterApiHook(
        "shell32.dll",
        "ShellExecuteExA",
        FunctionToVoid(&HookShellExecuteExA),
        &g_origShellExecuteExA);
    RegisterApiHook(
        "shell32.dll",
        "ShellExecuteExW",
        FunctionToVoid(&HookShellExecuteExW),
        &g_origShellExecuteExW);
}