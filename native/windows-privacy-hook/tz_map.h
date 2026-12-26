#pragma once
#include <windows.h>
#include <winnls.h>
#include <stddef.h>

struct EnvaraTimeZoneMapEntry {
    const wchar_t* ianaName;
    const wchar_t* windowsName;
};

static constexpr EnvaraTimeZoneMapEntry kEnvaraTimeZoneMap[] = {
    { L"UTC", L"UTC" },
    { L"Etc/UTC", L"UTC" },
    { L"Etc/GMT", L"UTC" },
    { L"GMT", L"UTC" },
    { L"Zulu", L"UTC" },
    { L"Pacific/Honolulu", L"Hawaiian Standard Time" },
    { L"America/Adak", L"Aleutian Standard Time" },
    { L"America/Anchorage", L"Alaskan Standard Time" },
    { L"America/Juneau", L"Alaskan Standard Time" },
    { L"America/Los_Angeles", L"Pacific Standard Time" },
    { L"America/Vancouver", L"Pacific Standard Time" },
    { L"America/Phoenix", L"US Mountain Standard Time" },
    { L"America/Denver", L"Mountain Standard Time" },
    { L"America/Edmonton", L"Mountain Standard Time" },
    { L"America/Chicago", L"Central Standard Time" },
    { L"America/Winnipeg", L"Central Standard Time" },
    { L"America/Mexico_City", L"Central Standard Time (Mexico)" },
    { L"America/Monterrey", L"Central Standard Time (Mexico)" },
    { L"America/Tijuana", L"Pacific Standard Time (Mexico)" },
    { L"America/Cancun", L"Eastern Standard Time (Mexico)" },
    { L"America/New_York", L"Eastern Standard Time" },
    { L"America/Toronto", L"Eastern Standard Time" },
    { L"America/Detroit", L"Eastern Standard Time" },
    { L"America/Halifax", L"Atlantic Standard Time" },
    { L"America/St_Johns", L"Newfoundland Standard Time" },
    { L"America/Puerto_Rico", L"Atlantic Standard Time" },
    { L"America/Sao_Paulo", L"E. South America Standard Time" },
    { L"America/Bahia", L"Bahia Standard Time" },
    { L"America/Manaus", L"Central Brazilian Standard Time" },
    { L"America/Argentina/Buenos_Aires", L"Argentina Standard Time" },
    { L"America/Buenos_Aires", L"Argentina Standard Time" },
    { L"America/Santiago", L"Pacific SA Standard Time" },
    { L"America/Bogota", L"SA Pacific Standard Time" },
    { L"America/Lima", L"SA Pacific Standard Time" },
    { L"America/Caracas", L"Venezuela Standard Time" },
    { L"America/La_Paz", L"SA Western Standard Time" },
    { L"America/Asuncion", L"Paraguay Standard Time" },
    { L"America/Montevideo", L"Montevideo Standard Time" },
    { L"America/Panama", L"Central America Standard Time" },
    { L"America/Guatemala", L"Central America Standard Time" },
    { L"America/Costa_Rica", L"Central America Standard Time" },
    { L"Europe/London", L"GMT Standard Time" },
    { L"Europe/Dublin", L"GMT Standard Time" },
    { L"Europe/Lisbon", L"GMT Standard Time" },
    { L"Atlantic/Reykjavik", L"Greenwich Standard Time" },
    { L"Europe/Berlin", L"W. Europe Standard Time" },
    { L"Europe/Amsterdam", L"W. Europe Standard Time" },
    { L"Europe/Zurich", L"W. Europe Standard Time" },
    { L"Europe/Vienna", L"W. Europe Standard Time" },
    { L"Europe/Stockholm", L"W. Europe Standard Time" },
    { L"Europe/Oslo", L"W. Europe Standard Time" },
    { L"Europe/Copenhagen", L"W. Europe Standard Time" },
    { L"Europe/Rome", L"W. Europe Standard Time" },
    { L"Europe/Paris", L"Romance Standard Time" },
    { L"Europe/Madrid", L"Romance Standard Time" },
    { L"Europe/Brussels", L"Romance Standard Time" },
    { L"Europe/Prague", L"Central Europe Standard Time" },
    { L"Europe/Budapest", L"Central Europe Standard Time" },
    { L"Europe/Belgrade", L"Central Europe Standard Time" },
    { L"Europe/Warsaw", L"Central European Standard Time" },
    { L"Europe/Athens", L"GTB Standard Time" },
    { L"Europe/Bucharest", L"GTB Standard Time" },
    { L"Europe/Helsinki", L"FLE Standard Time" },
    { L"Europe/Kyiv", L"FLE Standard Time" },
    { L"Europe/Kiev", L"FLE Standard Time" },
    { L"Europe/Moscow", L"Russian Standard Time" },
    { L"Europe/Istanbul", L"Turkey Standard Time" },
    { L"Europe/Minsk", L"Belarus Standard Time" },
    { L"Africa/Cairo", L"Egypt Standard Time" },
    { L"Africa/Johannesburg", L"South Africa Standard Time" },
    { L"Africa/Lagos", L"W. Central Africa Standard Time" },
    { L"Africa/Nairobi", L"E. Africa Standard Time" },
    { L"Africa/Casablanca", L"Morocco Standard Time" },
    { L"Asia/Jerusalem", L"Israel Standard Time" },
    { L"Asia/Riyadh", L"Arab Standard Time" },
    { L"Asia/Dubai", L"Arabian Standard Time" },
    { L"Asia/Tehran", L"Iran Standard Time" },
    { L"Asia/Karachi", L"Pakistan Standard Time" },
    { L"Asia/Kolkata", L"India Standard Time" },
    { L"Asia/Calcutta", L"India Standard Time" },
    { L"Asia/Kathmandu", L"Nepal Standard Time" },
    { L"Asia/Dhaka", L"Bangladesh Standard Time" },
    { L"Asia/Bangkok", L"SE Asia Standard Time" },
    { L"Asia/Ho_Chi_Minh", L"SE Asia Standard Time" },
    { L"Asia/Saigon", L"SE Asia Standard Time" },
    { L"Asia/Jakarta", L"SE Asia Standard Time" },
    { L"Asia/Kuala_Lumpur", L"Singapore Standard Time" },
    { L"Asia/Singapore", L"Singapore Standard Time" },
    { L"Asia/Manila", L"Singapore Standard Time" },
    { L"Asia/Hong_Kong", L"China Standard Time" },
    { L"Asia/Shanghai", L"China Standard Time" },
    { L"Asia/Chongqing", L"China Standard Time" },
    { L"Asia/Taipei", L"Taipei Standard Time" },
    { L"Asia/Tokyo", L"Tokyo Standard Time" },
    { L"Asia/Seoul", L"Korea Standard Time" },
    { L"Asia/Yangon", L"Myanmar Standard Time" },
    { L"Asia/Rangoon", L"Myanmar Standard Time" },
    { L"Asia/Almaty", L"Central Asia Standard Time" },
    { L"Asia/Tashkent", L"West Asia Standard Time" },
    { L"Asia/Baku", L"Azerbaijan Standard Time" },
    { L"Asia/Tbilisi", L"Georgian Standard Time" },
    { L"Asia/Yerevan", L"Caucasus Standard Time" },
    { L"Asia/Ulaanbaatar", L"Ulaanbaatar Standard Time" },
    { L"Australia/Perth", L"W. Australia Standard Time" },
    { L"Australia/Darwin", L"AUS Central Standard Time" },
    { L"Australia/Adelaide", L"Cen. Australia Standard Time" },
    { L"Australia/Brisbane", L"E. Australia Standard Time" },
    { L"Australia/Sydney", L"AUS Eastern Standard Time" },
    { L"Australia/Melbourne", L"AUS Eastern Standard Time" },
    { L"Australia/Hobart", L"Tasmania Standard Time" },
    { L"Pacific/Auckland", L"New Zealand Standard Time" },
    { L"Pacific/Fiji", L"Fiji Standard Time" },
    { L"Pacific/Guam", L"West Pacific Standard Time" },
    { L"Pacific/Port_Moresby", L"West Pacific Standard Time" },
    { L"Pacific/Tongatapu", L"Tonga Standard Time" }
};

static constexpr size_t kEnvaraTimeZoneMapCount =
    sizeof(kEnvaraTimeZoneMap) / sizeof(kEnvaraTimeZoneMap[0]);

struct EnvaraGeoIdMapEntry {
    const wchar_t* iso2;
    GEOID geoId;
};

static constexpr EnvaraGeoIdMapEntry kEnvaraGeoIdMap[] = {
    { L"US", 244 },
    { L"GB", 242 },
    { L"UK", 242 },
    { L"JP", 122 },
    { L"SG", 215 },
    { L"HK", 104 },
    { L"TW", 237 },
    { L"KR", 134 },
    { L"DE", 94 },
    { L"FR", 84 },
    { L"NL", 176 },
    { L"CA", 39 },
    { L"AU", 12 },
    { L"CN", 45 },
    { L"IN", 113 },
    { L"PH", 201 },
    { L"MY", 167 },
    { L"TH", 227 },
    { L"VN", 251 },
    { L"ID", 111 },
    { L"BR", 32 },
    { L"CH", 223 },
    { L"SE", 221 },
    { L"ES", 217 },
    { L"IT", 118 },
    { L"RU", 203 },
    { L"AE", 224 },
    { L"NZ", 183 },
    { L"MX", 166 },
    { L"AT", 14 },
    { L"BE", 21 },
    { L"DK", 59 },
    { L"FI", 77 },
    { L"IE", 68 },
    { L"IL", 117 },
    { L"NO", 179 },
    { L"PL", 191 },
    { L"PT", 193 },
    { L"SA", 205 },
    { L"ZA", 209 },
    { L"TR", 235 },
    { L"AR", 11 },
    { L"CO", 47 },
    { L"PE", 177 },
    { L"GR", 98 },
    { L"CZ", 57 },
    { L"HU", 109 },
    { L"RO", 200 },
    { L"UA", 241 },
    { L"EG", 65 },
    { L"NG", 162 },
    { L"KE", 129 },
    { L"PK", 194 },
    { L"BD", 18 },
    { L"LK", 212 }
};

static constexpr size_t kEnvaraGeoIdMapCount =
    sizeof(kEnvaraGeoIdMap) / sizeof(kEnvaraGeoIdMap[0]);

inline wchar_t EnvaraLowerAsciiW(wchar_t value)
{
    if (value >= L'A' && value <= L'Z') {
        return static_cast<wchar_t>(value + (L'a' - L'A'));
    }
    return value;
}

inline bool EnvaraEqualsIgnoreCaseW(const wchar_t* left, const wchar_t* right)
{
    if (!left || !right) {
        return left == right;
    }

    while (*left && *right) {
        if (EnvaraLowerAsciiW(*left) != EnvaraLowerAsciiW(*right)) {
            return false;
        }
        ++left;
        ++right;
    }

    return *left == *right;
}

inline const wchar_t* EnvaraFindWindowsTimeZone(const wchar_t* ianaName)
{
    if (!ianaName || !ianaName[0]) {
        return nullptr;
    }

    for (size_t index = 0; index < kEnvaraTimeZoneMapCount; ++index) {
        if (EnvaraEqualsIgnoreCaseW(ianaName, kEnvaraTimeZoneMap[index].ianaName)) {
            return kEnvaraTimeZoneMap[index].windowsName;
        }
    }

    return nullptr;
}

inline GEOID EnvaraFindGeoId(const wchar_t* iso2)
{
    if (!iso2 || !iso2[0]) {
        return 0;
    }

    for (size_t index = 0; index < kEnvaraGeoIdMapCount; ++index) {
        if (EnvaraEqualsIgnoreCaseW(iso2, kEnvaraGeoIdMap[index].iso2)) {
            return kEnvaraGeoIdMap[index].geoId;
        }
    }

    return 0;
}
