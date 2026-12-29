// Additional checks for the reported AMS2 1.6.9.96 build only. A match never
// supplies engine addresses: the normal resolver still has to find them.
#pragma once

#include <cstdint>
#include <iterator>
#include <string_view>

namespace qvfr::hooks::exe_compat {

inline constexpr std::string_view kSha256 = "2a655d454e17e910a880cb68cd70786eec714228681d0ea0d0578a0fd67ae466";
inline constexpr uint64_t kSize = 42980864;

enum class Build { Other, Experimental, Invalid };

constexpr Build Identify(bool isAms2Avx, uint64_t size, std::string_view sha) {
    if (sha != kSha256) return Build::Other;
    return isAms2Avx && size == kSize ? Build::Experimental : Build::Invalid;
}

struct Anchor {
    const char* name;
    uint32_t rva;
    std::string_view pattern;
};

inline constexpr Anchor kAnchors[] = {
#define QVFR_ANCHOR_EXE(file, sha, size)
#define QVFR_ANCHOR(id, rva, desc, pattern) {#id, rva, pattern},
#include "generated/anchors_ams2avx.inc"
#undef QVFR_ANCHOR
#undef QVFR_ANCHOR_EXE
};
static_assert(std::size(kAnchors) == 40);

constexpr size_t ByteCount(std::string_view pattern) { return (pattern.size() + 1) / 3; }

// The generated patterns use uppercase hex pairs or ?? separated by one space.
constexpr bool Matches(std::string_view pattern, const uint8_t* bytes, size_t count) {
    constexpr char hex[] = "0123456789ABCDEF";
    if (!count || pattern.size() != count * 3 - 1) return false;
    for (size_t i = 0; i < count; ++i) {
        if (i && pattern[i * 3 - 1] != ' ') return false;
        const char hi = pattern[i * 3], lo = pattern[i * 3 + 1];
        if (hi == '?' && lo == '?') continue;
        if (hi != hex[bytes[i] >> 4] || lo != hex[bytes[i] & 15]) return false;
    }
    return true;
}

}  // namespace qvfr::hooks::exe_compat
