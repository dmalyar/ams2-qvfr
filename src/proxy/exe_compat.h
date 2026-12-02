// Exact executable identities only. An identity match is not permission to skip
// the independent in-memory anchor validation in hooks.cpp.
#pragma once

#include <cstdint>
#include <string_view>

namespace qvfr::hooks::exe_compat {

struct ExeDef {
    const char* file;
    const char* sha256;
    uint64_t size;
};

inline constexpr ExeDef kReferenceExe =
#define QVFR_ANCHOR_EXE(file, sha, size) {file, sha, size};
#define QVFR_ANCHOR(id, rva, desc, pattern)
#include "generated/anchors_ams2avx.inc"
#undef QVFR_ANCHOR
#undef QVFR_ANCHOR_EXE

// Reported AMS2 1.6.9.96 executable. Runtime compatibility is unverified.
// Do not change the reference anchors or accept arbitrary hashes or sizes.
inline constexpr ExeDef kExperimentalExe{
    kReferenceExe.file,
    "2a655d454e17e910a880cb68cd70786eec714228681d0ea0d0578a0fd67ae466",
    42980864
};

enum class Build { Unsupported, Reference, Experimental };

constexpr bool IsKnownSize(uint64_t size) {
    return size == kReferenceExe.size || size == kExperimentalExe.size;
}

constexpr Build MatchBuild(uint64_t size, std::string_view sha) {
    if (size == kReferenceExe.size && sha == kReferenceExe.sha256) return Build::Reference;
    if (size == kExperimentalExe.size && sha == kExperimentalExe.sha256) return Build::Experimental;
    return Build::Unsupported;
}

}  // namespace qvfr::hooks::exe_compat
