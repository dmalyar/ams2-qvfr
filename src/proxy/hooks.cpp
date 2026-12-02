#include "hooks.h"

#include <windows.h>

#include <MinHook.h>
#include <bcrypt.h>

#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "common.h"
#include "diag.h"
#include "exe_compat.h"
#include "sysinfo.h"

namespace qvfr::hooks {

namespace {

struct AnchorDef {
    const char* name;
    uint32_t rva;
    const char* desc;
    const char* pattern;
};

const AnchorDef kAnchors[] = {
#define QVFR_ANCHOR_EXE(file, sha, size)
#define QVFR_ANCHOR(id, rva, desc, pattern) {#id, rva, desc, pattern},
#include "generated/anchors_ams2avx.inc"
#undef QVFR_ANCHOR
#undef QVFR_ANCHOR_EXE
};
static_assert(sizeof(kAnchors) / sizeof(kAnchors[0]) == (size_t)Anchor::Count);

using exe_compat::Build;
using exe_compat::kExperimentalExe;
using exe_compat::kReferenceExe;
const auto& kExe = kReferenceExe;

std::once_flag g_once;
bool g_mhOk = false;
bool g_engine = false;
uintptr_t g_base = 0;
std::mutex g_m;
std::vector<void*> g_targets;

// "48 8B ?? 05" -> bytes and mask.
bool ParsePattern(const char* text, std::vector<uint8_t>& bytes, std::vector<uint8_t>& mask) {
    for (const char* p = text; *p;) {
        if (*p == ' ') {
            ++p;
            continue;
        }
        if (p[0] == '?' && p[1] == '?') {
            bytes.push_back(0);
            mask.push_back(0);
        } else {
            char hex[3] = {p[0], p[1], 0};
            char* end = nullptr;
            unsigned long v = strtoul(hex, &end, 16);
            if (end != hex + 2) return false;
            bytes.push_back((uint8_t)v);
            mask.push_back(1);
        }
        p += 2;
    }
    return !bytes.empty();
}

bool CheckAnchor(const AnchorDef& a) {
    std::vector<uint8_t> bytes, mask;
    if (!ParsePattern(a.pattern, bytes, mask)) {
        Log("Hooks: anchor %s has a bad pattern", a.name);
        return false;
    }
    const uint8_t* p = reinterpret_cast<const uint8_t*>(g_base + a.rva);
    if (!Readable(p, bytes.size())) {
        Log("Hooks: anchor %s (RVA 0x%X) is not readable", a.name, a.rva);
        return false;
    }
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (mask[i] && p[i] != bytes[i]) {
            Log("Hooks: anchor %s (RVA 0x%X) does not match at +%zu: 0x%02X instead of 0x%02X", a.name, a.rva, i, p[i],
                bytes[i]);
            return false;
        }
    }
    return true;
}

void IdentifyExe() {
    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    fs::path path = exe;
    std::string file = Narrow(path.filename().wstring());
    std::error_code ec;
    uint64_t size = fs::file_size(path, ec);
    if (_stricmp(file.c_str(), kExe.file) != 0) {
        Log("Hooks: %s (%llu B) is not the supported %s (%llu B); engine hooks off", file.c_str(),
            (unsigned long long)size, kExe.file, (unsigned long long)kExe.size);
        diag::Set("Game", file + " (not " + kExe.file + "): quad views off");
        diag::Report(diag::Level::Serious, "exe",
                     "The game runs as %s. The mod's quad views work only with %s, so the game renders as without "
                     "the mod.",
                     file.c_str(), kExe.file);
        return;
    }
    if (ec || !exe_compat::IsKnownSize(size)) {
        Log("Hooks: %s (%llu B) does not match an allowlisted size (%llu B reference, %llu B experimental); engine hooks off",
            file.c_str(), (unsigned long long)size, (unsigned long long)kExe.size,
            (unsigned long long)kExperimentalExe.size);
        diag::Set("Game", file + " of an unsupported build (" + std::to_string(size) + " B): quad views off");
        diag::Report(diag::Level::Serious, "exe-build",
                     "This %s build (%llu B) is not the one this mod version supports, probably after a game update. "
                     "Quad views are off and the game renders as without the mod; look for a mod update.",
                     file.c_str(), (unsigned long long)size);
        return;
    }
    double t0 = NowMs();
    std::string sha = sysinfo::HashFile(path, BCRYPT_SHA256_ALGORITHM);
    const Build build = exe_compat::MatchBuild(size, sha);
    if (build == Build::Unsupported) {
        Log("Hooks: %s size/SHA256 pair (%llu B, %s) does not match either allowlisted build; engine hooks off",
            file.c_str(), (unsigned long long)size, sha.c_str());
        diag::Set("Game", file + " of an unsupported build (SHA256 " + sha.substr(0, 8) + "...): quad views off");
        diag::Report(diag::Level::Serious, "exe-build",
                     "This %s build (SHA256 %.8s...) does not match an allowlisted executable identity, probably after "
                     "a game update. Quad views are off and the game renders as without the mod; look for a mod update.",
                     file.c_str(), sha.c_str());
        return;
    }
    if (build == Build::Experimental) {
        Log("Hooks: experimental executable identity matched; checking all %zu original anchors in memory",
            std::size(kAnchors));
    }
    int bad = 0;
    for (const AnchorDef& a : kAnchors)
        if (!CheckAnchor(a)) ++bad;
    if (bad) {
        Log("Hooks: %d of %zu anchors do not match in memory; engine hooks off", bad, std::size(kAnchors));
        diag::Set("Game", file + ", supported build, but changed in memory: quad views off");
        diag::Report(diag::Level::Serious, "exe-memory",
                     "%s is the supported build, but %d of %zu places the mod needs differ in memory (another program "
                     "may patch the game). Quad views are off and the game renders as without the mod.",
                     file.c_str(), bad, std::size(kAnchors));
        return;
    }
    g_engine = true;
    if (build == Build::Experimental) {
        diag::Set("Game", file + ", experimental build (SHA256 " + sha.substr(0, 8) +
                              "...), anchors match; runtime compatibility unverified");
        Log("Hooks: experimental build passed the anchor gate; runtime compatibility is not established by anchor checks alone");
    } else {
        diag::Set("Game", file + ", supported build (SHA256 " + sha.substr(0, 8) + "...)");
    }
    Log("Hooks: %s build matches (SHA256 checked in %.0f ms), all %zu anchors match, engine hooks available", file.c_str(),
        NowMs() - t0, std::size(kAnchors));
}

}  // namespace

bool Readable(const void* p, size_t n) {
    if (!p || n == 0) return false;
    uintptr_t a = (uintptr_t)p, end = a + n;
    if (end < a) return false;
    while (a < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery((const void*)a, &mbi, sizeof(mbi))) return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) || mbi.Protect == 0) return false;
        const DWORD readable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                               PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if (!(mbi.Protect & readable)) return false;
        a = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    }
    return true;
}

bool TryRead(const void* p, void* out, size_t n) {
    if (!p || !out || n == 0) return false;
    __try {
        memcpy(out, p, n);
        return true;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION || GetExceptionCode() == STATUS_GUARD_PAGE_VIOLATION
                    ? EXCEPTION_EXECUTE_HANDLER
                    : EXCEPTION_CONTINUE_SEARCH) {
        return false;
    }
}

bool Init() {
    std::call_once(g_once, [] {
        g_base = (uintptr_t)GetModuleHandleW(nullptr);
        MH_STATUS st = MH_Initialize();
        if (st != MH_OK && st != MH_ERROR_ALREADY_INITIALIZED) {
            Log("Hooks: MinHook initialization failed (%s); no hooks", MH_StatusToString(st));
            return;
        }
        g_mhOk = true;
        IdentifyExe();
    });
    return g_mhOk;
}

bool EngineAvailable() { return g_engine; }
uintptr_t ExeBase() { return g_base; }

uintptr_t Address(Anchor a) {
    if (!g_engine || (int)a < 0 || a >= Anchor::Count) return 0;
    return g_base + kAnchors[(int)a].rva;
}

const char* Name(Anchor a) { return (int)a >= 0 && a < Anchor::Count ? kAnchors[(int)a].name : "?"; }

bool CreateAt(void* target, void* detour, void** original, const char* name) {
    if (!g_mhOk || !target) return false;
    std::lock_guard lock(g_m);
    MH_STATUS st = MH_CreateHook(target, detour, original);
    if (st == MH_OK) st = MH_EnableHook(target);
    if (st != MH_OK) {
        Log("Hooks: cannot hook %s at %p (%s)", name, target, MH_StatusToString(st));
        return false;
    }
    g_targets.push_back(target);
    return true;
}

bool Create(Anchor a, void* detour, void** original) {
    uintptr_t addr = Address(a);
    if (!addr) return false;
    return CreateAt((void*)addr, detour, original, Name(a));
}

void DisableAll() {
    if (!g_mhOk) return;
    std::lock_guard lock(g_m);
    if (g_targets.empty()) return;
    MH_STATUS st = MH_DisableHook(MH_ALL_HOOKS);
    Log("Hooks: %zu hooks disabled (%s)", g_targets.size(), MH_StatusToString(st));
}

void EnableAll() {
    if (!g_mhOk) return;
    std::lock_guard lock(g_m);
    if (g_targets.empty()) return;
    MH_STATUS st = MH_EnableHook(MH_ALL_HOOKS);
    Log("Hooks: %zu hooks enabled again (%s)", g_targets.size(), MH_StatusToString(st));
}

}  // namespace qvfr::hooks
