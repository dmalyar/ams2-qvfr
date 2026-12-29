// Compiled with the proxy smoke tests. Other builds keep upstream resolution.
#include "exe_compat.h"

using namespace qvfr::hooks::exe_compat;

static_assert(Identify(true, 42980864, "2a655d454e17e910a880cb68cd70786eec714228681d0ea0d0578a0fd67ae466") ==
              Build::Experimental);
static_assert(Identify(false, kSize, kSha256) == Build::Invalid);
static_assert(Identify(true, kSize + 1, kSha256) == Build::Invalid);
static_assert(Identify(true, 42980424, kSha256) == Build::Invalid);
static_assert(Identify(true, kSize, "") == Build::Other);
static_assert(Identify(true, kSize, "2a655d454e17e910a880cb68cd70786eec714228681d0ea0d0578a0fd67ae465") ==
              Build::Other);
static_assert(Identify(true, 42980424, "aa43bd68c245a8db0874ff28278bd4dc1ba9de9deb446fb3c1ebd8e3380d8b07") ==
              Build::Other);

constexpr uint8_t sample[] = {0x48, 0x8B, 0xFF};
static_assert(ByteCount("48 ?? FF") == 3);
static_assert(Matches("48 ?? FF", sample, 3));
static_assert(!Matches("48 ?? FE", sample, 3));
static_assert(!Matches("48 ?? FF", sample, 2));
static_assert(!Matches("48 ?F FF", sample, 3));
static_assert(!Matches("", sample, 0));
