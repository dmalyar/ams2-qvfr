// Compile-time regression tests built by the existing Windows smoke-test target.
#include "exe_compat.h"
#include "hooks.h"

using namespace qvfr::hooks::exe_compat;

static_assert(MatchBuild(kReferenceExe.size, kReferenceExe.sha256) == Build::Reference);
static_assert(MatchBuild(42980864, "2a655d454e17e910a880cb68cd70786eec714228681d0ea0d0578a0fd67ae466") ==
              Build::Experimental);
static_assert(IsKnownSize(kReferenceExe.size));
static_assert(IsKnownSize(kExperimentalExe.size));
static_assert(!IsKnownSize(0));
static_assert(!IsKnownSize(kExperimentalExe.size + 1));
static_assert(MatchBuild(kReferenceExe.size, kExperimentalExe.sha256) == Build::Unsupported);
static_assert(MatchBuild(kExperimentalExe.size, kReferenceExe.sha256) == Build::Unsupported);
static_assert(MatchBuild(kExperimentalExe.size + 1, kExperimentalExe.sha256) == Build::Unsupported);
static_assert(MatchBuild(kExperimentalExe.size, "") == Build::Unsupported);
static_assert(MatchBuild(kExperimentalExe.size, "2a655d454e17e910a880cb68cd70786eec714228681d0ea0d0578a0fd67ae465") ==
              Build::Unsupported);
static_assert(static_cast<int>(qvfr::hooks::Anchor::Count) == 40);
