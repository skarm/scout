//go:build !coreonly && cgo

package signatures

// Build-time pkg-config version verified by builddeps. Direct builds lack this evidence.

// #define SCOUT_STR_INNER(x) #x
// #define SCOUT_STR(x) SCOUT_STR_INNER(x)
// #ifdef SCOUT_YARA_CAPI
// #define SCOUT_NATIVE_VERSION SCOUT_STR(SCOUT_YARA_CAPI)
// #else
// #define SCOUT_NATIVE_VERSION "unknown"
// #endif
import "C"

const nativeVersion = C.SCOUT_NATIVE_VERSION
