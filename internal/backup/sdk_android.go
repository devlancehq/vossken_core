//go:build android

package backup

/*
#include <sys/system_properties.h>

static int vossken_sdk(char *buf) { return __system_property_get("ro.build.version.sdk", buf); }
*/
import "C"

import "unsafe"

// renameat2Allowed is true from Android 11 (API 30). On older versions the
// syscall may be blocked by seccomp, which kills the process. Unknown is false.
func renameat2Allowed() bool {
	var buf [C.PROP_VALUE_MAX]C.char
	n := C.vossken_sdk(&buf[0])
	if n <= 0 || int(n) >= len(buf) {
		return false
	}
	return sdkAtLeast(C.GoStringN((*C.char)(unsafe.Pointer(&buf[0])), n), minAndroidSDKForRenameat2)
}

// usePlaceholder is true on Android below API 30 (or unknown).
func usePlaceholder() bool { return !renameat2Allowed() }
