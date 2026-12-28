#include <string.h>

// Zero a NUL-terminated buffer. volatile so the compiler can't drop it.
void vossken_wipe(char *p) {
	if (p == NULL) return;
	volatile char *v = p;
	size_t n = strlen(p);
	while (n--) *v++ = 0;
}
