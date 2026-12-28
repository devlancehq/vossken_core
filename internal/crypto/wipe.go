package crypto

// Wipe zeroes b. It is best effort (Go or the OS may hold copies), but it
// shortens how long a secret stays in memory. Defer it on every key you own.
func Wipe(b []byte) {
	clear(b)
}
