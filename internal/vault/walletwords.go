package vault

import "strings"

// normalizeWalletWords puts exactly one space between the words. Any number of
// words in any language is accepted, and they are never checked.
func normalizeWalletWords(s string) string { return strings.Join(strings.Fields(s), " ") }
