package vault

import (
	_ "embed"
	"strings"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// PasswordOptions for GeneratePassword. The app always sends every key; the
// other mode's values are ignored.
//   - "random" (or empty): Length 8–64, at least one class; NoLookAlikes drops 0 O o 1 l I |.
//   - "passphrase": Words 3–10 from the EFF large word list; Capitalize one word,
//     AddNumber after one word, Hyphens between words (else spaces).
type PasswordOptions struct {
	Mode         string `json:"mode,omitempty"`
	Length       int    `json:"length"`
	Lower        bool   `json:"lower"`
	Upper        bool   `json:"upper"`
	Digits       bool   `json:"digits"`
	Symbols      bool   `json:"symbols"`
	NoLookAlikes bool   `json:"noLookAlikes,omitempty"`
	Words        int    `json:"words,omitempty"`
	Capitalize   bool   `json:"capitalize,omitempty"`
	AddNumber    bool   `json:"addNumber,omitempty"`
	Hyphens      bool   `json:"hyphens,omitempty"`
}

const (
	ModeRandom     = "random"
	ModePassphrase = "passphrase"
)

const (
	lowerChars = "abcdefghijklmnopqrstuvwxyz"
	upperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitChars = "0123456789"
	// ASCII punctuation without space, quotes, backslash and backtick, which break
	// shells, CSV and many web forms.
	symbolChars = "!#$%&()*+,-./:;<=>?@[]^_{|}~"
)

// lookAlikes are characters easy to confuse when read or typed by hand.
const lookAlikes = "0Oo1lI|"

var (
	ErrBadPasswordOptions   = &Error{Code: CodeInvalidArgument, Msg: "Choose a length of 8 to 64 and at least one character type"}
	ErrBadPassphraseOptions = &Error{Code: CodeInvalidArgument, Msg: "Choose 3 to 10 words"}
	ErrBadGeneratorMode     = &Error{Code: CodeInvalidArgument, Msg: "Choose Random or Passphrase"}
)

// effLargeWordlist is the EFF large word list (CC BY 3.0 US), embedded byte for
// byte; its SHA-256 is pinned in TestEFFWordListPinned. 7,776 words = 12.9 bits each.
//
//go:embed eff_large_wordlist.txt
var effLargeWordlist string

var effWords = func() []string {
	lines := strings.Split(strings.TrimSuffix(effLargeWordlist, "\n"), "\n")
	words := make([]string, 0, len(lines))
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) != 2 {
			panic("vault: embedded EFF word list is damaged")
		}
		words = append(words, f[1])
	}
	if len(words) != 7776 {
		panic("vault: embedded EFF word list is damaged")
	}
	return words
}()

// GeneratePassword returns a random password. Characters are drawn uniformly
// without modulo bias; if a chosen class is missing, the whole password is drawn
// again, which keeps the result uniform. Returned as []byte so it can be wiped.
func GeneratePassword(o PasswordOptions) ([]byte, error) {
	return generatePassword(o, cryptoByte)
}

// byteSource returns one uniformly random byte. Production always uses
// cryptoByte; it is a parameter (not a global) so tests can pass a fixed source.
type byteSource func() byte

func cryptoByte() byte { return crypto.RandomBytes(1)[0] }

func generatePassword(o PasswordOptions, next byteSource) ([]byte, error) {
	switch o.Mode {
	case "", ModeRandom:
		return generateRandom(o, next)
	case ModePassphrase:
		return generatePassphrase(o, next)
	default:
		return nil, ErrBadGeneratorMode
	}
}

func generateRandom(o PasswordOptions, next byteSource) ([]byte, error) {
	var classes []string
	for _, c := range []struct {
		on    bool
		chars string
	}{{o.Lower, lowerChars}, {o.Upper, upperChars}, {o.Digits, digitChars}, {o.Symbols, symbolChars}} {
		if c.on {
			if o.NoLookAlikes {
				c.chars = strings.Map(func(r rune) rune {
					if strings.ContainsRune(lookAlikes, r) {
						return -1
					}
					return r
				}, c.chars)
			}
			classes = append(classes, c.chars)
		}
	}
	if o.Length < 8 || o.Length > 64 || len(classes) == 0 {
		return nil, ErrBadPasswordOptions
	}
	alphabet := strings.Join(classes, "")
	for {
		pw := make([]byte, o.Length)
		for i := range pw {
			pw[i] = alphabet[uniformIndex(len(alphabet), next)]
		}
		if hasEveryClass(pw, classes) {
			return pw, nil
		}
		crypto.Wipe(pw)
	}
}

// generatePassphrase draws o.Words words uniformly, repeats allowed. The default
// (5 words, a capital and a digit) has about 72 bits of entropy.
func generatePassphrase(o PasswordOptions, next byteSource) ([]byte, error) {
	if o.Words < 3 || o.Words > 10 {
		return nil, ErrBadPassphraseOptions
	}
	idx := make([]int, o.Words)
	for i := range idx {
		idx[i] = uniformIndexN(len(effWords), next)
	}
	capital, number, digit := -1, -1, byte(0)
	if o.Capitalize {
		capital = uniformIndex(o.Words, next)
	}
	if o.AddNumber {
		number = uniformIndex(o.Words, next)
		digit = digitChars[uniformIndex(10, next)]
	}
	sep := byte(' ')
	if o.Hyphens {
		sep = '-'
	}
	// Big enough for the longest case, so it never reallocates and leaves no unwiped copy.
	pw := make([]byte, 0, o.Words*11)
	for i, w := range idx {
		if i > 0 {
			pw = append(pw, sep)
		}
		start := len(pw)
		pw = append(pw, effWords[w]...)
		if i == capital {
			pw[start] -= 'a' - 'A' // the list is lowercase a–z
		}
		if i == number {
			pw = append(pw, digit)
		}
	}
	return pw, nil
}

// uniformIndexN returns a uniform index in [0, n), 1 ≤ n ≤ 65536, without modulo bias.
func uniformIndexN(n int, next byteSource) int {
	limit := 65536 - 65536%n
	for {
		if v := int(next())<<8 | int(next()); v < limit {
			return v % n
		}
	}
}

// uniformIndex returns a uniform index in [0, n), 1 ≤ n ≤ 256, without modulo bias.
func uniformIndex(n int, next byteSource) int {
	limit := 256 - 256%n
	for {
		if b := int(next()); b < limit {
			return b % n
		}
	}
}

func hasEveryClass(pw []byte, classes []string) bool {
	for _, c := range classes {
		if !strings.ContainsAny(string(pw), c) {
			return false
		}
	}
	return true
}
