package passkey

// Minimal CBOR encoder (RFC 8949) for the COSE public key and the "none"
// attestation object. Map entries are written in the given order; callers use
// CTAP2 canonical order. There is no decoder: the core never parses CBOR.

type cborValue interface{ write(b []byte) []byte }

type (
	cborInt   int64
	cborBytes []byte
	cborText  string
	cborMap   []cborPair
)

type cborPair struct{ k, v cborValue }

func cborHead(b []byte, major byte, arg uint64) []byte {
	mt := major << 5
	switch {
	case arg < 24:
		return append(b, mt|byte(arg))
	case arg <= 0xff:
		return append(b, mt|24, byte(arg))
	case arg <= 0xffff:
		return append(b, mt|25, byte(arg>>8), byte(arg)) //nolint:gosec // G115: big-endian bytes, truncation intended
	case arg <= 0xffffffff:
		return append(b, mt|26, byte(arg>>24), byte(arg>>16), byte(arg>>8), byte(arg)) //nolint:gosec // G115: big-endian bytes
	}
	b = append(b, mt|27)
	for i := 7; i >= 0; i-- {
		b = append(b, byte(arg>>(8*i))) //nolint:gosec // G115: big-endian bytes
	}
	return b
}

func (v cborInt) write(b []byte) []byte {
	if v >= 0 {
		return cborHead(b, 0, uint64(v))
	}
	return cborHead(b, 1, uint64(-1-v))
}

func (v cborBytes) write(b []byte) []byte { return append(cborHead(b, 2, uint64(len(v))), v...) }
func (v cborText) write(b []byte) []byte  { return append(cborHead(b, 3, uint64(len(v))), v...) }

func (v cborMap) write(b []byte) []byte {
	b = cborHead(b, 5, uint64(len(v)))
	for _, p := range v {
		b = p.k.write(b)
		b = p.v.write(b)
	}
	return b
}

func cborEncode(v cborValue) []byte { return v.write(nil) }
