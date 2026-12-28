//go:build vossken_selftest

package vault

import "bytes"

// SelftestSealNew seals any plaintext as a new record, the way a newer version
// would. Only built with -tags vossken_selftest, to put passkeys and unknown
// fields into a vault for the C API test.
func (v *Vault) SelftestSealNew(device string, plaintext []byte) (SealedRecord, error) {
	return v.sealNew(device, bytes.Clone(plaintext))
}
