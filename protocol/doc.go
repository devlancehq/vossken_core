// Package protocol is the shared language of the sync server and the device's
// sync client: wire types, the exact bytes that get signed, canonical JSON rules,
// error codes and the API version.
//
// The server imports this package, so it must stay harmless:
//   - Standard library only. It never imports anything that can decrypt
//     (protocol_import_test.go enforces this).
//   - No key material and no network: it only verifies Ed25519 signatures and
//     makes random nonces and tokens.
//   - Strict parsing: anything but the canonical encoding is refused.
//
// A few constants (ID size, KDF limits and defaults, wrapped key size) are copied
// from internal/crypto; vault/protocol_test.go fails if they ever differ.
package protocol
