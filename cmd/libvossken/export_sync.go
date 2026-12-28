package main

// Exports: sync and devices. Tokens and passwords are (ptr, len) buffers; device names are C strings.

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

//export vossken_sync_check_server
func vossken_sync_check_server(url, pin *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		u, p := in.str(url), in.str(pin)
		return func() (any, error) { return apiSyncCheckServer(u, p) }
	})
}

//export vossken_sync_enable
func vossken_sync_enable(h C.int64_t, url, pin *C.char, invite *C.uint8_t, inviteLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		u, p, i := in.str(url), in.str(pin), in.bytes(invite, inviteLen)
		return func() (any, error) { return apiSyncEnable(int64(h), u, p, string(i)) }
	})
}

//export vossken_sync_join
func vossken_sync_join(path, url, pin, vaultID *C.char, pw *C.uint8_t, pwLen C.size_t, sk *C.uint8_t, skLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		p, u, n, id := in.str(path), in.str(url), in.str(pin), in.str(vaultID)
		w, k := in.bytes(pw, pwLen), in.bytes(sk, skLen)
		return func() (any, error) { return apiSyncJoin(p, u, n, id, w, k) }
	})
}

//export vossken_sync_now
func vossken_sync_now(h C.int64_t, token *C.uint8_t, tokenLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		t := in.bytes(token, tokenLen)
		return func() (any, error) { return apiSyncNow(int64(h), t) }
	})
}

//export vossken_sync_status
func vossken_sync_status(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiSyncStatus(int64(h)) } })
}

// deleteFromServer: 0 = only turn sync off here, 1 = also delete the vault on the server.
//
//export vossken_sync_disable
func vossken_sync_disable(h C.int64_t, deleteFromServer C.int) *C.char {
	return callExport(func(in *inputs) fn {
		if deleteFromServer != 0 && deleteFromServer != 1 {
			in.bad = true
			return nil
		}
		d := deleteFromServer == 1
		return func() (any, error) { return apiSyncDisable(int64(h), d) }
	})
}

//export vossken_sync_set_pin
func vossken_sync_set_pin(h C.int64_t, pin *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		p := in.str(pin)
		return func() (any, error) { return apiSyncSetPin(int64(h), p) }
	})
}

// sk may be empty while the vault is unlocked.
//
//export vossken_sync_relogin
func vossken_sync_relogin(h C.int64_t, pw *C.uint8_t, pwLen C.size_t, sk *C.uint8_t, skLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		w, k := in.bytes(pw, pwLen), in.bytes(sk, skLen)
		return func() (any, error) { return apiSyncRelogin(int64(h), w, k) }
	})
}

// Devices

//export vossken_sync_devices
func vossken_sync_devices(h C.int64_t, token *C.uint8_t, tokenLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		t := in.bytes(token, tokenLen)
		return func() (any, error) { return apiSyncDevices(int64(h), t) }
	})
}

//export vossken_sync_revoke_device
func vossken_sync_revoke_device(h C.int64_t, deviceID *C.char, token *C.uint8_t, tokenLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		d, t := in.str(deviceID), in.bytes(token, tokenLen)
		return func() (any, error) { return apiSyncRevokeDevice(int64(h), d, t) }
	})
}

//export vossken_sync_rename_device
func vossken_sync_rename_device(h C.int64_t, name, platform *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		n, p := in.str(name), in.str(platform)
		return func() (any, error) { return apiSyncRenameDevice(int64(h), n, p) }
	})
}

//export vossken_sync_remove_device
func vossken_sync_remove_device(h C.int64_t, deviceID, platform *C.char) *C.char {
	return callExport(func(in *inputs) fn {
		d, p := in.str(deviceID), in.str(platform)
		return func() (any, error) { return apiSyncRemoveDevice(int64(h), d, p) }
	})
}

//export vossken_sync_sign_out
func vossken_sync_sign_out(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiSyncSignOut(int64(h)) } })
}

//export vossken_sync_ack_devices
func vossken_sync_ack_devices(h C.int64_t) *C.char {
	return callExport(func(*inputs) fn { return func() (any, error) { return apiSyncAckDevices(int64(h)) } })
}

//export vossken_sync_rejoin
func vossken_sync_rejoin(h C.int64_t, pw *C.uint8_t, pwLen C.size_t) *C.char {
	return callExport(func(in *inputs) fn {
		w := in.bytes(pw, pwLen)
		return func() (any, error) { return apiSyncRejoin(int64(h), w) }
	})
}
