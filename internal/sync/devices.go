package sync

import (
	"context"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
	"github.com/devlancehq/vossken_core/protocol"
)

// Devices. The list comes from the server (every device that logged in, with
// days only); names come from the encrypted device records. A device without a
// record has no name; a record without a server row is left out.
//
// A device that joins again gets a new ID, since the server refuses the old one
// for good. Its old signed-out row is then left out, so the list shows each
// device once. The user can remove other signed-out rows.
//
// Limit: every device logs in with the same key, so a device ID is only a claim.
// Signing a device out stops Vossken there, but anyone with the master password
// and Secret Key can join again as a new device.

// Device is one row of the device list.
type Device struct {
	DeviceID    string
	Name        string // "" = no name
	Platform    string // "" = unknown
	CreatedDay  string // UTC day, "YYYY-MM-DD"
	LastSeenDay string
	Revoked     bool
	ThisDevice  bool
}

// Devices fetches the server's device list, adds the names and notes the IDs.
// This device comes first, then the server's order. Unlocked only.
func (s *Session) Devices(ctx context.Context) ([]Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.st.Vault()
	if v.IsLocked() {
		return nil, vault.ErrLocked
	}
	if err := s.connect(ctx); err != nil {
		return nil, err
	}
	return s.devices(ctx, v.Header().VaultID)
}

// devices is Devices with the session held and connected.
func (s *Session) devices(ctx context.Context, vaultID string) ([]Device, error) {
	var dr protocol.DevicesResponse
	if err := s.authed(ctx, func(tok string) (e error) {
		dr, e = s.c.devices(ctx, tok, vaultID)
		return e
	}); err != nil {
		return nil, userError(err)
	}
	recs, err := s.st.DeviceRecords()
	if err != nil {
		return nil, err
	}
	return s.merge(dr.Devices, recs)
}

func (s *Session) merge(list []protocol.Device, recs []vault.DeviceInfo) ([]Device, error) {
	byID := make(map[string]vault.DeviceInfo, len(recs))
	for _, r := range recs {
		if _, dup := byID[r.DeviceID]; !dup { // two records for one device: the first wins
			byID[r.DeviceID] = r
		}
	}
	hidden := hiddenDevices(list, recs, byID)
	own := s.st.DeviceID()
	out := make([]Device, 0, len(list))
	seen := make([]store.SeenDevice, 0, len(list))
	for _, d := range list {
		e := Device{DeviceID: d.DeviceID, CreatedDay: d.CreatedDay, LastSeenDay: d.LastSeenDay,
			Revoked: d.Revoked, ThisDevice: d.DeviceID == own}
		if r, ok := byID[d.DeviceID]; ok {
			e.Name, e.Platform = r.Name, r.Platform
		}
		seen = append(seen, store.SeenDevice{ID: d.DeviceID, Revoked: d.Revoked})
		if hidden[d.DeviceID] {
			continue
		}
		if e.ThisDevice {
			out = append([]Device{e}, out...)
		} else {
			out = append(out, e)
		}
	}
	if _, err := s.st.NoteDevices(seen); err != nil {
		return nil, err
	}
	return out, nil
}

// hiddenDevices returns the signed-out devices to leave out: a device record
// says so (removed, or joined again under a new ID), or a newer device has the
// same name and platform and joined when the old one was no longer in use (a new
// join after the vault was deleted, where the old ID is lost). A device that can
// still sync is never left out.
func hiddenDevices(list []protocol.Device, all []vault.DeviceInfo, recs map[string]vault.DeviceInfo) map[string]bool {
	named := map[string]bool{}
	for _, d := range all {
		for _, id := range d.Hides {
			named[id] = true
		}
	}
	out := map[string]bool{}
	for i, d := range list {
		if !d.Revoked {
			continue
		}
		if named[d.DeviceID] {
			out[d.DeviceID] = true
			continue
		}
		r := recs[d.DeviceID]
		if r.Name == "" {
			continue
		}
		for _, n := range list[i+1:] { // the server lists devices in the order they joined
			if nr := recs[n.DeviceID]; nr.Name == r.Name && nr.Platform == r.Platform && n.CreatedDay >= d.LastSeenDay {
				out[d.DeviceID] = true
				break
			}
		}
	}
	return out
}

// RevokeDevice signs another device out of sync (a signed request, no master
// password). The server ends its sessions and refuses its logins; its local copy
// stays. This device gives INVALID_ARGUMENT; an unknown one gives NOT_FOUND.
func (s *Session) RevokeDevice(ctx context.Context, deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.st.Vault()
	if v.IsLocked() {
		return vault.ErrLocked
	}
	if crypto.ValidateID(deviceID) != nil {
		return vault.NewError(vault.CodeInvalidArgument, "Invalid device ID", nil)
	}
	if deviceID == s.st.DeviceID() {
		return errOwnDevice
	}
	if err := s.connect(ctx); err != nil {
		return err
	}
	err := s.revoke(ctx, deviceID)
	if isCode(err, protocol.CodeNotFound) {
		return errNoDevice
	}
	return userError(err)
}

// revoke sends the signed request, with the session held and connected.
func (s *Session) revoke(ctx context.Context, deviceID string) error {
	v := s.st.Vault()
	id := v.Header().VaultID
	return s.authed(ctx, func(tok string) error {
		nonce, err := s.c.challenge(ctx, id)
		if err != nil {
			return err
		}
		req, err := v.SignRevokeDevice(s.origin, nonce, deviceID)
		if err != nil {
			return err
		}
		return s.c.revokeDevice(ctx, tok, id, req)
	})
}

// RenameDevice writes this device's name record ("" = no name). The next sync
// uploads it. No network; works while signed out too.
func (s *Session) RenameDevice(name, platform string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.st.SyncState()
	if err != nil {
		return err
	}
	if st.Mode != store.ModeOnline {
		return store.ErrSyncOff
	}
	return s.st.SetOwnDevice(name, platform)
}

// RemoveDevice takes a signed-out device off the list, on every device after the
// next sync. It stays signed out. No network. A device that can still sync stays
// listed.
func (s *Session) RemoveDevice(deviceID, platform string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if crypto.ValidateID(deviceID) != nil {
		return vault.NewError(vault.CodeInvalidArgument, "Invalid device ID", nil)
	}
	if deviceID == s.st.DeviceID() {
		return errOwnDevice
	}
	st, err := s.st.SyncState()
	if err != nil {
		return err
	}
	if st.Mode != store.ModeOnline {
		return store.ErrSyncOff
	}
	return s.st.HideDevice(deviceID, platform)
}

// SignOut signs this device out of sync, before its vault is deleted. Local
// data stays. Gives up soon if the server can't be reached.
func (s *Session) SignOut(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Vault().IsLocked() {
		return vault.ErrLocked
	}
	ctx, cancel := context.WithTimeout(ctx, logoutTimeout)
	defer cancel()
	if err := s.connect(ctx); err != nil {
		return err
	}
	if err := s.revoke(ctx, s.st.DeviceID()); err != nil {
		return userError(err)
	}
	_ = s.signedOut()
	return nil
}

// AckNewDevices marks every seen device as known.
func (s *Session) AckNewDevices() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.AckDevices()
}

// Rejoin is "Join again" after a sign-out. It checks the master password (the
// device may be in someone else's hands), gives the file a new device ID and
// writes the name record again, noting the old ID in it. No network: the next Sync logs in as the new
// device. Not signed out gives INVALID_ARGUMENT.
func (s *Session) Rejoin(password []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.st.Vault()
	if v.IsLocked() {
		return vault.ErrLocked
	}
	st, err := s.st.SyncState()
	if err != nil {
		return err
	}
	if st.Mode != store.ModeOnline {
		return store.ErrSyncOff
	}
	if !st.SignedOut {
		return vault.NewError(vault.CodeInvalidArgument, "This device is not signed out", nil)
	}
	if err := v.VerifyPassword(password); err != nil {
		return err
	}
	recs, err := s.st.DeviceRecords()
	if err != nil {
		return err
	}
	old := s.st.DeviceID()
	name, platform := "", ""
	for _, r := range recs {
		if r.DeviceID == old {
			name, platform = r.Name, r.Platform
			break
		}
	}
	if err := s.st.Rejoin(crypto.NewID()); err != nil {
		return err
	}
	s.dropLocked(true)
	if platform != "" {
		_ = s.st.SetOwnDevice(name, platform, old) // best effort: else no name until a rename
	}
	return nil
}
