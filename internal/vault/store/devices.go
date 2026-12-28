package store

import (
	"database/sql"
	"slices"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

// Devices: this device's own record, every device's record, the "signed out"
// flag, and the device IDs this device has seen. No network here; package sync
// merges these with the server's list.

// resetSyncFlags clears login needed, signed out, the seen device IDs and the
// kept manifest when sync is turned on or off or the device joins again.
func resetSyncFlags(tx *sql.Tx) error {
	if _, err := tx.Exec(`UPDATE sync_state SET login_needed = 0, signed_out = 0, devices_seeded = 0 WHERE id = 1`); err != nil {
		return ioErr(err)
	}
	if _, err := tx.Exec(`DELETE FROM known_devices`); err != nil {
		return ioErr(err)
	}
	return clearManifest(tx)
}

// SetSignedOut saves that another device signed this one out. Sync must be on.
// Clears login needed, since only Turn off sync or Join again can help now.
func (s *Store) SetSignedOut() error {
	return s.tx(func(tx *sql.Tx) error {
		st, err := readSyncState(tx)
		if err != nil {
			return err
		}
		if st.Mode != ModeOnline {
			return ErrSyncOff
		}
		if _, err := tx.Exec(`UPDATE sync_state SET signed_out = 1, login_needed = 0 WHERE id = 1`); err != nil {
			return ioErr(err)
		}
		return nil
	})
}

// Rejoin gives this file a new device ID after a sign-out ("Join again"): flags
// cleared and last_seq 0, so the next sync pulls everything again. Local changes
// stay dirty and are sent. Sync must be on and signed out; the caller has
// checked the master password.
func (s *Store) Rejoin(newDeviceID string) error {
	if crypto.ValidateID(newDeviceID) != nil || newDeviceID == s.deviceID {
		return vault.NewError(vault.CodeInvalidArgument, "Invalid device ID", nil)
	}
	err := s.tx(func(tx *sql.Tx) error {
		st, err := readSyncState(tx)
		if err != nil {
			return err
		}
		if st.Mode != ModeOnline {
			return ErrSyncOff
		}
		if !st.SignedOut {
			return vault.NewError(vault.CodeInvalidArgument, "This device is not signed out", nil)
		}
		if err := resetSyncFlags(tx); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE sync_state SET device_id = ?, last_seq = 0 WHERE id = 1`, newDeviceID); err != nil {
			return ioErr(err)
		}
		return nil
	})
	if err == nil {
		s.deviceID = newDeviceID
	}
	return err
}

// DeviceRecords opens every device record. Damaged rows are left out.
func (s *Store) DeviceRecords() ([]vault.DeviceInfo, error) {
	recs, _, err := s.All()
	if err != nil {
		return nil, err
	}
	var out []vault.DeviceInfo
	for _, r := range recs {
		if r.Kind == vault.RecordDevice {
			out = append(out, *r.Device)
		}
	}
	return out, nil
}

// SetOwnDevice writes this device's record: a new one the first time, else an
// edit (nothing if unchanged). One transaction; the vault must be unlocked. The
// next sync uploads it. hide are signed-out devices to leave out of every list.
func (s *Store) SetOwnDevice(name, platform string, hide ...string) error {
	if s.v.IsLocked() {
		return vault.ErrLocked
	}
	n, err := vault.NormalizeDeviceName(name)
	if err != nil {
		return err
	}
	if !vault.ValidPlatform(platform) {
		return vault.NewError(vault.CodeInvalidArgument, "Invalid platform", nil)
	}
	return s.setOwnDevice(&n, platform, hide)
}

// HideDevice adds a signed-out device to this device's record, so that no list
// shows it any more. platform is only used if there is no record yet.
func (s *Store) HideDevice(id, platform string) error {
	if s.v.IsLocked() {
		return vault.ErrLocked
	}
	return s.setOwnDevice(nil, platform, []string{id})
}

// setOwnDevice: a nil name keeps the record's name and platform.
func (s *Store) setOwnDevice(name *string, platform string, hide []string) error {
	return s.tx(func(tx *sql.Tx) error {
		own, err := s.ownDeviceRecord(tx)
		if err != nil {
			return err
		}
		var sr vault.SealedRecord
		if own == nil {
			n := ""
			if name != nil {
				n = *name
			}
			sr, err = s.v.NewDeviceRecord(s.deviceID, vault.DeviceInfo{DeviceID: s.deviceID, Name: n, Platform: platform, Hides: hide})
		} else {
			n := own.Device.Name
			if name == nil {
				platform = own.Device.Platform
			} else {
				n = *name
			}
			known := !slices.ContainsFunc(hide, func(id string) bool { return !slices.Contains(own.Device.Hides, id) })
			if known && own.Device.Name == n && own.Device.Platform == platform {
				return nil
			}
			sr, err = s.v.UpdateDeviceRecord(s.deviceID, own, n, platform, hide...)
		}
		if err != nil {
			return err
		}
		return insertRecord(tx, sr)
	})
}

// ownDeviceRecord finds the live record this device wrote for itself (nil =
// none), reading through tx. If two processes raced and made several, the
// first by ID is used.
func (s *Store) ownDeviceRecord(tx *sql.Tx) (*vault.Record, error) {
	rows, err := tx.Query(selectRecord+" WHERE deleted = 0 AND modified_by = ? ORDER BY id", s.deviceID)
	if err != nil {
		return nil, ioErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		sr, err := scanSealed(rows)
		if vault.CodeOf(err) == vault.CodeTampered {
			continue // damaged rows are never edited
		} else if err != nil {
			return nil, ioErr(err)
		}
		rec, err := s.v.OpenRecord(sr)
		if err != nil {
			if vault.CodeOf(err) == vault.CodeTampered {
				continue
			}
			return nil, err
		}
		if rec.Kind == vault.RecordDevice && rec.Device.DeviceID == s.deviceID {
			return rec, nil
		}
	}
	return nil, ioErrOrNil(rows.Err())
}

// SeenDevice is one device ID from the server's list or a device record.
type SeenDevice struct {
	ID      string
	Revoked bool // already signed out when first seen: nothing to report
}

// NoteDevices records the device IDs seen in the server's list, so a device that
// writes no record can't hide. The first list after sync is turned on is all
// known; after that, an unknown ID is new until AckDevices, unless it is this
// device or already signed out. Returns how many are not yet acknowledged.
func (s *Store) NoteDevices(seen []SeenDevice) (int, error) {
	n := 0
	err := s.tx(func(tx *sql.Tx) error {
		var seeded int
		if err := tx.QueryRow(`SELECT devices_seeded FROM sync_state WHERE id = 1`).Scan(&seeded); err != nil {
			return ioErr(err)
		}
		for _, d := range seen {
			if crypto.ValidateID(d.ID) != nil {
				continue
			}
			acked := 0
			if seeded == 0 || d.Revoked || d.ID == s.deviceID {
				acked = 1
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO known_devices (device_id, acked) VALUES (?, ?)`, d.ID, acked); err != nil {
				return ioErr(err)
			}
		}
		if _, err := tx.Exec(`UPDATE sync_state SET devices_seeded = 1 WHERE id = 1`); err != nil {
			return ioErr(err)
		}
		return tx.QueryRow(`SELECT count(*) FROM known_devices WHERE acked = 0`).Scan(&n)
	})
	return n, err
}

// NewDevices returns the device IDs not yet acknowledged, sorted.
func (s *Store) NewDevices() ([]string, error) {
	rows, err := s.db.Query(`SELECT device_id FROM known_devices WHERE acked = 0 ORDER BY device_id`)
	if err != nil {
		return nil, ioErr(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, ioErr(err)
		}
		out = append(out, id)
	}
	return out, ioErrOrNil(rows.Err())
}

// AckDevices marks every seen device ID as acknowledged.
func (s *Store) AckDevices() error {
	_, err := s.db.Exec(`UPDATE known_devices SET acked = 1 WHERE acked = 0`)
	if err != nil {
		return ioErr(err)
	}
	return nil
}
