package main

import (
	"context"
	stdsync "sync"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
	vsync "github.com/devlancehq/vossken_core/internal/sync"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// Sync calls: thin wrappers around internal/sync.
//
// The app keeps the refresh token in the Keychain / Keystore, never in the vault
// file. It goes in as a buffer and comes back in the "refreshToken" of every call
// that can rotate it ("" means the device logs in with its login key next time).
// Calls block, bounded by the transport timeouts and syncTimeout.

const syncTimeout = 10 * time.Minute

// sessions holds one sync session per open handle. Lock drops its access token
// and connection; close drops the session.
var sessions stdsync.Map

func sessionOf(h int64, s *store.Store) *vsync.Session {
	if v, ok := sessions.Load(h); ok {
		return v.(*vsync.Session)
	}
	v, _ := sessions.LoadOrStore(h, vsync.NewSession(s))
	return v.(*vsync.Session)
}

func forgetSession(h int64, drop bool) {
	if v, ok := sessions.Load(h); ok {
		v.(*vsync.Session).Forget()
	}
	if drop {
		sessions.Delete(h)
	}
}

func syncCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), syncTimeout)
}

// apiSyncCheckServer(url, pin) → {"origin", "pin", "api"}. Checks the address,
// pin and API version; sends nothing about any vault.
func apiSyncCheckServer(url, pin string) (any, error) {
	ctx, cancel := syncCtx()
	defer cancel()
	srv, err := vsync.CheckServer(ctx, url, pin)
	if err != nil {
		return nil, err
	}
	return map[string]any{"origin": srv.Origin, "pin": srv.Pin, "api": srv.API}, nil
}

// apiSyncEnable(h, url, pin, invite) → {"refreshToken"}: turns sync on for an
// unlocked vault. The invite is only needed for a vault the server doesn't have yet.
func apiSyncEnable(h int64, url, pin, invite string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		ctx, cancel := syncCtx()
		defer cancel()
		sess := sessionOf(h, s)
		if err := sess.Enable(ctx, url, pin, invite); err != nil {
			return nil, err
		}
		return map[string]any{"refreshToken": sess.RefreshToken()}, nil
	})
}

// apiSyncJoin(path, url, pin, vaultId, password, secretKey) → {"handle",
// "refreshToken"}: creates a new vault file from the server, open and unlocked.
func apiSyncJoin(path, url, pin, vaultID string, password, secretKey []byte) (any, error) {
	raw, err := crypto.ParseSecretKey(secretKey) // typos are reported before any network call
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(raw)
	ctx, cancel := syncCtx()
	defer cancel()
	st, sess, err := vsync.Join(ctx, path, url, pin, vaultID, password, raw)
	if err != nil {
		return nil, err
	}
	h := register(st)
	sessions.Store(h, sess)
	return map[string]any{"handle": h, "refreshToken": sess.RefreshToken()}, nil
}

// apiSyncNow(h, refreshToken) → result counts + {"refreshToken"}. Unlocked vault.
// withheld and rolledBack above 0 mean the server hid changes or sent older
// versions: warn the user. This device's data is unaffected.
func apiSyncNow(h int64, refreshToken []byte) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		ctx, cancel := syncCtx()
		defer cancel()
		sess := sessionOf(h, s)
		sess.UseRefreshToken(string(refreshToken))
		r, err := sess.Sync(ctx)
		if err != nil {
			return nil, err
		}
		p := r.Pulled
		return map[string]any{
			"added": p.Added, "updated": p.Updated, "deleted": p.Deleted, "conflictCopies": p.ConflictCopies,
			"editBeatDelete": p.EditBeatDelete, "repaired": p.Repaired, "skipped": p.Skipped,
			"quarantined": p.Quarantined, "pushed": r.Pushed, "pending": r.Pending, "serverReset": r.ServerReset,
			"withheld": r.Withheld, "rolledBack": p.RolledBack,
			"refreshToken": sess.RefreshToken(),
		}, nil
	})
}

// apiSyncStatus(h) → {"on", "origin", "pin", "lastSeq", "pending", "quarantined",
// "loginNeeded", "signedOut", "newDevices"}. No network, works while locked.
// loginNeeded: a sync was refused and the user must sign in again.
// signedOut: another device signed this one out.
// newDevices: devices not yet acknowledged.
func apiSyncStatus(h int64) (any, error) {
	return with(h, func(s *store.Store) (any, error) {
		st, err := sessionOf(h, s).Status()
		if err != nil {
			return nil, err
		}
		return map[string]any{"on": st.On, "origin": st.Origin, "pin": st.Pin, "lastSeq": st.LastSeq,
			"pending": st.Pending, "quarantined": st.Quarantined, "loginNeeded": st.LoginNeeded,
			"signedOut": st.SignedOut, "newDevices": st.NewDevices}, nil
	})
}

// apiSyncDisable(h, deleteFromServer) → {}. Deleting needs the vault unlocked
// and the server reachable; just turning off needs neither.
func apiSyncDisable(h int64, deleteFromServer bool) (any, error) {
	return with(h, func(s *store.Store) (any, error) {
		ctx, cancel := syncCtx()
		defer cancel()
		return nil, sessionOf(h, s).Disable(ctx, deleteFromServer)
	})
}

// apiSyncSetPin(h, pin) → {}: saved only if the server presents that pin.
func apiSyncSetPin(h int64, pin string) (any, error) {
	return with(h, func(s *store.Store) (any, error) {
		ctx, cancel := syncCtx()
		defer cancel()
		return nil, sessionOf(h, s).SetPin(ctx, pin)
	})
}

// apiSyncRelogin(h, password, secretKey) → {"refreshToken", "damaged"} after the
// password was changed on another device. secretKey may be empty while unlocked;
// a locked vault needs it and is unlocked by this call.
func apiSyncRelogin(h int64, password, secretKey []byte) (any, error) {
	return with(h, func(s *store.Store) (any, error) {
		var raw []byte
		if len(secretKey) > 0 {
			var err error
			if raw, err = crypto.ParseSecretKey(secretKey); err != nil {
				return nil, err
			}
			defer crypto.Wipe(raw)
		} else if s.Vault().IsLocked() {
			return nil, vault.NewError(vault.CodeInvalidArgument, "The Secret Key is needed", nil)
		}
		ctx, cancel := syncCtx()
		defer cancel()
		sess := sessionOf(h, s)
		if err := sess.Relogin(ctx, password, raw); err != nil {
			return nil, err
		}
		d, err := damagedOf(s)
		if err != nil {
			return nil, err
		}
		out := d.(map[string]any)
		out["refreshToken"] = sess.RefreshToken()
		return out, nil
	})
}

// changePassword publishes the new header to the server first if sync is on.
// The app runs vossken_sync_now next, which returns the new refresh token.
func changePassword(h int64, s *store.Store, password []byte) error {
	st, err := s.SyncState()
	if err != nil {
		return err
	}
	if st.Mode != store.ModeOnline {
		return s.ChangePassword(password)
	}
	ctx, cancel := syncCtx()
	defer cancel()
	return sessionOf(h, s).ChangePassword(ctx, password)
}

// Devices

// apiSyncDevices(h, refreshToken) → {"devices": [{"deviceId", "name", "platform",
// "createdDay", "lastSeenDay", "revoked", "thisDevice"}], "refreshToken"}, this
// device first. name and platform are null when unknown. A signed-out device that
// joined again is listed once, under its new ID; a removed one not at all.
func apiSyncDevices(h int64, refreshToken []byte) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		ctx, cancel := syncCtx()
		defer cancel()
		sess := sessionOf(h, s)
		sess.UseRefreshToken(string(refreshToken))
		ds, err := sess.Devices(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, len(ds))
		for i, d := range ds {
			out[i] = map[string]any{"deviceId": d.DeviceID, "name": nullable(d.Name), "platform": nullable(d.Platform),
				"createdDay": d.CreatedDay, "lastSeenDay": d.LastSeenDay, "revoked": d.Revoked, "thisDevice": d.ThisDevice}
		}
		return map[string]any{"devices": out, "refreshToken": sess.RefreshToken()}, nil
	})
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// apiSyncRevokeDevice(h, deviceId, refreshToken) → {"refreshToken"}: signs
// another device out of sync. Revoking this device is INVALID_ARGUMENT.
func apiSyncRevokeDevice(h int64, deviceID string, refreshToken []byte) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		ctx, cancel := syncCtx()
		defer cancel()
		sess := sessionOf(h, s)
		sess.UseRefreshToken(string(refreshToken))
		if err := sess.RevokeDevice(ctx, deviceID); err != nil {
			return nil, err
		}
		return map[string]any{"refreshToken": sess.RefreshToken()}, nil
	})
}

// apiSyncRenameDevice(h, name, platform) → {}: sets this device's name ("" = none).
// The next sync uploads it.
func apiSyncRenameDevice(h int64, name, platform string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		return nil, sessionOf(h, s).RenameDevice(name, platform)
	})
}

// apiSyncRemoveDevice(h, deviceId, platform) → {}: takes a signed-out device off
// the list. It stays signed out. The next sync tells the other devices. platform
// is this device's own.
func apiSyncRemoveDevice(h int64, deviceID, platform string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		return nil, sessionOf(h, s).RemoveDevice(deviceID, platform)
	})
}

// apiSyncSignOut(h) → {}: signs this device itself out of sync, before the app
// deletes the vault file. Takes a few seconds at most.
func apiSyncSignOut(h int64) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		ctx, cancel := syncCtx()
		defer cancel()
		return nil, sessionOf(h, s).SignOut(ctx)
	})
}

// apiSyncAckDevices(h) → {}: marks every seen device as known. No network.
func apiSyncAckDevices(h int64) (any, error) {
	return with(h, func(s *store.Store) (any, error) {
		return nil, sessionOf(h, s).AckNewDevices()
	})
}

// apiSyncRejoin(h, password) → {}: "Join again" after a sign-out. Checks the
// password, gives this device a new ID and writes its name again. The app drops
// its old refresh token and runs vossken_sync_now next.
func apiSyncRejoin(h int64, password []byte) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		return nil, sessionOf(h, s).Rejoin(password)
	})
}
