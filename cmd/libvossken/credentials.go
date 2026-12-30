package main

import (
	"context"
	"encoding/hex"
	"path/filepath"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/internal/biorules"
	"github.com/devlancehq/vossken_core/internal/credentials"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// Credential provider calls, used by the Android autofill / credential provider
// and the Apple AutoFill extension. The Flutter app uses only the list of accounts.
// Expected outcomes (not verified, other site, …) are "status" values, not errors.
// No call returns a passkey's private key; vossken_cred_fill returns the values for
// one fill.

// credFiles are device-only files next to settings.json (absolute paths, or "").
type credFiles struct {
	AssetLinksCache string `json:"assetLinksCache,omitempty"`
	LastUsed        string `json:"lastUsed,omitempty"`
	SavedLinks      string `json:"savedLinks,omitempty"`
}

func (f credFiles) env() (credentials.Env, error) {
	for _, p := range []string{f.AssetLinksCache, f.LastUsed, f.SavedLinks} {
		if p != "" && (!filepath.IsAbs(p) || strings.ContainsRune(p, 0)) {
			return credentials.Env{}, errBadInput
		}
	}
	return credentials.Env{AssetLinksCache: f.AssetLinksCache, LastUsed: f.LastUsed, SavedLinks: f.SavedLinks,
		Now: time.Now()}, nil
}

func credCall[R any](h int64, raw []byte, run func(s *store.Store, r R, env credentials.Env) (any, error)) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		var in struct {
			credFiles
			Req R `json:"request"`
		}
		if err := strictJSON(raw, &in); err != nil {
			return nil, err
		}
		env, err := in.env()
		if err != nil {
			return nil, err
		}
		return run(s, in.Req, env)
	})
}

// apiCredCandidates → the provider's list of logins for the caller.
func apiCredCandidates(h int64, raw []byte) (any, error) {
	return credCall(h, raw, func(s *store.Store, r struct {
		Caller credentials.Caller `json:"caller"`
	}, env credentials.Env) (any, error) {
		return credentials.Candidates(s, r.Caller, env)
	})
}

// apiCredIdentities → every login's and passkey's name, for the OS's own list of
// accounts. No hidden values.
func apiCredIdentities(h int64) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) { return credentials.Identities(s) })
}

// apiCredFill → the values for one fill.
func apiCredFill(h int64, raw []byte) (any, error) {
	return credCall(h, raw, func(s *store.Store, r credentials.FillRequest, env credentials.Env) (any, error) {
		return credentials.Fill(s, r, env)
	})
}

// apiCredSaveMatches → whether a login the user signed in with is new, saved
// already, or saved with another password.
func apiCredSaveMatches(h int64, raw []byte) (any, error) {
	return credCall(h, raw, func(s *store.Store, r credentials.SaveRequest, env credentials.Env) (any, error) {
		return credentials.LoginMatches(s, r, env)
	})
}

// apiCredSave adds a login, or updates the password of a saved one.
func apiCredSave(h int64, raw []byte) (any, error) {
	return credCall(h, raw, func(s *store.Store, r credentials.SaveRequest, env credentials.Env) (any, error) {
		return credentials.SaveLogin(s, r, env)
	})
}

func apiPasskeyCreate(h int64, raw []byte) (any, error) {
	return credCall(h, raw, func(s *store.Store, r credentials.PasskeyCreateRequest, env credentials.Env) (any, error) {
		return credentials.PasskeyCreate(s, r, env)
	})
}

func apiPasskeyList(h int64, raw []byte) (any, error) {
	return credCall(h, raw, func(s *store.Store, r credentials.PasskeyListRequest, env credentials.Env) (any, error) {
		return credentials.PasskeyList(s, r, env)
	})
}

func apiPasskeyGet(h int64, raw []byte) (any, error) {
	return credCall(h, raw, func(s *store.Store, r credentials.PasskeyGetRequest, env credentials.Env) (any, error) {
		return credentials.PasskeyGet(s, r, env)
	})
}

// assetLinksFetcher is replaced in tests, which never use the network.
var assetLinksFetcher = credentials.NewFetcher

// apiAssetLinksCheck → {"verified"}. This call uses the network (Android, up to
// about 5 s), so run it off the main thread. Invalid input is INVALID_ARGUMENT;
// any other failure means verified: false.
func apiAssetLinksCheck(raw []byte) (any, error) {
	var in struct {
		CachePath string   `json:"cachePath"`
		Host      string   `json:"host"`
		Package   string   `json:"package"`
		Certs     []string `json:"certs"`
		UserAgent string   `json:"userAgent"`
	}
	if err := strictJSON(raw, &in); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(in.CachePath) || strings.ContainsRune(in.CachePath, 0) || !validUserAgent(in.UserAgent) ||
		len(in.Certs) == 0 || len(in.Certs) > 64 {
		return nil, errBadInput
	}
	certs := make([][]byte, 0, len(in.Certs))
	for _, c := range in.Certs {
		b, err := hex.DecodeString(c)
		if err != nil || len(b) != 32 {
			return nil, errBadInput
		}
		certs = append(certs, b)
	}
	ok := credentials.AssetLinksCheck(context.Background(), in.CachePath, in.Host, in.Package, certs, time.Now(),
		assetLinksFetcher(in.UserAgent))
	return map[string]any{"verified": ok}, nil
}

// validUserAgent accepts exactly "Vossken/<short version>".
func validUserAgent(ua string) bool {
	v, ok := strings.CutPrefix(ua, "Vossken/")
	if !ok || v == "" || len(v) > 32 {
		return false
	}
	for _, r := range v {
		if (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '.' && r != '-' && r != '+' {
			return false
		}
	}
	return true
}

// apiBioRules applies the biometric-unlock rules for the provider's native
// sheets (same file and rules as the app). op "gate" → {gate, reason}; the other
// ops record an event → {}.
func apiBioRules(raw []byte) (any, error) {
	var in struct {
		Op        string `json:"op"`
		StatePath string `json:"statePath"`
		Enabled   bool   `json:"enabled"`
		Available bool   `json:"available"`
		BootMs    int64  `json:"bootMs"`
		NowMs     int64  `json:"nowMs"`
	}
	if err := strictJSON(raw, &in); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(in.StatePath) || strings.ContainsRune(in.StatePath, 0) {
		return nil, errBadInput
	}
	switch in.Op {
	case "gate":
		g, r := biorules.Gate(in.StatePath, in.Enabled, in.Available, in.BootMs, in.NowMs)
		return map[string]any{"gate": g, "reason": r}, nil
	case "passwordUnlock":
		return nil, ioIf(biorules.PasswordUnlock(in.StatePath, in.Enabled, in.BootMs, in.NowMs))
	case "lockout":
		return nil, ioIf(biorules.Lockout(in.StatePath))
	case "changed":
		return nil, ioIf(biorules.Changed(in.StatePath, in.BootMs, in.NowMs))
	}
	return nil, errBadInput
}

func ioIf(err error) error {
	if err != nil {
		return vault.NewError(vault.CodeIOError, "The file could not be written", nil)
	}
	return nil
}
