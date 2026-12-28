package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-sqlite3"

	"github.com/devlancehq/vossken_core/internal/backup"
	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// ABIVersion changes with any incompatible change to a signature or JSON shape;
// the app refuses a library with another ABI.
const ABIVersion = 1

// version is the release this library was built for, such as "1.2.0-beta.1".
// scripts/build-libs.sh sets it from the release tag; other builds say "dev".
var version = "dev"

// Envelope, errors, panics

type envelope struct {
	OK    bool      `json:"ok"`
	Data  any       `json:"data,omitempty"`
	Error *apiError `json:"error,omitempty"`
}

type apiError struct {
	Code    vault.Code `json:"code"`
	Message string     `json:"message"`
}

var (
	errBadInput      = vault.NewError(vault.CodeInvalidArgument, "Invalid input", nil)
	errInvalidHandle = vault.NewError(vault.CodeInvalidHandle, "This vault is not open", nil)
)

const panicMessage = "Internal error"

// fixedMessages is the text for each code when an error has no user-safe message of its own.
var fixedMessages = map[vault.Code]string{
	vault.CodeInvalidHandle:   "This vault is not open",
	vault.CodeInvalidArgument: "Invalid input",
	vault.CodeLocked:          "The vault is locked",
	vault.CodeWrongPassword:   "The password or Secret Key is wrong",
	vault.CodeTampered:        "The vault data was changed outside Vossken or is damaged",
	vault.CodeNotFound:        "The entry was not found",
	vault.CodeIOError:         "The vault file could not be read or written",
	vault.CodeInternal:        panicMessage,
	vault.CodeConflict:        "This entry was changed elsewhere. Reload and try again.",

	vault.CodeServerIdentityChanged: "The server's identity doesn't match its pin",
	vault.CodeNetwork:               "Can't reach the server. Check the address and your connection.",
	vault.CodeServerUnsupported:     "This server needs another Vossken version",
	vault.CodeServerError:           "Something went wrong on the server. Try again later.",
	vault.CodeSignUpNotAllowed:      "This invite can't be used. Ask the server's owner for a new one.",
	vault.CodeQuotaExceeded:         "The vault is full on the server",
	vault.CodeTooManyRequests:       "Too many attempts. Try again later.",
	vault.CodeLoginNeeded:           "Enter your master password to sync again",
	vault.CodeSyncOff:               "Sync is off for this vault",
	vault.CodeSignedOut:             "This device was signed out of sync",
}

// toAPIError maps an error to a code and a fixed, user-safe message. Only
// messages written as constants in this codebase are passed through; anything
// else (I/O, SQLite, JSON) could contain paths or input, so it gets the code's
// fixed text.
func toAPIError(err error) *apiError {
	code := vault.CodeOf(err)
	var ve *vault.Error
	switch {
	case errors.As(err, &ve):
		return &apiError{Code: ve.Code, Message: ve.Msg}
	case errors.Is(err, crypto.ErrNeedsNewerVersion):
		return &apiError{Code: vault.CodeInvalidArgument, Message: "This Secret Key needs a newer Vossken version"}
	case errors.Is(err, crypto.ErrInvalidArgument):
		if msg, ok := strings.CutPrefix(err.Error(), crypto.ErrInvalidArgument.Error()+": "); ok {
			return &apiError{Code: vault.CodeInvalidArgument, Message: msg}
		}
	}
	return &apiError{Code: code, Message: fixedMessages[code]}
}

// call runs fn and builds the envelope. A panic becomes INTERNAL with a fixed
// message; its value and stack are dropped because they could hold secrets.
func call(fn func() (any, error)) (out []byte) {
	defer func() {
		if recover() != nil {
			out = encode(envelope{Error: &apiError{Code: vault.CodeInternal, Message: panicMessage}})
		}
	}()
	data, err := fn()
	if err != nil {
		return encode(envelope{Error: toAPIError(err)})
	}
	if data == nil {
		data = struct{}{}
	}
	return encode(envelope{OK: true, Data: data})
}

func encode(e envelope) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		b.Reset()
		b.WriteString(`{"ok":false,"error":{"code":"INTERNAL","message":"` + panicMessage + `"}}`)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// Handles are never reused and are safe to use from several threads.

type entry struct {
	mu     sync.RWMutex // RLock for calls, Lock only for close
	s      *store.Store
	closed bool
}

var reg = struct {
	sync.Mutex
	next int64
	m    map[int64]*entry
}{m: map[int64]*entry{}}

func register(s *store.Store) int64 {
	reg.Lock()
	defer reg.Unlock()
	reg.next++
	h := reg.next
	reg.m[h] = &entry{s: s}
	return h
}

// with runs fn on the store behind handle h (vault and store do their own locking).
func with(h int64, fn func(s *store.Store) (any, error)) (any, error) {
	reg.Lock()
	e := reg.m[h]
	reg.Unlock()
	if e == nil {
		return nil, errInvalidHandle
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return nil, errInvalidHandle
	}
	return fn(e.s)
}

// unlocked is like with, but the vault must be unlocked.
func unlocked(h int64, fn func(s *store.Store) (any, error)) (any, error) {
	return with(h, func(s *store.Store) (any, error) {
		if s.Vault().IsLocked() {
			return nil, vault.ErrLocked
		}
		return fn(s)
	})
}

// Lifecycle

func apiVersion() (any, error) {
	v, _, _ := sqlite3.Version()
	return map[string]any{"version": version, "abi": ABIVersion, "format": store.LatestFormat(), "kdf": crypto.KDFAlgArgon2id,
		"aead": "xchacha20poly1305", "sqlite": v}, nil
}

// apiCreate → {"handle", "secretKey": "V1-…"}, unlocked. This is the only time
// the Secret Key is returned; the app stores it in the Keychain / Keystore.
func apiCreate(path string, password []byte) (any, error) {
	s, sk, err := store.Create(path, password)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(sk)
	display, err := crypto.FormatSecretKey(sk)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	defer crypto.Wipe(display)
	// Known limit: the JSON encoder makes a string copy that can't be wiped.
	return map[string]any{"handle": register(s), "secretKey": string(display)}, nil
}

// apiOpen → {"handle"} (locked).
func apiOpen(path string) (any, error) {
	s, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	return map[string]any{"handle": register(s)}, nil
}

// apiStatus → {"locked", "vaultId", "deviceId", "changeMark"}. changeMark moves
// when another process wrote to the vault file since this handle's last status
// call, so the app knows when to reload. Its own writes don't move it.
func apiStatus(h int64) (any, error) {
	return with(h, func(s *store.Store) (any, error) {
		mark, err := s.ChangeMark()
		if err != nil {
			return nil, err
		}
		return map[string]any{"locked": s.Vault().IsLocked(), "vaultId": s.Vault().Header().VaultID,
			"deviceId": s.DeviceID(), "changeMark": mark}, nil
	})
}

// apiUnlock → {"damaged": [ids]}: records that failed to open.
func apiUnlock(h int64, password, secretKey []byte) (any, error) {
	return with(h, func(s *store.Store) (any, error) {
		raw, err := crypto.ParseSecretKey(secretKey) // typos are reported before Argon2id
		if err != nil {
			return nil, err
		}
		defer crypto.Wipe(raw)
		if err := s.Unlock(password, raw); err != nil {
			return nil, err
		}
		return damagedOf(s)
	})
}

func damagedOf(s *store.Store) (any, error) {
	_, damaged, err := s.All()
	if err != nil {
		return nil, err
	}
	if damaged == nil {
		damaged = []string{}
	}
	return map[string]any{"damaged": damaged}, nil
}

// apiLock never waits for a running unlock / password change.
func apiLock(h int64) (any, error) {
	restorable.Delete(h)
	forgetSession(h, false) // the refresh token stays with the app
	return with(h, func(s *store.Store) (any, error) { s.Lock(); return nil, nil })
}

// apiClose locks and closes; the handle number is never used again.
func apiClose(h int64) (any, error) {
	restorable.Delete(h)
	forgetSession(h, true)
	reg.Lock()
	e := reg.m[h]
	delete(reg.m, h)
	reg.Unlock()
	if e == nil {
		return nil, errInvalidHandle
	}
	e.s.Lock() // wipe keys now, even if a call is still running
	e.mu.Lock()
	defer e.mu.Unlock()
	e.closed = true
	if err := e.s.Close(); err != nil {
		return nil, err
	}
	return nil, nil
}

func apiDamaged(h int64) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) { return damagedOf(s) })
}

func apiVerifyPassword(h int64, password []byte) (any, error) {
	return with(h, func(s *store.Store) (any, error) { return nil, s.Vault().VerifyPassword(password) })
}

// apiBiometricKey checks the password and returns the master key for biometric
// unlock. The export writes it into the caller's buffer, never into JSON.
func apiBiometricKey(h int64, password []byte) ([]byte, error) {
	var key []byte
	_, err := with(h, func(s *store.Store) (any, error) {
		k, err := s.Vault().BiometricKey(password)
		key = k
		return nil, err
	})
	return key, err
}

// apiUnlockWithMasterKey → {"damaged": [ids]}. An outdated key gives
// WRONG_PASSWORD; the app then deletes its copy and asks for the password.
func apiUnlockWithMasterKey(h int64, masterKey, secretKey []byte) (any, error) {
	return with(h, func(s *store.Store) (any, error) {
		raw, err := crypto.ParseSecretKey(secretKey)
		if err != nil {
			return nil, err
		}
		defer crypto.Wipe(raw)
		if err := s.UnlockWithMasterKey(masterKey, raw); err != nil {
			return nil, err
		}
		return damagedOf(s)
	})
}

func apiChangePassword(h int64, password []byte) (any, error) {
	return with(h, func(s *store.Store) (any, error) { return nil, changePassword(h, s, password) })
}

// apiGeneratePassword(options JSON) → {"password"}. Without "mode" the options
// describe a random password.
func apiGeneratePassword(opts []byte) (any, error) {
	var o vault.PasswordOptions
	if err := strictJSON(opts, &o); err != nil {
		return nil, err
	}
	pw, err := vault.GeneratePassword(o)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(pw)
	return map[string]any{"password": string(pw)}, nil
}

// strictJSON refuses unknown keys and trailing data. The decoder error is never
// shown because it can quote the input.
func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.More() {
		return errBadInput
	}
	return nil
}

// Items

func apiAddItem(h int64, raw []byte) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		in, err := parseItemInput(raw)
		if err != nil {
			return nil, err
		}
		if len(in.RemoveReadOnly) > 0 { // a new item has nothing to remove
			return nil, errBadInput
		}
		it, err := in.toItem(nil)
		if err != nil {
			return nil, err
		}
		id, err := s.AddItem(it)
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": id}, nil
	})
}

// apiUpdateItem updates an item if it still has revision rev. Reading, checking
// and writing happen in one transaction, and "keep" values come from that same
// read. If the item changed in between: CONFLICT, nothing written.
func apiUpdateItem(h int64, id, rev string, raw []byte) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		in, err := parseItemInput(raw)
		if err != nil {
			return nil, err
		}
		return nil, s.UpdateItemRemoving(id, rev, in.RemoveReadOnly, in.toItem)
	})
}

// apiDuplicateItem copies an item inside the core, so no value crosses the API,
// → {"id", "skippedPasskeys", "skippedUnknown"}. Passkeys and unknown fields are
// not copied. name is the copy's name, chosen and translated by the app.
func apiDuplicateItem(h int64, id, name string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		newID, skips, err := s.DuplicateItem(id, name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": newID, "skippedPasskeys": skips.Passkeys, "skippedUnknown": skips.Unknown}, nil
	})
}

func apiDeleteItem(h int64, id, rev string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) { return nil, s.DeleteItem(id, rev) })
}

// apiGetItem → the item view (itemView) with visible values only. Hidden values
// come only from vossken_reveal / vossken_copy.
func apiGetItem(h int64, id string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		rec, err := s.Get(id)
		if err != nil {
			return nil, err
		}
		switch rec.Kind {
		case vault.RecordTombstone:
			return nil, vault.ErrRecordDeleted
		case vault.RecordFolder:
			return nil, vault.ErrWrongRecordKind
		case vault.RecordUnsupported:
			return itemView{ID: id, Rev: vault.Rev(rec), Unsupported: true, Icon: vault.IconLabel, Fields: []fieldView{}}, nil
		}
		return viewOf(rec), nil
	})
}

func findField(s *store.Store, itemID, fieldID string) (vault.Field, error) {
	rec, err := s.Get(itemID)
	if err != nil {
		return vault.Field{}, err
	}
	if rec.Kind != vault.RecordItem {
		return vault.Field{}, vault.ErrNotFound
	}
	for _, f := range rec.Item.Fields {
		if f.ID == fieldID && fieldID != "" {
			return f, nil
		}
	}
	return vault.Field{}, vault.ErrNotFound
}

// apiPart → {"value"} for one part, if the policy allows revealing or copying it.
func apiPart(h int64, itemID, fieldID, part string, forCopy bool) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		f, err := findField(s, itemID, fieldID)
		if err != nil {
			return nil, err
		}
		var v string
		if forCopy {
			v, err = f.Copy(part)
		} else {
			v, err = f.Reveal(part)
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"value": v}, nil
	})
}

// apiTOTPCode → {"code", "remaining"}, with remaining in seconds.
func apiTOTPCode(h int64, itemID, fieldID string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		f, err := findField(s, itemID, fieldID)
		if err != nil {
			return nil, err
		}
		if f.TOTP == nil {
			return nil, vault.ErrWrongRecordKind
		}
		code, remaining, err := f.TOTP.Code(time.Now())
		if err != nil {
			return nil, err
		}
		return map[string]any{"code": code, "remaining": remaining}, nil
	})
}

// apiTOTPPreview → {"code", "remaining"} for a 2FA value that isn't saved yet (a
// setup key or an otpauth:// URI). It touches no vault.
func apiTOTPPreview(value []byte) (any, error) {
	// Known limit: the parser works on a string copy.
	code, remaining, err := vault.PreviewTOTP(string(value), time.Now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"code": code, "remaining": remaining}, nil
}

// Folders, lists, search: summaries only, never hidden values

type folderView struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	ParentID *string `json:"parentId"`
	Depth    int     `json:"depth"`
	Items    int     `json:"items"`
	AllItems int     `json:"allItems"`
	Rev      string  `json:"rev"`
}

// summaryView is one list or search row. Times are fixed-width UTC, so they sort
// as plain strings; null when unknown.
type summaryView struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Subtitle    string  `json:"subtitle"`
	Unsupported bool    `json:"unsupported"`
	Rev         string  `json:"rev"`
	Icon        *string `json:"icon"` // null for unsupported records
	CreatedAt   *string `json:"createdAt"`
	ModifiedAt  *string `json:"modifiedAt"`
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func summary(s vault.ItemSummary) summaryView {
	return summaryView{s.ID, s.Name, s.Subtitle, s.Unsupported, s.Rev, nullIfEmpty(s.Icon),
		nullIfEmpty(s.CreatedAt), nullIfEmpty(s.ModifiedAt)}
}

func summaries(in []vault.ItemSummary) []summaryView {
	out := make([]summaryView, 0, len(in))
	for _, s := range in {
		out = append(out, summary(s))
	}
	return out
}

// searchView is a summaryView with the field that matched.
type searchView struct {
	summaryView
	Match *matchView `json:"match"` // null when the name alone matches
}

// matchView never contains a hidden value.
type matchView struct {
	Label  string  `json:"label"`
	Text   *string `json:"text"`   // the visible value around the match; null if only the label matched
	Hidden bool    `json:"hidden"` // the field holds a hidden value
}

func searchResults(in []vault.SearchResult) []searchView {
	out := make([]searchView, 0, len(in))
	for _, r := range in {
		v := searchView{summaryView: summary(r.ItemSummary)}
		if m := r.Match; m != nil {
			v.Match = &matchView{m.Label, nullIfEmpty(m.Excerpt), m.Hidden}
		}
		out = append(out, v)
	}
	return out
}

func apiListTree(h int64) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		t, _, err := s.Tree()
		if err != nil {
			return nil, err
		}
		out := []folderView{}
		for _, f := range t.ListTree() {
			out = append(out, folderView{f.ID, f.Name, f.ParentID, f.Depth, f.Items, f.AllItems, f.Rev})
		}
		return map[string]any{"folders": out}, nil
	})
}

func apiListItems(h int64, folderID *string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		t, _, err := s.Tree()
		if err != nil {
			return nil, err
		}
		items, err := t.ListItems(folderID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": summaries(items)}, nil
	})
}

func apiSearch(h int64, query []byte) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		t, _, err := s.Tree()
		if err != nil {
			return nil, err
		}
		return map[string]any{"items": searchResults(t.Search(string(query)))}, nil
	})
}

func apiAddFolder(h int64, name string, parentID *string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		id, err := s.AddFolder(name, parentID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": id}, nil
	})
}

func apiRenameFolder(h int64, id, rev, name string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) { return nil, s.RenameFolder(id, rev, name) })
}

func apiMove(h int64, id, rev string, parentID *string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) { return nil, s.Move(id, rev, parentID) })
}

func countsView(c vault.DeleteCounts) map[string]any {
	return map[string]any{"folders": c.Folders, "items": c.Items}
}

func apiFolderStats(h int64, id string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		t, _, err := s.Tree()
		if err != nil {
			return nil, err
		}
		c, err := t.FolderStats(id)
		if err != nil {
			return nil, err
		}
		return countsView(c), nil
	})
}

func apiDeleteFolder(h int64, id string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		c, err := s.DeleteFolder(id)
		if err != nil {
			return nil, err
		}
		return countsView(c), nil
	})
}

// Multi-select

// maxSelection bounds the JSON input; it is not a UI limit.
const maxSelection = 100_000

// parseIDs reads a JSON array of record IDs; the vault checks them.
func parseIDs(raw string) ([]string, error) {
	var ids []string
	if strictJSON([]byte(raw), &ids) != nil || ids == nil || len(ids) > maxSelection {
		return nil, errBadInput
	}
	return ids, nil
}

// apiMoveRecords → {"folders", "items"}: moves the selection into target (nil =
// top level). All or nothing.
func apiMoveRecords(h int64, raw string, target *string) (any, error) {
	ids, err := parseIDs(raw)
	if err != nil {
		return nil, err
	}
	return unlocked(h, func(s *store.Store) (any, error) {
		c, err := s.MoveRecords(ids, target)
		if err != nil {
			return nil, err
		}
		return map[string]any{"folders": c.Folders, "items": c.Items}, nil
	})
}

func selectionView(c vault.SelectionCounts) map[string]any {
	return map[string]any{"folders": c.Folders, "folderNames": c.FolderNames, "subfolders": c.Subfolders,
		"items": c.Items, "itemsInside": c.ItemsInside}
}

// apiDeletePreview → {"folders", "folderNames", "subfolders", "items",
// "itemsInside"}: what apiDeleteRecords would remove. Writes nothing.
func apiDeletePreview(h int64, raw string) (any, error) {
	ids, err := parseIDs(raw)
	if err != nil {
		return nil, err
	}
	return unlocked(h, func(s *store.Store) (any, error) {
		c, err := s.DeletePreview(ids)
		if err != nil {
			return nil, err
		}
		return selectionView(c), nil
	})
}

// apiDeleteRecords deletes the selection and everything inside selected folders.
// All or nothing.
func apiDeleteRecords(h int64, raw string) (any, error) {
	ids, err := parseIDs(raw)
	if err != nil {
		return nil, err
	}
	return unlocked(h, func(s *store.Store) (any, error) {
		c, err := s.DeleteRecords(ids)
		if err != nil {
			return nil, err
		}
		return selectionView(c), nil
	})
}

// Backup

// apiExport → {"records", "damaged": [ids not exported]}.
func apiExport(h int64, path string) (any, error) {
	return unlocked(h, func(s *store.Store) (any, error) {
		res, err := backup.Export(s, path)
		if err != nil {
			return nil, err
		}
		if res.Damaged == nil {
			res.Damaged = []string{}
		}
		return map[string]any{"records": res.Records, "damaged": res.Damaged}, nil
	})
}

func resultView(r backup.Result) map[string]any {
	ids := r.SkippedIDs
	if ids == nil {
		ids = []string{}
	}
	return map[string]any{"added": r.Added, "updated": r.Updated, "deleted": r.Deleted,
		"conflicts": r.Conflicts, "skipped": r.Skipped, "skippedIds": ids,
		"skippedReasons": map[string]any{"unreadable": r.SkippedUnreadable,
			"damagedHere": r.SkippedDamagedHere, "unsupported": r.SkippedUnsupported},
		"unchanged": r.Unchanged, "keptNewer": r.KeptNewer,
		"deletedHere": map[string]any{"items": r.DeletedHereItems, "folders": r.DeletedHereFolders}}
}

// apiRestore → {"handle" (unlocked), "result"}.
func apiRestore(vaultPath, backupPath string, password, secretKey []byte) (any, error) {
	raw, err := crypto.ParseSecretKey(secretKey)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(raw)
	s, res, err := backup.Restore(vaultPath, backupPath, password, raw)
	if err != nil {
		return nil, err
	}
	return map[string]any{"handle": register(s), "result": resultView(res)}, nil
}

// importProgress maps a handle to the progress of its running import.
var importProgress sync.Map

// restorable maps a handle to the records its last same-vault Merge deleted, so
// they can be brought back. Cleared by the next import, by
// vossken_import_restore_deleted, and on lock or close.
var restorable sync.Map

// apiImport(mode "merge" | "replace") → result counts. Progress is available
// from vossken_import_progress while it runs.
func apiImport(h int64, backupPath string, password, secretKey []byte, mode string) (any, error) {
	m := map[string]backup.Mode{"merge": backup.Merge, "replace": backup.Replace}
	md, ok := m[mode]
	if !ok {
		return nil, errBadInput
	}
	return unlocked(h, func(s *store.Store) (any, error) {
		raw, err := crypto.ParseSecretKey(secretKey)
		if err != nil {
			return nil, err
		}
		defer crypto.Wipe(raw)
		restorable.Delete(h)
		prog := &backup.Progress{}
		importProgress.Store(h, prog)
		defer importProgress.CompareAndDelete(h, prog)
		res, err := backup.ImportWithProgress(s, backupPath, password, raw, md, prog)
		if err != nil {
			return nil, err
		}
		if res.Restorable.Len() > 0 {
			restorable.Store(h, res.Restorable)
		}
		return resultView(res), nil
	})
}

// apiImportRestoreDeleted(action "restore" | "discard") acts on the records the
// last same-vault Merge deleted: "restore" brings them back as new edits,
// "discard" forgets them. Needs no password (the list holds only this vault's
// sealed rows).
func apiImportRestoreDeleted(h int64, action string) (any, error) {
	if action != "restore" && action != "discard" {
		return nil, errBadInput
	}
	v, _ := restorable.LoadAndDelete(h)
	if action == "discard" {
		return with(h, func(*store.Store) (any, error) { return nil, nil })
	}
	return unlocked(h, func(s *store.Store) (any, error) {
		r, _ := v.(*backup.Restorable)
		res, err := backup.RestoreDeleted(s, r)
		if err != nil {
			return nil, err
		}
		return resultView(res), nil
	})
}

var phaseNames = map[backup.Phase]string{backup.PhaseIdle: "idle", backup.PhaseOpening: "opening",
	backup.PhaseChecking: "checking", backup.PhaseWriting: "writing"}

// apiImportProgress → {"active", "phase", "done", "total"} of the running
// import. Safe to call from another thread.
func apiImportProgress(h int64) (any, error) {
	return with(h, func(*store.Store) (any, error) {
		v, ok := importProgress.Load(h)
		if !ok {
			return map[string]any{"active": false, "phase": "idle", "done": 0, "total": 0}, nil
		}
		ph, done, total := v.(*backup.Progress).Snapshot()
		return map[string]any{"active": true, "phase": phaseNames[ph], "done": done, "total": total}, nil
	})
}

// apiBackupInfo → {"exportedAt", "sameVault", "bytes"} from the backup's
// unencrypted outer layer, without any key. Only the import itself proves that a
// backup really is from this vault. Handle 0 checks a backup on a device without
// a vault; sameVault is false then.
func apiBackupInfo(h int64, backupPath string) (any, error) {
	read := func(vaultID string) (any, error) {
		info, err := backup.ReadInfo(backupPath, vaultID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"exportedAt": info.ExportedAt, "sameVault": info.SameVaultID,
			"bytes": info.Bytes}, nil
	}
	if h == 0 {
		return read("")
	}
	return with(h, func(s *store.Store) (any, error) {
		return read(s.Vault().Header().VaultID)
	})
}
