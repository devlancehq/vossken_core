package importer

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// Format is the source app's export format.
type Format string

const (
	FormatChrome    Format = "chrome-csv" // Chrome, Edge, Brave
	FormatFirefox   Format = "firefox-csv"
	FormatApple     Format = "apple-csv" // Apple Passwords (macOS / iOS)
	FormatBitwarden Format = "bitwarden-json"
	FormatGeneric   Format = "generic-csv"
	FormatSafari    Format = "safari" // Safari's ZIP, or the passwords CSV in it
	// FormatReceived is data another app sent through the system, never a file.
	FormatReceived Format = "received"
)

// appNames is the app's name in the folder name and in format errors.
var appNames = map[Format]string{
	FormatChrome:    "Chrome",
	FormatFirefox:   "Firefox",
	FormatApple:     "Apple Passwords",
	FormatBitwarden: "Bitwarden",
	FormatGeneric:   "CSV file",
	FormatSafari:    "Safari",
}

// sharedFormatApps are the other apps whose exports use a format, by the id in
// Options.App.
var sharedFormatApps = map[Format]map[string]string{
	FormatChrome: {
		"brave":  "Brave",
		"edge":   "Edge",
		"google": "Google Password Manager",
	},
}

// ParseFormat checks the name of a file format.
func ParseFormat(s string) (Format, error) {
	f := Format(s)
	if _, ok := appNames[f]; !ok {
		return "", ErrBadFormatID
	}
	return f, nil
}

// Options from the app. Never values: only the device's date, the source app
// and, for generic CSV, the column mapping.
type Options struct {
	// Date is the device's local date "YYYY-MM-DD" for the folder name (the core
	// doesn't know the time zone on every platform). Empty means today in UTC.
	Date string `json:"date,omitempty"`
	// App (chrome-csv only): brave, edge or google, for the folder name. Empty
	// means the app the format is named after.
	App string `json:"app,omitempty"`
	// Columns (generic-csv only): one per header column. Without it, the preview
	// suggests a mapping.
	Columns []ColumnMap `json:"columns,omitempty"`
}

// ColumnMap maps one CSV column. kind is name, url, username, email, password,
// totp, note, text or skip; hide applies to text.
type ColumnMap struct {
	Kind string `json:"kind"`
	Hide bool   `json:"hide"`
}

// ParseOptions decodes options strictly. "" or "{}" gives defaults.
func ParseOptions(b []byte, f Format) (Options, error) {
	var o Options
	if len(bytes.TrimSpace(b)) == 0 {
		return o, nil
	}
	if len(b) > 1<<20 || checkJSON(b) != nil {
		return Options{}, ErrBadOptions
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return Options{}, ErrBadOptions
	}
	if o.Date != "" {
		if _, err := time.Parse(time.DateOnly, o.Date); err != nil {
			return Options{}, ErrBadOptions
		}
	}
	if _, ok := sharedFormatApps[f][o.App]; o.App != "" && !ok {
		return Options{}, ErrBadOptions
	}
	if o.Columns != nil && f != FormatGeneric {
		return Options{}, ErrBadOptions
	}
	if len(o.Columns) > maxColumns {
		return Options{}, ErrBadOptions
	}
	return o, nil
}

// Parsed file, in memory only.

type parsed struct {
	drafts        []*draft
	folders       []srcFolder
	columns       []columnInfo
	skipped       []RowReason
	notImported   NotImported
	protected     bool
	needsPassword bool
	app           string // the sending app (FormatReceived only)
}

type srcFolder struct {
	key, name string
}

type columnInfo struct {
	Name string `json:"name"`
	Kind string `json:"kind,omitempty"` // generic-csv only
	Hide bool   `json:"hide,omitempty"` // generic-csv only
}

func (p *parsed) skip(row int, reason string) {
	p.skipped = append(p.skipped, RowReason{Row: row, Reason: reason})
}

func (p *parsed) add(d *draft) {
	if d.empty() {
		p.skip(d.row, skipEmpty)
		return
	}
	p.drafts = append(p.drafts, d)
}

func parseFile(data []byte, f Format, opts Options, password []byte) (*parsed, error) {
	switch f {
	case FormatChrome, FormatFirefox, FormatApple, FormatGeneric:
		return parseCSV(data, f, opts)
	case FormatBitwarden:
		return parseBitwarden(data, password)
	case FormatSafari:
		return parseSafari(data)
	case FormatReceived:
		return parseReceived(data)
	}
	return nil, ErrBadFormatID
}

// Results: counts, header names, row numbers and codes.

// RowReason is a skipped row or a warning: its number and a code.
type RowReason struct {
	Row    int    `json:"row"`
	Reason string `json:"reason"`
}

// Counts of what will be or was added.
type Counts struct {
	Items    int `json:"items"`
	Logins   int `json:"logins"`
	Cards    int `json:"cards"`
	Notes    int `json:"notes"`
	SSHKeys  int `json:"sshKeys"`
	Folders  int `json:"folders"`  // subfolders under the import folder
	Passkeys int `json:"passkeys"` // inside the items
}

// NotImported counts things Vossken doesn't import.
type NotImported struct {
	Passkeys    int `json:"passkeys"`
	Attachments int `json:"attachments"`
	Identities  int `json:"identities"`
	Other       int `json:"other"`
}

// Preview is the result of a preview.
type Preview struct {
	FileSHA256        string       `json:"fileSha256"`
	Format            Format       `json:"format"`
	App               string       `json:"app,omitempty"` // the sending app's name (received data only)
	PasswordProtected bool         `json:"passwordProtected"`
	NeedsPassword     bool         `json:"needsPassword"` // protected file and no password yet
	FolderName        string       `json:"folderName"`
	Counts            Counts       `json:"counts"`
	NotImported       NotImported  `json:"notImported"`
	Columns           []columnInfo `json:"columns"` // CSV header names (and the mapping for generic-csv); never values
	Skipped           []RowReason  `json:"skipped"`
	SkippedCount      int          `json:"skippedCount"`
	Warnings          []RowReason  `json:"warnings"`
	WarningCount      int          `json:"warningCount"`
}

// Result is the result of a commit.
type Result struct {
	FolderID     string      `json:"folderId"`
	FolderName   string      `json:"folderName"`
	Added        int         `json:"added"`
	Counts       Counts      `json:"counts"`
	NotImported  NotImported `json:"notImported"`
	Skipped      []RowReason `json:"skipped"`
	SkippedCount int         `json:"skippedCount"`
	Warnings     []RowReason `json:"warnings"`
	WarningCount int         `json:"warningCount"`
}

// Plan: the checked items and folders, before sealing.

type plannedItem struct {
	item   vault.Item
	folder int // index into plan.folders; -1 = the import folder
}

type plan struct {
	rootName string
	folders  []string // subfolder names, unique and valid
	items    []plannedItem
	counts   Counts
	skipped  []RowReason
	warnings []RowReason
	ni       NotImported
	csv      bool
}

// buildPlan checks every entry with the vault's own rules and names the folders.
// tree is the current folder tree, used to pick a free root folder name.
func buildPlan(p *parsed, f Format, opts Options, tree *vault.Tree) (*plan, error) {
	pl := &plan{skipped: p.skipped, ni: p.notImported, csv: f != FormatBitwarden && f != FormatReceived}
	root, err := rootFolderName(appName(p, f, opts), opts.Date, tree)
	if err != nil {
		return nil, err
	}
	pl.rootName = root

	// Subfolders (Bitwarden): names made valid and unique, ignoring case like the vault does.
	folderIdx := map[string]int{}
	for _, sf := range p.folders {
		if _, dup := folderIdx[sf.key]; dup || sf.key == "" {
			continue
		}
		name := uniqueName(folderName(sf.name), func(n string) bool {
			for _, have := range pl.folders {
				if vault.SameFolderName(have, n) {
					return true
				}
			}
			return false
		})
		folderIdx[sf.key] = len(pl.folders)
		pl.folders = append(pl.folders, name)
	}
	pl.counts.Folders = len(pl.folders)

	for _, d := range p.drafts {
		fields, warns := d.fields()
		for _, w := range warns {
			pl.warnings = append(pl.warnings, RowReason{Row: d.row, Reason: w})
		}
		it, err := vault.PrepareImportedItem(vault.Item{Name: d.itemName(), Fields: fields}, d.passkeys, d.created)
		switch {
		case errors.Is(err, vault.ErrRecordTooLarge):
			return nil, entryTooLarge(d.row, pl.csv)
		case err != nil && vault.CodeOf(err) == vault.CodeInvalidArgument:
			// A value over one of the vault's limits refuses the whole file; nothing is written.
			return nil, entryRefused(d.row, pl.csv)
		case err != nil:
			return nil, err
		}
		fi := -1
		if i, ok := folderIdx[d.folderKey]; ok && d.folderKey != "" {
			fi = i
		}
		pl.items = append(pl.items, plannedItem{item: it, folder: fi})
		pl.counts.Items++
		pl.counts.Passkeys += len(d.passkeys)
		switch d.cat {
		case catLogin:
			pl.counts.Logins++
		case catNote:
			pl.counts.Notes++
		case catCard:
			pl.counts.Cards++
		case catSSHKey:
			pl.counts.SSHKeys++
		}
	}
	return pl, nil
}

func appName(p *parsed, f Format, opts Options) string {
	if f == FormatReceived {
		if blank(p.app) {
			return "another app"
		}
		return p.app
	}
	if name, ok := sharedFormatApps[f][opts.App]; ok {
		return name
	}
	return appNames[f]
}

// rootFolderName: "Imported from <app> · <YYYY-MM-DD>", with " (2)", " (3)"… if taken.
func rootFolderName(app, date string, tree *vault.Tree) (string, error) {
	if date == "" {
		date = time.Now().UTC().Format(time.DateOnly)
	}
	base := "Imported from " + app + " · " + date
	name := uniqueName(base, func(n string) bool {
		return errors.Is(tree.CheckFolderName(n, nil, ""), vault.ErrFolderNameTaken)
	})
	if err := tree.CheckFolderName(name, nil, ""); err != nil {
		return "", err
	}
	return name, nil
}

// uniqueName adds " (2)", " (3)"… until taken(name) is false.
func uniqueName(base string, taken func(string) bool) string {
	if !taken(base) {
		return base
	}
	for i := 2; ; i++ {
		suffix := " (" + strconv.Itoa(i) + ")"
		n := truncateUTF8(base, maxFolderBytes-len(suffix)) + suffix
		if !taken(n) {
			return n
		}
	}
}

const maxFolderBytes = 255 // the vault's folder-name limit

// folderName makes a source folder name valid: trimmed, not empty, at most 255
// bytes after NFC.
func folderName(s string) string {
	s = strings.TrimSpace(strings.ToValidUTF8(s, "�"))
	if s == "" {
		return "Folder"
	}
	return truncateUTF8(norm.NFC.String(s), maxFolderBytes)
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.TrimSpace(s[:n])
}

// Preview and Commit

// Request is one preview or commit call. Password is the Bitwarden file password
// (may be empty); the caller wipes it.
type Request struct {
	Source   Source
	Format   Format
	Options  Options
	Password []byte
}

// beforeWrite runs after sealing and before the write; tests use it.
var beforeWrite func()

// load reads, hashes and parses the file, then wipes the file bytes.
func load(req Request) (*parsed, [32]byte, error) {
	data, sum, err := req.Source.readAll()
	if err != nil {
		return nil, sum, err
	}
	defer crypto.Wipe(data)
	p, err := parseFile(data, req.Format, req.Options, req.Password)
	return p, sum, err
}

// RunPreview reads the file and reports what Commit would do. Writes nothing.
func RunPreview(s *store.Store, req Request) (Preview, error) {
	if s.Vault().IsLocked() {
		return Preview{}, vault.ErrLocked
	}
	p, sum, err := load(req)
	if err != nil {
		return Preview{}, err
	}
	pv := Preview{FileSHA256: hex.EncodeToString(sum[:]), Format: req.Format, App: p.app, PasswordProtected: p.protected,
		NeedsPassword: p.needsPassword, Columns: p.columns}
	if pv.Columns == nil {
		pv.Columns = []columnInfo{}
	}
	pv.Skipped, pv.Warnings = []RowReason{}, []RowReason{}
	if p.needsPassword {
		return pv, nil
	}
	tree, _, err := s.Tree()
	if err != nil {
		return Preview{}, err
	}
	pl, err := buildPlan(p, req.Format, req.Options, tree)
	if err != nil {
		return Preview{}, err
	}
	pv.FolderName, pv.Counts, pv.NotImported = pl.rootName, pl.counts, pl.ni
	pv.Skipped, pv.SkippedCount = listed(pl.skipped), len(pl.skipped)
	pv.Warnings, pv.WarningCount = listed(pl.warnings), len(pl.warnings)
	return pv, nil
}

func listed(rs []RowReason) []RowReason {
	if rs == nil {
		return []RowReason{}
	}
	if len(rs) > maxListedRows {
		return rs[:maxListedRows]
	}
	return rs
}

// RunCommit reads the file again, checks it is the previewed one (fileSHA256,
// hex), and writes the import folder, subfolders and items in one transaction.
// On error nothing is written.
func RunCommit(s *store.Store, req Request, fileSHA256 string) (Result, error) {
	if s.Vault().IsLocked() {
		return Result{}, vault.ErrLocked
	}
	want, err := hex.DecodeString(fileSHA256)
	if err != nil || len(want) != 32 {
		return Result{}, ErrBadOptions
	}
	data, sum, err := req.Source.readAll()
	if err != nil {
		return Result{}, err
	}
	if subtle.ConstantTimeCompare(sum[:], want) != 1 {
		crypto.Wipe(data)
		return Result{}, ErrChanged
	}
	p, err := parseFile(data, req.Format, req.Options, req.Password)
	crypto.Wipe(data)
	if err != nil {
		return Result{}, err
	}
	if p.needsPassword {
		return Result{}, ErrWrongFilePassword
	}
	tree, _, err := s.Tree()
	if err != nil {
		return Result{}, err
	}
	pl, err := buildPlan(p, req.Format, req.Options, tree)
	if err != nil {
		return Result{}, err
	}

	v, dev := s.Vault(), s.DeviceID()
	writes := make([]vault.SealedRecord, 0, 1+len(pl.folders)+len(pl.items))
	root, err := v.NewFolder(dev, vault.Folder{Name: pl.rootName})
	if err != nil {
		return Result{}, err
	}
	rootID := root.Meta.ID
	writes = append(writes, root)
	subIDs := make([]string, len(pl.folders))
	for i, name := range pl.folders {
		sr, err := v.NewFolder(dev, vault.Folder{Name: name, ParentID: &rootID})
		if err != nil {
			return Result{}, err
		}
		subIDs[i] = sr.Meta.ID
		writes = append(writes, sr)
	}
	for _, pi := range pl.items {
		fid := rootID
		if pi.folder >= 0 {
			fid = subIDs[pi.folder]
		}
		sr, err := v.SealPreparedItem(dev, pi.item, &fid)
		if err != nil {
			return Result{}, err // ErrLocked if the vault was locked meanwhile
		}
		writes = append(writes, sr)
	}
	if beforeWrite != nil {
		beforeWrite()
	}
	// Last check before the write: a lock during the import cancels it.
	if v.IsLocked() {
		return Result{}, vault.ErrLocked
	}
	if err := s.Put(writes...); err != nil {
		return Result{}, err
	}
	return Result{FolderID: rootID, FolderName: pl.rootName, Added: pl.counts.Items, Counts: pl.counts,
		NotImported: pl.ni, Skipped: listed(pl.skipped), SkippedCount: len(pl.skipped),
		Warnings: listed(pl.warnings), WarningCount: len(pl.warnings)}, nil
}
