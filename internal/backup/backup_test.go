package backup

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

var (
	pw1 = []byte("correct horse battery staple")
	pw2 = []byte("the new password here")
)

func newStore(t *testing.T, pw []byte) (*store.Store, []byte, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v.vault")
	s, sk, err := store.Create(path, pw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, sk, path
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func export(t *testing.T, s *store.Store) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "b.vossken-backup")
	if _, err := Export(s, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// liveNames lists the names of live items and folders, sorted.
func liveNames(t *testing.T, s *store.Store) []string {
	t.Helper()
	recs, damaged, err := s.All()
	if err != nil || len(damaged) != 0 {
		t.Fatalf("All: %v %v", damaged, err)
	}
	var out []string
	for _, r := range recs {
		switch r.Kind {
		case vault.RecordItem:
			out = append(out, r.Item.Name)
		case vault.RecordFolder:
			out = append(out, "folder:"+r.Folder.Name)
		}
	}
	slices.Sort(out)
	return out
}

// snapshot is every stored row, for "nothing was written" checks.
func snapshot(t *testing.T, s *store.Store) string {
	t.Helper()
	srs, damaged, err := s.Sealed()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, sr := range srs {
		b.WriteString(sr.Meta.ID + sr.Meta.VersionVector.String() + hex.EncodeToString(sr.Blob) + "\n")
	}
	b.WriteString(strings.Join(damaged, ","))
	return b.String()
}

func readFile(t *testing.T, p string) fileJSON {
	t.Helper()
	raw, _ := os.ReadFile(p)
	var f fileJSON
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func writeFile(t *testing.T, f fileJSON) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "crafted.vossken-backup")
	if err := os.WriteFile(p, append(marshal(f), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func sampleVault(t *testing.T) (*store.Store, []byte, string) {
	s, sk, path := newStore(t, pw1)
	work := must[string](t)(s.AddFolder("Work", nil))
	servers := must[string](t)(s.AddFolder("Servers", &work))
	must[string](t)(s.AddItem(vault.Item{Name: "GitLab", FolderID: &work, Fields: []vault.Field{
		{Kind: vault.FieldUsername, Label: "User", Value: "sam"},
		{Kind: vault.FieldPassword, Label: "Password", Value: "pw-gitlab-123"},
	}}))
	must[string](t)(s.AddItem(vault.Item{Name: "Root", FolderID: &servers}))
	must[string](t)(s.AddItem(vault.Item{Name: "Bank"}))
	gone := must[string](t)(s.AddItem(vault.Item{Name: "Gone"}))
	if err := s.DeleteItem(gone, revOf(t, s, gone)); err != nil {
		t.Fatal(err)
	}
	return s, sk, path
}

// ---------------------------------------------------------------------------

func TestExportRestoreRoundTrip(t *testing.T) {
	s, sk, _ := sampleVault(t)
	bp := export(t, s)
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(bp); fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode %o", fi.Mode().Perm())
		}
	}
	vp := filepath.Join(t.TempDir(), "restored.vault")
	r, res, err := Restore(vp, bp, pw1, sk)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if res.Added != 5 || res.Skipped != 0 {
		t.Fatalf("result %+v", res)
	}
	if !slices.Equal(liveNames(t, r), liveNames(t, s)) {
		t.Fatalf("restored %v, want %v", liveNames(t, r), liveNames(t, s))
	}
	if r.Vault().Header().VaultID != s.Vault().Header().VaultID || r.DeviceID() == s.DeviceID() {
		t.Fatal("restore must keep the vault ID and get a new device ID")
	}
	// The backup's credentials open the restored file.
	r.Close()
	r2, err := store.Open(vp)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	if err := r2.Unlock(pw1, sk); err != nil {
		t.Fatal(err)
	}
	// Tombstones survive a restore (sync needs them).
	recs, _, _ := r2.All()
	tombs := 0
	for _, rec := range recs {
		if rec.Kind == vault.RecordTombstone {
			tombs++
		}
	}
	if tombs != 1 {
		t.Fatalf("tombstones %d", tombs)
	}
	// Restore never overwrites.
	if _, _, err := Restore(vp, bp, pw1, sk); !errors.Is(err, store.ErrExists) {
		t.Fatalf("restore over a file: %v", err)
	}
}

func TestBackupHidesMetadata(t *testing.T) {
	s, _, _ := sampleVault(t)
	bp := export(t, s)
	raw, _ := os.ReadFile(bp)
	recs, _, _ := s.All()
	for _, r := range recs {
		if bytes.Contains(raw, []byte(r.Meta.ID)) || bytes.Contains(raw, []byte(r.Meta.VersionVector.String())) {
			t.Fatal("record metadata readable in the backup file")
		}
	}
	if bytes.Contains(raw, []byte(s.DeviceID())) {
		t.Fatal("device ID in the backup file")
	}
	f := readFile(t, bp)
	if f.Kind != "vault-backup" || f.Format != 1 || !strings.Contains(string(f.Header), `"vaultId":"`+s.Vault().Header().VaultID) {
		t.Fatalf("file: %+v", f)
	}
	if _, err := Export(s, bp); !errors.Is(err, ErrExists) {
		t.Fatalf("export over a file: %v", err)
	}
}

func TestWrongBackupCredentials(t *testing.T) {
	s, sk, _ := sampleVault(t)
	bp := export(t, s)
	wrongSK := bytes.Clone(sk)
	wrongSK[0] ^= 1
	dir := t.TempDir()
	_, _, e1 := Restore(filepath.Join(dir, "a"), bp, pw2, sk)
	_, _, e2 := Restore(filepath.Join(dir, "b"), bp, pw1, wrongSK)
	if !errors.Is(e1, vault.ErrWrongPassword) || e1.Error() != e2.Error() || vault.CodeOf(e1) != vault.CodeOf(e2) {
		t.Fatalf("errors differ: %v / %v", e1, e2)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("a vault file was left behind")
	}
}

// Every change to a backup is refused and nothing is written.
func TestTamperedBackupsRefused(t *testing.T) {
	s, sk, _ := sampleVault(t)
	bpA := export(t, s)
	time.Sleep(2 * time.Millisecond) // a different exportedAt
	s.AddItem(vault.Item{Name: "only in B"})
	bpB := export(t, s)
	a, b := readFile(t, bpA), readFile(t, bpB)

	// Old header (old password) paired with a newer body.
	if err := s.ChangePassword(pw2); err != nil {
		t.Fatal(err)
	}
	bpC := export(t, s) // header with the new password
	c := readFile(t, bpC)

	// Re-sealed by the key holder, but not canonical (reordered / duplicated).
	reseal := func(mod func([]rowJSON) []rowJSON) fileJSON {
		raw := must[[]byte](t)(base64Decode(c.Body))
		sum := sha256.Sum256(c.Header)
		pt := must[[]byte](t)(s.Vault().OpenBackupBody(c.ExportedAt, sum[:], raw))
		var bj bodyJSON
		json.Unmarshal(pt, &bj)
		bj.Records = mod(bj.Records)
		body := must[[]byte](t)(s.Vault().SealBackupBody(c.ExportedAt, sum[:], marshal(bj)))
		out := c
		out.Body = b64.EncodeToString(body)
		return out
	}
	flip := func(f fileJSON, i int) fileJSON {
		raw := must[[]byte](t)(base64Decode(f.Body))
		raw[i%len(raw)] ^= 0x01
		f.Body = b64.EncodeToString(raw)
		return f
	}
	cut := func(f fileJSON, n int) fileJSON {
		raw := must[[]byte](t)(base64Decode(f.Body))
		f.Body = b64.EncodeToString(raw[:len(raw)-n])
		return f
	}
	later := b
	tm, _ := time.Parse(time.RFC3339Nano, b.ExportedAt)
	later.ExportedAt = tm.Add(time.Second).Format(time.RFC3339Nano)
	revChanged := b
	revChanged.Header = bytes.Replace(b.Header, []byte(`"headerRev":1`), []byte(`"headerRev":7`), 1)

	type tc struct {
		file fileJSON
		pw   []byte
	}
	cases := map[string]tc{
		"body bit flip (start)":  {flip(b, 0), pw1},
		"body bit flip (middle)": {flip(b, 200), pw1},
		"body bit flip (tag)":    {flip(b, -1+len(must[[]byte](t)(base64Decode(b.Body)))), pw1},
		"body truncated":         {cut(b, 1), pw1},
		"body cut to a record":   {cut(b, 300), pw1},
		"body appended": {func() fileJSON {
			f := b
			raw, _ := base64Decode(f.Body)
			f.Body = b64.EncodeToString(append(raw, 0))
			return f
		}(), pw1},
		"body of another export":     {func() fileJSON { f := b; f.Body = a.Body; return f }(), pw1},
		"exportedAt changed":         {later, pw1},
		"headerRev changed":          {revChanged, pw1},
		"old header with newer body": {func() fileJSON { f := c; f.Header = b.Header; return f }(), pw1},
		"records reordered":          {reseal(func(r []rowJSON) []rowJSON { r[0], r[1] = r[1], r[0]; return r }), pw2},
		"record duplicated":          {reseal(func(r []rowJSON) []rowJSON { return append(r, r[len(r)-1]) }), pw2},
		"bad vv in a row":            {reseal(func(r []rowJSON) []rowJSON { r[0].VV = "{ }"; return r }), pw2},
	}
	before := snapshot(t, s)
	for name, c := range cases {
		p := writeFile(t, c.file)
		dir := t.TempDir()
		_, _, err := Restore(filepath.Join(dir, "r.vault"), p, c.pw, sk)
		if vault.CodeOf(err) != vault.CodeTampered {
			t.Errorf("%s: restore: %v", name, err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%s: restore left a file", name)
		}
		if _, err := Import(s, p, c.pw, sk, Replace); vault.CodeOf(err) != vault.CodeTampered {
			t.Errorf("%s: import: %v", name, err)
		}
	}
	if snapshot(t, s) != before {
		t.Fatal("a refused import wrote something")
	}
	// The untouched files still work.
	for _, p := range []string{bpA, bpB} {
		if _, _, err := Restore(filepath.Join(t.TempDir(), "ok.vault"), p, pw1, sk); err != nil {
			t.Fatalf("untouched backup: %v", err)
		}
	}
}

func base64Decode(s string) ([]byte, error) { return b64.DecodeString(s) }

func revOf(t testing.TB, s *store.Store, id string) string {
	t.Helper()
	rec, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return vault.Rev(rec)
}

func setTo(it vault.Item) func(*vault.Item) (vault.Item, error) {
	return func(*vault.Item) (vault.Item, error) { return it, nil }
}

func TestOuterFormatChecks(t *testing.T) {
	s, sk, _ := sampleVault(t)
	bp := export(t, s)
	raw, _ := os.ReadFile(bp)
	write := func(b []byte) string {
		p := filepath.Join(t.TempDir(), "x")
		os.WriteFile(p, b, 0o600)
		return p
	}
	var pretty bytes.Buffer
	json.Indent(&pretty, raw, "", "  ")
	cases := map[string]struct {
		data []byte
		want error
	}{
		"not JSON":          {[]byte("hello"), ErrNotBackup},
		"empty":             {nil, ErrNotBackup},
		"other kind":        {bytes.Replace(raw, []byte(`"vault-backup"`), []byte(`"vault-export"`), 1), ErrNotBackup},
		"format 2":          {bytes.Replace(raw, []byte(`"format":1`), []byte(`"format":2`), 1), ErrNewer},
		"extra key":         {bytes.Replace(raw, []byte(`"format":1,`), []byte(`"format":1,"x":1,`), 1), ErrNotBackup},
		"pretty-printed":    {pretty.Bytes(), ErrNotBackup},
		"no trailing \\n":   {bytes.TrimSuffix(raw, []byte("\n")), ErrNotBackup},
		"header with space": {bytes.Replace(raw, []byte(`"headerRev":1,`), []byte(`"headerRev": 1,`), 1), ErrNotBackup},
		"headerRev 0":       {bytes.Replace(raw, []byte(`"headerRev":1,`), []byte(`"headerRev":0,`), 1), ErrNotBackup},
		"headerRev > int64": {bytes.Replace(raw, []byte(`"headerRev":1,`), []byte(`"headerRev":18446744073709551615,`), 1), ErrNotBackup},
	}
	for name, c := range cases {
		if _, _, err := Restore(filepath.Join(t.TempDir(), "r"), write(c.data), pw1, sk); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Limits.
	old := maxFileBytes
	maxFileBytes = int64(len(raw)) - 1
	if _, _, err := Restore(filepath.Join(t.TempDir(), "r"), bp, pw1, sk); !errors.Is(err, ErrTooLarge) {
		t.Errorf("size limit: %v", err)
	}
	maxFileBytes = old
	oldN := maxRecords
	maxRecords = 3
	if _, err := Export(s, filepath.Join(t.TempDir(), "big")); !errors.Is(err, ErrTooLarge) {
		t.Errorf("record limit on export: %v", err)
	}
	if _, _, err := Restore(filepath.Join(t.TempDir(), "r"), bp, pw1, sk); vault.CodeOf(err) != vault.CodeTampered {
		t.Errorf("record limit on restore: %v", err)
	}
	maxRecords = oldN
}

func TestExportSkipsDamagedRows(t *testing.T) {
	s, sk, path := sampleVault(t)
	id := must[string](t)(s.AddItem(vault.Item{Name: "will be damaged"}))
	db, _ := sql.Open("sqlite3", path)
	db.Exec("UPDATE records SET modified_at = '2031-01-01T00:00:00Z' WHERE id = ?", id)
	db.Close()
	p := filepath.Join(t.TempDir(), "b")
	res, err := Export(s, p)
	if err != nil || len(res.Damaged) != 1 || res.Damaged[0] != id || res.Records != 6 {
		t.Fatalf("export: %+v %v", res, err)
	}
	r, _, err := Restore(filepath.Join(t.TempDir(), "r"), p, pw1, sk)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.Get(id); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal("damaged row was exported")
	}
}

// ---------------------------------------------------------------------------
// Import

// sameVaultScenario: S exports, R restores the backup (same vault, other
// device); both then change records differently; R exports F.
func sameVaultScenario(t *testing.T) (s *store.Store, sk []byte, f string, ids map[string]string) {
	s, sk, _ = newStore(t, pw1)
	ids = map[string]string{}
	for _, n := range []string{"A", "B", "C", "D", "E"} {
		ids[n] = must[string](t)(s.AddItem(vault.Item{Name: n}))
	}
	r, _, err := Restore(filepath.Join(t.TempDir(), "r.vault"), export(t, s), pw1, sk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	up := func(st *store.Store, n, name string) {
		t.Helper()
		if err := st.UpdateItem(ids[n], revOf(t, st, ids[n]), setTo(vault.Item{Name: name})); err != nil {
			t.Fatal(err)
		}
	}
	up(r, "B", "B by R")
	up(r, "C", "C by R")
	up(r, "D", "D by R")
	if err := r.DeleteItem(ids["E"], revOf(t, r, ids["E"])); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	up(s, "C", "C by S") // later than R's edit → wins
	if err := s.DeleteItem(ids["D"], revOf(t, s, ids["D"])); err != nil {
		t.Fatal(err)
	}
	up(s, "E", "E by S")
	up(s, "A", "A by S")
	ids["X"] = must[string](t)(s.AddItem(vault.Item{Name: "X only in S"}))
	return s, sk, export(t, r), ids
}

func TestImportSameVaultMerge(t *testing.T) {
	s, sk, f, ids := sameVaultScenario(t)
	res, err := Import(s, f, pw1, sk, Merge)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"A by S", "B by R", "C by R (conflict copy)", "C by S", "D by R", "E by S", "X only in S"}
	if got := liveNames(t, s); !slices.Equal(got, want) {
		t.Fatalf("live: %q\nwant  %q", got, want)
	}
	if res.Updated != 1 || res.Added != 1 || res.Conflicts != 1 || res.Deleted != 0 || res.Skipped != 0 {
		t.Fatalf("result %+v", res)
	}
	// The conflict winner follows both histories; the copy points at it.
	c := must[*vault.Record](t)(s.Get(ids["C"]))
	recs, _, _ := s.All()
	for _, r := range recs {
		if r.Kind == vault.RecordItem && r.Item.Name == "C by R (conflict copy)" && r.Item.ConflictOf != ids["C"] {
			t.Fatal("conflictOf not set")
		}
	}
	if c.Meta.VersionVector.Len() != 2 {
		t.Fatalf("winner vv %s", c.Meta.VersionVector)
	}
	// Importing the same backup again changes nothing more.
	res2, err := Import(s, f, pw1, sk, Merge)
	if err != nil || res2.Updated+res2.Added+res2.Conflicts+res2.Deleted != 0 {
		t.Fatalf("second import: %+v %v", res2, err)
	}
}

func TestImportSameVaultReplace(t *testing.T) {
	s, sk, f, _ := sameVaultScenario(t)
	res, err := Import(s, f, pw1, sk, Replace)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"A", "B by R", "C by R", "D by R"}
	if got := liveNames(t, s); !slices.Equal(got, want) {
		t.Fatalf("live: %q, want %q", got, want)
	}
	if res.Deleted != 2 { // E (deleted in the backup) and X (not in the backup)
		t.Fatalf("result %+v", res)
	}
	// Every write is a new edit by this device.
	srs, _, _ := s.Sealed()
	for _, sr := range srs {
		if sr.Meta.ModifiedBy != s.DeviceID() {
			t.Fatalf("%s not written as a new edit", sr.Meta.ID[:6])
		}
	}
}

func TestImportOtherVault(t *testing.T) {
	src, srcSK, _ := sampleVault(t)
	f := export(t, src)
	srcRecs, _, _ := src.All()

	for _, mode := range []Mode{Merge, Replace} {
		dst, dstSK, _ := newStore(t, pw2)
		work := must[string](t)(dst.AddFolder("work", nil)) // same name, other case
		must[string](t)(dst.AddItem(vault.Item{Name: "Local", FolderID: &work}))
		res, err := Import(dst, f, pw1, srcSK, mode)
		if err != nil {
			t.Fatal(err)
		}
		recs, _, _ := dst.All()
		for _, r := range recs {
			for _, sr := range srcRecs {
				if r.Meta.ID == sr.Meta.ID {
					t.Fatal("copied record kept its ID")
				}
			}
		}
		tr := vault.NewTree(recs)
		var line []string
		for _, fi := range tr.ListTree() {
			line = append(line, strings.Repeat(" ", fi.Depth)+fi.Name+"/"+itoa(fi.AllItems))
		}
		got := strings.Join(line, "|")
		switch mode {
		case Merge:
			// "Work" reused the existing "work"; Servers created under it.
			if got != "work/3| Servers/1" || res.Added != 4 {
				t.Fatalf("merge tree %q, result %+v", got, res)
			}
		case Replace:
			if got != "Work/2| Servers/1" || res.Deleted != 2 || res.Added != 5 {
				t.Fatalf("replace tree %q, result %+v", got, res)
			}
		}
		// The vault's own credentials are unchanged.
		dst.Lock()
		if err := dst.Unlock(pw2, dstSK); err != nil {
			t.Fatal(err)
		}
		// Copied fields are intact.
		names := liveNames(t, dst)
		if !slices.Contains(names, "GitLab") {
			t.Fatalf("names %v", names)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestImportLeavesDamagedRows(t *testing.T) {
	s, sk, path := sampleVault(t)
	f := export(t, s)
	recs, _, _ := s.All()
	var victim string
	for _, r := range recs {
		if r.Kind == vault.RecordItem {
			victim = r.Meta.ID
		}
	}
	db, _ := sql.Open("sqlite3", path)
	db.Exec("UPDATE records SET modified_by = ? WHERE id = ?", strings.Repeat("0", 32), victim)
	var before string
	db.QueryRow("SELECT hex(blob) || vv || modified_by FROM records WHERE id = ?", victim).Scan(&before)
	res, err := Import(s, f, pw1, sk, Replace)
	if err != nil {
		t.Fatal(err)
	}
	var after string
	db.QueryRow("SELECT hex(blob) || vv || modified_by FROM records WHERE id = ?", victim).Scan(&after)
	db.Close()
	if before != after || !slices.Contains(res.SkippedIDs, victim) {
		t.Fatalf("damaged row touched or not reported: %+v", res)
	}
}

func TestImportLockedVault(t *testing.T) {
	s, sk, _ := sampleVault(t)
	f := export(t, s)
	s.Lock()
	start := time.Now()
	if _, err := Import(s, f, pw1, sk, Merge); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 30*time.Millisecond {
		t.Fatal("Argon2id ran for a locked vault")
	}
}
