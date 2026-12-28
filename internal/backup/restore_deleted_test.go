package backup

import (
	"errors"
	"slices"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// folderNamed returns the ID of the live folder with that name ("" if none).
func folderNamed(t *testing.T, s *store.Store, name string) string {
	t.Helper()
	recs, _, err := s.All()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Kind == vault.RecordFolder && r.Folder.Name == name {
			return r.Meta.ID
		}
	}
	return ""
}

func itemNamed(t *testing.T, s *store.Store, name string) *vault.Record {
	t.Helper()
	recs, _, _ := s.All()
	for _, r := range recs {
		if r.Kind == vault.RecordItem && r.Item.Name == name {
			return r
		}
	}
	t.Fatalf("no live item %q", name)
	return nil
}

// The user's case: a folder deleted after the backup. Merge keeps it deleted
// and says why; RestoreDeleted brings it back as a new edit.
func TestMergeReportsAndRestoresDeletedHere(t *testing.T) {
	s, sk, _ := sampleVault(t)
	f := export(t, s)
	before := liveNames(t, s)
	if _, err := s.DeleteFolder(folderNamed(t, s, "Work")); err != nil { // Work, Servers, GitLab, Root
		t.Fatal(err)
	}
	bank := itemNamed(t, s, "Bank")
	if err := s.UpdateItem(bank.Meta.ID, revOf(t, s, bank.Meta.ID), func(it *vault.Item) (vault.Item, error) {
		c := *it
		c.Name = "Bank (new)"
		return c, nil
	}); err != nil {
		t.Fatal(err)
	}

	res, err := Import(s, f, pw1, sk, Merge)
	if err != nil {
		t.Fatal(err)
	}
	if res.Added+res.Updated+res.Deleted+res.Conflicts+res.Skipped != 0 ||
		res.DeletedHereFolders != 2 || res.DeletedHereItems != 2 || res.KeptNewer != 1 || res.Unchanged != 0 ||
		res.Restorable.Len() != 4 {
		t.Fatalf("merge result %+v", res)
	}
	snap := snapshot(t, s)

	back, err := RestoreDeleted(s, res.Restorable)
	if err != nil || back.Added != 4 || back.Skipped != 0 {
		t.Fatalf("restore: %+v %v", back, err)
	}
	want := slices.Clone(before)
	want[slices.Index(want, "Bank")] = "Bank (new)" // the newer edit is kept
	slices.Sort(want)
	if got := liveNames(t, s); !slices.Equal(got, want) {
		t.Fatalf("live %q, want %q", got, want)
	}
	// Placed as before: Root in Servers in Work.
	work := folderNamed(t, s, "Work")
	servers := must[*vault.Record](t)(s.Get(folderNamed(t, s, "Servers")))
	if servers.Folder.ParentID == nil || *servers.Folder.ParentID != work {
		t.Fatal("Servers not back inside Work")
	}
	if r := itemNamed(t, s, "Root"); r.Item.FolderID == nil || *r.Item.FolderID != servers.Meta.ID {
		t.Fatal("Root not back in Servers")
	}
	// New edits by this device (they win over the deletion everywhere).
	for _, n := range []string{"GitLab", "Root"} {
		if r := itemNamed(t, s, n); r.Meta.ModifiedBy != s.DeviceID() {
			t.Fatalf("%s not written as a new edit", n)
		}
	}
	if snapshot(t, s) == snap {
		t.Fatal("nothing written")
	}
	// The secret came back intact.
	if g := itemNamed(t, s, "GitLab"); g.Item.Fields[1].Value != "pw-gitlab-123" {
		t.Fatal("GitLab password changed")
	}
	// Doing it twice changes nothing; merging again reports everything as here.
	again, err := RestoreDeleted(s, res.Restorable)
	if err != nil || again.Added != 0 || again.Skipped != 4 {
		t.Fatalf("second restore: %+v %v", again, err)
	}
	res2, err := Import(s, f, pw1, sk, Merge)
	if err != nil || res2.DeletedHereFolders+res2.DeletedHereItems != 0 || res2.Restorable != nil || res2.KeptNewer != 5 {
		t.Fatalf("merge after restore: %+v %v", res2, err)
	}
}

// Export new → Replace with old → Merge new: the items made after the old
// backup were deleted by Replace; Merge offers them and RestoreDeleted brings
// them back, so both the old folder and the new items are there.
func TestReplaceOldThenMergeNewRestoresNewItems(t *testing.T) {
	s, sk, _ := sampleVault(t)
	old := export(t, s)
	if _, err := s.DeleteFolder(folderNamed(t, s, "Work")); err != nil {
		t.Fatal(err)
	}
	must[string](t)(s.AddItem(vault.Item{Name: "New since"}))
	newer := export(t, s)

	if _, err := Import(s, old, pw1, sk, Replace); err != nil {
		t.Fatal(err)
	}
	res, err := Import(s, newer, pw1, sk, Merge)
	if err != nil || res.Added != 0 || res.DeletedHereItems != 1 || res.DeletedHereFolders != 0 {
		t.Fatalf("merge: %+v %v", res, err)
	}
	if _, err := RestoreDeleted(s, res.Restorable); err != nil {
		t.Fatal(err)
	}
	want := []string{"Bank", "GitLab", "New since", "Root", "folder:Servers", "folder:Work"}
	if got := liveNames(t, s); !slices.Equal(got, want) {
		t.Fatalf("live %q, want %q", got, want)
	}
}

// A folder with the same name made since: the restored items join it, no
// second "Work" appears.
func TestRestoreDeletedJoinsSameNamedFolder(t *testing.T) {
	s, sk, _ := sampleVault(t)
	f := export(t, s)
	if _, err := s.DeleteFolder(folderNamed(t, s, "Work")); err != nil {
		t.Fatal(err)
	}
	fresh := must[string](t)(s.AddFolder("work", nil)) // same name, other case
	res := must[Result](t)(Import(s, f, pw1, sk, Merge))
	back, err := RestoreDeleted(s, res.Restorable)
	if err != nil || back.Added != 3 { // Servers, GitLab, Root (Work joins "work")
		t.Fatalf("restore: %+v %v", back, err)
	}
	if got := liveNames(t, s); !slices.Equal(got, []string{"Bank", "GitLab", "Root", "folder:Servers", "folder:work"}) {
		t.Fatalf("live %q", got)
	}
	if g := itemNamed(t, s, "GitLab"); g.Item.FolderID == nil || *g.Item.FolderID != fresh {
		t.Fatal("GitLab not in the existing folder")
	}
	servers := must[*vault.Record](t)(s.Get(folderNamed(t, s, "Servers")))
	if servers.Folder.ParentID == nil || *servers.Folder.ParentID != fresh {
		t.Fatal("Servers not moved into the existing folder")
	}
}

// Records whose row changed after the import are left alone; nothing is
// written when the list is stale, from another vault, or the vault is locked.
func TestRestoreDeletedRefusesStaleOrForeign(t *testing.T) {
	s, sk, _ := sampleVault(t)
	f := export(t, s)
	if _, err := s.DeleteFolder(folderNamed(t, s, "Work")); err != nil {
		t.Fatal(err)
	}
	res := must[Result](t)(Import(s, f, pw1, sk, Merge))
	if _, err := Import(s, f, pw1, sk, Replace); err != nil { // brings them back another way
		t.Fatal(err)
	}
	snap := snapshot(t, s)
	back, err := RestoreDeleted(s, res.Restorable)
	if err != nil || back.Added != 0 || back.Skipped != 4 || snapshot(t, s) != snap {
		t.Fatalf("stale: %+v %v", back, err)
	}

	other, _, _ := newStore(t, pw2)
	if _, err := RestoreDeleted(other, res.Restorable); err == nil || vault.CodeOf(err) != vault.CodeInvalidArgument {
		t.Fatalf("other vault: %v", err)
	}
	s.Lock()
	if _, err := RestoreDeleted(s, res.Restorable); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
	if got, err := RestoreDeleted(s, nil); !errors.Is(err, vault.ErrLocked) || got.Added != 0 {
		t.Fatal("nil list on a locked vault")
	}
}

// Skip reasons add up; Unchanged counts records already here.
func TestMergeSkipReasonsAndUnchanged(t *testing.T) {
	s, sk, _ := sampleVault(t)
	f := export(t, s)
	res := must[Result](t)(Import(s, f, pw1, sk, Merge))
	if res.Unchanged != 5 || res.Skipped != 0 || res.Restorable != nil { // 2 folders + 3 live items (Gone is deleted)
		t.Fatalf("%+v", res)
	}
	if res.SkippedUnreadable+res.SkippedDamagedHere+res.SkippedUnsupported != res.Skipped {
		t.Fatal("reasons don't add up")
	}
}
