//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/protocol"
)

// isPull reports whether r is a pull of records.
func isPull(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/items")
}

// rewritePulls makes the server pass every pull answer through fn.
func (s *server) rewritePulls(fn func(pr *protocol.PullResponse)) {
	rw := func(r *http.Request, body []byte) []byte {
		if !isPull(r) {
			return body
		}
		var pr protocol.PullResponse
		if protocol.DecodeStrict(body, &pr) != nil {
			return body
		}
		fn(&pr)
		return protocol.Marshal(pr)
	}
	s.rewrite.Store(&rw)
}

// entries lists every manifest entry d keeps, by record ID.
func (d *device) entries() map[string]vault.ManifestEntry {
	d.t.Helper()
	ms, err := d.st.Manifests()
	if err != nil {
		d.t.Fatal(err)
	}
	out := map[string]vault.ManifestEntry{}
	for _, m := range ms {
		if m == nil {
			d.t.Fatal("unsupported shard")
		}
		for _, e := range m.Entries {
			out[e.ID] = e
		}
	}
	return out
}

// syncClean syncs and fails on any manifest finding: the server here is honest.
func (d *device) syncClean(who string) {
	d.t.Helper()
	if r := d.sync(); r.Withheld != 0 || r.Pulled.RolledBack != 0 {
		d.t.Fatalf("%s: withheld %d, rolled back %d on an honest server", who, r.Withheld, r.Pulled.RolledBack)
	}
}

// Shards list every record on every device, never show up as items, and an
// honest server never triggers a finding, also when devices write shards at the
// same time.
func TestManifestOnAnHonestServer(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	var ids []string
	for i := range 40 {
		ids = append(ids, a.add(fmt.Sprintf("a%02d", i)))
	}
	a.syncClean("A")
	b := a.join(srv, pw1)
	c := a.join(srv, pw1)
	if got := len(b.names()); got != 40 {
		t.Fatalf("B has %d items, want 40: shards counted as items?", got)
	}
	// Every device adds offline, then all sync in turn: their shard pushes conflict
	// and are merged.
	for i := range 20 {
		ids = append(ids, b.add(fmt.Sprintf("b%02d", i)), c.add(fmt.Sprintf("c%02d", i)))
	}
	a.rename(ids[0], "renamed")
	for range 3 {
		for _, d := range []struct {
			name string
			d    *device
		}{{"A", a}, {"B", b}, {"C", c}} {
			d.d.syncClean(d.name)
		}
	}
	for _, d := range []*device{a, b, c} {
		es := d.entries()
		for _, id := range ids {
			if _, ok := es[id]; !ok {
				t.Fatalf("record %s missing from the manifest", id)
			}
		}
		if got := len(d.names()); got != 80 {
			t.Fatalf("%d items, want 80", got)
		}
	}
	// Idle: no shard changes, nothing pushed.
	if r := a.sync(); r.Pushed != 0 || r.Pending != 0 {
		t.Fatalf("idle sync: %+v", r)
	}
}

// A server that hides a new row from one device is caught by its manifest.
func TestManifestCatchesAHiddenRow(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	a.add("first")
	a.syncClean("A")
	b := a.join(srv, pw1)
	b.syncClean("B")

	hidden := a.add("hidden")
	a.syncClean("A")
	srv.rewritePulls(func(pr *protocol.PullResponse) {
		pr.Records = slices.DeleteFunc(pr.Records, func(r protocol.Record) bool { return r.ID == hidden })
	})
	if r := b.sync(); r.Withheld != 1 {
		t.Fatalf("hidden row not reported: %+v", r)
	}
	if slices.Contains(b.names(), "hidden") {
		t.Fatal("the row was not hidden")
	}

	// While it keeps hiding, every sync says so.
	if r := b.sync(); r.Withheld != 1 {
		t.Fatalf("second sync: %+v", r)
	}
	// Once the server behaves again, B pulls everything and catches up.
	srv.rewrite.Store(nil)
	b.syncClean("B")
	if !slices.Contains(b.names(), "hidden") {
		t.Fatalf("B: %v", b.names())
	}
}

// A server that sends an old version of a row the device already had is caught,
// and the device's newer copy goes back to the server.
func TestManifestCatchesARollback(t *testing.T) {
	srv := newServer(t)
	a := online(t, srv)
	id := a.add("v1")
	a.syncClean("A")

	var (
		mu  sync.Mutex
		old *protocol.Record
	)
	srv.rewritePulls(func(pr *protocol.PullResponse) {
		mu.Lock()
		defer mu.Unlock()
		for _, r := range pr.Records {
			if r.ID == id && old == nil {
				cp := r
				old = &cp
			}
		}
	})
	b := a.join(srv, pw1)
	if old == nil {
		t.Fatal("v1 not captured")
	}
	a.rename(id, "v2")
	a.syncClean("A")
	b.syncClean("B")

	// Next pull: the old version comes along with a new row.
	a.add("other")
	a.syncClean("A")
	srv.rewritePulls(func(pr *protocol.PullResponse) {
		mu.Lock()
		defer mu.Unlock()
		if len(pr.Records) > 0 {
			pr.Records = append(pr.Records, *old)
		}
	})
	r := b.sync()
	srv.rewrite.Store(nil)
	if r.Pulled.RolledBack != 1 {
		t.Fatalf("rollback not reported: %+v", r)
	}
	if !slices.Contains(b.names(), "v2") || slices.Contains(b.names(), "v1") {
		t.Fatalf("B took the old version: %v", b.names())
	}
	a.syncClean("A")
	b.syncClean("B")
}
