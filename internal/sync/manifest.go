package sync

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
	"github.com/devlancehq/vossken_core/protocol"
)

// The manifest during sync (see vault.Manifest). Shard rows never reach the
// records table: pulled ones are checked and kept in the manifest table. After a
// full pull every kept entry must be held here in that version or a later one;
// what is missing the server withheld. Once every record is pushed, each shard
// that no longer matches this device's clean rows gets a new version.

// shardIDs maps each shard's record ID to its number.
func (s *Session) shardIDs() (map[string]int, error) {
	ids, err := s.st.Vault().ManifestIDs()
	if err != nil {
		return nil, err
	}
	out := make(map[string]int, len(ids))
	for n, id := range ids {
		out[id] = n
	}
	return out, nil
}

// splitShards separates shard rows from record rows.
func splitShards(rows []protocol.Record, shards map[string]int) (records, manifest []protocol.Record) {
	for _, r := range rows {
		if _, ok := shards[r.ID]; ok {
			manifest = append(manifest, r)
		} else {
			records = append(records, r)
		}
	}
	return records, manifest
}

// keepShards checks shard rows from the server and keeps the newer ones. Rows
// that fail their checks are returned for the quarantine. A shard older than the
// kept one is a rollback; one beside it (concurrent) means the server accepted
// two branches, which it never does honestly.
func (s *Session) keepShards(rows []protocol.Record) (rolledBack int, bad []store.Remote, err error) {
	for _, w := range rows {
		r := fromWire(w)
		if r.Bad != "" {
			bad = append(bad, r)
			continue
		}
		_, err := s.st.Vault().OpenManifest(r.Sealed)
		switch {
		case vault.CodeOf(err) == vault.CodeTampered:
			bad = append(bad, r)
			continue
		case err != nil && !errors.Is(err, vault.ErrManifestUnsupported):
			return 0, nil, err
		}
		order, err := s.st.KeepManifest(r.Sealed)
		if err != nil {
			return 0, nil, err
		}
		switch order {
		case vault.Before:
			rolledBack++
		case vault.Concurrent:
			return 0, nil, errRollback
		}
	}
	return rolledBack, bad, nil
}

// checkManifest counts the kept entries this device doesn't hold in that
// version or a later one. Run it only right after a full pull.
func (s *Session) checkManifest() (int, error) {
	ms, err := s.st.Manifests()
	if err != nil {
		return 0, err
	}
	versions, err := s.st.Versions()
	if err != nil {
		return 0, err
	}
	withheld := 0
	for _, m := range ms {
		if m == nil {
			continue // newer version: can't be checked here
		}
		for _, e := range m.Entries {
			local, ok := versions[e.ID]
			if !ok {
				withheld++
				continue
			}
			if o := local.VersionVector.Compare(e.VersionVector); o != vault.Equal && o != vault.After {
				withheld++
			}
		}
	}
	return withheld, nil
}

// pushManifest writes a new version of every shard that no longer matches the
// clean rows here and pushes them, with conflict rounds. Call it only when no
// record is left to push, so every listed version was accepted.
func (s *Session) pushManifest(ctx context.Context, vaultID string, res *Result) error {
	shards, err := s.shardIDs()
	if err != nil {
		return err
	}
	for round := 0; round < maxConflictRounds; round++ {
		next, err := s.nextShards(shards)
		if err != nil || len(next) == 0 {
			return err
		}
		conflicts := false
		for _, batch := range batches(next) {
			accepted, theirs, err := s.send(ctx, vaultID, batch)
			if err != nil {
				return err
			}
			for _, sr := range accepted {
				if _, err := s.st.KeepManifest(sr); err != nil {
					return err
				}
			}
			if len(theirs) > 0 {
				conflicts = true
				rb, bad, err := s.keepShards(theirs)
				res.Pulled.RolledBack += rb
				if err != nil {
					return err
				}
				if len(bad) > 0 {
					ar, err := s.st.ApplyRemote(bad, -1)
					res.Pulled.Add(ar)
					if err != nil {
						return err
					}
				}
			}
		}
		if !conflicts {
			return nil
		}
	}
	return nil
}

// nextShards seals the shards whose entries change: the kept entries, each
// replaced by this device's clean row where that row is later.
func (s *Session) nextShards(shards map[string]int) ([]vault.SealedRecord, error) {
	kept, err := s.st.Manifests()
	if err != nil {
		return nil, err
	}
	versions, err := s.st.Versions()
	if err != nil {
		return nil, err
	}
	var bases [vault.ManifestShards]*vault.Manifest
	var skip [vault.ManifestShards]bool
	for id, m := range kept {
		if n, ok := shards[id]; ok {
			bases[n], skip[n] = m, m == nil
		}
	}
	var merged [vault.ManifestShards]map[string]vault.ManifestEntry
	for n, m := range bases {
		merged[n] = map[string]vault.ManifestEntry{}
		if m != nil {
			for _, e := range m.Entries {
				merged[n][e.ID] = e
			}
		}
	}
	for id, v := range versions {
		n := vault.ShardOf(id)
		if v.Dirty || n < 0 {
			continue
		}
		e, ok := merged[n][id]
		if !ok || v.VersionVector.Compare(e.VersionVector) == vault.After {
			merged[n][id] = vault.ManifestEntry{ID: id, VersionVector: v.VersionVector, Deleted: v.Deleted}
		}
	}
	var out []vault.SealedRecord
	device := s.st.DeviceID()
	for n := range merged {
		if skip[n] || (bases[n] == nil && len(merged[n]) == 0) {
			continue
		}
		entries := make([]vault.ManifestEntry, 0, len(merged[n]))
		for _, e := range merged[n] {
			entries = append(entries, e)
		}
		slices.SortFunc(entries, func(a, b vault.ManifestEntry) int { return strings.Compare(a.ID, b.ID) })
		if bases[n] != nil && sameEntries(bases[n].Entries, entries) {
			continue
		}
		sr, err := s.st.Vault().SealManifest(device, n, bases[n], entries)
		if err != nil {
			return nil, err
		}
		out = append(out, sr)
	}
	return out, nil
}

func sameEntries(a, b []vault.ManifestEntry) bool {
	return slices.EqualFunc(a, b, func(x, y vault.ManifestEntry) bool {
		return x.ID == y.ID && x.Deleted == y.Deleted && x.VersionVector.Compare(y.VersionVector) == vault.Equal
	})
}
