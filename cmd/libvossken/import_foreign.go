package main

import (
	"github.com/devlancehq/vossken_core/internal/importer"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// Import from other password managers (separate from vossken_import, which reads Vossken backups).
//
//	vossken_import_foreign_preview(h, source, format, opts, optsLen, filePw, filePwLen)
//	  → {fileSha256, format, passwordProtected, needsPassword, folderName,
//	     counts{items, logins, cards, notes, sshKeys, folders, passkeys},
//	     notImported{passkeys, attachments, identities, other},
//	     columns[{name, kind?, hide?}], skipped[{row, reason}], skippedCount,
//	     warnings[{row, reason}], warningCount}
//	vossken_import_foreign_commit(h, source, format, opts, optsLen, fileSha256, filePw, filePwLen)
//	  → {folderId, folderName, added, counts, notImported, skipped, skippedCount, warnings, warningCount}
//
// source: "/abs/path" (Apple) or "fd:<n>" (Android; the caller keeps and closes
// the descriptor, the core reads a duplicate of it).
// format: chrome-csv | firefox-csv | apple-csv | safari | bitwarden-json | generic-csv.
// opts: {"date":"YYYY-MM-DD", "app":"brave"|"edge"|"google", "columns":[{"kind","hide"}…]}
// (app for chrome-csv only, columns for generic-csv only).
// filePw: the Bitwarden file password, empty for other formats.
//
//	vossken_import_received_preview(h, data, len, opts, optsLen)
//	vossken_import_received_commit(h, data, len, opts, optsLen, dataSha256)
//
// The same for data another app sent through the system: JSON in the FIDO
// Credential Exchange Format, only in memory. opts: {"date"}. The preview's
// fileSha256 is the data's, and app is the sending app's name.
//
// Results and errors never contain values. Commit re-checks the file against fileSha256.

func foreignRequest(source, format string, opts, password []byte) (importer.Request, error) {
	f, err := importer.ParseFormat(format)
	if err != nil {
		return importer.Request{}, err
	}
	src, err := importer.ParseSource(source)
	if err != nil {
		return importer.Request{}, err
	}
	o, err := importer.ParseOptions(opts, f)
	if err != nil {
		return importer.Request{}, err
	}
	return importer.Request{Source: src, Format: f, Options: o, Password: password}, nil
}

func apiImportForeignPreview(h int64, source, format string, opts, password []byte) (any, error) {
	r, err := foreignRequest(source, format, opts, password)
	if err != nil {
		return nil, err
	}
	return unlocked(h, func(s *store.Store) (any, error) { return importer.RunPreview(s, r) })
}

func apiImportForeignCommit(h int64, source, format string, opts []byte, fileSHA256 string, password []byte) (any, error) {
	r, err := foreignRequest(source, format, opts, password)
	if err != nil {
		return nil, err
	}
	return unlocked(h, func(s *store.Store) (any, error) { return importer.RunCommit(s, r, fileSHA256) })
}

func receivedRequest(data, opts []byte) (importer.Request, error) {
	o, err := importer.ParseOptions(opts, importer.FormatReceived)
	if err != nil {
		return importer.Request{}, err
	}
	return importer.Request{Source: importer.DataSource(data), Format: importer.FormatReceived, Options: o}, nil
}

func apiImportReceivedPreview(h int64, data, opts []byte) (any, error) {
	r, err := receivedRequest(data, opts)
	if err != nil {
		return nil, err
	}
	return unlocked(h, func(s *store.Store) (any, error) { return importer.RunPreview(s, r) })
}

func apiImportReceivedCommit(h int64, data, opts []byte, dataSHA256 string) (any, error) {
	r, err := receivedRequest(data, opts)
	if err != nil {
		return nil, err
	}
	return unlocked(h, func(s *store.Store) (any, error) { return importer.RunCommit(s, r, dataSHA256) })
}
