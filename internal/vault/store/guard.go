//go:build !sqlite_omit_load_extension

package store

// This file only compiles when the required build tag is missing, and then it
// breaks the build on purpose. Always build with -tags sqlite_omit_load_extension,
// so SQLite has no loadable-extension support.
var _ int = "Vossken: build with -tags sqlite_omit_load_extension (see README; editors: set this build tag for gopls)"
