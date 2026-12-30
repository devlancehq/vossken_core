# Every build and test uses this tag: the SQLite driver is built without
# loadable-extension support (vault/store/guard.go fails any build without it).
TAGS := sqlite_omit_load_extension

# A failing command in a pipe must fail the target (never hide a failing check).
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

.PHONY: check fmt vet lint test test-short fuzz vuln libs e2e

check: fmt vet test vuln

# Only the repository's own files.
fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

# golangci-lint v2 (.golangci.yml).
lint:
	golangci-lint run ./...

vet:
	go vet -tags $(TAGS) ./...

# PKGS and TESTFLAGS let the checks on GitHub split the tests and never reuse a result.
PKGS ?= ./...
TESTFLAGS ?=
test:
	go test -race -tags $(TAGS) $(TESTFLAGS) $(PKGS)

test-short:
	go test -short -race -tags $(TAGS) ./...

# Short fuzz runs; raise FUZZTIME for longer sessions.
FUZZTIME ?= 30s
fuzz:
	go test -tags $(TAGS) -run '^$$' -fuzz FuzzOpen -fuzztime $(FUZZTIME) ./internal/crypto
	go test -tags $(TAGS) -run '^$$' -fuzz FuzzParseSecretKey -fuzztime $(FUZZTIME) ./internal/crypto
	go test -tags $(TAGS) -run '^$$' -fuzz FuzzParseVersionVector -fuzztime $(FUZZTIME) ./protocol
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzNormalizeOrigin$$' -fuzztime $(FUZZTIME) ./protocol
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzDecodeStrictPush$$' -fuzztime $(FUZZTIME) ./protocol
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzParseHeader$$' -fuzztime $(FUZZTIME) ./protocol
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzParseSetupLink$$' -fuzztime $(FUZZTIME) ./protocol
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzProtocolValidateIDAgrees$$' -fuzztime $(FUZZTIME) ./internal/vault
	go test -tags $(TAGS) -run '^$$' -fuzz FuzzDecodeRecordPlaintext -fuzztime $(FUZZTIME) ./internal/vault
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzParseOptions$$' -fuzztime $(FUZZTIME) ./internal/passkey
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzChromeCSV$$' -fuzztime $(FUZZTIME) ./internal/importer
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzFirefoxCSV$$' -fuzztime $(FUZZTIME) ./internal/importer
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzAppleCSV$$' -fuzztime $(FUZZTIME) ./internal/importer
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzGenericCSV$$' -fuzztime $(FUZZTIME) ./internal/importer
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzBitwardenJSON$$' -fuzztime $(FUZZTIME) ./internal/importer
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzReceivedJSON$$' -fuzztime $(FUZZTIME) ./internal/importer
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzSafariZIP$$' -fuzztime $(FUZZTIME) ./internal/importer
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzCheckJSON$$' -fuzztime $(FUZZTIME) ./internal/importer
	go test -tags $(TAGS) -run '^$$' -fuzz '^FuzzParseEncString$$' -fuzztime $(FUZZTIME) ./internal/importer

vuln:
	govulncheck -tags $(TAGS) ./...

# The sync client against the real server packages (module e2e/, build tag e2e). Needs the
# go.work described in e2e/go.mod.
e2e:
	cd e2e && go vet -tags e2e,$(TAGS) ./... && go test -race -count=1 -tags e2e,$(TAGS) ./...

# Release libraries for macOS, iOS (dylibs) and Android, with sizes and Apple checks.
libs:
	./scripts/build-libs.sh
