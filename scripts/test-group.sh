#!/usr/bin/env bash
# Prints the packages of one test group, for the parallel tests on GitHub.
#
#   scripts/test-group.sh library|vault|rest     rest = every package the other groups don't name
set -euo pipefail
cd "$(dirname "$0")/.."

tags=sqlite_omit_load_extension
library=$(go list -tags $tags ./cmd/libvossken)
vault=$(go list -tags $tags ./internal/vault)

case ${1:-} in
library) echo "$library" ;;
vault) echo "$vault" ;;
rest)
	all=$(go list -tags $tags ./...)
	grep -vxF -e "$library" -e "$vault" <<<"$all" | tr '\n' ' '
	;;
*)
	echo "usage: $0 library|vault|rest" >&2
	exit 2
	;;
esac
