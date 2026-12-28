#!/usr/bin/env bash
# Checks release Apple libraries (every architecture slice of each file):
#   - Mach-O file type MH_DYLIB
#   - install name @rpath/libvossken.dylib
#   - header padding: room to grow the load commands (-headerpad_max_install_names),
#     proven by `install_name_tool -id` with a long path on a copy (Flutter
#     rewrites the install name, `flutter test` uses a long absolute path)
#   - exported symbols are EXACTLY the vossken_* functions declared in the header,
#     and the header declares EXACTLY the pinned list cmd/libvossken/exports.txt,
#     so an export added or dropped by accident fails
#
#   scripts/check-apple-libs.sh <libvossken.h> <lib.dylib>…
#
# Needs macOS + Xcode command line tools. Fails on the first problem.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: $0 <libvossken.h> <lib.dylib>…" >&2; exit 2; }
header=$1
shift

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() { echo "!! $*" >&2; exit 1; }

# Expected exports from the header (Mach-O symbols carry a leading _).
sed -n 's/^extern .*[ *]\(vossken_[a-z_]*\)(.*/_\1/p' "$header" | sort >"$tmp/want"
[ -s "$tmp/want" ] || fail "no vossken_* functions in $header"

# The header must declare exactly the pinned release exports.
pinned="$(cd "$(dirname "$0")/.." && pwd)/cmd/libvossken/exports.txt"
[ -f "$pinned" ] || fail "missing $pinned"
grep -v '^#' "$pinned" | sed '/^$/d; s/^/_/' | sort >"$tmp/pinned"
if ! cmp -s "$tmp/pinned" "$tmp/want"; then
	echo "!! $header: declared functions differ from $pinned (< pinned only, > header only):" >&2
	diff "$tmp/pinned" "$tmp/want" | grep '^[<>]' | head -40 >&2
	exit 1
fi
echo "ok  $header declares the $(wc -l <"$tmp/pinned" | tr -d ' ') pinned exports"

# A path as long as the ones `flutter test` uses (absolute build directory).
long_id="@rpath/$(printf 'very-long-directory-name/%.0s' $(seq 1 16))vault.framework/vault"

for lib in "$@"; do
	[ -f "$lib" ] || fail "$lib: missing"
	for arch in $(lipo -archs "$lib"); do
		what="$lib [$arch]"

		# File type: otool -hv prints "DYLIB" in the filetype column.
		otool -hv -arch "$arch" "$lib" | awk 'NR > 3 || /MH_MAGIC/ {print}' | grep -q ' DYLIB ' ||
			fail "$what: not MH_DYLIB"

		id=$(otool -D -arch "$arch" "$lib" | tail -n +2)
		[ "$id" = "@rpath/libvossken.dylib" ] || fail "$what: install name is '$id'"

		# Free space between the end of the load commands and the first section.
		# sizeofcmds: column 7 of the header row of `otool -h` (64-bit header = 32 bytes).
		cmds=$(otool -h -arch "$arch" "$lib" | awk '$1 ~ /^0x/ {print $7}')
		[ -n "$cmds" ] || fail "$what: cannot read the Mach-O header"
		pad=$(otool -l -arch "$arch" "$lib" | awk -v cmds="$cmds" '
			$1 == "offset" && $2 > 0 && (first == 0 || $2 < first) {first = $2}
			END {print first - 32 - cmds}')
		[ "$pad" -ge 1024 ] || fail "$what: only $pad bytes of header padding (link with -headerpad_max_install_names)"

		lipo -thin "$arch" "$lib" -output "$tmp/thin" 2>/dev/null || cp "$lib" "$tmp/thin"
		# install_name_tool warns that the change invalidates the signature (expected on a copy).
		install_name_tool -id "$long_id" "$tmp/thin" 2>"$tmp/int.err" ||
			fail "$what: install_name_tool -id failed: $(cat "$tmp/int.err")"
		[ "$(otool -D "$tmp/thin" | tail -n +2)" = "$long_id" ] || fail "$what: install name not rewritten"

		nm -gUj -arch "$arch" "$lib" | sort >"$tmp/got"
		if ! cmp -s "$tmp/want" "$tmp/got"; then
			echo "!! $what: exported symbols differ from $header (< header only, > library only):" >&2
			diff "$tmp/want" "$tmp/got" | grep '^[<>]' | head -40 >&2
			exit 1
		fi

		minos=$(otool -l -arch "$arch" "$lib" | awk '/LC_BUILD_VERSION/ {f = 1} f && $1 == "minos" {print $2; exit}')
		printf 'ok  %-48s %-7s MH_DYLIB  pad %6d B  minos %-5s  %d exports\n' \
			"$lib" "$arch" "$pad" "$minos" "$(wc -l <"$tmp/got")"
	done
done
