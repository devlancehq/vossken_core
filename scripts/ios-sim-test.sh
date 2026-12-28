#!/usr/bin/env bash
# Round trip through the iOS SIMULATOR dylibs built by `build-libs.sh ios`
# (arm64 and x86_64; x86_64 runs under Rosetta on Apple silicon):
# version (ABI 1) → create → add item with a hidden field → reveal → lock →
# unlock (background thread) → wrong password → lock during a running unlock
# → close. See scripts/ios-sim/roundtrip.c.
#
#   scripts/ios-sim-test.sh
#
# For each architecture it uses a booted iPhone simulator whose runtime
# supports it, or boots the newest one (and shuts it down at the end).
set -euo pipefail
cd "$(dirname "$0")/.."

IOS_MIN=15.0
BOOTED_HERE=()

# pick_device <arch> sets UDID: a booted iPhone simulator whose runtime supports <arch>,
# else the newest available one (booted here, shut down at the end). iOS 26+
# runtimes are arm64 only; x86_64 needs an older runtime (e.g. iOS 18).
pick_device() {
	local arch=$1 state
	UDID=""
	read -r UDID state < <(xcrun simctl list -j | python3 -I -c '
import json, sys
arch = sys.argv[1]
j = json.load(sys.stdin)
ok = {r["identifier"]: r["version"] for r in j["runtimes"]
      if r["platform"] == "iOS" and r["isAvailable"] and arch in r.get("supportedArchitectures", [])}
devs = [(tuple(map(int, ok[rt].split("."))), d) for rt, ds in j["devices"].items() if rt in ok
        for d in ds if d["isAvailable"] and "iPhone" in d["name"]]
devs.sort(key=lambda x: (x[1]["state"] == "Booted", x[0]), reverse=True)
if devs: print(devs[0][1]["udid"], devs[0][1]["state"])' "$arch")
	[ -n "$UDID" ] || { echo "!! no iPhone simulator runtime with $arch" >&2; exit 1; }
	if [ "$state" != Booted ]; then
		xcrun simctl boot "$UDID"
		BOOTED_HERE+=("$UDID")
	fi
}

tmp=$(mktemp -d)
cleanup() {
	rm -rf "$tmp"
	for u in "${BOOTED_HERE[@]+"${BOOTED_HERE[@]}"}"; do xcrun simctl shutdown "$u" || true; done
}
trap cleanup EXIT

sdk=$(xcrun --sdk iphonesimulator --show-sdk-path)
clang=$(xcrun --sdk iphonesimulator -f clang)
status=0
for arch in arm64 x86_64; do
	lib="$PWD/out/ios/ios-simulator-$arch/libvossken.dylib"
	[ -f "$lib" ] || { echo "!! $lib missing (run scripts/build-libs.sh ios)" >&2; exit 1; }
	pick_device "$arch" # not in $(…): BOOTED_HERE must survive for the cleanup
	echo "== simulator $arch: $(xcrun simctl list devices | grep "$UDID" | sed 's/^ *//') $(xcrun simctl list devices | awk -v u="$UDID" '/^-- /{rt=$0} index($0,u){print rt; exit}')"
	"$clang" -isysroot "$sdk" -target "$arch-apple-ios$IOS_MIN-simulator" -Wall -Werror -o "$tmp/roundtrip-$arch" \
		scripts/ios-sim/roundtrip.c
	mkdir -p "$tmp/vault-$arch"
	# Files written by the simulator process land on the host file system.
	if ! xcrun simctl spawn --arch="$arch" "$UDID" "$tmp/roundtrip-$arch" "$lib" "$tmp/vault-$arch"; then
		echo "!! simulator $arch: round trip FAILED" >&2
		status=1
	fi
done
exit $status
