#!/usr/bin/env bash
# Copies what build-libs.sh produced into dist/ under unique release file
# names. Run after build-libs.sh for the same platforms; `sums` writes
# SHA256SUMS over everything in dist/.
#
#   scripts/package-release.sh [macos] [ios] [android] [sums]
#
#   dist/libvossken.h                            the C header (same API on every platform)
#   dist/libvossken-macos-universal.dylib        arm64 + x86_64
#   dist/libvossken-macos-arm64.dylib            thin (Flutter build hooks want one arch per file)
#   dist/libvossken-macos-x86_64.dylib
#   dist/libvossken-ios-arm64.dylib              device
#   dist/libvossken-ios-simulator-arm64.dylib
#   dist/libvossken-ios-simulator-x86_64.dylib
#   dist/libvossken-android-<abi>.so             arm64-v8a, armeabi-v7a, x86_64
#   dist/SHA256SUMS
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p dist

for p in "$@"; do
	case $p in
	macos)
		cp out/macos/libvossken.h dist/libvossken.h
		cp out/macos/libvossken.dylib dist/libvossken-macos-universal.dylib
		for arch in arm64 x86_64; do
			cp "out/macos/$arch/libvossken.dylib" "dist/libvossken-macos-$arch.dylib"
		done
		;;
	ios)
		# The iOS header is generated from the same Go code; it must match.
		if [ -f dist/libvossken.h ]; then
			cmp -s out/ios/libvossken.h dist/libvossken.h || { echo "!! iOS header differs from dist/libvossken.h" >&2; exit 1; }
		else
			cp out/ios/libvossken.h dist/libvossken.h
		fi
		for t in ios-arm64 ios-simulator-arm64 ios-simulator-x86_64; do
			cp "out/ios/$t/libvossken.dylib" "dist/libvossken-$t.dylib"
		done
		;;
	android)
		for abi in arm64-v8a armeabi-v7a x86_64; do
			cp "out/android/$abi/libvossken.so" "dist/libvossken-android-$abi.so"
		done
		;;
	sums)
		# GNU / BusyBox sha256sum, or shasum on stock macOS (same output format).
		if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
		(cd dist && rm -f SHA256SUMS && "${sum[@]}" * >SHA256SUMS && cat SHA256SUMS)
		;;
	*)
		echo "unknown part: $p (macos, ios, android, sums)" >&2
		exit 2
		;;
	esac
done
