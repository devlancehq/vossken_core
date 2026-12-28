#!/usr/bin/env bash
# Builds the RELEASE libvossken (no self-test exports) for the apps and prints
# the sizes.
#
#   scripts/build-libs.sh [macos] [ios] [android]     (no arguments = all three)
#
#   out/macos/libvossken.dylib (+ .h)          universal (arm64 + x86_64), c-shared        needs macOS + Xcode
#   out/macos/<arch>/libvossken.dylib          thin arm64 / x86_64 (what Flutter's hook wants)
#   out/ios/<target>/libvossken.dylib          ios-arm64, ios-simulator-arm64,              needs macOS + Xcode
#                                            ios-simulator-x86_64; dynamic, see below
#   out/android/<abi>/libvossken.so            arm64-v8a, armeabi-v7a, x86_64, c-shared, 16 KB page
#                                            aligned (Google Play, Android 15+); needs the NDK
#                                            (ANDROID_NDK_HOME, or the newest one in
#                                            ~/Library/Android/sdk/ndk); macOS or Linux
#   out/android/libvossken.h                   C header (same API as on the other platforms)
#
# Every Apple library: MH_DYLIB, install name @rpath/libvossken.dylib, linked with
# -headerpad_max_install_names (Flutter rewrites the install name), and it
# exports exactly the vossken_* functions (exported-symbols list); checked by
# scripts/check-apple-libs.sh at the end of each Apple build.
#
# iOS: Go has no -buildmode=c-shared for ios (Go 1.26). We build Go's
# c-archive and link it into a dylib ourselves with Apple's clang. That link
# step is OURS, not a Go-supported build mode, so the Go version must be the
# pinned toolchain (go.mod) and scripts/ios-sim-test.sh runs a full round trip
# on the simulator.
#
# VOSSKEN_VERSION is the release tag, such as v1.2.0 or v1.2.0-beta.1. The
# library reports it in vossken_version; without it, it says "dev".
#
# Without arguments a missing NDK skips Android; a platform named explicitly
# must build or the script fails (release builds name theirs).
# The C ABI itself is tested by `make check` (TestCABI).
set -euo pipefail
cd "$(dirname "$0")/.."

TAGS=sqlite_omit_load_extension
IOS_MIN=15.0
MACOS_MIN=12.0
ANDROID_API=24
OUT=out
VERSION=dev
if [ -n "${VOSSKEN_VERSION:-}" ]; then
	if ! [[ $VOSSKEN_VERSION =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]]; then
		echo "!! VOSSKEN_VERSION '$VOSSKEN_VERSION' is not a version like v1.2.0 or v1.2.0-beta.1" >&2
		exit 2
	fi
	VERSION=${VOSSKEN_VERSION#v}
fi

EXPLICIT=$#
PLATFORMS=("$@")
[ $# -gt 0 ] || PLATFORMS=(macos ios android)
for p in "${PLATFORMS[@]}"; do
	case $p in macos | ios | android) ;; *)
		echo "unknown platform: $p (macos, ios, android)" >&2
		exit 2
		;;
	esac
done

bytes() { stat -f%z "$1" 2>/dev/null || stat -c%s "$1"; }
mb() { awk "BEGIN{printf \"%.2f MB\", $1/1048576}"; }
SIZES=()
size() { SIZES+=("$(printf '%-38s %10s' "$1" "$(mb "$(bytes "$2")")")"); }

# -buildid= : no Go build ID. It hashes the C compiler's --version banner,
# which differs between the macOS and Linux builds of the same NDK.
gobuild() { # out mode [env…]
	local out=$1 mode=$2
	shift 2
	env CGO_ENABLED=1 "$@" go build -tags "$TAGS" -trimpath -buildvcs=false \
		-ldflags "-s -w -buildid= -X main.version=$VERSION ${EXTLD:+-extldflags \"$EXTLD\"}" -buildmode="$mode" -o "$out" ./cmd/libvossken
}

# The Go version must be the pinned toolchain for the Apple builds (the iOS
# link step is ours and only tested with this Go).
require_pinned_go() {
	local want got
	want=$(awk '$1 == "toolchain" {print $2}' go.mod)
	got=$(go env GOVERSION)
	if [ "$got" != "$want" ]; then
		echo "!! Go is $got, go.mod pins $want (set GOTOOLCHAIN=auto)" >&2
		exit 1
	fi
}

# Records the toolchain in the log; with REQUIRE_XCODE_PIN=1 (release builds)
# the Xcode version must equal scripts/xcode-version (Apple outputs depend on it).
apple_toolchain() {
	require_pinned_go
	echo "-- $(go version)"
	local xc
	xc=$(xcodebuild -version)
	echo "-- $(echo "$xc" | tr '\n' ' ')"
	if [ "${REQUIRE_XCODE_PIN:-0}" = 1 ] && [ "$xc" != "$(cat scripts/xcode-version)" ]; then
		echo "!! Xcode is '$(echo "$xc" | tr '\n' ' ')', scripts/xcode-version pins '$(tr '\n' ' ' <scripts/xcode-version)'" >&2
		exit 1
	fi
}

# Exported-symbols list for the Apple linker: the //export functions of the
# release build (build tags applied, so no self-test exports). Nothing else is
# exported (SQLite's C API and cgo's glue stay internal to the library).
EXPORTS=""
apple_exports() {
	[ -n "$EXPORTS" ] && return
	mkdir -p "$OUT"
	EXPORTS="$PWD/$OUT/apple-exports.txt"
	local files
	files=$(go list -tags "$TAGS" -f '{{range .CgoFiles}}{{$.Dir}}/{{.}} {{end}}' ./cmd/libvossken)
	# shellcheck disable=SC2086
	sed -n 's/^\/\/export \(vossken_[a-z_]*\)$/_\1/p' $files | sort >"$EXPORTS"
	[ -s "$EXPORTS" ] || { echo "!! no //export functions found" >&2; exit 1; }
}
APPLE_LD="-Wl,-headerpad_max_install_names -Wl,-install_name,@rpath/libvossken.dylib"

build_macos() {
	echo "== macOS (c-shared, thin arm64 + x86_64, universal)"
	apple_toolchain
	apple_exports
	rm -rf "$OUT/macos"
	mkdir -p "$OUT/macos"
	local arch goarch
	for arch in arm64 x86_64; do
		goarch=$arch
		[ "$arch" = x86_64 ] && goarch=amd64
		mkdir -p "$OUT/macos/$arch"
		EXTLD="-mmacosx-version-min=$MACOS_MIN $APPLE_LD -Wl,-exported_symbols_list,$EXPORTS" \
			gobuild "$OUT/macos/$arch/libvossken.dylib" c-shared GOOS=darwin GOARCH=$goarch \
			CGO_CFLAGS="-mmacosx-version-min=$MACOS_MIN"
		size "macOS $arch libvossken.dylib" "$OUT/macos/$arch/libvossken.dylib"
	done
	lipo -create -output "$OUT/macos/libvossken.dylib" "$OUT"/macos/{arm64,x86_64}/libvossken.dylib
	cp "$OUT/macos/arm64/libvossken.h" "$OUT/macos/libvossken.h"
	rm "$OUT"/macos/*/libvossken.h
	size "macOS libvossken.dylib (universal)" "$OUT/macos/libvossken.dylib"
	./scripts/check-apple-libs.sh "$OUT/macos/libvossken.h" \
		"$OUT/macos/libvossken.dylib" "$OUT"/macos/{arm64,x86_64}/libvossken.dylib
}

build_ios() {
	echo "== iOS (c-archive → dylib linked by clang; device arm64, simulator arm64 + x86_64)"
	apple_toolchain
	apple_exports
	rm -rf "$OUT/ios"
	mkdir -p "$OUT/ios"
	ios_build() { # name sdk goarch target
		local sdk_path clang dir=$OUT/ios/$1
		sdk_path=$(xcrun --sdk "$2" --show-sdk-path)
		clang=$(xcrun --sdk "$2" -f clang)
		mkdir -p "$dir"
		gobuild "$dir/libvossken.a" c-archive GOOS=ios GOARCH="$3" CC="$clang -isysroot $sdk_path -target $4"
		# -all_load: every archive member, so nothing that is only reached at
		# run time (constructors, cgo glue) is dropped. The archive objects are
		# PIC on darwin and link into a dylib as they would into the app.
		# shellcheck disable=SC2086
		"$clang" -isysroot "$sdk_path" -target "$4" -dynamiclib -o "$dir/libvossken.dylib" \
			-Wl,-all_load "$dir/libvossken.a" -framework CoreFoundation -framework Security \
			$APPLE_LD -Wl,-exported_symbols_list,"$EXPORTS"
		rm "$dir/libvossken.a"
		size "iOS $1 libvossken.dylib" "$dir/libvossken.dylib"
	}
	ios_build ios-arm64 iphoneos arm64 "arm64-apple-ios$IOS_MIN"
	ios_build ios-simulator-arm64 iphonesimulator arm64 "arm64-apple-ios$IOS_MIN-simulator"
	ios_build ios-simulator-x86_64 iphonesimulator amd64 "x86_64-apple-ios$IOS_MIN-simulator"
	cp "$OUT/ios/ios-arm64/libvossken.h" "$OUT/ios/libvossken.h"
	rm "$OUT"/ios/*/libvossken.h
	./scripts/check-apple-libs.sh "$OUT/ios/libvossken.h" "$OUT"/ios/*/libvossken.dylib
}

build_android() {
	local ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
	if [ -z "$ndk" ] && [ -d "$HOME/Library/Android/sdk/ndk" ]; then
		ndk="$HOME/Library/Android/sdk/ndk/$(ls "$HOME/Library/Android/sdk/ndk" | sort -V | tail -1)"
	fi
	local host
	case "$(uname -s)" in
	Darwin) host=darwin-x86_64 ;; # universal binaries in the NDK
	Linux) host=linux-x86_64 ;;
	*) host=unknown ;;
	esac
	local tools="$ndk/toolchains/llvm/prebuilt/$host/bin"
	if [ -z "$ndk" ] || [ ! -d "$tools" ]; then
		if [ "$EXPLICIT" -gt 0 ]; then
			echo "!! Android: NDK not found (set ANDROID_NDK_HOME)" >&2
			exit 1
		fi
		echo "-- Android skipped: NDK not found (set ANDROID_NDK_HOME)"
		return
	fi
	echo "== Android (c-shared, NDK $(basename "$ndk"), API $ANDROID_API)"
	rm -rf "$OUT/android"
	mkdir -p "$OUT/android"
	android_build() { # abi goarch clang-prefix [GOARM]
		mkdir -p "$OUT/android/$1"
		EXTLD="-Wl,-z,max-page-size=16384" gobuild "$OUT/android/$1/libvossken.so" c-shared \
			GOOS=android GOARCH="$2" ${4:+GOARM=$4} CC="$tools/$3$ANDROID_API-clang"
		mv "$OUT/android/$1/libvossken.h" "$OUT/android/libvossken.h"
		# Every LOAD segment must be aligned to 16 KB.
		if "$tools/llvm-readelf" -lW "$OUT/android/$1/libvossken.so" | awk '/LOAD/ {print $NF}' | grep -qv '0x4000'; then
			echo "!! $1: LOAD segments not 16 KB aligned" >&2
			exit 1
		fi
		size "Android $1 libvossken.so" "$OUT/android/$1/libvossken.so"
	}
	android_build arm64-v8a arm64 aarch64-linux-android
	android_build armeabi-v7a arm armv7a-linux-androideabi 7
	android_build x86_64 amd64 x86_64-linux-android
}

echo "-- libvossken version $VERSION"
for p in "${PLATFORMS[@]}"; do "build_$p"; done

echo
printf '%-38s %10s\n' Artifact Size
for s in "${SIZES[@]}"; do echo "$s"; done
