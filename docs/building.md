# Building and testing the core

This page takes you from a fresh copy of the code to finished libraries for the apps.

## What you need

| For | You need |
|---|---|
| Everything | Go 1.26 and a C compiler |
| `make check` | [`govulncheck`](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck), see below |
| macOS and iOS libraries | A Mac with Xcode |
| Android libraries | The Android NDK. The script takes the one in `ANDROID_NDK_HOME`, or the newest one in `~/Library/Android/sdk/ndk` |

The exact Go version is in `go.mod`. To install `govulncheck`:

```sh
go install golang.org/x/vuln/cmd/govulncheck@latest
```

## Test your changes

```sh
make check
```

This checks the formatting, runs all tests and looks for known security problems in the
libraries we use. Run it before every commit.

There is more if you need it:

| Command | What it does |
|---|---|
| `make lint` | Extra style checks with golangci-lint (optional) |
| `make fuzz` | Feeds random data into the code that reads files and messages. Run it longer with `FUZZTIME=5m make fuzz` |
| `make e2e` | Tests sync against the real server |

> [!NOTE]
> Always use the Makefile. If you call `go build` or `go test` yourself, add
> `-tags sqlite_omit_load_extension`. It turns off a risky SQLite feature. Without it, the
> build stops on purpose.

### Testing with the server

`make e2e` needs [vossken_server](https://github.com/devlancehq/vossken_server) next to this
folder. Create a file called `go.work` in the folder that contains both. Don't commit it.

```
go 1.26.1

toolchain go1.26.12

use (
	./vossken_core
	./vossken_core/e2e
	./vossken_server
)
```

## Build the libraries

For all platforms:

```sh
make libs
```

Or only for some:

```sh
scripts/build-libs.sh macos ios
```

You find the result in `out/`:

| Platform | File | Made for |
|---|---|---|
| macOS | `libvossken.dylib` | Apple chips and Intel, together and separate |
| iOS | `libvossken.dylib` | iPhone, and the simulator on Apple chips and Intel |
| Android | `libvossken.so` | arm64-v8a, armeabi-v7a and x86_64, with 16 KB pages |

To hand them over to the app, run this. It copies the files to `dist/` under their release
names and writes their checksums to `SHA256SUMS`:

```sh
scripts/package-release.sh macos ios android sums
```

### Checks after the build

Each Apple library is checked automatically with `scripts/check-apple-libs.sh`. It looks at the
file type, the install name `@rpath/libvossken.dylib` and the header space. It also makes sure that
the library contains exactly the functions in `libvossken.h`, no more and no less.

This runs the iOS library in the simulator:

```sh
scripts/ios-sim-test.sh
```

### Why iOS is special

Go can't build this kind of library for iOS directly. So our script takes what Go can build (a
`c-archive`) and links it with Apple's compiler. Go doesn't officially support this step. To stay
safe, the script accepts only the exact Go version from `go.mod`.

## Publish a version

Only a version tag publishes something. The tag decides what it becomes:

| Tag | What it is | The commit must be on |
|---|---|---|
| `v1.2.0` | A release | `main` |
| `v1.2.0-beta.1` | A pre-release for testing. `-alpha.1` and `-rc.1` work, too | `alpha` |

```sh
git tag v1.2.0-beta.1 alpha
git push origin v1.2.0-beta.1
```

GitHub then checks the tag, runs all checks again and builds the libraries for macOS, iOS and Android. At the end it creates
a release with all files and their checksums. The libraries know the version from the tag, there is no number to change in
the code. If the tag is on the wrong branch or a check fails, nothing is published.

## Test data for the encryption

We compare the encryption with published examples. The [cryptography page](crypto.md#how-we-test-it)
lists them. One more file covers the whole way from the password to an encrypted entry. It was made
without our Go code, by `gen_composition_v1.py` in `internal/crypto/testdata/`. The script needs
`python3` and OpenSSL 3.2 or newer.
