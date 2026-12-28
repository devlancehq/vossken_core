<p align="center">
  <img src="docs/logo.svg" alt="The Vossken fox" width="110">
</p>

<h1 align="center">Vossken core</h1>

<p align="center">
  <b>The engine that keeps your passwords safe.</b><br>
  It does all the encryption for the Vossken apps.
</p>

<p align="center">
  <a href="#what-is-this">What is it?</a> ·
  <a href="#how-does-it-lock-my-vault">How it locks</a> ·
  <a href="#a-closer-look">A closer look</a> ·
  <a href="#for-developers">For developers</a> ·
  <a href="docs/crypto.md">All the details</a>
</p>

> [!WARNING]
> Vossken is still being built, and no outside expert has checked its security so
> far. Please don't use it for your real passwords yet.

## What is this?

[Vossken](https://github.com/devlancehq/vossken_app) is a password manager for
Android, iPhone and Mac. This is its engine.

If Vossken were a car, the app would be the steering wheel and the dashboard. The core
is what's under the hood. You never see it, but it does the important work:

- It **encrypts and decrypts** everything in your vault.
- It **stores** the vault on your device.
- It **searches**, makes strong passwords and calculates your 2FA codes.
- It **creates passkeys** and signs you in with them.
- It **imports** passwords from other apps, and makes backups.
- It **syncs** with your own server, if you want that.

**Are you looking for the app?** It's over at
[vossken_app](https://github.com/devlancehq/vossken_app).

## Why is it separate?

All Vossken apps use the same engine. That has two advantages:

- **One place to check.** Anyone who wants to know if Vossken is safe only has to look
  here, not at three different apps.
- **One place to fix.** An improvement reaches Android, iPhone and Mac at the same time.

## How does it lock my vault?

Imagine a safe inside a safe:

1. **You bring two keys.** Your master password, and a Secret Key that Vossken made for
   you. Only both together open the outer safe.
2. **Inside is one more key.** It is random, and no human ever sees it.
3. **This key opens many small safes.** Every item in your vault has a small safe of its
   own, with its own lock.

```mermaid
flowchart TD
  P["Master password"] --> M["Master key"]
  S["Secret Key"] --> M
  M -- unlocks --> A["Account key"]
  A -- unlocks --> I1["Key for item 1"] --> D1["Item 1"]
  A -- unlocks --> I2["Key for item 2"] --> D2["Item 2"]
```

Why so many? If you change your master password, only the outer safe gets a new lock.
Everything inside stays untouched, so it takes a moment instead of minutes.

### What if someone steals the vault file?

They see random noise. To open it they need your master password and your Secret Key.
The Secret Key isn't in the file. The app keeps it separately, in the protected key
storage of your device.

### What if someone changes the file?

The core notices. Every small safe has a seal that also says where it belongs. If someone
changes something or swaps two items, the seal doesn't match and the core refuses to open
it.

### What if I forget my master password?

Then nobody can open the vault, and that includes us. There is no back door. The core
couldn't keep others out if it had one.

## A closer look

From here on it gets technical.

### The building blocks

We didn't invent our own encryption. The core uses well-known methods from Go's standard
library and its official crypto package:

| Job | Method | In plain words |
|---|---|---|
| Password to key | **Argon2id**, 64 MiB of memory | Slow and memory-hungry on purpose, so guessing is expensive |
| Deriving keys | **HKDF-SHA256** | Makes separate keys for separate jobs |
| Encryption | **XChaCha20-Poly1305** | Scrambles the data and detects every change |
| Server login | **Ed25519** | Signs in without sending a password |

The Secret Key has 128 random bits. That is far too many to guess, even for all the
computers in the world together. So even a weak master password can't be guessed from
data that was stolen from a server.

### Rules the core never breaks

1. **Readable data and keys never leave the device.** The server only gets encrypted data.
2. **No home-made encryption.**
3. **If in doubt, stop.** When something looks wrong, the core reports an error. It never
   falls back to something weaker.
4. **Almost no network.** Only two files may go online: the one for sync, and one that asks
   a website if an Android app belongs to it. A test fails if any other file tries.
5. **No secrets in error messages or logs.** And no tracking, ever.

### Hidden values stay hidden

Lists and search results never contain your passwords, not even inside the app. The core
hands over a hidden value only when you ask to see, copy or use it. Search works in memory
only and is wiped when the vault locks.

### Known limits

- The core tries to wipe secrets from memory, but it can't guarantee it for every copy.
- The size of an encrypted item shows roughly how much is in it.
- Someone who can write to your device could put back an older copy of the whole vault.

The [architecture page](docs/architecture.md#known-limits) has the full list.

## For developers

The core is written in Go and built as a native library, **libvossken**. The apps talk to it
through a small C interface with JSON.

You need Go 1.26 and a C compiler:

```sh
make check   # format, vet, tests, known vulnerabilities
make libs    # the libraries for macOS, iOS and Android
```

[Building and testing](docs/building.md) has the details.

### Where to find things

| Folder | What's inside |
|---|---|
| `cmd/libvossken` | The C interface, the only way in |
| `protocol` | What the core and the server say to each other |
| `internal/crypto` | All encryption |
| `internal/vault` | Keys, items, folders, search and generators |
| `internal/vault/store` | The vault file |
| `internal/backup` | Backups |
| `internal/importer` | Import from other apps |
| `internal/credentials`, `internal/passkey` | Autofill and passkeys |
| `internal/biorules` | When fingerprint and face unlock need the master password |
| `internal/sync` | Sync |
| `e2e` | Tests against the real [server](https://github.com/devlancehq/vossken_server) |
| `scripts` | Build and check the libraries |

### Read more

- [Architecture](docs/architecture.md): how the parts fit together
- [Cryptography](docs/crypto.md): every algorithm, key and limit
- [File formats](docs/file-formats.md): the vault file, backups and sync records
- [C API](docs/c-api.md): how to call the library
- [Building and testing](docs/building.md)

Ideas, bug reports and code are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how it
works. Did you find a security problem? Please report it privately, as described in the
[security policy](SECURITY.md).

## License

Copyright (C) 2026 Devlance UG (haftungsbeschränkt)

Vossken core is open source under the [GNU Affero General Public License v3.0](LICENSE)
(AGPL-3.0-only). In short: you may use, study, change and share it. If you distribute a
changed version, or offer it over a network, you must give its users the source code under
the same license.

The licenses of the libraries it includes are in
[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
