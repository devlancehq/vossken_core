# How Vossken core is built

This page shows the parts of the core and how they work together. It's a good first
read if you want to work on the code. For a simple introduction, start with the
[README](../README.md).

## The big picture

The core is one Go project. It is built into one native library called **libvossken**.
The apps hand it a request, and it hands back an answer. The apps never touch the vault
file, the keys or the sync server themselves.

```mermaid
flowchart TD
  App["The app<br>(Flutter, Swift, Kotlin)"] -- "request and answer as JSON" --> C["cmd/libvossken<br>the only way in"]
  C --> F["Features<br>backup, import, autofill, sync"]
  F --> St["internal/vault/store<br>the vault file"]
  St --> V["internal/vault<br>keys, items, folders, search"]
  V --> K["internal/crypto<br>all encryption"]
```

An example: you save a new password.

1. The app calls `vossken_add_item` with the new item.
2. `cmd/libvossken` checks the request and copies it.
3. `internal/vault` makes a new key for the item.
4. `internal/crypto` encrypts the item and its key.
5. `internal/vault/store` writes the encrypted result into the vault file.

## The parts

### `cmd/libvossken`: the way in

This is the only part the apps can call. The functions in `export_*.go` are thin. They
pass the work on to normal Go functions, which the tests can call directly. The
[C API page](c-api.md) lists every function.

### `internal/crypto`: the encryption

Everything about encryption is here and nowhere else. It is a strict layer on top of Go's
standard library and `golang.org/x/crypto`. It checks every input. If something can't be
opened, it returns the same error, `ErrAuthFailed`, and never says why. Only an unknown
version has an error of its own. The [cryptography page](crypto.md) has the details.

### `internal/vault`: the open vault

This is the vault in memory. It knows about keys, unlocking and locking, items and their
fields, folders, search, the password generator and 2FA codes. It also holds the key for
logging in to the sync server. It doesn't know how or where the vault is stored.

### `internal/vault/store`: the vault file

This part reads and writes the file, which is a SQLite database. It stores exactly what
`internal/vault` gives it. Every time it reads an entry, it checks that nobody changed it.
Every change is written completely or not at all.

### The features

These are built on top of the store:

| Package | What it does |
|---|---|
| `internal/backup` | Writes and restores backups |
| `internal/importer` | Reads exports from other password managers |
| `internal/credentials` | Autofill |
| `internal/passkey` | Creates passkeys and signs in with them |
| `internal/sync` | Talks to the sync server |

`internal/biorules` decides when fingerprint or face unlock needs the master password again.

### `protocol`: the shared language

This describes what the core and the server say to each other. It is the only package that
other projects can import, and the server does. That's why it uses only the standard
library and never touches `crypto` or `vault`. The server must never be able to decrypt
anything.

## Network

The core goes online in exactly two files:

| File | Why | Limits |
|---|---|---|
| `internal/sync/transport.go` | Sync | Only talks to the vault's own server, over TLS 1.2 or newer, and only if the server's key matches the saved pin |
| `internal/credentials/assetlinks_fetch.go` | Asks a website if an Android app belongs to it | HTTPS only, no redirects, stops after 5 seconds, reads at most 64 KiB, sends no user data |

The test `internal/credentials/nonetwork_test.go` goes through every Go file. It fails if
any other file uses the network.

## Doing several things at once

**Every call is safe from any thread.** An open vault is a number, called a handle. A number
is never used twice, so an old one can't open the wrong vault by accident.

**Locking never waits.** Unlocking takes a moment on purpose, because it makes guessing
expensive. If you lock the vault during that time, the lock wins. The unlock throws its
result away and wipes its keys.

**Several programs can use one vault file.** On an iPhone, the app and its AutoFill extension
do. Each write is one short database transaction (`BEGIN IMMEDIATE`).

**Nobody overwrites a newer change.** Each entry has a revision, `rev`. The app sends back the
one it has seen. If the entry was changed in the meantime, the core answers `CONFLICT` and
writes nothing.

## Known limits

We want you to know what the core can't do:

- **Some secrets stay in memory for a while.** Go and Dart can't wipe text from memory. This
  affects values you have shown on screen and the tokens for the sync server. The tokens
  prove which device is asking, but they can't decrypt anything.
- **Deleted data may survive on flash storage.** The core overwrites deleted data, but the
  storage chip decides what really happens (`secure_delete` is best effort).
- **Sizes are visible.** The length of an encrypted item shows roughly how much is in it.
- **An older state can be put back.** Someone who can write to your device can replace the
  vault file, or a complete entry in it, with an older copy.
- **No outside expert has checked the security yet.** The code is public, so anyone can look
  at how it works.
