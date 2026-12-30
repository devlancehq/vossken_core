# How the encryption works

This page explains how Vossken protects your data. The first part is for everyone who is
curious. After that come the exact details, so that experts can check our work.

All encryption is in `internal/crypto`. It uses only Go's standard library and
`golang.org/x/crypto`. We didn't invent any encryption of our own.

## The short version

1. Your **master password** goes through a slow calculation. Guessing passwords becomes
   expensive.
2. The result is mixed with your **Secret Key**, a long random code. Together they make the
   **master key**.
3. The master key opens the **account key**. That one is random and belongs to your vault.
4. The account key opens the **item keys**. Every item has its own.
5. Each item key opens one item.

Nothing works without both your master password and your Secret Key. Neither of them is
stored in the vault file.

## The methods

| Job | Method | Details |
|---|---|---|
| Turn the password into a key | Argon2id | 3 rounds, 64 MiB of memory, 4 threads, 32 bytes out, a random 16-byte salt for each vault |
| Make one key from another | HKDF-SHA256 | 32 bytes out |
| Encrypt | XChaCha20-Poly1305 | 32-byte key, random 24-byte nonce, 16-byte tag |
| Random numbers | `crypto/rand` | If it fails, the program stops instead of going on without randomness |
| Log in to the server | Ed25519 | The key is made from the master key |

A **salt** is a random value that makes the same password give a different result in every
vault. A **nonce** is a random value that is used only once. The **tag** is a seal. If even
one bit changes, the seal breaks.

## The keys, step by step

```
password ──Argon2id(salt)──► pwKey
pwKey ‖ Secret Key ──HKDF(salt, "vault/master/v1")──► masterKey

masterKey ──HKDF("vault/wrap/v1")──► wrappingKey     opens only the account key
masterKey ──HKDF("vault/sign/v1")──► Ed25519 seed    logs in to the server (sync only)

wrappingKey ──seals──► ACCOUNT KEY    random, 32 bytes
ACCOUNT KEY ──seals──► ITEM KEY       random, 32 bytes, one for each record
ITEM KEY    ──seals──► the record     item, folder, device or deletion mark

ACCOUNT KEY ──HKDF("vault/backup/v1")────► backupKey     seals the content of a backup
ACCOUNT KEY ──HKDF("vault/manifest/v1")──► manifestKey   names the parts of the manifest
```

The sign `‖` means "one after the other". The texts in quotes make sure that each key has only
one job. Only the master key step uses the vault's salt. The later HKDF steps use an empty
salt, as described in RFC 5869. An item keeps its key when you edit it.

**Wrong password or wrong Secret Key?** The core doesn't say. Both give the same error,
`WRONG_PASSWORD`. It also doesn't store a hash of your password anywhere.

**What happens when you change the master password?** The vault gets a new salt, and the
account key gets a new lock. The header revision goes up by one. Your items stay as they
are. The old locked key is then cleared from SQLite's write-ahead log.

**What is the login key for?** It signs every request that changes the vault on the server:
signing up, logging in, uploading, changing the password, deleting the vault and signing a
device out. Someone who steals only an access token can read encrypted data and the list of
devices, but can't change anything.

## Master password

- A new password needs at least 10 characters (code points) and at most 1,024 bytes.
- These rules apply only when you **set** a password. Unlocking, restoring and importing
  never check them. So if we change the rules one day, nobody gets locked out.
- The same letter can be stored in different ways. The core brings the password into one
  standard form first (Unicode NFC), so it works from every keyboard. It must be valid UTF-8.
- Nothing else is changed. Spaces and capital letters count.

## Secret Key

- Every vault gets its own. It has 128 random bits and is needed for every unlock.
- The app keeps it in the Keychain or the Android Keystore, never in the vault file.
- It looks like this: `V1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
- It is written in Crockford Base32 and has a 12-bit checksum at the end: the first 12 bits
  of `SHA-256("vossken/secret-key/v1" ‖ key)`. So the core finds a typo at once, before the
  slow calculation starts.
- It's easy to type. Case, spaces and dashes don't matter. `O` counts as `0`, and `I` and `L`
  count as `1`.

## Fingerprint and face

1. You turn it on and enter your master password. The core checks it.
2. The core gives the app the **master key**.
3. The app locks it with a key inside the device's security hardware (Secure Enclave or
   Android Keystore). That key works only right after a fingerprint or face check. The
   result stays on this device.
4. To unlock, the app gets the master key back and passes it to the core together with the
   Secret Key.

The master key and the Secret Key together open the whole vault. So this way of unlocking is
only as safe as the security hardware of your device. The core itself stores neither of them.

## Keys for websites

A website can ask a passkey for a key, for example to encrypt data. This is the
[PRF extension](https://www.w3.org/TR/webauthn-3/#prf-extension) of WebAuthn. The website sends a value, and the same
value always gives the same key:

```text
key = HMAC-SHA-256(PRF secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ value))
```

The PRF secret is 32 random bytes, a different one for every passkey, and is never used for anything else. It stays in
the core. A website only gets keys for its own passkeys, and only after the user confirmed the sign-in.

If the passkey is deleted, its keys are gone, and so is everything that was encrypted only with them.

## How changes are detected

Every encrypted piece, called a **blob**, looks like this:

```
[version 0x01][nonce, 24 bytes][encrypted data][tag, 16 bytes]
```

When the core seals a blob, it adds a label that says where the blob belongs. The label isn't
secret, but it is part of the seal. Experts call it associated data, or AAD. The version byte
is sealed as well: `[version byte] ‖ <label>`.

```
account key: vault:<vaultId>|account-key|v1
item key:    vault:<vaultId>|item-key|<recordId>|v1
record:      vault:<vaultId>|item|<recordId>|ver:<versionVector>|del:<bool>|at:<RFC3339Nano>|by:<deviceId>|v1
backup:      vault:<vaultId>|backup|1|<exportedAt>|<hex SHA-256 of the header>|v1
```

If someone moves a blob to another entry, swaps in an older blob or edits one of the values in
the label, the seal no longer fits. The core then reports `TAMPERED` and doesn't open it.

There is one thing a seal can't show. If someone puts back a complete old entry together with its
old label, everything fits, because it was real once. The same is true for a complete old vault
file. When you use sync, your devices compare the versions the server sends with the ones they know.

An ID is a random 128-bit number, written as 32 lowercase hex characters. All parts of a label
are checked so that none can contain the separator `|`. Otherwise two different places could
end up with the same label.

## Limits for the password calculation

The settings for Argon2id come from the vault file, a backup or a server. Someone could have
changed them there. So the core checks them before **every** run. It refuses anything outside
these limits with `INVALID_ARGUMENT`:

| Setting | Allowed |
|---|---|
| Method | only `argon2id` |
| Memory | 64 MiB to 1 GiB |
| Rounds (time) | 3 to 20 |
| Threads | 1 to 16 |
| Salt | at least 16 bytes |

Too low would make guessing easy. Too high could freeze your device. The lower limits never go
down. The upper limits may still change, but never below what a released version could have
written.

## Which error you get

| Situation | Error |
|---|---|
| The account key doesn't open during unlock, restore or import | `WRONG_PASSWORD` |
| Anything else doesn't open | `TAMPERED` |
| A blob has an unknown version | `TAMPERED` |

Inside `internal/crypto` there is just one error for a broken seal, `ErrAuthFailed`.

## Secrets in memory

The core wipes secrets after use. It can't promise that no copy is left, because Go may have
moved the data around before. Locking wipes the account key, the copy of the Secret Key, the
login key and the search index. Keys, readable data and hidden values never appear in error
messages, logs or crash reports of the core.

## How we test it

We compare our results with published examples, called test vectors:

| Method | Source |
|---|---|
| HKDF-SHA256 | RFC 5869, Appendix A |
| XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha-03, A.3.1 |
| Argon2id | the reference vectors of phc-winner-argon2 |
| 2FA codes (TOTP) | RFC 6238, for all three hash methods |
| Keys for websites (PRF) | WebAuthn Level 3, 16.17.1.2 |

The whole way from the password to an encrypted record is tested with
`internal/crypto/testdata/composition_v1.json`. Those values were made by a separate program
that isn't written in Go. Never create them with the Go code, or the test would only compare
the code with itself.
