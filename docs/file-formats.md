# How Vossken stores your data

This page describes what a vault looks like on the inside: the entries, the vault file, the backups
and how two versions of the same entry are compared. You need it if you work on the storage or want to
read a Vossken file with your own program.

There are three formats, and each has a version number:

| Format | Version | What it is |
|---|---|---|
| Records | 1 | One entry, such as an item or a folder |
| Vault file | 1 | The database on your device |
| Backup | 1 | A single `.vossken-backup` file |

If the core finds a version it doesn't know, it never guesses. It says that the file needs a newer
version of Vossken. How the encrypted pieces are built is explained in
[How the encryption works](crypto.md#how-changes-are-detected).

## Records

A record is one entry in the vault. Each one is encrypted separately. After decryption it is JSON, and
there are five kinds:

```json
item:      {"schema":1,"kind":"item","name":"…","folderId":"<recordId>|null","createdAt":"<RFC 3339 UTC>",
            "fields":[{"id":"<random>","kind":"email","label":"Email","value":"…","hidden":false}]}
folder:    {"schema":1,"kind":"folder","name":"…","parentId":"<recordId>|null","createdAt":"<RFC 3339 UTC>"}
device:    {"schema":1,"kind":"device","deviceId":"…","name":"…","platform":"…"}
manifest:  {"schema":1,"kind":"manifest","shard":<0-63>,"entries":[{"id":"…","vv":"…","deleted":false}]}
tombstone: {"deleted":true}
```

A **tombstone** is what remains of a deleted entry. It contains nothing except the information that the
entry is gone, so your other devices delete it too.

`createdAt` is set once and is only inside the encrypted part.

### Items and their fields

An item is a name with a list of fields, in the order you gave them. There are no special types for
logins or cards. A card is just an item with normal fields.

**Simple fields** hold one text:

| Shown normally | Always hidden |
|---|---|
| `text`, `username`, `email`, `phone`, `url`, `date`, `note` | `password`, `pin`, `walletWords` |

`walletWords` holds the recovery words of a crypto wallet, with one space between them. Any number of
words in any language is fine. They can't be copied.

**Fields with several parts** hold an object:

| Kind | What it holds | What stays hidden |
|---|---|---|
| `key` | An API key, a token or a private key | The key |
| `totp` | A 2FA code | The secret behind the code |
| `passkey` | A passkey | The private key and the PRF secret. No call ever returns them |
| `androidApp` | An Android app this login belongs to | Nothing |

A `key` can be typed in or read from a file:

```json
{"value":"…","encoding":"text"|"base64","fileName":"…"}
```

It can be up to 64 KiB. `base64` is for files that aren't text. `fileName` is optional and never contains
a path.

A `passkey` has a place for additions, `ext`:

```json
{"v":1,"credentialId":"…","rpId":"…","userHandle":"…","userName":"…","userDisplayName":"…","alg":-7,
 "privateKey":"…","createdAt":"<RFC 3339 UTC>","ext":{"prfSecret":"<base64, 32 bytes>"}}
```

`prfSecret` is for websites that ask a passkey for a [key](crypto.md#keys-for-websites). Every passkey that Vossken creates
gets one. It is missing in passkeys from version 1.0 and in imported ones, and is never added later: two devices
could add different ones. Version 1.0 keeps `ext` as it is. Other keys in `ext` are kept and ignored.

### Folders

You can't create two folders with the same name in the same place. Upper and lower case don't count as different
(the names are compared after Unicode NFC and simple case folding). Deleting a folder deletes everything
in it, in one step. A folder that somehow contains itself, or a very deep tree, can't freeze the app.

### Conflict copies

If two devices changed the same item, one version becomes a conflict copy. It has the extra key
`"conflictOf":"<recordId>"`. Newer copies also say which device wrote each version, and when:

```json
"conflict":{"kept":{"device":"<deviceId>","at":"<RFC 3339>"},"other":{…}}
```

`kept` is the version in the item, `other` is the one in the copy. If you decide to keep both, these keys are
removed.

### Entries from a newer version

An older app must never damage what a newer app has written:

| The core finds | What it does |
|---|---|
| An unknown `schema` or `kind` | Keeps the record exactly as it is and says that it needs a newer version. You can delete it but not edit it |
| An unknown kind of field | Keeps it through every edit, shows it hidden and read-only, never searches or copies it |
| Unknown extra keys in an item or folder | Keeps them. You can still edit the entry |

## Version vectors

How does Vossken know which version is newer? Clocks can be wrong. So every record counts its changes, per
device. That is a **version vector**:

```json
{"<deviceId>":3,"<otherDeviceId>":1}
```

This means: changed three times on the first device and once on the second. Each change adds one to the
counter of the device that made it.

When two versions meet, the counters tell what happened:

| Situation | Result |
|---|---|
| One version already includes the other | The newer one stays |
| Both are the same | Nothing to do |
| Both were edited separately | The latest edit wins (`modifiedAt`, then the device ID). For items, the other version is kept as `"<name> (conflict copy)"` |
| One was edited, one was deleted | The edit wins |
| Both were deleted | It stays deleted |

Importing a backup and sync use the same rules.

The exact format is JSON with sorted keys, used byte for byte in the
[label of the record](crypto.md#how-changes-are-detected). Counters start at 1, an empty vector is invalid, a
counter that gets too big is an error, and at most 1,000 devices fit in.

## The manifest: noticing a dishonest server

A server can't read your entries, but it could hide some or send old ones. The **manifest** is how your devices
notice. It is an encrypted list of the latest version the server has accepted of every entry.

The list is split into 64 parts, called shards. For the server they look like any other record. On your device
they are in a table of their own and never appear in lists, searches, counts or backups.

**Writing it.** At the end of a sync, when every change is uploaded, the device updates the shards whose entries
changed and uploads them last. Only versions that the server has accepted are listed, never a change that is still
waiting. If another device was faster, both lists are merged entry by entry, and the later version stays.

**Checking it.** After downloading everything, the device compares:

| What it finds | What it means | What it does |
|---|---|---|
| An entry is missing or too old | The server held something back (**withheld**) | Downloads everything again at the next sync |
| The server sent an older version than the accepted one it had before | The server went back in time (**rolled back**) | Keeps the local version and uploads it again |
| Two versions of one shard that don't know each other | The server told two devices different stories | Stops the sync with `TAMPERED` |

Nothing is ever deleted because of such a finding.

**Details**

- A record belongs to shard `(first byte of its ID) / 4`.
- The record ID of a shard is the first 16 bytes of `HMAC-SHA256(manifestKey, "shard|<n>")`, in hex, with
  `manifestKey = HKDF(accountKey, "vault/manifest/v1")`.
- The entries are sorted by ID.
- A shard with an unknown `schema` is kept, never overwritten and not checked.

## The vault file

The vault is one SQLite database. Only the core opens it. The apps never do.

**What is never in it:** your Secret Key, tokens, fingerprint or face data, the search index and anything
decrypted.

### How it is protected

- **Only your user account can read it.** The file, its side files (`-wal` and `-shm`) and the copies before an
  update have the permission 0600.
- **Other files are left alone.** The core first looks at the first 100 bytes. Without the SQLite mark and a
  version number, the file is "not a Vossken vault", and the core doesn't touch it.
- **Every read is checked.** The core builds the label from the columns and opens the entry with it. A changed
  column or a swapped blob gives `TAMPERED`.
- **Damaged entries are kept.** If an entry can't be opened, the core lists its ID as damaged. It never edits,
  deletes or overwrites it.

### Tables

| Table | What's in it |
|---|---|
| `header` | The vault ID, the settings for the password calculation and the locked account key |
| `records` | All entries, encrypted |
| `sync_state` | The sync server and how far this device is |
| `known_devices` | The devices of this vault, and which of them you have already seen |
| `quarantine` | Data from the server that couldn't be accepted |
| `manifest` | The shards from above |

```sql
CREATE TABLE header (id INTEGER PRIMARY KEY CHECK (id = 1), vault_id TEXT NOT NULL, kdf TEXT NOT NULL,
  salt BLOB NOT NULL, wrapped_account_key BLOB NOT NULL, header_rev INTEGER NOT NULL) STRICT;
CREATE TABLE records (id TEXT PRIMARY KEY, wrapped_key BLOB NOT NULL, blob BLOB NOT NULL, vv TEXT NOT NULL,
  deleted INTEGER NOT NULL CHECK (deleted IN (0,1)), modified_at TEXT NOT NULL, modified_by TEXT NOT NULL,
  dirty INTEGER NOT NULL DEFAULT 0 CHECK (dirty IN (0,1))) STRICT;
CREATE INDEX records_dirty ON records(dirty) WHERE dirty = 1;
CREATE TABLE sync_state (id INTEGER PRIMARY KEY CHECK (id = 1), device_id TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('offline','online')), server_url TEXT, pins TEXT,
  last_seq INTEGER NOT NULL DEFAULT 0,
  login_needed INTEGER NOT NULL DEFAULT 0 CHECK (login_needed IN (0,1)),
  signed_out INTEGER NOT NULL DEFAULT 0 CHECK (signed_out IN (0,1)),
  devices_seeded INTEGER NOT NULL DEFAULT 0 CHECK (devices_seeded IN (0,1))) STRICT;
CREATE TABLE known_devices (device_id TEXT PRIMARY KEY, acked INTEGER NOT NULL CHECK (acked IN (0,1))) STRICT;
CREATE TABLE quarantine (id TEXT NOT NULL, received_at TEXT NOT NULL, reason TEXT NOT NULL, raw BLOB NOT NULL) STRICT;
CREATE TABLE manifest (id TEXT PRIMARY KEY, wrapped_key BLOB NOT NULL, blob BLOB NOT NULL, vv TEXT NOT NULL,
  modified_at TEXT NOT NULL, modified_by TEXT NOT NULL) STRICT;
```

`header.kdf` is JSON with exactly this form:
`{"alg":"argon2id","memoryKiB":65536,"threads":4,"time":3}`.

### SQLite settings

The driver is `github.com/mattn/go-sqlite3`, built with `sqlite_omit_load_extension`. After opening the file, the
core reads every setting back. If one is different, it refuses the file.

| Setting | Value |
|---|---|
| Journal | WAL |
| `synchronous` | `FULL` |
| `fullfsync`, `checkpoint_fullfsync` | on |
| `secure_delete` | on |
| `foreign_keys` | on |
| Transactions | `BEGIN IMMEDIATE` |
| Waiting time if the file is busy | 5 seconds |
| Connections | one per process |

### When the format changes

Version 1 is the first one, so there is nothing to update yet. This is how it will work:

1. The core opens the file and sees an older version number (`PRAGMA user_version`).
2. It copies the file to `<path>.pre-v<N>`.
3. It updates the file step by step. Each step happens completely or not at all. No key is needed, so this
   works before you unlock.
4. It checks the result with `integrity_check` and `foreign_key_check`.
5. The copy is deleted after the next unlock that can open every entry. If anything fails, it stays.

For developers: never change or remove a step that was released. Only add new ones. Every released format has an
example file in `internal/vault/store/testdata/`.

## Backups

A backup is one file that ends in `.vossken-backup`. It is encrypted with your keys, so you need your master
password and Secret Key to open it.

```json
{"kind":"vault-backup","format":1,"exportedAt":"<RFC3339Nano>",
 "header":{"headerRev":…,"kdf":{…},"salt":"…","vaultId":"…","wrappedAccountKey":"…"},"body":"<base64>"}
```

The keys must be in exactly this order, those inside `header` are sorted, and the file ends with a line break
(`\n`). Any other form is refused.

**What's in it.** `body` holds all entries, sorted by ID. Each has `blob`, `deleted`, `id`, `modifiedAt`,
`modifiedBy`, `vv` and `wrappedKey`. The whole list is encrypted once more with
`backupKey = HKDF(accountKey, "vault/backup/v1")`. If the body is cut off or changed, nothing in it is accepted.

**What's not in it.** The device ID, the list of devices, everything about sync, the quarantine, the manifest and
fingerprint or face data. Damaged entries are skipped, and you are told about them.

**Limits.** 256 MiB per file and 100,000 records.

**Writing it.** The core first writes a temporary file (0600) and makes sure it is really on the disk. Then it
gives the file its final name. It never overwrites an existing file.

### Restore or import?

**Restore** creates a new vault from the backup. It opens with the master password and Secret Key of the backup.

**Import** brings the entries into the vault you already have. Your master password and Secret Key stay the same.

| The backup is from | Merge (normal) | Replace |
|---|---|---|
| the same vault | Each entry follows the rules for [version vectors](#version-vectors) | Every entry from the backup is written as a new change. Entries that aren't in the backup are deleted |
| another vault | The entries are copied in as new ones. Deleted ones are left out | Everything in your vault is deleted first, then copied as in Merge |
