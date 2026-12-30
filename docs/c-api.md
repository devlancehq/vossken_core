# How apps talk to the core

This page is for developers who call the core from an app. The core is a native library:
`libvossken.dylib` on Apple systems and `libvossken.so` on Android. Its functions and the header
`libvossken.h` come from `cmd/libvossken`.

If you use Dart or Flutter, take the ready-made
[Dart package](https://github.com/devlancehq/vossken_app/tree/main/packages/vossken_core)
instead.

## The idea

You call a function, and you get JSON back. There are only two kinds of answers.

It worked:

```json
{"ok":true,"data":…}
```

It didn't work:

```json
{"ok":false,"error":{"code":"WRONG_PASSWORD","message":"…"}}
```

Use the `code` to decide what to do. The `message` is a fixed text that you can show to people.
It never contains a secret.

A typical session looks like this:

1. `vossken_version`: check that the library fits your app.
2. `vossken_open`: open the vault file. You get a number (`int64`), the **handle**. You pass it to every
   call that works with this vault.
3. `vossken_unlock`: unlock it with the master password and the Secret Key.
4. `vossken_list_items`, `vossken_get_item`, `vossken_reveal`: work with it.
5. `vossken_lock`, then `vossken_close`.

The exact JSON for each function is described next to its code in `cmd/libvossken`: `api.go`,
`items.go`, `sync.go`, `credentials.go` and `import_foreign.go`.

## Rules for calling

**Free every answer.** Every function returns a text that you have to free with
`vossken_free_string`. It overwrites the memory first, because the answer may contain a password
or the Secret Key. The only function without an answer is `vossken_free_string` itself.

**Pass secrets as bytes.** Passwords, Secret Keys, tokens and items with values go in as
`(const uint8_t *ptr, size_t len)`. The core makes its own copy, wipes it after the call and never
changes yours. Wipe yours yourself. Paths, IDs and names are normal C strings. One input can be at
most 16 MiB.

**Secrets come out only when you ask for them.** Lists, search results and items never contain
hidden values. You get a secret only from a call that is made for it:

| Call | What you get |
|---|---|
| `vossken_reveal`, `vossken_copy` | One hidden value |
| `vossken_totp_code`, `vossken_totp_preview` | The current 2FA code |
| `vossken_cred_fill` | The login to fill in |
| `vossken_generate_password` | A new password |
| `vossken_create` | The new Secret Key |
| Calls that log in to the sync server | The refresh token for the app to keep |
| `vossken_biometric_key` | The master key, written into a 32-byte buffer that you provide |

**Call slow functions in the background.** Creating, unlocking, changing the password, importing and
syncing take a while. Don't call them on the thread that draws the screen. `vossken_lock` never waits
for them.

**Send back the revision.** When you read an entry, you get its `rev`. Send it along when you update,
delete, rename or move the entry. If something else changed it in the meantime, you get `CONFLICT`
and nothing is written. Read it again and retry.

**Good to know**

- You can call every function from any thread.
- A handle number is never used twice. An unknown or closed one gives `INVALID_HANDLE`.
- Neither side keeps pointers of the other after a call.
- If the Go code panics inside a call, your app keeps running. You get `INTERNAL` with a fixed text. The
  reason is left out, because it might contain a secret.

**PRF in passkeys.** `vossken_passkey_create` and `vossken_passkey_get` answer websites that ask for a
[key](crypto.md#keys-for-websites). With `options`, everything is in there and in `responseJson`. Without `options`, send
`prf` as in WebAuthn, with the values as base64url and **not hashed**:

```json
{"eval":{"first":"…","second":"…"},"evalByCredential":{"<credentialId>":{"first":"…"}}}
```

`second` is optional, and `evalByCredential` is only for signing in. The answer has
`prf:{enabled,results:{first,second}}`. `enabled` is only there after creating. No `prf` in the answer means that the
website didn't ask or that the passkey can't do it. Treat the results like a password.

Deleting or replacing a passkey also deletes its keys, so data that a website encrypted with them stays locked. Warn
people before that. `hasPrf` tells you when: in a passkey's `info` from `vossken_get_item`, and next to the status
`exists` of `vossken_passkey_create`.

## Versions

The current version of the interface (ABI) is **1**. As long as this number stays the same, functions
are only added, never removed or changed. If the ABI isn't the one your app expects, don't use the
library.

`vossken_version` returns `{version, abi, format, kdf, aead, sqlite}`. `version` is the release the
library comes from, such as `1.2.0-beta.1`. Show it to people, so they can tell you which version they
use. A library you build yourself says `dev`.

## Error codes

| Code | What it means |
|---|---|
| `INVALID_HANDLE` | This vault isn't open |
| `INVALID_ARGUMENT` | Something in the request is wrong: bad input, a typo in the Secret Key, forbidden Argon2id settings or a file from a newer version |
| `LOCKED` | Unlock the vault first |
| `WRONG_PASSWORD` | The master password **or** the Secret Key is wrong. It never says which |
| `TAMPERED` | The encrypted data or its label was changed |
| `NOT_FOUND` | There is no such entry |
| `IO_ERROR` | The file couldn't be read or written |
| `CONFLICT` | The entry was changed in the meantime. Read it again and retry |
| `INTERNAL` | An unexpected error |

Only for sync: `SERVER_IDENTITY_CHANGED`, `NETWORK`, `SERVER_UNSUPPORTED`, `SERVER_ERROR`,
`SIGN_UP_NOT_ALLOWED`, `QUOTA_EXCEEDED`, `TOO_MANY_REQUESTS`, `LOGIN_NEEDED`, `SYNC_OFF`,
`SIGNED_OUT`.

Only for importing from other password managers: `IMPORT_FORMAT`, `IMPORT_TOO_LARGE`,
`IMPORT_CHANGED`, `IMPORT_RESTRICTED`.

## All functions

There are 72.

| Area | Functions |
|---|---|
| Library | `vossken_version`, `vossken_free_string` |
| Vault lifecycle | `vossken_create`, `vossken_open`, `vossken_status`, `vossken_unlock`, `vossken_lock`, `vossken_close`, `vossken_damaged`, `vossken_verify_password`, `vossken_change_password` |
| Biometric unlock | `vossken_biometric_key`, `vossken_unlock_with_master_key`, `vossken_bio_rules` |
| Items | `vossken_add_item`, `vossken_get_item`, `vossken_update_item`, `vossken_delete_item`, `vossken_duplicate_item`, `vossken_reveal`, `vossken_copy`, `vossken_totp_code`, `vossken_totp_preview`, `vossken_generate_password` |
| Folders, lists, search | `vossken_list_tree`, `vossken_list_items`, `vossken_search`, `vossken_add_folder`, `vossken_rename_folder`, `vossken_move`, `vossken_folder_stats`, `vossken_delete_folder` |
| Conflict copies | `vossken_list_conflicts`, `vossken_get_conflict`, `vossken_resolve_conflict` |
| Multi-select | `vossken_move_records`, `vossken_delete_preview`, `vossken_delete_records` |
| Backups | `vossken_export`, `vossken_restore`, `vossken_import`, `vossken_backup_info`, `vossken_import_restore_deleted`, `vossken_import_progress` |
| Import from other managers | `vossken_import_foreign_preview`, `vossken_import_foreign_commit`, `vossken_import_received_preview`, `vossken_import_received_commit` |
| Autofill and passkeys | `vossken_cred_candidates`, `vossken_cred_identities`, `vossken_cred_fill`, `vossken_cred_save_matches`, `vossken_cred_save`, `vossken_passkey_create`, `vossken_passkey_list`, `vossken_passkey_get`, `vossken_assetlinks_check` |
| Sync | `vossken_sync_check_server`, `vossken_sync_enable`, `vossken_sync_join`, `vossken_sync_now`, `vossken_sync_status`, `vossken_sync_disable`, `vossken_sync_set_pin`, `vossken_sync_relogin` |
| Devices | `vossken_sync_devices`, `vossken_sync_rename_device`, `vossken_sync_revoke_device`, `vossken_sync_remove_device`, `vossken_sync_ack_devices`, `vossken_sync_rejoin`, `vossken_sync_sign_out` |

The file `cmd/libvossken/exports.txt` is the official list. Two checks compare the library with it, the
test `TestExportList` and the script `scripts/check-apple-libs.sh`. They fail if there is one function
too many or too few.

## How we test it

`cmd/libvossken/testdata/abi_test.c` is a small C program. It calls the functions for vaults, items,
folders, backups and imports like a real app would. It also causes a panic on purpose, which must come
back as `INTERNAL`. For this it is built with the tag `vossken_selftest`, which adds a few functions just
for testing. Release builds never contain them.

The functions for sync, autofill, passkeys and biometric unlock are tested from Go, in
`cmd/libvossken/*_test.go`.
