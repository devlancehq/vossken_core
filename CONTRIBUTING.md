# Contributing to Vossken core

Thank you for helping! The core protects people's passwords. So we are strict here, but the way
is simple. Please read this page before you start. Changes that don't follow it can't be merged,
even if the code works.

**On this page**

1. [The way from idea to merge](#the-way-from-idea-to-merge)
2. [Set up the project](#set-up-the-project)
3. [Where your code belongs](#where-your-code-belongs)
4. [Rules we never break](#rules-we-never-break)
5. [Add a function for the app, step by step](#add-a-function-for-the-app-step-by-step)
6. [Tests](#tests)
7. [Code style](#code-style)
8. [What we can't merge](#what-we-cant-merge)
9. [Checklist for your pull request](#checklist-for-your-pull-request)

> [!IMPORTANT]
> Did you find a security problem? Please don't open an issue. Report it privately, as described
> in [SECURITY.md](SECURITY.md).

## The way from idea to merge

1. **Talk to us first.** For anything bigger than a small fix, open an issue. This is a must for
   everything about encryption, file formats and new libraries.
2. **Read the page about your topic:**

   | You want to change | Read |
   |---|---|
   | Anything | [How the core is built](docs/architecture.md) |
   | Keys or encryption | [How the encryption works](docs/crypto.md) |
   | The vault file, backups or sync records | [How Vossken stores your data](docs/file-formats.md) |
   | Functions for the app | [How apps talk to the core](docs/c-api.md) |

3. **Create a branch from `alpha`.** Call it `feature/<name>` or `fix/<name>`. Keep it to one topic.

   ```sh
   git switch alpha && git pull && git switch -c feature/my-change
   ```

4. **Write the code and its tests.**
5. **Run `make check`.**
6. **Open a pull request against `alpha`**, never against `main`. Say what changes and why.
7. **Agree to the [Contributor License Agreement](CLA.md).** You do this once, with a comment in your
   first pull request. You keep the copyright to your work.

| Branch | What it's for |
|---|---|
| `main` | Released versions. It only gets merges from `alpha` |
| `alpha` | Finished work comes together here |
| `feature/…`, `fix/…` | One piece of work. Deleted after the merge |

GitHub checks every pull request and every change on `alpha` and `main`. It looks for secrets, runs the lint and all
tests. This never publishes anything. A pull request is only merged when all checks are green.

## Set up the project

You need Go 1.26 and a C compiler.

```sh
git clone https://github.com/devlancehq/vossken_core.git
cd vossken_core
git switch alpha
go install golang.org/x/vuln/cmd/govulncheck@latest
make check
```

If the last command ends without an error, you're ready. [Building and testing](docs/building.md) explains
everything else.

### Your editor needs one setting

The code only builds with the tag `sqlite_omit_load_extension`. The Makefile adds it for you. Your editor has to
know it too, or it shows an error in `guard.go`:

| Editor | What to do |
|---|---|
| VS Code | Nothing. It's already in `.vscode/settings.json` |
| GoLand | **Settings › Go › Build Tags › Custom tags**: `sqlite_omit_load_extension` |
| Others with gopls | `"buildFlags": ["-tags=sqlite_omit_load_extension"]` |

## Where your code belongs

Each package has one job. Put your code where the job is:

| Your change is about | Package | It must never |
|---|---|---|
| Encryption | `internal/crypto` | Contain a method we made up ourselves |
| Items, folders, search, generators | `internal/vault` | Know about SQLite or files |
| Reading and writing the vault file | `internal/vault/store` | Return an entry without checking its seal |
| Backups | `internal/backup` | Overwrite an existing file |
| Import from other apps | `internal/importer` | Trust the file. It can be broken or made to harm |
| Autofill and passkeys | `internal/credentials`, `internal/passkey` | Hand out a passkey's private key |
| Sync | `internal/sync` | Send anything that isn't encrypted |
| What the core and server share | `protocol` | Import `crypto` or `vault`, or use more than the standard library |
| Functions for the app | `cmd/libvossken` | Contain logic. It only passes calls on |

Does your change fit nowhere? Then let's talk about it in the issue before you create a new package.

## Rules we never break

1. **Readable data stays on the device.** This is also true for keys and everything that helps to guess a
   password.
2. **No encryption of our own.** Use only the standard library and `golang.org/x/crypto`, in the way the
   documentation describes.
3. **If in doubt, stop.** Bad input, an unknown version or a failed check is an error. Never go on with something
   weaker.
4. **No new network code.** Only [two files](docs/architecture.md#network) may go online. A test makes sure of it.
   There is no tracking, ever.
5. **No secrets in errors, logs or panics.** Keep secrets as `[]byte`, wipe them after use and compare them with
   `crypto/subtle`.
6. **Released formats stay forever.** Never change a released record, file or backup format, an update step or a
   function of the C interface. People have data in them. Add a new version instead.
7. **No new libraries** without an issue first.

## Add a function for the app, step by step

1. **Write the logic** in the right package under `internal/`, with tests.
2. **Add a normal Go function** such as `apiAddItem` to the matching file in `cmd/libvossken`: `api.go`,
   `items.go`, `sync.go`, `credentials.go` or `import_foreign.go`. Describe the JSON in its comment.
3. **Add the export** to the matching `export_*.go` file. It copies its input and calls your function, nothing more:

   ```go
   //export vossken_delete_item
   func vossken_delete_item(h C.int64_t, id, rev *C.char) *C.char {
   	return callExport(func(in *inputs) fn {
   		i, r := in.str(id), in.str(rev)
   		return func() (any, error) { return apiDeleteItem(int64(h), i, r) }
   	})
   }
   ```

4. **Add its name** to `cmd/libvossken/exports.txt` and to the list in [docs/c-api.md](docs/c-api.md#all-functions).
5. **Connect it in the app.** The app's
   [package](https://github.com/devlancehq/vossken_app/tree/main/packages/vossken_core#update-the-library) explains
   how. This is a pull request of its own.

## Tests

Every change needs tests. For a bug fix, write a test that fails without your fix.

- Use tables for several similar cases, and `t.TempDir()` for files.
- **Encryption and stored data:** also test what happens if someone changes the data. It has to be refused.
- **Code that reads files or messages:** add a fuzz test, and add it to `make fuzz`.
- **Sync:** run `make e2e` as well. It tests against the real server.
- **Encryption results:** never create the expected values with our own code. Use published ones or a separate program.
- Use only made-up data, and make it easy to see that it is.

## Code style

- `gofmt` and `go vet` decide. `make lint` should be clean, too.
- If you have to switch off a lint warning with `nolint`, name the rule and the reason.
- Keep packages small and functions simple.
- Comments say **why**, in plain words that a new person understands.
- Commit messages say what the change does: "Add …", "Fix …".

## What we can't merge

- Anything that breaks one of the [rules above](#rules-we-never-break)
- Encryption changes that we haven't agreed on in an issue
- Logic in `cmd/libvossken`, or code in the wrong package
- Changes without tests, or if `make check` fails
- A changed format without a new version
- New libraries that we haven't talked about
- Vault files, backups, build results (`out/`, `dist/`) or real secrets
- Several topics in one pull request
- Work from someone who hasn't agreed to the [Contributor License Agreement](CLA.md)

If something here stops you, don't give up. Ask in the issue, and we'll find a way together.

## Checklist for your pull request

```sh
make check
make lint
```

- [ ] My branch started from `alpha`, and the pull request goes to `alpha`
- [ ] It has one topic
- [ ] There are tests for my change
- [ ] The pages in `docs/` are still right
- [ ] There are no secrets or real data in the code and tests
- [ ] I agreed to the [CLA](CLA.md)

## License

Vossken core is licensed under the [AGPL-3.0](LICENSE). Your contribution will be, too.
The [CLA](CLA.md) also allows Devlance to publish it under other licenses, for example in app stores. The license of a new library
must fit it, and its text goes into [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
