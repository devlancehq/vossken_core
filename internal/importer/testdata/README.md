# Example files for the importer tests

These files look like exports from other password managers. **Everything in them is made up:** the names, the
addresses and the passwords. Never put real data here.

They follow the documented column names and Bitwarden's export format. The tests create the Bitwarden files with a
password themselves, from `bitwarden.json` (see `bitwarden_test.go`). The encryption for that follows the notes in
`bitwarden_crypto.go`.

Still to do (`TODO(fixture)`):

- Replace the files with real exports from test accounts and check the column names.
- Try a real Bitwarden export with a password, to prove that it works.
