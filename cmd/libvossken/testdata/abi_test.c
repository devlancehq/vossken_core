// Calls the vault, item, folder, backup and import exports of libvossken through
// the C ABI, the way Dart FFI / Swift / Kotlin will (sync, credential-provider and
// biometric exports are tested from Go). Built and run by TestCABI (abi_test.go) against a c-archive
// built with -tags "sqlite_omit_load_extension vossken_selftest".
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

#include "libvossken.h"

static int failures = 0;
static const char *dir;

#define CHECK(cond, ...) do { if (!(cond)) { failures++; fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
	fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

// cgo's generated header has no const; the library never writes to inputs.
static uint8_t *B(const char *s) { return (uint8_t *)(uintptr_t)s; }

static int is_ok(const char *r) { return r && strncmp(r, "{\"ok\":true", 10) == 0; }

// ok: result must be ok; returns it (caller frees).
static char *ok(char *r, const char *what) {
	CHECK(is_ok(r), "%s: %s", what, r ? r : "(null)");
	return r;
}

// code: result must be an error with this code; frees it.
static void code(char *r, const char *want, const char *what) {
	char pat[64];
	snprintf(pat, sizeof pat, "\"code\":\"%s\"", want);
	CHECK(r && strstr(r, "\"ok\":false") && strstr(r, pat), "%s: want %s, got %s", what, want, r ? r : "(null)");
	vossken_free_string(r);
}

static int has(const char *r, const char *s) { return strstr(r, s) != NULL; }

static long long handle_of(const char *r) {
	const char *p = strstr(r, "\"handle\":");
	return p ? atoll(p + 9) : -1;
}

// str_of copies the (JSON-unescaped) string value of the first "key" into
// buf. Handles \" and \\ (a rev is a JSON object string with quotes).
static void str_of(const char *r, const char *key, char *buf, size_t n) {
	char pat[64];
	snprintf(pat, sizeof pat, "\"%s\":\"", key);
	const char *p = strstr(r, pat);
	buf[0] = 0;
	if (!p) return;
	p += strlen(pat);
	size_t i = 0;
	while (*p && *p != '"' && i + 1 < n) {
		if (*p == '\\' && (p[1] == '"' || p[1] == '\\')) p++;
		buf[i++] = *p++;
	}
	buf[i] = 0;
}

// rev_of reads the current rev of an item (vossken_get_item), as the app does.
static void rev_of(long long h, char *id, char *buf, size_t n) {
	char *r = vossken_get_item(h, id);
	str_of(r, "rev", buf, n);
	vossken_free_string(r);
}

static void path(char *buf, size_t n, const char *name) { snprintf(buf, n, "%s/%s", dir, name); }

int main(int argc, char **argv) {
	if (argc < 2) { fprintf(stderr, "usage: abitest <empty dir>\n"); return 2; }
	dir = argv[1];
	char vp[1024], bp[1024], rp[1024], sk[128], fid[64], iid[64];
	const char *pw = "correct horse battery staple", *pw2 = "another long password";
	path(vp, sizeof vp, "v.vault"); path(bp, sizeof bp, "b.vossken-backup"); path(rp, sizeof rp, "r.vault");
	char *r;

	// Version; abi_test.go sets the release version like build-libs.sh does.
	r = ok(vossken_version(), "version");
	CHECK(has(r, "\"version\":\"9.8.7-beta.6\"") && has(r, "\"abi\":1") && has(r, "\"aead\":\"xchacha20poly1305\"") && has(r, "\"sqlite\":\"3."), "version: %s", r);
	vossken_free_string(r);

	// Create, status, a second create on the same path.
	r = ok(vossken_create(vp, B(pw), strlen(pw)), "create");
	long long h = handle_of(r);
	str_of(r, "secretKey", sk, sizeof sk);
	CHECK(h > 0 && strncmp(sk, "V1-", 3) == 0, "create: %s", r);
	vossken_free_string(r);
	code(vossken_create(vp, B(pw), strlen(pw)), "INVALID_ARGUMENT", "create existing");
	code(vossken_create(rp, B("short"), 5), "INVALID_ARGUMENT", "create short password");
	r = ok(vossken_status(h), "status");
	CHECK(has(r, "\"locked\":false"), "status: %s", r);
	vossken_free_string(r);

	// Folder + item with secret fields of every sort.
	r = ok(vossken_add_folder(h, "Work", NULL), "add_folder");
	str_of(r, "id", fid, sizeof fid);
	vossken_free_string(r);
	char item[2048];
	snprintf(item, sizeof item,
		"{\"name\":\"GitLab\",\"folderId\":\"%s\",\"fields\":["
		"{\"id\":\"f-user\",\"kind\":\"username\",\"label\":\"User\",\"value\":\"sam\"},"
		"{\"id\":\"f-pass\",\"kind\":\"password\",\"label\":\"Password\",\"value\":\"PW-SECRET-123\"},"
		"{\"id\":\"f-key\",\"kind\":\"key\",\"label\":\"Private key\",\"key\":{\"value\":\"KEY-SECRET\",\"fileName\":\"id_ed25519\"}},"
		"{\"id\":\"f-words\",\"kind\":\"walletWords\",\"label\":\"Wallet words\",\"value\":\"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"},"
		"{\"id\":\"f-totp\",\"kind\":\"totp\",\"label\":\"2FA\",\"otpauth\":\"otpauth://totp/Ex:mo?secret=JBSWY3DPEHPK3PXP&issuer=Ex\"}"
		"]}", fid);
	r = ok(vossken_add_item(h, B(item), strlen(item)), "add_item");
	str_of(r, "id", iid, sizeof iid);
	vossken_free_string(r);

	// Views never contain hidden values.
	const char *secrets[] = {"PW-SECRET-123", "KEY-SECRET", "abandon", "JBSWY3DP"};
	char *views[4];
	views[0] = ok(vossken_get_item(h, iid), "get_item");
	views[1] = ok(vossken_list_items(h, fid), "list_items");
	views[2] = ok(vossken_search(h, B("gitlab"), 6), "search");
	views[3] = ok(vossken_list_tree(h), "list_tree");
	CHECK(has(views[0], "\"summary\":\"id_ed25519\"") && has(views[0], "\"value\":\"sam\""), "get_item: %s", views[0]);
	CHECK(has(views[1], "\"subtitle\":\"sam\"") && has(views[2], iid) && has(views[3], "\"name\":\"Work\""), "lists");
	for (int v = 0; v < 4; v++) {
		for (size_t s = 0; s < sizeof secrets / sizeof *secrets; s++) CHECK(!has(views[v], secrets[s]), "view %d leaks %s", v, secrets[s]);
		vossken_free_string(views[v]);
	}
	r = ok(vossken_search(h, B("PW-SECRET"), 9), "search hidden");
	CHECK(has(r, "\"items\":[]"), "search finds hidden value: %s", r);
	vossken_free_string(r);

	// Reveal / copy through the policy table.
	r = ok(vossken_reveal(h, iid, "f-pass", "value"), "reveal password");
	CHECK(has(r, "PW-SECRET-123"), "reveal: %s", r);
	vossken_free_string(r);
	r = ok(vossken_copy(h, iid, "f-key", "value"), "copy key");
	vossken_free_string(r);
	r = ok(vossken_reveal(h, iid, "f-words", "value"), "reveal wallet words");
	vossken_free_string(r);
	code(vossken_copy(h, iid, "f-words", "value"), "INVALID_ARGUMENT", "copy wallet words (no copy path)");
	code(vossken_reveal(h, iid, "f-pass", "nonsense"), "INVALID_ARGUMENT", "unknown part");
	code(vossken_reveal(h, iid, "no-such-field", "value"), "NOT_FOUND", "unknown field");
	r = ok(vossken_totp_code(h, iid, "f-totp"), "totp_code");
	CHECK(has(r, "\"code\":\"") && has(r, "\"remaining\":"), "totp: %s", r);
	vossken_free_string(r);
	// a code for a 2FA value the editor has not saved yet.
	const char *setup = "JBSWY3DPEHPK3PXP";
	r = ok(vossken_totp_preview(B(setup), strlen(setup)), "totp_preview");
	CHECK(has(r, "\"code\":\"") && has(r, "\"remaining\":"), "totp_preview: %s", r);
	vossken_free_string(r);
	code(vossken_totp_preview(B("not base32 !"), 12), "INVALID_ARGUMENT", "totp_preview bad key");

	// Duplicate + removing read-only fields. A passkey item
	// can't be made through the API (the provider comes later): the self-test
	// export writes one as another version would.
	const char *pkb64 = "UEFTU0tFWS1QUklWQVRFLUtFWQ=="; // base64("PASSKEY-PRIVATE-KEY")
	char pkitem[2048], pkid[64], cpid[64], pkrev[256];
	snprintf(pkitem, sizeof pkitem,
		"{\"schema\":1,\"kind\":\"item\",\"name\":\"GitHub\",\"folderId\":null,\"createdAt\":\"2026-11-25T10:00:00Z\",\"fields\":["
		"{\"id\":\"k1\",\"kind\":\"username\",\"label\":\"User\",\"value\":\"sam\",\"hidden\":false},"
		"{\"id\":\"k2\",\"kind\":\"password\",\"label\":\"PW\",\"value\":\"PK-ITEM-PW-SECRET\",\"hidden\":true},"
		"{\"id\":\"p1\",\"kind\":\"passkey\",\"label\":\"Passkey\",\"value\":{\"v\":1,\"credentialId\":\"Y3JlZC1pZA\",\"rpId\":\"github.com\","
		"\"userHandle\":\"dXNlcg\",\"userName\":\"sam\",\"userDisplayName\":\"Mo\",\"alg\":-7,\"privateKey\":\"%s\","
		"\"createdAt\":\"2026-11-25T10:00:00Z\",\"ext\":{}},\"hidden\":true},"
		"{\"id\":\"u1\",\"kind\":\"hologram\",\"label\":\"Holo\",\"value\":\"HOLO-SECRET\",\"hidden\":false}]}", pkb64);
	r = ok(vossken_selftest_put_plaintext(h, B(pkitem), strlen(pkitem)), "selftest put passkey item");
	str_of(r, "id", pkid, sizeof pkid);
	vossken_free_string(r);
	r = ok(vossken_get_item(h, pkid), "get passkey item");
	CHECK(has(r, "Passkey · github.com") && has(r, "\"readOnly\":true") && !has(r, pkb64) && !has(r, "HOLO-SECRET"), "passkey item: %s", r);
	vossken_free_string(r);

	code(vossken_duplicate_item(h, pkid, ""), "INVALID_ARGUMENT", "duplicate empty name");
	code(vossken_duplicate_item(h, pkid, NULL), "INVALID_ARGUMENT", "duplicate NULL name");
	r = ok(vossken_duplicate_item(h, pkid, "GitHub (Kopie)"), "duplicate_item");
	CHECK(has(r, "\"skippedPasskeys\":1") && has(r, "\"skippedUnknown\":1") && !has(r, "SECRET") && !has(r, pkb64), "duplicate: %s", r);
	str_of(r, "id", cpid, sizeof cpid);
	vossken_free_string(r);
	CHECK(strlen(cpid) == 32 && strcmp(cpid, pkid) != 0, "duplicate id: %s", cpid);
	r = ok(vossken_get_item(h, cpid), "get copy");
	CHECK(has(r, "\"name\":\"GitHub (Kopie)\"") && has(r, "\"value\":\"sam\"") && !has(r, "Passkey") && !has(r, "hologram") &&
		!has(r, "\"id\":\"k1\"") && !has(r, "\"id\":\"k2\"") && !has(r, "PK-ITEM-PW-SECRET") && !has(r, pkb64), "copy: %s", r);
	vossken_free_string(r);
	code(vossken_duplicate_item(h, fid, "x"), "INVALID_ARGUMENT", "duplicate folder");
	code(vossken_duplicate_item(h, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "x"), "NOT_FOUND", "duplicate missing");

	// List rows carry createdAt / modifiedAt.
	r = ok(vossken_list_items(h, NULL), "list top level");
	CHECK(has(r, "\"createdAt\":\"2026-11-25T10:00:00.000000000Z\"") && has(r, "\"modifiedAt\":\"") && !has(r, pkb64), "list times: %s", r);
	vossken_free_string(r);

	// A passkey's value can't be edited, replaced, kept or re-created under its ID.
	const char *pkbad[] = {
		"{\"name\":\"GitHub\",\"folderId\":null,\"fields\":[{\"id\":\"p1\",\"kind\":\"passkey\",\"label\":\"P\",\"value\":\"PK-REPLACED-SECRET\"}]}",
		"{\"name\":\"GitHub\",\"folderId\":null,\"fields\":[{\"id\":\"p1\",\"kind\":\"text\",\"label\":\"P\",\"value\":\"PK-REPLACED-SECRET\"}]}",
		"{\"name\":\"GitHub\",\"folderId\":null,\"fields\":[{\"id\":\"p1\",\"kind\":\"passkey\",\"label\":\"P\",\"keep\":true}]}",
		"{\"name\":\"GitHub\",\"folderId\":null,\"fields\":[{\"id\":\"p1\",\"kind\":\"text\",\"label\":\"P\",\"value\":\"PK-REPLACED-SECRET\"}],\"removeReadOnly\":[\"p1\"]}",
		"{\"name\":\"GitHub\",\"folderId\":null,\"fields\":[{\"kind\":\"passkey\",\"label\":\"P\",\"value\":\"PK-REPLACED-SECRET\"}]}",
		"{\"name\":\"GitHub\",\"folderId\":null,\"fields\":[],\"removeReadOnly\":[\"k1\"]}",
	};
	for (size_t i = 0; i < sizeof pkbad / sizeof *pkbad; i++) {
		rev_of(h, pkid, pkrev, sizeof pkrev);
		r = vossken_update_item(h, pkid, pkrev, B(pkbad[i]), strlen(pkbad[i]));
		CHECK(!has(r, "PK-REPLACED"), "passkey update %zu echoes input: %s", i, r);
		code(r, "INVALID_ARGUMENT", "passkey update refused");
	}
	r = ok(vossken_get_item(h, pkid), "passkey item after refused updates");
	CHECK(has(r, "Passkey · github.com") && has(r, "\"id\":\"k1\""), "passkey item changed: %s", r);
	vossken_free_string(r);

	// Remove the passkey (and only it): editable fields kept by ID, the unknown field stays.
	const char *pkrm = "{\"name\":\"GitHub\",\"folderId\":null,\"fields\":["
		"{\"id\":\"k1\",\"kind\":\"username\",\"label\":\"User\",\"keep\":true},"
		"{\"id\":\"k2\",\"kind\":\"password\",\"label\":\"PW\",\"keep\":true}],\"removeReadOnly\":[\"p1\"]}";
	rev_of(h, pkid, pkrev, sizeof pkrev);
	vossken_free_string(ok(vossken_update_item(h, pkid, pkrev, B(pkrm), strlen(pkrm)), "update removeReadOnly passkey"));
	code(vossken_update_item(h, pkid, pkrev, B(pkrm), strlen(pkrm)), "CONFLICT", "removeReadOnly with stale rev");
	r = ok(vossken_get_item(h, pkid), "after removing passkey");
	CHECK(!has(r, "Passkey") && !has(r, "\"id\":\"p1\"") && has(r, "\"id\":\"u1\"") && has(r, "\"id\":\"k2\""), "after remove: %s", r);
	vossken_free_string(r);
	r = ok(vossken_reveal(h, pkid, "k2", "value"), "reveal kept password");
	CHECK(has(r, "PK-ITEM-PW-SECRET"), "kept password: %s", r);
	vossken_free_string(r);
	rev_of(h, pkid, pkrev, sizeof pkrev);
	vossken_free_string(ok(vossken_delete_item(h, pkid, pkrev), "delete passkey item"));
	code(vossken_duplicate_item(h, pkid, "x"), "NOT_FOUND", "duplicate deleted");
	rev_of(h, cpid, pkrev, sizeof pkrev);
	vossken_free_string(ok(vossken_delete_item(h, cpid, pkrev), "delete copy"));

	// Freed strings are zeroed first (same wipe as vossken_free_string).
	r = ok(vossken_reveal(h, iid, "f-pass", "value"), "reveal for wipe");
	size_t n = strlen(r);
	vossken_selftest_wipe(r);
	int zero = 1;
	for (size_t i = 0; i < n; i++) zero &= (r[i] == 0);
	CHECK(zero, "wipe left bytes");
	vossken_free_string(r);
	vossken_free_string(NULL);

	// Update with keep / keepParts: secrets don't round-trip through the app.
	const char *upd = "{\"name\":\"GitLab (work)\",\"folderId\":null,\"fields\":["
		"{\"id\":\"f-pass\",\"kind\":\"password\",\"label\":\"Password\",\"keep\":true},"
		"{\"id\":\"f-key\",\"kind\":\"key\",\"label\":\"Private key\",\"key\":{\"value\":\"\",\"fileName\":\"new_name\"},\"keepParts\":[\"value\"]}]}";
	char rev[256], stale[256];
	rev_of(h, iid, rev, sizeof rev);
	CHECK(rev[0] == '{', "get_item rev: %s", rev);
	vossken_free_string(ok(vossken_update_item(h, iid, rev, B(upd), strlen(upd)), "update_item keep"));
	// The rev we had is now stale: every change based on it is refused.
	strcpy(stale, rev);
	code(vossken_update_item(h, iid, stale, B(upd), strlen(upd)), "CONFLICT", "update with stale rev");
	code(vossken_delete_item(h, iid, stale), "CONFLICT", "delete with stale rev");
	r = ok(vossken_reveal(h, iid, "f-pass", "value"), "reveal kept");
	CHECK(has(r, "PW-SECRET-123"), "kept password: %s", r);
	vossken_free_string(r);
	r = ok(vossken_get_item(h, iid), "get updated");
	CHECK(has(r, "\"summary\":\"new_name\"") && has(r, "\"size\":10") && !has(r, "f-words"), "updated: %s", r);
	vossken_free_string(r);
	const char *bad = "{\"name\":\"x\",\"fields\":[{\"kind\":\"password\",\"value\":\"XYZ-SECRET-IN-BAD-INPUT\",\"bogus\":1}]}";
	r = vossken_add_item(h, B(bad), strlen(bad));
	CHECK(!has(r, "XYZ-SECRET"), "error echoes input: %s", r);
	code(r, "INVALID_ARGUMENT", "bad item JSON");
	code(vossken_add_item(h, NULL, 10), "INVALID_ARGUMENT", "NULL input with length");

	// Generator, folders.
	const char *opts = "{\"length\":20,\"lower\":true,\"digits\":true,\"upper\":false,\"symbols\":false}";
	r = ok(vossken_generate_password(B(opts), strlen(opts)), "generate_password");
	CHECK(has(r, "\"password\":\""), "generate: %s", r);
	vossken_free_string(r);
	code(vossken_generate_password(B("{\"length\":3}"), 12), "INVALID_ARGUMENT", "generate bad options");
	const char *pp = "{\"mode\":\"passphrase\",\"length\":20,\"lower\":true,\"upper\":true,\"digits\":true,"
		"\"symbols\":true,\"noLookAlikes\":false,\"words\":5,\"capitalize\":true,\"addNumber\":true,\"hyphens\":true}";
	r = ok(vossken_generate_password(B(pp), strlen(pp)), "generate passphrase");
	CHECK(has(r, "\"password\":\"") && has(r, "-"), "passphrase: %s", r);
	vossken_free_string(r);
	const char *badMode = "{\"mode\":\"x\",\"length\":20}";
	code(vossken_generate_password(B(badMode), strlen(badMode)), "INVALID_ARGUMENT", "generate bad mode");
	r = ok(vossken_list_tree(h), "list_tree for rev");
	char frev[256];
	str_of(r, "rev", frev, sizeof frev);
	vossken_free_string(r);
	code(vossken_rename_folder(h, fid, "{\"x\":1}", "work"), "CONFLICT", "rename with wrong rev");
	vossken_free_string(ok(vossken_rename_folder(h, fid, frev, "work"), "rename_folder"));
	rev_of(h, iid, rev, sizeof rev);
	vossken_free_string(ok(vossken_move(h, iid, rev, fid), "move"));
	r = ok(vossken_folder_stats(h, fid), "folder_stats");
	CHECK(has(r, "\"items\":1"), "stats: %s", r);
	vossken_free_string(r);
	vossken_free_string(ok(vossken_damaged(h), "damaged"));

	// Backup.
	r = ok(vossken_export(h, bp), "export");
	CHECK(has(r, "\"damaged\":[]"), "export: %s", r);
	vossken_free_string(r);

	// Passwords, lock / unlock.
	code(vossken_verify_password(h, B("wrong password!"), 15), "WRONG_PASSWORD", "verify wrong");
	vossken_free_string(ok(vossken_verify_password(h, B(pw), strlen(pw)), "verify"));
	vossken_free_string(ok(vossken_lock(h), "lock"));
	code(vossken_get_item(h, iid), "LOCKED", "get while locked");
	code(vossken_unlock(h, B(pw2), strlen(pw2), B(sk), strlen(sk)), "WRONG_PASSWORD", "unlock wrong password");
	code(vossken_unlock(h, B(pw), strlen(pw), B("V1-0000-0000-0000-0000-0000-0000-0000"), 37), "INVALID_ARGUMENT", "unlock typo");
	r = ok(vossken_unlock(h, B(pw), strlen(pw), B(sk), strlen(sk)), "unlock");
	CHECK(has(r, "\"damaged\":[]"), "unlock: %s", r);
	vossken_free_string(r);
	code(vossken_unlock(h, B(pw), strlen(pw), B(sk), strlen(sk)), "INVALID_ARGUMENT", "unlock twice");
	vossken_free_string(ok(vossken_change_password(h, B(pw2), strlen(pw2)), "change_password"));
	r = ok(vossken_backup_info(h, bp), "backup_info");
	CHECK(has(r, "\"sameVault\":true") && has(r, "\"exportedAt\":\""), "backup_info: %s", r);
	vossken_free_string(r);
	r = ok(vossken_import_progress(h), "import_progress");
	CHECK(has(r, "\"active\":false"), "import_progress idle: %s", r);
	vossken_free_string(r);
	r = ok(vossken_import(h, bp, B(pw), strlen(pw), B(sk), strlen(sk), "merge"), "import");
	CHECK(has(r, "\"skippedIds\":[]"), "import: %s", r);
	vossken_free_string(r);
	code(vossken_import(h, bp, B(pw), strlen(pw), B(sk), strlen(sk), "bogus"), "INVALID_ARGUMENT", "import mode");
	rev_of(h, iid, rev, sizeof rev);
	vossken_free_string(ok(vossken_delete_item(h, iid, rev), "delete_item"));
	r = ok(vossken_delete_folder(h, fid), "delete_folder");
	CHECK(has(r, "\"folders\":1"), "delete_folder: %s", r);
	vossken_free_string(r);
	// Merge the earlier backup: the deleted folder + item are reported, then brought back.
	r = ok(vossken_import(h, bp, B(pw), strlen(pw), B(sk), strlen(sk), "merge"), "import after delete");
	CHECK(has(r, "\"deletedHere\":{\"folders\":1,\"items\":1}") && has(r, "\"added\":0"), "deletedHere: %s", r);
	vossken_free_string(r);
	r = ok(vossken_import_restore_deleted(h, "restore"), "import_restore_deleted");
	CHECK(has(r, "\"added\":2"), "restore_deleted: %s", r);
	vossken_free_string(r);
	vossken_free_string(ok(vossken_import_restore_deleted(h, "discard"), "import_restore_deleted discard"));
	code(vossken_import_restore_deleted(h, "bogus"), "INVALID_ARGUMENT", "restore_deleted action");

	// Multi-select: IDs in as a JSON array, counts / folder names out, all or nothing.
	{
		char fa[64], fb[64], it[64], ids[256];
		r = ok(vossken_add_folder(h, "Sel A", NULL), "sel folder a");
		str_of(r, "id", fa, sizeof fa);
		vossken_free_string(r);
		r = ok(vossken_add_folder(h, "Sel B", NULL), "sel folder b");
		str_of(r, "id", fb, sizeof fb);
		vossken_free_string(r);
		char item[512];
		snprintf(item, sizeof item, "{\"name\":\"Sel item\",\"folderId\":\"%s\",\"fields\":["
			"{\"id\":\"p\",\"kind\":\"password\",\"label\":\"PW\",\"value\":\"SEL-SECRET-1\"}]}", fa);
		r = ok(vossken_add_item(h, B(item), strlen(item)), "sel item");
		str_of(r, "id", it, sizeof it);
		vossken_free_string(r);
		snprintf(ids, sizeof ids, "[\"%s\",\"%s\"]", fa, it);
		r = ok(vossken_delete_preview(h, ids), "delete_preview");
		CHECK(has(r, "\"folders\":1") && has(r, "\"folderNames\":[\"Sel A\"]") && has(r, "\"items\":1") &&
			has(r, "\"itemsInside\":1") && !has(r, "SEL-SECRET") && !has(r, "Sel item"), "delete_preview: %s", r);
		vossken_free_string(r);
		code(vossken_move_records(h, ids, fa), "INVALID_ARGUMENT", "move_records into itself");
		code(vossken_move_records(h, "not json", fb), "INVALID_ARGUMENT", "move_records bad json");
		code(vossken_move_records(h, NULL, fb), "INVALID_ARGUMENT", "move_records NULL");
		code(vossken_delete_records(h, "[]"), "INVALID_ARGUMENT", "delete_records empty");
		r = ok(vossken_move_records(h, ids, fb), "move_records");
		CHECK(has(r, "\"folders\":1") && has(r, "\"items\":0"), "move_records: %s", r);
		vossken_free_string(r);
		r = ok(vossken_move_records(h, ids, NULL), "move_records to top");
		vossken_free_string(r);
		snprintf(ids, sizeof ids, "[\"%s\",\"%s\"]", fa, fb);
		r = ok(vossken_delete_records(h, ids), "delete_records");
		CHECK(has(r, "\"folders\":2") && has(r, "\"items\":1"), "delete_records: %s", r);
		vossken_free_string(r);
		code(vossken_get_item(h, it), "NOT_FOUND", "item inside a deleted selection");
		code(vossken_delete_records(h, ids), "NOT_FOUND", "delete_records twice");
		code(vossken_delete_preview(-1, ids), "INVALID_HANDLE", "delete_preview bad handle");
	}

	// Import from another password manager: preview → commit, path and fd.
	{
		char cp[1024], src[64], sum[80];
		path(cp, sizeof cp, "chrome.csv");
		FILE *cf = fopen(cp, "w");
		fputs("name,url,username,password,note\nMock,https://a.example.com,mock-user,Mock-Pass-C-1,\n", cf);
		fclose(cf);
		const char *opts = "{\"date\":\"2026-12-12\"}";
		r = ok(vossken_import_foreign_preview(h, cp, "chrome-csv", B(opts), strlen(opts), NULL, 0), "foreign preview");
		CHECK(has(r, "\"items\":1") && has(r, "Imported from Chrome · 2026-12-12") && !has(r, "Mock-Pass-C-1"),
			"foreign preview: %s", r);
		str_of(r, "fileSha256", sum, sizeof sum);
		vossken_free_string(r);
		code(vossken_import_foreign_commit(h, cp, "chrome-csv", B(opts), strlen(opts),
			"0000000000000000000000000000000000000000000000000000000000000000", NULL, 0), "IMPORT_CHANGED", "foreign changed");
		code(vossken_import_foreign_preview(h, cp, "firefox-csv", NULL, 0, NULL, 0), "IMPORT_FORMAT", "foreign format");
		code(vossken_import_foreign_preview(h, cp, "nope", NULL, 0, NULL, 0), "INVALID_ARGUMENT", "foreign format id");
		int fd = open(cp, O_RDONLY);
		snprintf(src, sizeof src, "fd:%d", fd);
		r = ok(vossken_import_foreign_commit(h, src, "chrome-csv", B(opts), strlen(opts), sum, NULL, 0), "foreign commit fd");
		CHECK(has(r, "\"added\":1") && has(r, "\"folderId\":\""), "foreign commit: %s", r);
		vossken_free_string(r);
		CHECK(lseek(fd, 0, SEEK_CUR) == 0 && close(fd) == 0, "fd still owned by the caller");
		code(vossken_import_foreign_preview(h, "fd:999999", "chrome-csv", NULL, 0, NULL, 0), "IO_ERROR", "foreign bad fd");
		char bwp[1024];
		path(bwp, sizeof bwp, "bw.json");
		FILE *bf = fopen(bwp, "w");
		fputs("{\"encrypted\":true,\"passwordProtected\":true,\"salt\":\"c2FsdA==\",\"kdfType\":0,"
			"\"kdfIterations\":3000000,\"encKeyValidation_DO_NOT_EDIT\":\"2.a|b|c\",\"data\":\"2.a|b|c\"}", bf);
		fclose(bf);
		r = ok(vossken_import_foreign_preview(h, bwp, "bitwarden-json", NULL, 0, NULL, 0), "foreign needs password");
		CHECK(has(r, "\"needsPassword\":true"), "needsPassword: %s", r);
		vossken_free_string(r);
		code(vossken_import_foreign_preview(h, bwp, "bitwarden-json", NULL, 0, B("pw"), 2), "IMPORT_FORMAT", "foreign bad file");
		const char *sent = "{\"version\":{\"major\":1,\"minor\":0},\"exporterDisplayName\":\"Mock App\",\"accounts\":[{\"items\":["
			"{\"id\":\"a\",\"title\":\"Mock sent\",\"credentials\":[{\"type\":\"basic-auth\",\"password\":{\"value\":\"Mock-Pass-R-1\"}}]}]}]}";
		r = ok(vossken_import_received_preview(h, B(sent), strlen(sent), B(opts), strlen(opts)), "received preview");
		CHECK(has(r, "\"items\":1") && has(r, "Imported from Mock App · 2026-12-12") && !has(r, "Mock-Pass-R-1"),
			"received preview: %s", r);
		str_of(r, "fileSha256", sum, sizeof sum);
		vossken_free_string(r);
		r = ok(vossken_import_received_commit(h, B(sent), strlen(sent), B(opts), strlen(opts), sum), "received commit");
		CHECK(has(r, "\"added\":1"), "received commit: %s", r);
		vossken_free_string(r);
		code(vossken_import_received_commit(h, B(opts), strlen(opts), NULL, 0, sum), "IMPORT_CHANGED", "received changed");
		code(vossken_import_received_preview(h, B(opts), strlen(opts), NULL, 0), "IMPORT_FORMAT", "received format");
		vossken_free_string(ok(vossken_lock(h), "lock before foreign"));
		code(vossken_import_foreign_preview(h, cp, "chrome-csv", NULL, 0, NULL, 0), "LOCKED", "foreign locked");
		vossken_free_string(ok(vossken_unlock(h, B(pw2), strlen(pw2), B(sk), strlen(sk)), "unlock after foreign"));
	}

	// Close: the handle is gone and its number never comes back.
	vossken_free_string(ok(vossken_close(h), "close"));
	code(vossken_status(h), "INVALID_HANDLE", "status after close");
	code(vossken_close(h), "INVALID_HANDLE", "close twice");
	code(vossken_status(987654321), "INVALID_HANDLE", "unknown handle");
	r = ok(vossken_open(vp), "open");
	long long h2 = handle_of(r);
	vossken_free_string(r);
	CHECK(h2 > h, "handle reused: %lld after %lld", h2, h);
	vossken_free_string(ok(vossken_unlock(h2, B(pw2), strlen(pw2), B(sk), strlen(sk)), "unlock new password"));
	r = ok(vossken_restore(rp, bp, B(pw), strlen(pw), B(sk), strlen(sk)), "restore");
	long long h3 = handle_of(r);
	CHECK(h3 > h2 && has(r, "\"added\":"), "restore: %s", r);
	vossken_free_string(r);
	code(vossken_open(NULL), "INVALID_ARGUMENT", "open NULL");

	// A panic inside a call → INTERNAL, fixed message, no panic value.
	r = vossken_selftest_panic();
	CHECK(has(r, "\"message\":\"Internal error\"") && !has(r, "SECRET-IN-PANIC") && !has(r, "boom"), "panic: %s", r);
	code(r, "INTERNAL", "panic");

	vossken_free_string(ok(vossken_close(h2), "close h2"));
	vossken_free_string(ok(vossken_close(h3), "close h3"));

	if (failures) { fprintf(stderr, "%d failure(s)\n", failures); return 1; }
	printf("ABI SELFTEST OK\n");
	return 0;
}
