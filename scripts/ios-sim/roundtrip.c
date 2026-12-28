// Round trip through a RELEASE libvossken dylib, loaded with dlopen the way
// Dart FFI's DynamicLibrary.open does. Built for the iOS simulator and run
// with `xcrun simctl spawn` by scripts/ios-sim-test.sh (the iOS dylibs are
// linked by us from Go's c-archive, so they get their own end-to-end test).
//
// Every unlock runs on a background pthread (the app runs it with
// Isolate.run). The lock-during-unlock step checks that vossken_lock returns at
// once while Argon2id is still running, that the interrupted unlock reports
// LOCKED (it discards its result, vault.Unlock → ErrLocked) and that the
// vault ends locked.
//
//   roundtrip <path/to/libvossken.dylib> <empty dir>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef char *(*fn_v)(void);
typedef void (*fn_free)(char *);
typedef char *(*fn_create)(char *, uint8_t *, size_t);
typedef char *(*fn_h)(int64_t);
typedef char *(*fn_unlock)(int64_t, uint8_t *, size_t, uint8_t *, size_t);
typedef char *(*fn_add)(int64_t, uint8_t *, size_t);
typedef char *(*fn_get)(int64_t, char *);
typedef char *(*fn_reveal)(int64_t, char *, char *, char *);

static fn_v vossken_version;
static fn_free vossken_free_string;
static fn_create vossken_create;
static fn_h vossken_status, vossken_lock, vossken_close;
static fn_unlock vossken_unlock;
static fn_add vossken_add_item;
static fn_get vossken_get_item, vossken_list_items;
static fn_reveal vossken_reveal;

static int failures = 0;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; fprintf(stderr, "FAIL line %d: ", __LINE__); \
	fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

static uint8_t *B(const char *s) { return (uint8_t *)(uintptr_t)s; }
static int has(const char *r, const char *s) { return r && strstr(r, s) != NULL; }
static int is_ok(const char *r) { return r && strncmp(r, "{\"ok\":true", 10) == 0; }
static int is_code(const char *r, const char *c) {
	char pat[64];
	snprintf(pat, sizeof pat, "\"code\":\"%s\"", c);
	return has(r, "\"ok\":false") && has(r, pat);
}
static double now_ms(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}
static void str_of(const char *r, const char *key, char *buf, size_t n) {
	char pat[64];
	snprintf(pat, sizeof pat, "\"%s\":\"", key);
	const char *p = strstr(r, pat);
	buf[0] = 0;
	if (!p) return;
	p += strlen(pat);
	size_t i = 0;
	while (*p && *p != '"' && i + 1 < n) buf[i++] = *p++;
	buf[i] = 0;
}

static void *sym(void *lib, const char *name) {
	void *p = dlsym(lib, name);
	if (!p) { fprintf(stderr, "missing symbol %s\n", name); exit(1); }
	return p;
}

// Unlock on a background thread, like Isolate.run in the app.
struct unlock_job { int64_t h; const char *pw, *sk; char *result; double ms; };
static void *unlock_thread(void *arg) {
	struct unlock_job *j = arg;
	double t0 = now_ms();
	j->result = vossken_unlock(j->h, B(j->pw), strlen(j->pw), B(j->sk), strlen(j->sk));
	j->ms = now_ms() - t0;
	return NULL;
}
static char *unlock_bg(int64_t h, const char *pw, const char *sk, double *ms) {
	struct unlock_job j = {h, pw, sk, NULL, 0};
	pthread_t t;
	pthread_create(&t, NULL, unlock_thread, &j);
	pthread_join(t, NULL);
	if (ms) *ms = j.ms;
	return j.result;
}

int main(int argc, char **argv) {
	if (argc < 3) { fprintf(stderr, "usage: roundtrip <libvossken.dylib> <empty dir>\n"); return 2; }
	void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
	if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
	vossken_version = (fn_v)sym(lib, "vossken_version");
	vossken_free_string = (fn_free)sym(lib, "vossken_free_string");
	vossken_create = (fn_create)sym(lib, "vossken_create");
	vossken_status = (fn_h)sym(lib, "vossken_status");
	vossken_lock = (fn_h)sym(lib, "vossken_lock");
	vossken_close = (fn_h)sym(lib, "vossken_close");
	vossken_unlock = (fn_unlock)sym(lib, "vossken_unlock");
	vossken_add_item = (fn_add)sym(lib, "vossken_add_item");
	vossken_get_item = (fn_get)sym(lib, "vossken_get_item");
	vossken_list_items = (fn_get)sym(lib, "vossken_list_items");
	vossken_reveal = (fn_reveal)sym(lib, "vossken_reveal");

	char vp[1024], sk[128], iid[64];
	snprintf(vp, sizeof vp, "%s/sim.vault", argv[2]);
	const char *pw = "correct horse battery staple", *wrong = "not the right password";
	char *r;

	// 1. Version: ABI 1.
	r = vossken_version();
	printf("version: %s\n", r);
	CHECK(is_ok(r) && has(r, "\"abi\":1"), "version: %s", r);
	vossken_free_string(r);

	// 2. Create (unlocked, returns the Secret Key once).
	r = vossken_create(vp, B(pw), strlen(pw));
	CHECK(is_ok(r), "create: %s", r);
	int64_t h = 0;
	const char *hp = strstr(r, "\"handle\":");
	if (hp) h = atoll(hp + 9);
	str_of(r, "secretKey", sk, sizeof sk);
	CHECK(h > 0 && strncmp(sk, "V1-", 3) == 0, "create result");
	vossken_free_string(r);

	// 3. Add an item with a hidden field.
	const char *item = "{\"name\":\"Sim\",\"folderId\":null,\"fields\":["
		"{\"id\":\"f-user\",\"kind\":\"username\",\"label\":\"User\",\"value\":\"sam\"},"
		"{\"id\":\"f-pass\",\"kind\":\"password\",\"label\":\"Password\",\"value\":\"SIM-SECRET-42\"}]}";
	r = vossken_add_item(h, B(item), strlen(item));
	CHECK(is_ok(r), "add_item: %s", r);
	str_of(r, "id", iid, sizeof iid);
	vossken_free_string(r);

	// Hidden value never in get / list output.
	r = vossken_get_item(h, iid);
	CHECK(is_ok(r) && !has(r, "SIM-SECRET-42"), "get_item leaks or fails: %s", r);
	vossken_free_string(r);
	r = vossken_list_items(h, NULL);
	CHECK(is_ok(r) && !has(r, "SIM-SECRET-42"), "list_items leaks or fails");
	vossken_free_string(r);

	// 4. Reveal.
	r = vossken_reveal(h, iid, "f-pass", "value");
	CHECK(is_ok(r) && has(r, "SIM-SECRET-42"), "reveal: %s", is_ok(r) ? "(ok, value missing)" : r);
	vossken_free_string(r);

	// 5. Lock.
	r = vossken_lock(h);
	CHECK(is_ok(r), "lock: %s", r);
	vossken_free_string(r);
	r = vossken_reveal(h, iid, "f-pass", "value");
	CHECK(is_code(r, "LOCKED"), "reveal while locked: %s", r);
	vossken_free_string(r);

	// 6. Unlock with the Secret Key (background thread).
	double unlock_ms = 0;
	r = unlock_bg(h, pw, sk, &unlock_ms);
	CHECK(is_ok(r) && has(r, "\"damaged\":[]"), "unlock: %s", r);
	vossken_free_string(r);
	printf("unlock (Argon2id, background thread): %.0f ms\n", unlock_ms);
	r = vossken_reveal(h, iid, "f-pass", "value");
	CHECK(is_ok(r) && has(r, "SIM-SECRET-42"), "reveal after unlock");
	vossken_free_string(r);
	vossken_free_string(vossken_lock(h));

	// 7. Wrong password → WRONG_PASSWORD (background thread).
	r = unlock_bg(h, wrong, sk, NULL);
	CHECK(is_code(r, "WRONG_PASSWORD"), "wrong password: %s", r);
	vossken_free_string(r);

	// 8. Lock while an unlock is running: vossken_lock returns at once, the
	// unlock discards its result, the vault ends locked. Retry if the lock
	// happened to land before the unlock had started (timing on a busy host).
	int interrupted = 0;
	for (int attempt = 0; attempt < 5 && !interrupted; attempt++) {
		struct unlock_job j = {h, pw, sk, NULL, 0};
		pthread_t t;
		pthread_create(&t, NULL, unlock_thread, &j);
		usleep(20 * 1000); // well inside Argon2id (64 MiB, t=3: >100 ms everywhere measured)
		double t0 = now_ms();
		r = vossken_lock(h);
		double lock_ms = now_ms() - t0;
		CHECK(is_ok(r), "lock during unlock: %s", r);
		vossken_free_string(r);
		pthread_join(t, NULL);
		printf("lock during unlock: lock returned in %.2f ms (unlock took %.0f ms): %s\n", lock_ms, j.ms, j.result);
		CHECK(lock_ms < 50, "lock waited for Argon2id (%.1f ms)", lock_ms);
		r = vossken_status(h);
		if (is_ok(j.result)) {
			// The lock landed before the unlock started: unlocked now. Lock and retry.
			vossken_free_string(vossken_lock(h));
		} else {
			interrupted = 1;
			CHECK(is_code(j.result, "LOCKED"), "interrupted unlock: %s", j.result);
			CHECK(has(r, "\"locked\":true"), "vault not locked after lock-during-unlock: %s", r);
		}
		vossken_free_string(r);
		vossken_free_string(j.result);
	}
	CHECK(interrupted, "could not interrupt a running unlock in 5 attempts");

	// 9. Close; the handle is gone.
	r = vossken_close(h);
	CHECK(is_ok(r), "close: %s", r);
	vossken_free_string(r);
	r = vossken_status(h);
	CHECK(is_code(r, "INVALID_HANDLE"), "status after close: %s", r);
	vossken_free_string(r);

	if (failures) { fprintf(stderr, "%d FAILURE(S)\n", failures); return 1; }
	printf("ROUNDTRIP OK\n");
	return 0;
}
