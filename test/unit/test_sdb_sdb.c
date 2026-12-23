// SPDX-FileCopyrightText: pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include "memory_limit.h"
#include "minunit.h"
#include <sdb.h>
#include <fcntl.h>
#include <stdio.h>
#if __UNIX__
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#endif
#include <rz_util.h>
#include <rz_util/rz_file.h>

bool test_sdb_kv_list(void) {
	Sdb *db = sdb_new(NULL, NULL, false);
	sdb_set(db, "first__XX", "  2");
	sdb_set(db, "second_XXXX", "    4");
	sdb_set(db, "third__XXXXX", "     5");
	sdb_set(db, "fourth_XXX", "   3");
	sdb_set(db, "fifth__X", " 1");

	RzPVector *items = sdb_get_items(db, true);
	mu_assert_eq(rz_pvector_len(items), 5, "KV count");

	size_t idx;
	void **iter;
	rz_pvector_enumerate (items, iter, idx) {
		SdbKv *kv = *iter;
		int pos = atoi(sdbkv_value(kv));
		mu_assert_eq(pos, idx + 1, "KV not sorted");
		mu_assert_eq(sdbkv_key_len(kv), idx + 8, "Key len");
		mu_assert_eq(sdbkv_value_len(kv), idx + 2, "Value len");
	}

	rz_pvector_free(items);
	sdb_free(db);
	mu_end;
}

static bool foreach_delete_cb(void *user, const SdbKv *kv) {
	if (strcmp(sdbkv_key(kv), "bar")) {
		sdb_unset(user, sdbkv_key(kv));
	}
	return true;
}

bool test_sdb_foreach_delete(void) {
	Sdb *db = sdb_new(NULL, NULL, false);
	sdb_set(db, "foo", "bar");
	sdb_set(db, "bar", "cow");
	sdb_set(db, "low", "bar");
	sdb_foreach(db, foreach_delete_cb, db);

	mu_assert("Item not deleted", !(int)(size_t)sdb_const_get(db, "foo"));
	mu_assert("Item not deleted", (int)(size_t)sdb_const_get(db, "bar"));

	sdb_free(db);
	mu_end;
}

bool test_sdb_list_delete(void) {
	Sdb *db = sdb_new(NULL, NULL, false);
	sdb_set(db, "foo", "bar");
	sdb_set(db, "bar", "cow");
	sdb_set(db, "low", "bar");
	RzPVector *items = sdb_get_items(db, true);
	void **iter;
	rz_pvector_foreach (items, iter) {
		SdbKv *kv = *iter;
		// printf ("--> %s\n", kv->key);
		sdb_unset(db, sdbkv_key(kv));
	}
	RzPVector *items2 = sdb_get_items(db, true);
	mu_assert("List is empty", !rz_pvector_len(items2));
	rz_pvector_free(items);
	rz_pvector_free(items2);
	sdb_free(db);
	mu_end;
}

bool test_sdb_list_big(void) {
	Sdb *db = sdb_new0();
	char k[5];
	for (int i = 0; i < 5000; i++) {
		sdb_num_set(db, rz_strf(k, "%d", i), i + 1);
	}
	RzPVector *items = sdb_get_items(db, true);
	mu_assert_eq(rz_pvector_len(items), 5000, "KV count");
	// TODO: verify if its sorted
	rz_pvector_free(items);
	sdb_free(db);
	mu_end;
}

bool test_sdb_delete_none(void) {
	Sdb *db = sdb_new(NULL, NULL, false);
	sdb_set(db, "foo", "bar");
	sdb_set(db, "bar", "cow");
	sdb_set(db, "low", "bar");
	sdb_unset(db, "fundas");
	sdb_unset(db, "barnas");
	sdb_unset(db, "bar");
	sdb_unset(db, "pinuts");
	RzPVector *items = sdb_get_items(db, false);
	mu_assert_eq(rz_pvector_len(items), 2, "Unmatched rows");
	rz_pvector_free(items);
	sdb_free(db);
	mu_end;
}

bool test_sdb_delete_alot(void) {
	Sdb *db = sdb_new(NULL, NULL, false);
	const int count = 2048;
	int i;

	char k[10];
	for (i = 0; i < count; i++) {
		sdb_set(db, rz_strf(k, "key.%d", i), "bar");
	}
	for (i = 0; i < count; i++) {
		sdb_unset(db, rz_strf(k, "key.%d", i));
	}
	RzPVector *items = sdb_get_items(db, false);
	mu_assert_eq(rz_pvector_len(items), 0, "Unmatched rows");
	rz_pvector_free(items);
	sdb_free(db);

	mu_end;
}

bool test_sdb_milset(void) {
	int i = 0;
	const int MAX = 1999;
	Sdb *s = sdb_new0();
	sdb_set(s, "foo", "bar");
	for (i = 0; i < MAX; i++) {
		if (!sdb_set(s, "foo", "bar")) {
			mu_assert("milset: sdb_set failed", 0);
			break;
		}
	}
	sdb_free(s);
	mu_end;
}

bool test_sdb_milset_random(void) {
	int i = 0;
	const int MAX = 1999;
	bool solved = true;
	Sdb *s = sdb_new0();
	char k[8];
	sdb_set(s, "foo", "bar");
	for (i = 0; i < MAX; i++) {
		char *v = rz_strf(k, "bar%d", i);
		if (!sdb_set(s, "foo", v)) {
			solved = false;
			break;
		}
	}
	mu_assert("milset: sdb_set", solved);
	sdb_free(s);
	mu_end;
}

bool test_sdb_namespace(void) {
	bool solved = false;
	const char *dbname = ".bar";
	Sdb *s = sdb_new0();
	if (!s) {
		return false;
	}
	unlink(dbname);
	Sdb *n = sdb_ns(s, dbname, 1);
	if (n) {
		sdb_set(n, "user.pancake", "pancake foo");
		sdb_set(n, "user.password", "jklsdf8r3o");
		/* FIXED BUG1 ns_sync doesnt creates the database file */
		sdb_ns_sync(s);
		// sdb_sync (n);
		/* FIXED BUG2 crash in free */
		sdb_free(s);

		int fd = open(dbname, O_RDONLY);
		if (fd != -1) {
			close(fd);
			solved = true;
		}
		unlink(dbname);
	}
	mu_assert("namespace sync", solved);
	rz_file_rm(".tmp");
	mu_end;
}

bool test_sdb_namespace_multiref(void) {
	Sdb *root = sdb_new0();

	Sdb *sub = sdb_new0(); // sub->refs = 1

	Sdb *sub2 = sdb_new0(); // sub2->refs = 1
	sdb_ns_set(sub, "sub2", sub2); // sub2->refs++
	sdb_free(sub2); // sub2->refs--

	sdb_ns_set(root, "ref0", sub); // sub->refs++
	sdb_ns_set(root, "ref1", sub); // sub->refs++
	sdb_free(sub); // sub->refs--

	sdb_free(root); // only this should actually free anything, and it should free everything
	mu_end;
}

static bool foreach_filter_user_cb(void *user, const SdbKv *kv) {
	Sdb *db = (Sdb *)user;
	const char *key = sdbkv_key(kv);
	const char *v = sdb_const_get(db, key);
	if (!v) {
		return false;
	}
	return key[0] == 'b' && v[0] == 'c';
}

bool test_sdb_kv_list_filtered(void) {
	Sdb *db = sdb_new(NULL, NULL, false);
	sdb_set(db, "crow", NULL);
	sdb_set(db, "foo", "bar");
	sdb_set(db, "bar", "cow");
	sdb_set(db, "bag", "horse");
	sdb_set(db, "boo", "cow");
	sdb_set(db, "bog", "horse");
	sdb_set(db, "low", "bar");
	sdb_set(db, "bip", "cow");
	sdb_set(db, "big", "horse");
	RzPVector *items = sdb_get_items_filter(db, foreach_filter_user_cb, db, true);
	mu_assert_eq(rz_pvector_len(items), 3, "list length");
	SdbKv *kv = rz_pvector_at(items, 0);
	mu_assert_streq(sdbkv_key(kv), "bar", "list should be sorted");
	mu_assert_streq(sdbkv_value(kv), "cow", "list should be filtered");
	kv = rz_pvector_at(items, 1);
	mu_assert_streq(sdbkv_key(kv), "bip", "list should be sorted");
	mu_assert_streq(sdbkv_value(kv), "cow", "list should be filtered");
	kv = rz_pvector_at(items, 2);
	mu_assert_streq(sdbkv_key(kv), "boo", "list should be sorted");
	mu_assert_streq(sdbkv_value(kv), "cow", "list should be filtered");
	rz_pvector_free(items);
	sdb_free(db);
	mu_end;
}

bool test_sdb_copy() {
	Sdb *src = sdb_new0();
	sdb_set(src, "i am", "thou");
	sdb_set(src, "thou art", "i");
	Sdb *sub = sdb_ns(src, "subns", true);
	sdb_set(sub, "rizin", "cool");
	sdb_set(sub, "cutter", "cooler");

	Sdb *dst = sdb_new0();
	sdb_copy(src, dst);
	sdb_free(src);

	mu_assert_eq(sdb_count(dst), 2, "root count");
	mu_assert_streq(sdb_const_get(dst, "i am"), "thou", "root entries");
	mu_assert_streq(sdb_const_get(dst, "thou art"), "i", "root entries");
	mu_assert_eq(rz_list_length(dst->ns), 1, "sub ns count");
	Sdb *dst_sub = sdb_ns(dst, "subns", false);
	mu_assert_notnull(dst_sub, "subns");
	mu_assert_eq(sdb_count(dst_sub), 2, "sub ns entries count");
	mu_assert_streq(sdb_const_get(dst_sub, "rizin"), "cool", "sub ns entries");
	mu_assert_streq(sdb_const_get(dst_sub, "cutter"), "cooler", "sub ns entries");

	sdb_free(dst);
	mu_end;
}

#define PERTURBATOR "\\,\";]\n [\r}{'=/"

static const char *text_ref_simple =
	"/\n"
	"aaa=stuff\n"
	"bbb=other stuff\n"
	"somekey=somevalue\n"
	"\n"
	"/subnamespace\n"
	"\\/more stuff=in sub\n"
	"key in sub=value in sub\n"
	"\n"
	"/subnamespace/subsub\n"
	"some stuff=also down here\n";

// the order in here is implementation-defined
static const char *text_ref_simple_unsorted =
	"/\n"
	"aaa=stuff\n"
	"somekey=somevalue\n"
	"bbb=other stuff\n"
	"\n"
	"/subnamespace\n"
	"\\/more stuff=in sub\n"
	"key in sub=value in sub\n"
	"\n"
	"/subnamespace/subsub\n"
	"some stuff=also down here\n";

static const char *text_ref =
	"/\n"
	"\\\\,\";]\\n [\\r}{'\\=/key\\\\,\";]\\n [\\r}{'\\=/=\\\\,\";]\\n [\\r}{'=/value\\\\,\";]\\n [\\r}{'=/\n"
	"aaa=stuff\n"
	"bbb=other stuff\n"
	"\n"
	"/sub\\\\,\";]\\n [\\r}{'=\\/namespace\n"
	"\\/more stuff\\n=\\nin\\nsub\\n\n"
	"key\\\\,\";]\\n [\\r}{'\\=/in sub=value\\\\,\";]\\n [\\r}{'=/in sub\n"
	"\n"
	"/sub\\\\,\";]\\n [\\r}{'=\\/namespace/subsub\n"
	"some stuff=also down here\n";

static const char *text_ref_bad_nl =
	"/\r\n"
	"non=unix\r"
	"newlines=should\n"
	"be=banned";

static const char *text_ref_broken =
	"/////\n"
	"just garbage\n"
	"no\\=equal\\=here\n"
	"=nokey\n"
	"novalue=\n"
	"more/garbage/////\n"
	"\\/\\/\\/unnecessary=\\/escapes\\u\\x\\a\n"
	"////some/////subns/\n"
	"more=equal=signs=than=one=\n"
	"////some//subns//more\n"
	"////some//subns//more/further//////\n"
	"escape=newlines\\\n"
	"also escape=nothingness\\";

static const char *text_ref_path_last_line =
	"/\r\n"
	"some=stuff\r"
	"/a/useless/namespace";

static Sdb *text_ref_simple_db() {
	Sdb *db = sdb_new0();
	sdb_set(db, "somekey", "somevalue");
	sdb_set(db, "aaa", "stuff");
	sdb_set(db, "bbb", "other stuff");

	Sdb *sub = sdb_ns(db, "subnamespace", true);
	sdb_set(sub, "key in sub", "value in sub");
	sdb_set(sub, "/more stuff", "in sub");

	Sdb *subsub = sdb_ns(sub, "subsub", true);
	sdb_set(subsub, "some stuff", "also down here");
	return db;
}

static Sdb *text_ref_db() {
	Sdb *db = sdb_new0();
	sdb_set(db, PERTURBATOR "key" PERTURBATOR, PERTURBATOR "value" PERTURBATOR);
	sdb_set(db, "aaa", "stuff");
	sdb_set(db, "bbb", "other stuff");

	Sdb *sub = sdb_ns(db, "sub" PERTURBATOR "namespace", true);
	sdb_set(sub, "key" PERTURBATOR "in sub", "value" PERTURBATOR "in sub");
	sdb_set(sub, "/more stuff\n", "\nin\nsub\n");

	Sdb *subsub = sdb_ns(sub, "subsub", true);
	sdb_set(subsub, "some stuff", "also down here");
	return db;
}

static Sdb *text_ref_bad_nl_db() {
	Sdb *db = sdb_new0();
	sdb_set(db, "non", "unix");
	sdb_set(db, "newlines", "should");
	sdb_set(db, "be", "banned");
	return db;
}

static Sdb *text_ref_broken_db() {
	Sdb *db = sdb_new0();
	sdb_set(db, "///unnecessary", "/escapesuxa");
	Sdb *a = sdb_ns(db, "some", true);
	Sdb *b = sdb_ns(a, "subns", true);
	sdb_set(b, "more", "equal=signs=than=one=");
	Sdb *c = sdb_ns(b, "more", true);
	Sdb *d = sdb_ns(c, "further", true);
	sdb_set(d, "escape", "newlines");
	sdb_set(d, "also escape", "nothingness");
	return db;
}

static Sdb *text_ref_path_last_line_db() {
	Sdb *db = sdb_new0();
	sdb_set(db, "some", "stuff");
	Sdb *a = sdb_ns(db, "a", true);
	Sdb *b = sdb_ns(a, "useless", true);
	sdb_ns(b, "namespace", true);
	return db;
}

static int tmpfile_new(const char *filename, const char *buf, size_t sz) {
	int fd = open(filename, O_RDWR | O_CREAT | O_TRUNC | O_BINARY, 0644);
	if (fd < 0) {
		return -1;
	}
	if (!buf) {
		return fd;
	}
	int w = write(fd, buf, sz);
	if (w < (int)sz) {
		close(fd);
		return -1;
	}
	lseek(fd, 0, SEEK_SET);
	return fd;
}

#define TEST_BUF_SZ 0x1000

bool test_sdb_text_save_simple() {
	Sdb *db = text_ref_simple_db();

	int fd = tmpfile_new(".text_save_simple", NULL, 0);
	bool succ = sdb_text_save_fd(db, fd, true);
	lseek(fd, 0, SEEK_SET);
	char buf[TEST_BUF_SZ] = { 0 };
	mu_assert_neq(-1, read(fd, buf, sizeof(buf) - 1), "read succeed");
	close(fd);
	unlink(".text_save_simple");

	sdb_free(db);

	mu_assert_true(succ, "save success");
	mu_assert_streq(buf, text_ref_simple, "text save");

	mu_end;
}

bool test_sdb_text_save_simple_unsorted() {
	Sdb *db = text_ref_simple_db();

	int fd = tmpfile_new(".text_save_simple_unsorted", NULL, 0);
	bool succ = sdb_text_save_fd(db, fd, false);
	lseek(fd, 0, SEEK_SET);
	char buf[TEST_BUF_SZ] = { 0 };
	mu_assert_neq(-1, read(fd, buf, sizeof(buf) - 1), "read succeed");
	close(fd);
	unlink(".text_save_simple_unsorted");

	sdb_free(db);

	mu_assert_true(succ, "save success");
	mu_assert_streq(buf, text_ref_simple_unsorted, "text save");

	mu_end;
}

bool test_sdb_text_save() {
	Sdb *db = text_ref_db();

	int fd = tmpfile_new(".text_save", NULL, 0);
	bool succ = sdb_text_save_fd(db, fd, true);
	lseek(fd, 0, SEEK_SET);
	char buf[TEST_BUF_SZ] = { 0 };
	mu_assert_neq(-1, read(fd, buf, sizeof(buf) - 1), "read succeed");
	close(fd);
	unlink(".text_save");

	sdb_free(db);

	mu_assert_true(succ, "save success");
	mu_assert_streq(buf, text_ref, "text save");

	mu_end;
}

bool test_sdb_text_save_large_buffer() {
	Sdb *db = sdb_new0();
	Sdb *sub = sdb_ns(db, "large_ns", true);
	for (int i = 0; i < 3000; i++) {
		char k[64], v[96];
		snprintf(k, sizeof(k), "sym.go.pkg.func_%04d", i);
		snprintf(v, sizeof(v), "{\"addr\":%d,\"name\":\"sym.go.pkg.func_%04d\",\"cc\":\"golang\"}", 0x401000 + i * 16, i);
		sdb_set(sub, k, v);
	}
	char *huge_val = malloc(70000);
	mu_assert_notnull(huge_val, "alloc huge_val");
	memset(huge_val, 'A', 69999);
	huge_val[69999] = '\0';
	sdb_set(sub, "huge_blob", huge_val);
	free(huge_val);

	mu_assert_false(sdb_text_save_fd(db, -1, false), "buffered text save to invalid fd fails");

	const char *fname = ".text_save_large";
	mu_assert_true(sdb_text_save(db, fname, false), "buffered text save >64KB");

	Sdb *loaded = sdb_new0();
	mu_assert_true(sdb_text_load(loaded, fname), "buffered text load >64KB");
	unlink(fname);

	bool eq = sdb_diff(db, loaded, NULL, NULL);
	sdb_free(db);
	sdb_free(loaded);
	mu_assert_true(eq, "roundtrip equality across >64KB buffered chunks and direct oversized write");
	mu_end;
}

#if __UNIX__
static void test_sdb_sigusr1_handler(int sig) {
	(void)sig;
}

bool test_sdb_text_save_pipe_partial_write(void) {
	Sdb *db = sdb_new0();
	for (int i = 0; i < 1500; i++) {
		char k[32], v[128];
		snprintf(k, sizeof(k), "k_%04d", i);
		memset(v, 'B', sizeof(v) - 1);
		v[sizeof(v) - 1] = '\0';
		sdb_set(db, k, v);
	}

	struct sigaction sa = { 0 };
	struct sigaction old_sa = { 0 };
	sa.sa_handler = test_sdb_sigusr1_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0; // Deliberately omit SA_RESTART to trigger EINTR/short writes
	mu_assert_eq(sigaction(SIGUSR1, &sa, &old_sa), 0, "install SIGUSR1 handler");

	int fds[2];
	mu_assert_eq(pipe(fds), 0, "pipe creation");
	pid_t pid = fork();
	mu_assert_neq(pid, -1, "fork succeeded");
	if (pid == 0) {
		close(fds[0]);
		bool ok = sdb_text_save_fd(db, fds[1], false);
		close(fds[1]);
		_exit(ok ? 0 : 1);
	}
	close(fds[1]);

	RzStrBuf *sb = rz_strbuf_new("");
	char chunk[256];
	ssize_t n;
	int reads = 0;
	while ((n = read(fds[0], chunk, sizeof(chunk))) > 0) {
		rz_strbuf_append_n(sb, chunk, (size_t)n);
		if ((++reads & 7) == 0) {
			(void)kill(pid, SIGUSR1);
		}
	}
	close(fds[0]);

	int status = 0;
	mu_assert_eq(waitpid(pid, &status, 0), pid, "waitpid child");
	sigaction(SIGUSR1, &old_sa, NULL);
	mu_assert_true(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child sdb_text_save_fd succeeded on pipe");

	size_t len = rz_strbuf_length(sb);
	char *data = rz_strbuf_drain(sb);
	Sdb *loaded = sdb_new0();
	mu_assert_true(sdb_text_load_buf(loaded, data, len), "load piped sdb text");
	free(data);

	bool eq = sdb_diff(db, loaded, NULL, NULL);
	sdb_free(loaded);
	mu_assert_true(eq, "piped sdb text roundtrip matches");

	int closed_fds[2];
	mu_assert_eq(pipe(closed_fds), 0, "pipe for closed fd test");
	close(closed_fds[0]);
	close(closed_fds[1]);
	mu_assert_false(sdb_text_save_fd(db, closed_fds[1], false), "write to closed fd fails");

	sdb_free(db);
	mu_end;
}
#endif

static void diff_cb(const SdbDiff *diff, void *user) {
	char buf[2048];
	if (sdb_diff_format(buf, sizeof(buf), diff) < 0) {
		return;
	}
	printf("%s\n", buf);
}

bool test_sdb_text_load_simple() {
	char *buf = strdup(text_ref_simple);
	Sdb *db = sdb_new0();
	bool succ = sdb_text_load_buf(db, buf, strlen(buf));
	free(buf);

	mu_assert_true(succ, "load success");
	Sdb *ref_db = text_ref_simple_db();
	bool eq = sdb_diff(ref_db, db, diff_cb, NULL);
	sdb_free(ref_db);
	sdb_free(db);
	mu_assert_true(eq, "load correct");
	mu_end;
}

bool test_sdb_text_load() {
	char *buf = strdup(text_ref);
	Sdb *db = sdb_new0();
	bool succ = sdb_text_load_buf(db, buf, strlen(buf));
	free(buf);

	mu_assert_true(succ, "load success");
	Sdb *ref_db = text_ref_db();
	bool eq = sdb_diff(ref_db, db, diff_cb, NULL);
	sdb_free(ref_db);
	sdb_free(db);
	mu_assert_true(eq, "load correct");
	mu_end;
}

bool test_sdb_text_load_bad_nl() {
	char *buf = strdup(text_ref_bad_nl);
	Sdb *db = sdb_new0();
	bool succ = sdb_text_load_buf(db, buf, strlen(buf));
	free(buf);

	mu_assert_true(succ, "load success");
	Sdb *ref_db = text_ref_bad_nl_db();
	bool eq = sdb_diff(ref_db, db, diff_cb, NULL);
	sdb_free(ref_db);
	sdb_free(db);
	mu_assert_true(eq, "load correct");
	mu_end;
}

bool test_sdb_text_load_broken() {
	char *buf = strdup(text_ref_broken);
	Sdb *db = sdb_new0();
	bool succ = sdb_text_load_buf(db, buf, strlen(buf));
	free(buf);

	mu_assert_true(succ, "load success");
	Sdb *ref_db = text_ref_broken_db();
	bool eq = sdb_diff(ref_db, db, diff_cb, NULL);
	sdb_free(ref_db);
	sdb_free(db);
	mu_assert_true(eq, "load correct");
	mu_end;
}

bool test_sdb_text_load_path_last_line() {
	char *buf = strdup(text_ref_path_last_line);
	Sdb *db = sdb_new0();
	bool succ = sdb_text_load_buf(db, buf, strlen(buf));
	free(buf);

	mu_assert_true(succ, "load success");
	Sdb *ref_db = text_ref_path_last_line_db();
	bool eq = sdb_diff(ref_db, db, diff_cb, NULL);
	sdb_free(ref_db);
	sdb_free(db);
	mu_assert_true(eq, "load correct");
	mu_end;
}

bool test_sdb_text_load_unterminated() {
	// buffers of the exact size, so that a read behind the end is detected
	const char *texts[] = { "/", "a=b\n/", "\\", "/sub\n\\/k\\", "/sub\nk=v\\", "/sub\nk=v\\=\\n" };
	const char *values[] = { NULL, NULL, NULL, NULL, "v", "v=\n" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(texts); i++) {
		char *buf = rz_mem_dup(texts[i], strlen(texts[i]));
		Sdb *db = sdb_new0();
		mu_assert_true(sdb_text_load_buf(db, buf, strlen(texts[i])), "load success");
		free(buf);
		mu_assert_streq(sdb_const_get(db, "a"), i == 1 ? "b" : NULL, "root entry");
		mu_assert_streq(sdb_const_get(sdb_ns(db, "sub", false), "k"), values[i], "last value");
		sdb_free(db);
	}
	mu_end;
}

#if HAVE_MEMORY_LIMIT
bool test_sdb_text_load_no_memory() {
	const size_t size = 8 * MEMORY_LIMIT_SPARE;
	char *buf = malloc(size);
	mu_assert_notnull(buf, "allocate text");
	memset(buf, 'v', size);
	memcpy(buf, "a=b\nk=", strlen("a=b\nk="));
	Sdb *db = sdb_new0();
	struct rlimit old;
	mu_assert_true(limit_memory(&old), "limit memory");
	// the last line has to be copied, because there is no space for its terminator
	bool succ = sdb_text_load_buf(db, buf, size);
	mu_assert_eq(setrlimit(RLIMIT_AS, &old), 0, "restore limit");
	free(buf);
	mu_assert_false(succ, "failure is reported");
	mu_assert_null(sdb_const_get(db, "k"), "last line is not loaded");
	sdb_free(db);
	mu_end;
}

bool test_sdb_text_load_path_no_memory() {
	const char *end = "sub\nk=v\n";
	const size_t end_size = strlen(end);
	const size_t size = MEMORY_LIMIT_SPARE + end_size;
	char *buf = malloc(size);
	mu_assert_notnull(buf, "allocate text");
	memset(buf, '/', size - end_size);
	memcpy(buf + size - end_size, end, end_size);
	Sdb *db = sdb_new0();
	struct rlimit old;
	mu_assert_true(limit_memory(&old), "limit memory");
	// an implementation which collects the empty names has no memory for the last one
	bool succ = sdb_text_load_buf(db, buf, size);
	mu_assert_eq(setrlimit(RLIMIT_AS, &old), 0, "restore limit");
	free(buf);
	mu_assert_null(sdb_const_get(db, "k"), "not loaded into another namespace");
	mu_assert_streq(sdb_const_get(sdb_ns(db, "sub", false), "k"), succ ? "v" : NULL, "loaded or reported");
	sdb_free(db);
	mu_end;
}
#endif

bool test_sdb_text_save_cycle() {
	Sdb *db = sdb_new0();
	Sdb *ns = sdb_ns(db, "ns", true);
	sdb_set(ns, "key", "value");
	sdb_ns_set(ns, "up", ns);

	for (int sort = 0; sort < 2; sort++) {
		mu_assert_true(sdb_text_save(db, ".text_save", sort), "save success");
		char *text = rz_file_slurp(".text_save", NULL);
		unlink(".text_save");
		mu_assert_streq(text, "/\n\n/ns\nkey=value\n", "namespace is saved once");
		free(text);
	}
	sdb_ns_unset(ns, "up", NULL);
	sdb_free(db);
	mu_end;
}

bool test_sdb_text_save_empty_value() {
	const char *file = ".text_save_empty_value";
	Sdb *db = sdb_new(NULL, file, 0);
	mu_assert_true(sdb_disk_create(db), "create db");
	mu_assert_true(sdb_disk_insert(db, "empty", ""), "insert empty value");
	mu_assert_true(sdb_disk_insert(db, "key", "value"), "insert value");
	mu_assert_true(sdb_disk_finish(db), "finish db");
	unlink(file);

	for (int sort = 0; sort < 2; sort++) {
		int fd = tmpfile_new(".text_save", NULL, 0);
		mu_assert_true(sdb_text_save_fd(db, fd, sort), "save success");
		char buf[64] = { 0 };
		lseek(fd, 0, SEEK_SET);
		ssize_t size = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		unlink(".text_save");
		mu_assert_neq(size, -1, "read");
		mu_assert_streq(buf, "/\nempty=\nkey=value\n", "text save");
	}
	sdb_free(db);
	mu_end;
}

bool test_sdb_text_load_file() {
	close(tmpfile_new(".text_load_simple", text_ref_simple, strlen(text_ref_simple)));
	Sdb *db = sdb_new0();
	bool succ = sdb_text_load(db, ".text_load_simple");
	unlink(".text_load_simple");

	mu_assert_true(succ, "load success");
	Sdb *ref_db = text_ref_simple_db();
	bool eq = sdb_diff(ref_db, db, diff_cb, NULL);
	sdb_free(ref_db);
	sdb_free(db);
	mu_assert_true(eq, "load correct");
	mu_end;
}

bool test_sdb_sync_disk() {
	Sdb *db = sdb_new(NULL, ".sync_disk_db", 0);

	sdb_set(db, "mykey", "foobar");
	sdb_set(db, "zoo", "beef");
	sdb_set(db, "spam", "egg");

	sdb_sync(db);
	sdb_free(db);

	db = sdb_new(NULL, ".sync_disk_db", 0);
	mu_assert_false(sdb_isempty(db), "Non empty");

	ut32 mem, disk;
	sdb_stats(db, &disk, &mem);
	mu_assert_eq(disk, 3, "Disk records");
	mu_assert_eq(mem, 0, "Mem records");

	sdb_set(db, "mykey", "newfoobar");
	sdb_stats(db, &disk, &mem);
	mu_assert_eq(disk, 3, "Disk records");
	mu_assert_eq(mem, 1, "Mem records");

	char *val = sdb_get(db, "mykey");
	mu_assert_streq(val, "newfoobar", "Overriden value");
	free(val);

	RzPVector *items = sdb_get_items(db, true);
	mu_assert_eq(rz_pvector_len(items), 3, "KV count");

	SdbKv *kv = rz_pvector_at(items, 0);
	mu_assert_streq(sdbkv_key(kv), "mykey", "key");
	mu_assert_streq(sdbkv_value(kv), "newfoobar", "value");
	rz_pvector_free(items);

	sdb_sync(db);
	sdb_free(db);

	db = sdb_new(NULL, ".sync_disk_db", 0);

	sdb_stats(db, &disk, &mem);
	mu_assert_eq(disk, 3, "Disk records");
	mu_assert_eq(mem, 0, "Mem records");

	val = sdb_get(db, "mykey");
	mu_assert_streq(val, "newfoobar", "Overriden value");
	free(val);

	sdb_free(db);
	mu_end;
}

#if __UNIX__
bool test_sdb_layout(void) {
	const size_t p = sizeof(void *);
	mu_assert_eq(offsetof(buffer, p), p, "buffer.p");
	mu_assert_eq(offsetof(buffer, n), p + 4, "buffer.n");
	mu_assert_eq(offsetof(buffer, fd), p + 8, "buffer.fd");
	mu_assert_eq(offsetof(buffer, op), 2 * p + 8, "buffer.op");
	mu_assert_eq(sizeof(buffer), 3 * p + 8, "size of buffer");

	mu_assert_eq(offsetof(struct cdb, fd), p, "cdb.fd");
	mu_assert_eq(offsetof(struct cdb, size), p + 4, "cdb.size");
	mu_assert_eq(offsetof(struct cdb, dlen), p + 32, "cdb.dlen");
	mu_assert_eq(sizeof(struct cdb), p + 40 - (p == 4 ? 4 : 0), "size of cdb");

	mu_assert_eq(offsetof(struct cdb_hplist, next), 8000, "cdb_hplist.next");
	mu_assert_eq(offsetof(struct cdb_hplist, num), 8000 + p, "cdb_hplist.num");
	mu_assert_eq(sizeof(struct cdb_hplist), 8000 + 2 * p, "size of cdb_hplist");

	mu_assert_eq(offsetof(struct cdb_make, final), 8192, "cdb_make.final");
	mu_assert_eq(offsetof(struct cdb_make, count), 9216, "cdb_make.count");
	mu_assert_eq(offsetof(struct cdb_make, start), 10240, "cdb_make.start");
	mu_assert_eq(offsetof(struct cdb_make, head), 11264, "cdb_make.head");
	mu_assert_eq(offsetof(struct cdb_make, numentries), 11264 + 3 * p, "cdb_make.numentries");
	mu_assert_eq(offsetof(struct cdb_make, b), 11272 + 3 * p, "cdb_make.b");
	mu_assert_eq(offsetof(struct cdb_make, pos), 11280 + 6 * p, "cdb_make.pos");
	mu_assert_eq(offsetof(struct cdb_make, fd), 11284 + 6 * p, "cdb_make.fd");
	mu_assert_eq(sizeof(struct cdb_make), 11288 + 6 * p, "size of cdb_make");

	const size_t m = offsetof(Sdb, m);
	mu_assert_eq(offsetof(Sdb, fd), 3 * p, "Sdb.fd");
	mu_assert_eq(offsetof(Sdb, lock), 3 * p + 8, "Sdb.lock");
	mu_assert_eq(offsetof(Sdb, db), p == 8 ? 40 : 24, "Sdb.db");
	mu_assert_eq(m, offsetof(Sdb, db) + sizeof(struct cdb), "Sdb.m");
	const size_t ht = m + sizeof(struct cdb_make);
	mu_assert_eq(offsetof(Sdb, ht), ht, "Sdb.ht");
	mu_assert_eq(offsetof(Sdb, eod), ht + p, "Sdb.eod");
	mu_assert_eq(offsetof(Sdb, pos), ht + p + 4, "Sdb.pos");
	mu_assert_eq(offsetof(Sdb, dump_end_pos), ht + p + 8, "Sdb.dump_end_pos");
	mu_assert_eq(offsetof(Sdb, fdump), ht + p + 12, "Sdb.fdump");
	mu_assert_eq(offsetof(Sdb, ndump), ht + p + 16, "Sdb.ndump");
	mu_assert_eq(offsetof(Sdb, options), ht + 2 * p + 16, "Sdb.options");
	mu_assert_eq(offsetof(Sdb, ns_lock), ht + 2 * p + 20, "Sdb.ns_lock");
	mu_assert_eq(offsetof(Sdb, ns), ht + 2 * p + 24, "Sdb.ns");
	mu_assert_eq(offsetof(Sdb, depth), ht + 3 * p + 24, "Sdb.depth");
	mu_assert_eq(sizeof(Sdb), ht + 4 * p + 24, "size of Sdb");

	mu_assert_eq(offsetof(SdbNs, hash), p, "SdbNs.hash");
	mu_assert_eq(offsetof(SdbNs, sdb), 2 * p, "SdbNs.sdb");
	mu_assert_eq(sizeof(SdbNs), 3 * p, "size of SdbNs");
	mu_assert_eq(sizeof(SdbKv), sizeof(HtSSKv), "size of SdbKv");
	mu_end;
}
#endif

#define DISK_DB ".disk_db"

// Create a database file with key=value and other=thing, and open it.
static Sdb *disk_db_new(void) {
	unlink(DISK_DB);
	Sdb *db = sdb_new(NULL, DISK_DB, 0);
	sdb_disk_create(db);
	sdb_disk_insert(db, "key", "value");
	sdb_disk_insert(db, "other", "thing");
	sdb_disk_finish(db);
	return db;
}

static void disk_db_free(Sdb *db) {
	sdb_free(db);
	unlink(DISK_DB);
}

bool test_sdb_disk_set_twice(void) {
	Sdb *db = disk_db_new();
	mu_assert_true(sdb_set(db, "new", "1"), "set");
	mu_assert_true(sdb_set(db, "new", "2"), "set again");
	mu_assert_streq(sdb_const_get(db, "new"), "2", "changed value of a key which is not in the file");
	mu_assert_true(sdb_set_owned(db, "new", strdup("three")), "set owned");
	mu_assert_streq(sdb_const_get(db, "new"), "three", "changed owned value");
	sdb_unset(db, "new");
	mu_assert_null(sdb_const_get(db, "new"), "unset");
	mu_assert_eq(ht_ss_size(db->ht), 0, "no empty value is kept for a key which is not in the file");

	sdb_set(db, "key", "1");
	sdb_set(db, "key", "2");
	mu_assert_streq(sdb_const_get(db, "key"), "2", "changed value of a key in the file");
	sdb_unset(db, "key");
	mu_assert_null(sdb_const_get(db, "key"), "unset key in the file");
	mu_assert_true(sdb_sync(db), "sync");
	mu_assert_null(sdb_const_get(db, "key"), "still unset after sync");
	mu_assert_streq(sdb_const_get(db, "other"), "thing", "other key");
	disk_db_free(db);
	mu_end;
}

bool test_sdb_disk_exists(void) {
	Sdb *db = disk_db_new();
	mu_assert_true(sdb_exists(db, "key"), "key in the file");
	mu_assert_false(sdb_exists(db, "ke"), "prefix of a key");
	mu_assert_false(sdb_exists(db, "missing"), "missing key");
	mu_assert_false(sdb_add(db, "key", "changed"), "add existing key");
	mu_assert_streq(sdb_const_get(db, "key"), "value", "value not changed");
	mu_assert_true(sdb_add(db, "missing", "added"), "add missing key");
	sdb_unset(db, "key");
	mu_assert_false(sdb_exists(db, "key"), "unset key");
	mu_assert_false(sdb_exists(NULL, "key"), "NULL database");
	mu_assert_false(sdb_exists(db, NULL), "NULL key");
	disk_db_free(db);
	mu_end;
}

bool test_sdb_disk_value_length(void) {
	Sdb *db = disk_db_new();
	int len = -1;
	mu_assert_streq(sdb_const_get_len(db, "key", &len), "value", "value in the file");
	mu_assert_eq(len, 5, "length without NUL");
	mu_assert_true(sdb_concat(db, "key", "+more"), "concat");
	mu_assert_streq(sdb_const_get_len(db, "key", &len), "value+more", "joined value");
	mu_assert_eq(len, 10, "length in memory");
	mu_assert_true(sdb_array_append(db, "other", "x"), "append");
	mu_assert_streq(sdb_const_get(db, "other"), "thing,x", "appended value");
	disk_db_free(db);
	mu_end;
}

// Overwrite bytes of the file which disk_db_new() creates.
static Sdb *malformed_db_new(ut32 offset, const char *bytes, int size) {
	sdb_free(disk_db_new());
	int fd = open(DISK_DB, O_RDWR | O_BINARY);
	if (fd == -1) {
		return NULL;
	}
	lseek(fd, offset, SEEK_SET);
	int written = write(fd, bytes, size);
	close(fd);
	return written == size ? sdb_new(NULL, DISK_DB, 0) : NULL;
}

bool test_sdb_disk_malformed(void) {
	// The first pair is at 1024: length of the key, 24 bit length of the value,
	// "key\0value\0". The first 4 bytes of the file are the end of the pairs.
	Sdb *db = malformed_db_new(1025, "\xf0\xff\xff", 3);
	mu_assert_null(sdb_const_get(db, "key"), "value longer than the file");
	mu_assert_false(sdb_exists(db, "key"), "value longer than the file");
	mu_assert_streq(sdb_const_get(db, "other"), "thing", "intact pair");
	mu_assert_eq(sdb_count(db), 0, "no pair after a malformed one");
	disk_db_free(db);

	db = malformed_db_new(1024 + 4 + 4 + 5, "!", 1);
	mu_assert_null(sdb_const_get(db, "key"), "value without NUL");
	mu_assert_eq(sdb_count(db), 0, "value without NUL");
	disk_db_free(db);

	db = malformed_db_new(1024 + 4 + 3, "!", 1);
	mu_assert_eq(sdb_count(db), 0, "key without NUL");
	disk_db_free(db);

	const char pair[36] = "\x04\x1c\0\0abc\0"
			      "vvvvvvvvvvvvvvvvvvvvvvvvvvv";
	// The size of the file is a multiple of the page size, so that nothing
	// behind it is mapped.
	RzStrBuf *sb = rz_strbuf_new("\xff\xff\xff\xff");
	while (rz_strbuf_length(sb) < 1024) {
		rz_strbuf_append(sb, "z");
	}
	while (rz_strbuf_length(sb) < 4096) {
		rz_strbuf_append_n(sb, pair, sizeof(pair));
	}
	rz_strbuf_slice(sb, 0, 4096);
	close(tmpfile_new(DISK_DB, rz_strbuf_get(sb), 4096));
	rz_strbuf_free(sb);
	db = sdb_new(NULL, DISK_DB, 0);
	mu_assert_eq(sdb_count(db), (4096 - 1024) / sizeof(pair), "end of the pairs behind the end of the file");
	disk_db_free(db);
	mu_end;
}

bool test_sdb_set_part_of_value(void) {
	Sdb *db = sdb_new0();
	sdb_set(db, "key", "abcdefghijklmnopqrstuvwxyz");
	mu_assert_true(sdb_set(db, "key", sdb_const_get(db, "key") + 1), "set");
	mu_assert_streq(sdb_const_get(db, "key"), "bcdefghijklmnopqrstuvwxyz", "part of the old value");
	sdb_free(db);
	mu_end;
}

// The leak checker finds values which are not released.
bool test_sdb_set_owned_releases_value(void) {
	Sdb *db = disk_db_new();
	mu_assert_true(sdb_set_owned(db, "key", strdup("same")), "set");
	mu_assert_true(sdb_set_owned(db, "key", strdup("same")), "same value");
	mu_assert_true(sdb_set_owned(db, "new", strdup("x")), "set");
	mu_assert_true(sdb_set_owned(db, "new", strdup("")), "empty value");
	mu_assert_false(sdb_set_owned(db, NULL, strdup("x")), "NULL key");
	mu_assert_false(sdb_set_owned(NULL, "key", strdup("x")), "NULL database");
	mu_assert_true(sdb_set_owned(db, "none", NULL), "NULL value");
	mu_assert_null(sdb_const_get(db, "none"), "NULL value is an empty one");
	mu_assert_eq(ht_ss_size(db->ht), 2, "key and none");
	sdb_unset(db, "none");
	mu_assert_eq(ht_ss_size(db->ht), 1, "only key");
	disk_db_free(db);
	mu_end;
}

bool test_sdb_get_items_match(void) {
	Sdb *db = sdb_new0();
	sdb_set(db, "foo", "bar");
	sdb_set(db, "food", "cow");
	sdb_set(db, "bar", "foo");
	RzPVector *items = sdb_get_items_match(db, "^foo", true);
	mu_assert_eq(rz_pvector_len(items), 2, "matching pairs");
	mu_assert_streq(sdbkv_key(rz_pvector_at(items, 0)), "foo", "first");
	mu_assert_streq(sdbkv_key(rz_pvector_at(items, 1)), "food", "second");
	rz_pvector_free(items);
	items = sdb_get_items_match(db, "foo=^c", true);
	mu_assert_eq(rz_pvector_len(items), 1, "pairs with matching value");
	mu_assert_streq(sdbkv_key(rz_pvector_at(items, 0)), "food", "key");
	rz_pvector_free(items);
	sdb_free(db);
	mu_end;
}

bool test_sdb_kv(void) {
	SdbKv *kv = sdbkv_new2("keys", 3, "values", 5);
	mu_assert_streq(sdbkv_key(kv), "key", "part of the key");
	mu_assert_streq(sdbkv_value(kv), "value", "part of the value");
	sdbkv_free(kv);

	kv = sdbkv_new("key", "");
	mu_assert_streq(sdbkv_value(kv), "", "empty value");
	mu_assert_streq_free(sdbkv_dup_value(kv), "", "copy of an empty value");
	mu_assert_false(sdbkv_match(kv, "key=x"), "empty value does not match");
	sdbkv_free(kv);

	kv = sdbkv_new2("key", 3, NULL, 0);
	mu_assert_null(sdbkv_value(kv), "no value");
	mu_assert_null(sdbkv_dup_value(kv), "copy of no value");
	mu_assert_false(sdbkv_match(kv, "key=x"), "no value does not match");
	sdbkv_free(kv);

	Sdb *db = disk_db_new();
	sdb_disk_create(db);
	sdb_disk_insert(db, "empty", "");
	sdb_disk_finish(db);
	RzPVector *items = sdb_get_items(db, false);
	mu_assert_eq(rz_pvector_len(items), 1, "pairs in the file");
	mu_assert_streq(sdbkv_value(rz_pvector_at(items, 0)), "", "empty value in the file");
	rz_pvector_free(items);
	disk_db_free(db);
	mu_end;
}

static bool count_nested_cb(void *user, const SdbKv *kv) {
	Sdb *db = user;
	db->options++;
	return !sdb_isempty(db) && db->options < 10;
}

bool test_sdb_foreach_nested(void) {
	Sdb *db = disk_db_new();
	mu_assert_true(sdb_foreach(db, count_nested_cb, db), "complete iteration");
	mu_assert_eq(db->options, 2, "every pair once");
	disk_db_free(db);
	mu_end;
}

bool test_sdb_file_own_path(void) {
	Sdb *db = disk_db_new();
	sdb_file(db, db->dir);
	mu_assert_streq(db->dir, DISK_DB, "same path");
	disk_db_free(db);

	db = sdb_new(".", DISK_DB, 0);
	mu_assert_streq(db->path, ".", "directory");
	// The leak checker finds the old directory if it is not released.
	mu_assert_eq(sdb_open(db, ".missing"), -1, "open missing file");
	mu_assert_null(db->path, "no directory");
	sdb_free(db);
	mu_end;
}

bool test_sdb_unlink(void) {
	Sdb *db = disk_db_new();
	mu_assert_true(sdb_unlink(db), "unlink");
	mu_assert_false(rz_file_exists(DISK_DB), "file deleted");
	mu_assert_eq(db->fd, -1, "no file descriptor");
	free(db);
	mu_end;
}

bool test_sdb_sync_without_file(void) {
	Sdb *db = sdb_new0();
	sdb_set(db, "key", "value");
	mu_assert_false(sdb_sync(db), "no file to write to");
	mu_assert_streq(sdb_const_get(db, "key"), "value", "pair is not lost");
	mu_assert_false(rz_file_exists(".tmp"), "no temporary file");
	sdb_free(db);
	mu_end;
}

#if __UNIX__
bool test_sdb_sync_failure(void) {
	Sdb *db = disk_db_new();
	char *value = calloc(1, 10000);
	memset(value, 'x', 9999);
	sdb_set(db, "large", value);
	free(value);

	struct rlimit old_limit;
	getrlimit(RLIMIT_FSIZE, &old_limit);
	struct rlimit limit = { 5000, old_limit.rlim_max };
	void (*old_handler)(int) = signal(SIGXFSZ, SIG_IGN);
	fflush(stdout);
	setrlimit(RLIMIT_FSIZE, &limit);
	bool synced = sdb_sync(db);
	setrlimit(RLIMIT_FSIZE, &old_limit);
	signal(SIGXFSZ, old_handler);

	mu_assert_false(synced, "file too large");
	mu_assert_false(rz_file_exists(DISK_DB ".tmp"), "no temporary file");
	mu_assert_eq(strlen(rz_str_get(sdb_const_get(db, "large"))), 9999, "pair in memory is kept");
	mu_assert_streq(sdb_const_get(db, "key"), "value", "old file is kept");
	mu_assert_true(sdb_sync(db), "sync without limit");
	mu_assert_eq(ht_ss_size(db->ht), 0, "pair is moved to the file");
	mu_assert_eq(strlen(rz_str_get(sdb_const_get(db, "large"))), 9999, "pair in the file");
	disk_db_free(db);
	mu_end;
}

bool test_sdb_disk_without_create(void) {
	close(tmpfile_new(".stdin", "content", 7));
	int old_stdin = dup(0);
	int fd = open(".stdin", O_RDWR);
	dup2(fd, 0);
	close(fd);
	Sdb *db = sdb_new0();
	mu_assert_false(sdb_disk_insert(db, "key", "value"), "insert");
	mu_assert_false(sdb_disk_finish(db), "finish");
	sdb_free(db);
	dup2(old_stdin, 0);
	close(old_stdin);
	char *content = rz_file_slurp(".stdin", NULL);
	unlink(".stdin");
	mu_assert_streq_free(content, "content", "unrelated file is not changed");
	mu_end;
}

bool test_sdb_disk_unfinished(void) {
	Sdb *db = sdb_new(NULL, DISK_DB, 0);
	mu_assert_true(sdb_disk_create(db), "create");
	mu_assert_true(sdb_disk_insert(db, "key", "value"), "insert");
	int fd = db->fdump;
	sdb_free(db);
	mu_assert_eq(fcntl(fd, F_GETFD), -1, "file is closed");
	mu_assert_false(rz_file_exists(DISK_DB ".tmp"), "no temporary file");
	mu_end;
}

bool test_sdb_copy_cycle(void) {
	Sdb *src = sdb_new0();
	Sdb *child = sdb_ns(src, "child", 1);
	sdb_set(child, "key", "value");
	sdb_ns_set(child, "parent", src);
	Sdb *dst = sdb_new0();
	sdb_copy(src, dst);
	Sdb *copy = sdb_ns(dst, "child", 0);
	mu_assert_notnull(copy, "namespace");
	mu_assert_streq(sdb_const_get(copy, "key"), "value", "value");
	mu_assert_null(sdb_ns(copy, "parent", 0), "cycle is left out");
	sdb_free(dst);
	mu_assert_true(sdb_ns_unset(child, "parent", NULL), "remove cycle");
	sdb_free(src);
	mu_end;
}

// This is the state after sdb_reset() without memory for a new table.
bool test_sdb_free_without_table(void) {
	Sdb *db = sdb_new0();
	sdb_ht_free(db->ht);
	db->ht = NULL;
	mu_assert_true(sdb_free(db), "free");
	mu_end;
}

bool test_sdb_drain_unfinished(void) {
	Sdb *db = sdb_new0();
	Sdb *source = sdb_new(NULL, DISK_DB, 0);
	mu_assert_true(sdb_disk_create(source), "create");
	mu_assert_true(sdb_disk_insert(source, "one", "1"), "insert");
	sdb_drain(db, source);
	mu_assert_true(sdb_disk_insert(db, "two", "2"), "insert after drain");
	mu_assert_true(sdb_disk_finish(db), "finish");
	mu_assert_streq(sdb_const_get(db, "one"), "1", "first value");
	mu_assert_streq(sdb_const_get(db, "two"), "2", "second value");
	disk_db_free(db);
	mu_end;
}

bool test_sdb_open_closes_once(void) {
	Sdb *db = disk_db_new();
	mu_assert_eq(sdb_open(db, ".missing"), -1, "open missing file");
	// Get the file descriptor which db used before.
	int unrelated = open("/dev/null", O_RDONLY);
	mu_assert_true(sdb_open(db, DISK_DB) >= 0, "open file");
	mu_assert_neq(fcntl(unrelated, F_GETFD), -1, "unrelated file is still open");
	close(unrelated);
	disk_db_free(db);
	mu_end;
}

bool test_sdb_lock(void) {
	const char *lock = DISK_DB ".lock";
	unlink(lock);
	Sdb *db = sdb_new(NULL, DISK_DB, 1);
	mu_assert_notnull(db, "locked");
	mu_assert_null(sdb_new(NULL, DISK_DB, 1), "already locked");
	sdb_reset(db);
	mu_assert_false(rz_file_exists(lock), "unlocked");
	sdb_free(db);

	db = sdb_new(NULL, DISK_DB, 1);
	sdb_open(db, ".missing");
	mu_assert_false(rz_file_exists(lock), "old file is unlocked");
	mu_assert_true(rz_file_exists(".missing.lock"), "new file is locked");
	sdb_free(db);
	mu_assert_false(rz_file_exists(".missing.lock"), "new file is unlocked");

	struct rlimit old_limit;
	getrlimit(RLIMIT_FSIZE, &old_limit);
	struct rlimit limit = { 0, old_limit.rlim_max };
	void (*old_handler)(int) = signal(SIGXFSZ, SIG_IGN);
	fflush(stdout);
	setrlimit(RLIMIT_FSIZE, &limit);
	bool locked = sdb_lock(lock);
	setrlimit(RLIMIT_FSIZE, &old_limit);
	signal(SIGXFSZ, old_handler);
	mu_assert_false(locked, "can't write lock file");
	mu_assert_false(rz_file_exists(lock), "no lock is left after a failure");

	// These would wait forever.
	mu_assert_eq(sdb_lock_wait(NULL), 0, "no lock file");
	mu_assert_eq(sdb_lock_wait(".missing/lock"), 0, "no directory");
	sdb_unlock(NULL);
	mu_end;
}
#endif

#if __linux__
static bool is_mapped(const char *name) {
	char *maps = rz_file_slurp("/proc/self/maps", NULL);
	bool ret = maps && strstr(maps, name);
	free(maps);
	return ret;
}

bool test_sdb_unmap(void) {
	Sdb *db = disk_db_new();
	mu_assert_true(is_mapped(DISK_DB), "mapped");
	close(tmpfile_new(".empty_db", NULL, 0));
	sdb_open(db, ".empty_db");
	unlink(".empty_db");
	mu_assert_false(is_mapped(DISK_DB), "unmapped when another file is opened");
	disk_db_free(db);

#if UINTPTR_MAX > UINT32_MAX
	// A hole of 4 GiB, whose size does not fit into 32 bits.
	sdb_free(disk_db_new());
	mu_assert_eq(truncate(DISK_DB, 1LL << 32), 0, "truncate");
	db = sdb_new(NULL, DISK_DB, 0);
	mu_assert_streq(sdb_const_get(db, "key"), "value", "value in a huge file");
	disk_db_free(db);
	mu_assert_false(is_mapped(DISK_DB), "huge file is unmapped");
#endif
	mu_end;
}
#endif

int all_tests() {
	// XXX two bugs found with crash
	mu_run_test(test_sdb_kv_list);
	mu_run_test(test_sdb_namespace);
	mu_run_test(test_sdb_namespace_multiref);
	mu_run_test(test_sdb_foreach_delete);
	mu_run_test(test_sdb_list_delete);
	mu_run_test(test_sdb_delete_none);
	mu_run_test(test_sdb_delete_alot);
	mu_run_test(test_sdb_milset);
	mu_run_test(test_sdb_milset_random);
	mu_run_test(test_sdb_list_big);
	mu_run_test(test_sdb_kv_list_filtered);
	mu_run_test(test_sdb_copy);
	mu_run_test(test_sdb_text_save_simple);
	mu_run_test(test_sdb_text_save_simple_unsorted);
	mu_run_test(test_sdb_text_load_simple);
	mu_run_test(test_sdb_text_save);
	mu_run_test(test_sdb_text_save_large_buffer);
#if __UNIX__
	mu_run_test(test_sdb_text_save_pipe_partial_write);
#endif
	mu_run_test(test_sdb_text_load);
	mu_run_test(test_sdb_text_load_bad_nl);
	mu_run_test(test_sdb_text_load_broken);
	mu_run_test(test_sdb_text_load_path_last_line);
	mu_run_test(test_sdb_text_load_unterminated);
#if HAVE_MEMORY_LIMIT
	mu_run_test(test_sdb_text_load_no_memory);
	mu_run_test(test_sdb_text_load_path_no_memory);
#endif
	mu_run_test(test_sdb_text_save_empty_value);
	mu_run_test(test_sdb_text_save_cycle);
	mu_run_test(test_sdb_text_load_file);
	mu_run_test(test_sdb_sync_disk);
	mu_run_test(test_sdb_disk_set_twice);
	mu_run_test(test_sdb_disk_exists);
	mu_run_test(test_sdb_disk_value_length);
	mu_run_test(test_sdb_disk_malformed);
	mu_run_test(test_sdb_set_part_of_value);
	mu_run_test(test_sdb_set_owned_releases_value);
	mu_run_test(test_sdb_get_items_match);
	mu_run_test(test_sdb_kv);
	mu_run_test(test_sdb_foreach_nested);
	mu_run_test(test_sdb_file_own_path);
	mu_run_test(test_sdb_unlink);
	mu_run_test(test_sdb_sync_without_file);
#if __UNIX__
	mu_run_test(test_sdb_layout);
	mu_run_test(test_sdb_sync_failure);
	mu_run_test(test_sdb_disk_without_create);
	mu_run_test(test_sdb_disk_unfinished);
	mu_run_test(test_sdb_copy_cycle);
	mu_run_test(test_sdb_free_without_table);
	mu_run_test(test_sdb_drain_unfinished);
	mu_run_test(test_sdb_open_closes_once);
	mu_run_test(test_sdb_lock);
#endif
#if __linux__
	mu_run_test(test_sdb_unmap);
#endif
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
