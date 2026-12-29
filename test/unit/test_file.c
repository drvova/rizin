// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_flag.h>
#include <rz_socket.h>
#include "minunit.h"
#if __UNIX__
#include <sys/un.h>
#endif

struct {
	const char *base;
	const char *path;
	const char *expect;
} relpath_cases[] = {
	{ "that/loonks/heavy", "that/loonks/exponsive", "../exponsive" },
	{ "/that/loonks/heavy", "/that/loonks/exponsive", "../exponsive" },
	{ "do/you/////need/a/hand", "haha//no/thancs///", "../../../../../haha//no/thancs///" },
	{ "C:/attenshone/no/running/in", "C:/the/pool", "../../../../the/pool" },
	{ "/whomst/has/spillened/my", "/whomst/has/spillened/my/dryness", "dryness" },
	{ "/whomst/has/spill", "/whomst/has/spillened", "../spillened" },
	{ "/whomst/has/spillened", "/whomst/has/spill", "../spill" },
	{ "/whomst/has1/a", "/whomst/has2/a", "../../has2/a" },
	{ "/whomst/has", "/whomst", "../" },
	{ "/whomst/", "//whomst//has/", "has/" },
	{ "/whomst", "/whomst", "" },
	{ "", "", "" },
};

#define RELPATH_CASES_COUNT (sizeof(relpath_cases) / sizeof(relpath_cases[0]))

bool test_rz_file_relpath(const char *base, const char *path, const char *expect) {
	char *base_local = rz_str_replace(strdup(base), "/", RZ_SYS_DIR, 1);
	char *path_local = rz_str_replace(strdup(path), "/", RZ_SYS_DIR, 1);
	char *expect_local = rz_str_replace(strdup(expect), "/", RZ_SYS_DIR, 1);
	char *rel = rz_file_relpath(base_local, path_local);
	mu_assert_streq(rel, expect_local, "relpath");
	free(base_local);
	free(path_local);
	free(expect_local);
	free(rel);
	mu_end;
}

bool test_rz_file_dirname(void) {
	char *s = rz_file_dirname(RZ_SYS_DIR "home" RZ_SYS_DIR "mememan" RZ_SYS_DIR "henlo.txt");
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, RZ_SYS_DIR "home" RZ_SYS_DIR "mememan", "dirname");
	free(s);

	s = rz_file_dirname(RZ_SYS_DIR "home" RZ_SYS_DIR "mememan" RZ_SYS_DIR);
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, RZ_SYS_DIR "home" RZ_SYS_DIR "mememan", "dirname");
	free(s);

	s = rz_file_dirname("orang");
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, "", "dirname");
	free(s);

	s = rz_file_dirname(".");
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, ".", "dirname");
	free(s);

	s = rz_file_dirname("..");
	mu_assert_notnull(s, "dirname not null");
	mu_assert_streq(s, "..", "dirname");
	free(s);

	mu_end;
}

bool test_rz_file_basename(void) {
	const char *s = rz_file_basename("./\\test/\\//\\abc//\\/123/\\o.txt");
	mu_assert_notnull(s, "basename not null");
#if __WINDOWS__
	mu_assert_streq(s, "o.txt", "basename is supposed to be o.txt");
#else
	mu_assert_streq(s, "\\o.txt", "basename is supposed to be \\o.txt");
#endif
	s = rz_file_basename("./\\test/\\//\\abc//\\/123\\/o.txt");
	mu_assert_notnull(s, "basename not null");
	mu_assert_streq(s, "o.txt", "basename is supposed to be o.txt");
	mu_end;
}

bool test_rz_file_dos_basename(void) {
	const char *s = rz_file_dos_basename("./\\test/\\//\\abc//\\/123/\\o.txt");
	mu_assert_notnull(s, "basename not null");
	mu_assert_streq(s, "o.txt", "basename is supposed to be o.txt");
	s = rz_file_basename("./\\test/\\//\\abc//\\/123\\/o.txt");
	mu_assert_notnull(s, "basename not null");
	mu_assert_streq(s, "o.txt", "basename is supposed to be o.txt");
	mu_end;
}

static bool test_rz_file_temp_unique(void) {
	// Some of the calls have the same time
	RzSetS *names = rz_set_s_new(HT_STR_DUP);
	size_t duplicates = 0;
	for (size_t i = 0; i < 50000; i++) {
		char *name = rz_file_temp("unique");
		duplicates += rz_set_s_contains(names, name);
		rz_set_s_add(names, name);
		free(name);
	}
	rz_set_s_free(names);
	mu_assert_eq(duplicates, 0, "every name is different");
	mu_end;
}

bool test_rz_file_mmap(void) {
	char *filename = rz_file_temp(NULL);
	RzMmap *m = rz_file_mmap(filename, O_RDWR | O_CREAT, 0644, 0xdead0000);
	mu_assert_notnull(m, "filename should be created");
	mu_assert_streq(m->filename, filename, "filename of mmaped area should ok");
	mu_assert_eq(m->len, 0, "mmaped file should be empty");
	mu_assert_eq(m->base, 0xdead0000, "base address is right");
	mu_assert_eq(m->perm, O_RDWR | O_CREAT, "mmaped perm should be ok");
	rz_file_mmap_resize(m, 0x10);
	// Sometimes rz_file_mmap_resize() can free file, we should ensure it doesn't do that
	mu_assert_notnull(m, "mmaped file should not be freed after resize");
	mu_assert_eq(m->len, 0x10, "mmaped file should be empty");
	mu_assert_eq(m->base, 0xdead0000, "base address is right");
	strcpy((char *)m->buf, "1234567890ABCDEF");
	rz_file_mmap_free(m);

	m = rz_file_mmap(filename, O_RDONLY, 0644, 0xdead0000);
	mu_assert_eq(m->len, 0x10, "mmaped file should be empty");
	mu_assert_eq(m->base, 0xdead0000, "base address is right");
	mu_assert_streq((char *)m->buf, "1234567890ABCDEF", "previous data has been written to file");
	rz_file_mmap_free(m);

	rz_file_rm(filename);
	free(filename);
	mu_end;
}

/// Create a file with \p content and return its path.
static char *create_file(const char *content) {
	char *path = NULL;
	int fd = rz_file_mkstemp("test_file", &path);
	if (fd == -1) {
		return NULL;
	}
	close(fd);
	if (!rz_file_dump(path, (const ut8 *)content, strlen(content), false)) {
		RZ_FREE(path);
	}
	return path;
}

static bool remove_file(char *path) {
	rz_file_rm(path);
	bool ret = !rz_file_exists(path) && !rz_file_is_directory(path);
	free(path);
	return ret;
}

static bool test_rz_file_slurp_hexpairs(void) {
	char *path = create_file("# comment\n1 2 3 4 5 6 7 8\n# 9\n  aB cdef#\n#x\n9");
	mu_assert_notnull(path, "create file");
	int len = -1;
	ut8 *buf = rz_file_slurp_hexpairs(path, &len);
	const ut8 expect[] = { 1, 2, 3, 4, 5, 6, 7, 8, 0xab, 0xcd, 0xef, 9, 0 };
	mu_assert_notnull(buf, "read hexpairs");
	mu_assert_eq(len, sizeof(expect) - 1, "number of bytes");
	mu_assert_memeq(buf, expect, sizeof(expect), "bytes with terminator");
	free(buf);

	mu_assert_true(rz_file_dump(path, (const ut8 *)"1 2 x", -1, false), "write file");
	mu_assert_null(rz_file_slurp_hexpairs(path, &len), "invalid digit");
	mu_assert_eq(len, 0, "no bytes");

	// as many bytes as possible for the size of the file
	char digits[] = "1 2 3 4 5 6 7 8 9 a b c d e f 0 1 2 3 4 5 6 7 8 9 a b c d e f 0";
	mu_assert_true(rz_file_dump(path, (const ut8 *)digits, -1, false), "write file");
	buf = rz_file_slurp_hexpairs(path, &len);
	mu_assert_notnull(buf, "read hexpairs");
	mu_assert_eq(len, 32, "number of bytes");
	mu_assert_eq(buf[len], 0, "terminator");
	free(buf);
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_slurp_range(void) {
	char *path = create_file("0123456789");
	mu_assert_notnull(path, "create file");
	int len = -1;
	char *buf = rz_file_slurp_range(path, 2, 3, &len);
	mu_assert_streq_free(buf, "234", "content");
	mu_assert_eq(len, 3, "length");

	const char zero[90] = { 0 };
	buf = rz_file_slurp_range(path, 8, 90, &len);
	mu_assert_eq(len, 2, "length at the end");
	mu_assert_memeq((ut8 *)buf, (const ut8 *)"89", 2, "content at the end");
	mu_assert_memeq((ut8 *)buf + 2, (const ut8 *)zero, sizeof(zero) - 1, "zeros after the end");
	free(buf);
	buf = rz_file_slurp_range(path, 8, 90, NULL);
	mu_assert_streq_free(buf, "89", "terminated without length");
	buf = rz_file_slurp_range(path, 100, 90, NULL);
	mu_assert_streq_free(buf, "", "terminated after the end");
	mu_assert_null(rz_file_slurp_range(path, 0, -1, &len), "negative size");
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_slurp_line(void) {
	char *path = create_file("aa\nbb\n\ncc");
	mu_assert_notnull(path, "create file");
	mu_assert_streq_free(rz_file_slurp_line(path, 1, 0), "aa", "first line");
	mu_assert_streq_free(rz_file_slurp_line(path, 3, 0), "", "empty line");
	mu_assert_streq_free(rz_file_slurp_line(path, 4, 0), "cc", "last line without newline");
	mu_assert_null(rz_file_slurp_line(path, 5, 0), "line after the end");
	mu_assert_streq_free(rz_file_slurp_lines(path, 1, 0), "aa", "one line");
	mu_assert_streq_free(rz_file_slurp_lines(path, 2, 1), "bb\n", "two lines");
	mu_assert_streq_free(rz_file_slurp_lines(path, 2, 10), "bb\n\ncc", "lines up to the end");
	mu_assert_streq_free(rz_file_slurp_lines(path, 4, 1), "cc", "last line without newline");
	mu_assert_null(rz_file_slurp_lines(path, 5, 1), "lines after the end");

	mu_assert_true(rz_file_dump(path, (const ut8 *)"aa\nbb\n", -1, false), "write file");
	mu_assert_streq_free(rz_file_slurp_line(path, 2, 0), "bb", "last line");
	mu_assert_null(rz_file_slurp_line(path, 3, 0), "line after the end");
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_slurp_lines_from_bottom(void) {
	char *path = create_file("aa\nbb\ncc\n");
	mu_assert_notnull(path, "create file");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 0), "", "no line");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 1), "cc\n", "last line");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 2), "bb\ncc\n", "last two lines");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 3), "aa\nbb\ncc\n", "all lines");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 4), "aa\nbb\ncc\n", "more lines");

	mu_assert_true(rz_file_dump(path, (const ut8 *)"\naa\nbb", -1, false), "write file");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 1), "bb", "last line without newline");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 2), "aa\nbb", "last two lines");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 3), "\naa\nbb", "all lines");
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_slurp_lines_from_bottom_start(void) {
	char *path = create_file("\nabc");
	mu_assert_notnull(path, "create file");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 1), "abc", "newline at the start");
	mu_assert_true(rz_file_dump(path, NULL, 0, false), "write file");
	mu_assert_streq_free(rz_file_slurp_lines_from_bottom(path, 0), "", "empty file");
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_slurp_random_line(void) {
	char *path = create_file("only\n");
	mu_assert_notnull(path, "create file");
	mu_assert_streq_free(rz_file_slurp_random_line(path), "only", "only line");
	mu_assert_true(rz_file_dump(path, (const ut8 *)"a\nb\nc\n", -1, false), "write file");
	int found[3] = { 0 };
	for (size_t i = 0; i < 200; i++) {
		int count = 0;
		char *line = rz_file_slurp_random_line_count(path, &count);
		mu_assert_notnull(line, "line");
		mu_assert_eq(count, 3, "number of lines");
		mu_assert_true(line[0] >= 'a' && line[0] <= 'c' && !line[1], "line of the file");
		found[line[0] - 'a']++;
		free(line);
	}
	mu_assert_true(found[0] && found[1] && found[2], "every line can be selected");
	mu_assert_true(rz_file_dump(path, (const ut8 *)"a", -1, false), "write file");
	int count = 4;
	mu_assert_null(rz_file_slurp_random_line_count(path, &count), "no newline");
	mu_assert_eq(count, 4, "number of lines");
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_gzslurp(void) {
	char *path = create_file("");
	mu_assert_notnull(path, "create file");
	int len = -1;
	mu_assert_null(rz_file_gzslurp(path, &len, 0), "empty file");
	mu_assert_eq(len, 0, "length");
	mu_assert_streq_free((char *)rz_file_gzslurp(path, &len, 1), "", "original content");
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_mkstemp(void) {
	char *path = NULL;
	int fd = rz_file_mkstemp("test*.eXt", &path);
	mu_assert_neq(fd, -1, "create file with suffix");
	close(fd);
#if __UNIX__
	mu_assert_true(rz_str_endswith(path, ".eXt"), "suffix");
#endif
	mu_assert_true(rz_file_exists(path), "file exists under the returned name");
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

#if __UNIX__
static bool test_rz_file_fexists_long_path(void) {
	char *path = create_file("x");
	mu_assert_notnull(path, "create file");
	char *dir = rz_file_dirname(path);
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	for (size_t i = 0; i < 700; i++) {
		rz_strbuf_append(&sb, "/.");
	}
	mu_assert_true(rz_file_fexists("%s%s/%s", dir, rz_strbuf_get(&sb), rz_file_basename(path)), "long path exists");
	mu_assert_false(rz_file_fexists("%s%s/%s.none", dir, rz_strbuf_get(&sb), rz_file_basename(path)), "long path does not exist");
	mu_assert_false(rz_file_fexists("%s", ""), "empty path");
	rz_strbuf_fini(&sb);
	free(dir);
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_copy(void) {
	char *a = create_file("content");
	char *b = create_file("much longer content");
	mu_assert_true(rz_file_copy(a, b), "copy");
	mu_assert_streq_free(rz_file_slurp(b, NULL), "content", "copied content");
	mu_assert_true(rz_file_dump(a, (const ut8 *)"moved", -1, false), "write file");
	mu_assert_true(rz_file_move(a, b), "move");
	mu_assert_false(rz_file_exists(a), "source is removed");
	mu_assert_streq_free(rz_file_slurp(b, NULL), "moved", "moved content");
	mu_assert_false(rz_file_copy(a, b), "no source");
	mu_assert_true(remove_file(b), "remove file");
	free(a);
	mu_end;
}

static bool test_rz_file_mkstemp_long_prefix(void) {
	char prefix[3000];
	memset(prefix, 'a', sizeof(prefix));
	strcpy(prefix + sizeof(prefix) - 4, "*.c");
	char *path = "unchanged";
	mu_assert_eq(rz_file_mkstemp(prefix, &path), -1, "too long name");
	mu_assert_null(path, "no name");
	mu_end;
}

static bool test_rz_file_path(void) {
	char *path = create_file("x");
	mu_assert_notnull(path, "create file");
	char *dir = rz_file_dirname(path);
	const char *name = rz_file_basename(path);
	char *old = rz_sys_getenv("PATH");

	rz_sys_setenv("PATH", dir);
	mu_assert_streq_free(rz_file_path(name), path, "only directory");
	char *env = rz_str_newf("/nonexistent::%s", dir);
	rz_sys_setenv("PATH", env);
	mu_assert_streq_free(rz_file_path(name), path, "last directory");
	free(env);
	env = rz_str_newf("%s:/nonexistent", dir);
	rz_sys_setenv("PATH", env);
	mu_assert_streq_free(rz_file_path(name), path, "first directory");
	free(env);
	mu_assert_streq_free(rz_file_path("nonexistent"), "nonexistent", "not found");
	mu_assert_null(rz_file_path("./nonexistent"), "not found in the current directory");

	rz_sys_setenv("PATH", old);
	free(old);
	free(dir);
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_readlink(void) {
	char *a = create_file("x");
	char *b = rz_str_newf("%s.link", a);
	mu_assert_eq(symlink(a, b), 0, "create link");
	mu_assert_streq_free(rz_file_readlink(b), a, "target");
	mu_assert_streq_free(rz_file_readlink(a), a, "no link");
	mu_assert_true(rz_file_rm(a), "remove file");
	mu_assert_eq(symlink(b, a), 0, "create cycle");
	alarm(20); // the test must not hang
	mu_assert_null(rz_file_readlink(a), "cycle");
	alarm(0);
	mu_assert_true(remove_file(a), "remove link");
	mu_assert_true(remove_file(b), "remove link");
	mu_end;
}

static bool test_rz_file_socket(void) {
	char *path = create_file("x");
	mu_assert_notnull(path, "create file");
	mu_assert_true(rz_file_is_regular(path), "regular file");
	mu_assert_false(rz_file_is_directory(path), "no directory");
	mu_assert_true(rz_file_rm(path), "remove file");
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	mu_assert_true(strlen(path) < sizeof(addr.sun_path), "path fits");
	strcpy(addr.sun_path, path);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	mu_assert_neq(fd, -1, "socket");
	mu_assert_eq(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0, "bind");
	mu_assert_false(rz_file_is_regular(path), "socket is no regular file");
	mu_assert_false(rz_file_exists(path), "socket is no regular file");
	mu_assert_false(rz_file_is_directory(path), "socket is no directory");
	close(fd);
	mu_assert_true(remove_file(path), "remove socket");
	mu_end;
}

static bool test_rz_file_mmap_no_name(void) {
	int fds[2];
	mu_assert_eq(pipe(fds), 0, "pipe");
	int in = dup(0);
	mu_assert_eq(dup2(fds[0], 0), 0, "set standard input");
	mu_assert_null(rz_file_mmap(NULL, O_RDONLY, 0, 0), "no name");
	mu_assert_neq(fcntl(0, F_GETFD), -1, "standard input is still open");
	if (in == -1) {
		close(0);
	} else {
		dup2(in, 0);
		close(in);
	}
	close(fds[0]);
	close(fds[1]);
	mu_end;
}

static bool test_rz_stdin_slurp(void) {
	int in = dup(0);
	for (size_t i = 0; i < 2; i++) {
		int fds[2];
		mu_assert_eq(pipe(fds), 0, "pipe");
		const char *input = i ? "input" : "";
		mu_assert_eq(write(fds[1], input, strlen(input)), strlen(input), "write input");
		close(fds[1]);
		mu_assert_eq(dup2(fds[0], 0), 0, "set standard input");
		int len = -1;
		char *buf = rz_stdin_slurp(&len);
		int next = dup(0);
		mu_assert_eq(next, fds[1], "no descriptor is leaked");
		close(next);
		close(fds[0]);
		mu_assert_eq(len, strlen(input), "length");
		if (i) {
			mu_assert_streq(buf, input, "input");
		} else {
			mu_assert_null(buf, "empty input");
		}
		free(buf);
	}
	if (in == -1) {
		close(0);
	} else {
		dup2(in, 0);
		close(in);
	}
	mu_end;
}

static bool test_rz_file_removed_cwd(void) {
	char *file = create_file("x");
	char *dir = create_file("x");
	mu_assert_true(rz_file_rm(dir), "remove file");
	mu_assert_true(rz_sys_mkdir(dir), "create directory");
	char *old = rz_sys_getdir();
	mu_assert_eq(chdir(dir), 0, "change directory");
	mu_assert_eq(rmdir(dir), 0, "remove directory");

	mu_assert_true(rz_file_exists(file), "absolute path exists");
	mu_assert_false(rz_file_exists("test"), "relative path does not exist");
	mu_assert_null(rz_file_abspath("test"), "no absolute path");
	mu_assert_null(rz_file_abspath("."), "no absolute path");

	// the permissions of the content change, but not the current directory
	mu_assert_true(rz_sys_mkdir(dir), "create directory");
	char *content = rz_file_path_join(dir, "content");
	mu_assert_true(rz_file_dump(content, NULL, 0, false), "create file");
	mu_assert_true(rz_file_chmod(content, "600", 0), "chmod file");
	mu_assert_true(rz_file_chmod(dir, "a+x", 1), "chmod directory");
	char *cwd = rz_sys_getdir();
	mu_assert_null(cwd, "current directory is unchanged");
	struct stat st;
	mu_assert_eq(stat(content, &st), 0, "stat");
	mu_assert_eq(st.st_mode & 07777, 0711, "permissions of the content");

	mu_assert_eq(chdir(old), 0, "restore directory");
	free(old);
	mu_assert_true(remove_file(content), "remove file");
	mu_assert_true(remove_file(dir), "remove directory");
	mu_assert_true(remove_file(file), "remove file");
	mu_end;
}

static bool test_rz_file_chmod(void) {
	static const struct {
		int before;
		const char *mod;
		int after;
	} cases[] = {
		{ 0644, "755", 0755 },
		{ 0644, "+x", 0755 },
		{ 0644, "u+x", 0744 },
		{ 0777, "go-w", 0755 },
		{ 0644, "=r", 0444 },
		{ 0755, "u+s", 04755 },
		{ 0755, "g+s", 02755 },
		{ 0755, "a+s", 06755 },
		{ 06755, "u-s", 02755 },
		{ 0755, "u=rw", 0655 },
		{ 0755, "go=", 0700 },
		{ 0755, "o=r", 0754 },
	};
	char *path = create_file("x");
	mu_assert_notnull(path, "create file");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		mu_assert_eq(chmod(path, cases[i].before), 0, "set permissions");
		mu_assert_true(rz_file_chmod(path, cases[i].mod, 0), cases[i].mod);
		struct stat st;
		mu_assert_eq(stat(path, &st), 0, "stat");
		mu_assert_eq(st.st_mode & 07777, cases[i].after, cases[i].mod);
	}
	mu_assert_false(rz_file_chmod(path, "u+q", 0), "invalid mode");
	mu_assert_true(remove_file(path), "remove file");
	mu_assert_false(rz_file_chmod("/nonexistent/file", "755", 0), "no file");
	mu_end;
}

static bool test_rz_file_globsearch_tilde(void) {
	char *dir = create_file("x");
	mu_assert_true(rz_file_rm(dir), "remove file");
	mu_assert_true(rz_sys_mkdir(dir), "create directory");
	char *sub = rz_file_path_join(dir, "ub");
	mu_assert_true(rz_sys_mkdir(sub), "create directory");
	char *file = rz_file_path_join(sub, "f.sig");
	mu_assert_true(rz_file_dump(file, NULL, 0, false), "create file");
	char *old = rz_sys_getenv("HOME");
	rz_sys_setenv("HOME", dir);

	RzList *list = rz_file_globsearch("~/ub/*.sig", 1);
	mu_assert_eq(rz_list_length(list), 1, "path in the home directory");
	mu_assert_streq(rz_list_get_n(list, 0), file, "path");
	rz_list_free(list);
	list = rz_file_globsearch("~sub/*.sig", 1);
	mu_assert_eq(rz_list_length(list), 0, "tilde as a part of a name");
	rz_list_free(list);

	rz_sys_setenv("HOME", old);
	free(old);
	mu_assert_true(remove_file(file), "remove file");
	mu_assert_true(remove_file(sub), "remove directory");
	mu_assert_true(remove_file(dir), "remove directory");
	mu_end;
}

static bool test_rz_file_copy_same(void) {
	char *a = create_file("content");
	char *b = rz_str_newf("%s.link", a);
	mu_assert_eq(symlink(a, b), 0, "create link");
	mu_assert_false(rz_file_copy(a, a), "copy to itself");
	mu_assert_false(rz_file_copy(a, b), "copy to a link to itself");
	mu_assert_false(rz_file_move(a, a), "move to itself");
	mu_assert_false(rz_file_deflate(a, a), "deflate to itself");
	mu_assert_false(rz_file_inflate(a, a), "inflate to itself");
	mu_assert_false(rz_file_move(b, a), "move a link to its target");
	mu_assert_streq_free(rz_file_slurp(a, NULL), "content", "content is unchanged");
	mu_assert_true(remove_file(b), "remove link");
	mu_assert_true(remove_file(a), "remove file");
	mu_end;
}

static bool test_rz_file_move_link(void) {
	for (size_t i = 0; i < 2; i++) {
		char *a = create_file("content");
		char *b = rz_str_newf("%s.link", a);
		mu_assert_eq(i ? link(a, b) : symlink(a, b), 0, "create link");
		mu_assert_true(rz_file_move(a, b), "replace a link to the file");
		mu_assert_false(rz_file_exists(a), "source is removed");
		mu_assert_streq_free(rz_file_slurp(b, NULL), "content", "content is moved");
		mu_assert_eq(link(b, a), 0, "create hard link");
		char *dir = rz_file_dirname(a);
		char *other = rz_str_newf("%s/./%s", dir, rz_file_basename(a));
		mu_assert_false(rz_file_move(a, other), "move to another path of the same link");
		mu_assert_true(rz_file_exists(a), "file is unchanged");
		free(other);
		free(dir);
		mu_assert_true(remove_file(a), "remove hard link");
		mu_assert_true(remove_file(b), "remove file");
	}
	mu_end;
}
#endif

#if __linux__
// The source is on another file system and has an unknown size.
static bool test_rz_file_copy_proc(void) {
	char *path = create_file("");
	mu_assert_true(rz_file_copy("/proc/version", path), "copy");
	char *expect = rz_file_slurp("/proc/version", NULL);
	mu_assert_notnull(expect, "read source");
	mu_assert_streq_free(rz_file_slurp(path, NULL), expect, "content");
	free(expect);
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

static bool test_rz_file_copy_large(void) {
	const ut64 size = (1ull << 31) + 0x1000;
	char *a = create_file("start");
	char *b = create_file("");
	// a file with a hole needs no space
	mu_assert_true(rz_file_truncate(a, size), "set size");
	mu_assert_true(rz_file_dump(a, (const ut8 *)"end", 3, true), "append");
	bool copied = rz_file_copy(a, b);
	ut64 copied_size = rz_file_size(b);
	char *end = rz_file_slurp_range(b, size, 3, NULL);
	remove_file(a);
	remove_file(b);
	mu_assert_true(copied, "copy");
	mu_assert_eq(copied_size, size + 3, "size");
	mu_assert_streq_free(end, "end", "content");
	mu_end;
}

static bool test_rz_file_dump_full(void) {
	mu_assert_false(rz_file_dump("/dev/full", (const ut8 *)"abc", 3, true), "no space");
	mu_assert_false(rz_file_hexdump("/dev/full", (const ut8 *)"abc", 3, true), "no space");
	ut8 *buf = calloc(1, 0x10000);
	mu_assert_notnull(buf, "allocate");
	for (int len = 0x100; len <= 0x10000; len += 0x100) {
		mu_assert_false(rz_file_hexdump("/dev/full", buf, len, true), "no space");
		mu_assert_false(rz_file_dump("/dev/full", buf, len, true), "no space");
	}
	free(buf);
	mu_end;
}
#endif

static bool test_rz_file_hexdump(void) {
	char *path = create_file("");
	mu_assert_true(rz_file_hexdump(path, (const ut8 *)"0123456789abcdefg\n~", 19, 0), "hexdump");
	mu_assert_streq_free(rz_file_slurp(path, NULL),
		"0x00000000  3031 3233 3435 3637 3839 6162 6364 6566 0123456789abcdef\n"
		"0x00000010  670a 7e                                  g.~.............\n",
		"content");
	mu_assert_true(remove_file(path), "remove file");
	mu_end;
}

int all_tests() {
	size_t i;
	for (i = 0; i < RELPATH_CASES_COUNT; i++) {
		mu_run_test(test_rz_file_relpath, relpath_cases[i].base, relpath_cases[i].path, relpath_cases[i].expect);
	}
	mu_run_test(test_rz_file_dirname);
	mu_run_test(test_rz_file_basename);
	mu_run_test(test_rz_file_dos_basename);
	mu_run_test(test_rz_file_mmap);
	mu_run_test(test_rz_file_temp_unique);
	mu_run_test(test_rz_file_slurp_hexpairs);
	mu_run_test(test_rz_file_slurp_range);
	mu_run_test(test_rz_file_slurp_line);
	mu_run_test(test_rz_file_slurp_lines_from_bottom);
	mu_run_test(test_rz_file_slurp_lines_from_bottom_start);
	mu_run_test(test_rz_file_slurp_random_line);
	mu_run_test(test_rz_file_gzslurp);
	mu_run_test(test_rz_file_mkstemp);
#if __UNIX__
	mu_run_test(test_rz_file_fexists_long_path);
	mu_run_test(test_rz_file_copy);
	mu_run_test(test_rz_file_mkstemp_long_prefix);
	mu_run_test(test_rz_file_path);
	mu_run_test(test_rz_file_readlink);
	mu_run_test(test_rz_file_socket);
	mu_run_test(test_rz_file_mmap_no_name);
	mu_run_test(test_rz_stdin_slurp);
	mu_run_test(test_rz_file_removed_cwd);
	mu_run_test(test_rz_file_chmod);
	mu_run_test(test_rz_file_globsearch_tilde);
	mu_run_test(test_rz_file_copy_same);
	mu_run_test(test_rz_file_move_link);
#endif
#if __linux__
	mu_run_test(test_rz_file_copy_proc);
	mu_run_test(test_rz_file_copy_large);
	mu_run_test(test_rz_file_dump_full);
#endif
	mu_run_test(test_rz_file_hexdump);
	return tests_passed != tests_run;
}

mu_main(all_tests)
