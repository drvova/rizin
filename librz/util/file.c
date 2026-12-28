// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz_types.h"
#include "rz_util.h"
#include <stdio.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <rz_lib.h>
#if __UNIX__
#include <sys/time.h>
#include <sys/mman.h>
#include <limits.h>
#endif
#if HAVE_COPYFILE
#include <copyfile.h>
#endif
#if _MSC_VER
#include <rz_windows.h>
#include <process.h>
#endif

#define BS 1024
// Number of symbolic links which are followed, same as in the Linux kernel.
#define MAX_LINKS 40
// Maximum number of bytes to copy at once. The kernel may copy less.
#define COPY_RANGE_SIZE (1 << 30)
#ifdef __WINDOWS__
#define StructStat struct _stat64
#else
#define StructStat struct stat
#endif

static int file_stat(const char *file, StructStat *pStat) {
	rz_return_val_if_fail(file && pStat, -1);
#if __WINDOWS__
	wchar_t *wfile = rz_utf8_to_utf16(file);
	if (!wfile) {
		return -1;
	}
	int ret = _wstati64(wfile, pStat);
	free(wfile);
	return ret;
#else // __WINDOWS__
	return stat(file, pStat);
#endif // __WINDOWS__
}

RZ_API bool rz_file_truncate(const char *filename, ut64 newsize) {
	rz_return_val_if_fail(filename, false);
	int fd;
	if (rz_file_is_directory(filename)) {
		return false;
	}
	if (!rz_file_exists(filename) || !rz_file_is_regular(filename)) {
		return false;
	}
#if __WINDOWS__
	fd = rz_sys_open(filename, O_RDWR, 0644);
#else
	fd = rz_sys_open(filename, O_RDWR | O_SYNC, 0644);
#endif
	if (fd == -1) {
		return false;
	}
#ifdef _MSC_VER
	int r = _chsize(fd, newsize);
#else
	int r = ftruncate(fd, newsize);
#endif
	if (r != 0) {
		eprintf("Could not resize %s file\n", filename);
		close(fd);
		return false;
	}
	close(fd);
	return true;
}

/*
Example:
	str = rz_file_basename ("home/inisider/Downloads/user32.dll");
	// str == user32.dll
*/
RZ_API const char *rz_file_basename(const char *path) {
	rz_return_val_if_fail(path, NULL);
	const char *ptr = rz_str_rchr(path, NULL, '/');
	if (ptr) {
		path = ptr + 1;
	}
#if __WINDOWS__
	if ((ptr = rz_str_rchr(path, NULL, '\\'))) {
		path = ptr + 1;
	}
#endif
	return path;
}

/* \brief Returns file name from a path accepting both `/` and `\` as directory separators
 *
 * \param path Path of file to get the file name
 * \return const char * Pointer to the file name
 */
RZ_API const char *rz_file_dos_basename(RZ_BORROW RZ_NONNULL const char *path) {
	rz_return_val_if_fail(path, NULL);
	const char *ptr = rz_str_rchr(path, NULL, '/');
	if (ptr) {
		path = ptr + 1;
	}
	if ((ptr = rz_str_rchr(path, NULL, '\\'))) {
		path = ptr + 1;
	}
	return path;
}

/*
Example:
	str = rz_file_dirname ("home/inisider/Downloads/user32.dll");
	// str == "home/inisider/Downloads"
	free (str);
*/
RZ_API char *rz_file_dirname(const char *path) {
	rz_return_val_if_fail(path, NULL);
	char *newpath = rz_str_dup(path);
	char *ptr = (char *)rz_str_rchr(newpath, NULL, '/');
	if (ptr) {
		if (ptr == newpath) {
			ptr++;
		}
		*ptr = 0;
	} else {
		ptr = (char *)rz_str_rchr(newpath, NULL, '\\');
		if (!ptr) {
			ptr = newpath;
		}
		if (ptr && ptr == newpath && *ptr == '.') { // keep '.'
			ptr++;
			if (*ptr == '.') { // keep '..'
				ptr++;
			}
		}
		if (ptr) {
			*ptr = 0;
		}
	}
	return newpath;
}

RZ_API bool rz_file_is_c(const char *file) {
	rz_return_val_if_fail(file, false);
	const char *ext = rz_str_lchr(file, '.'); // TODO: add api in rz_file_extension or rz_str_ext for this
	if (ext) {
		ext++;
		if (!strcmp(ext, "cparse") || !strcmp(ext, "c") || !strcmp(ext, "h")) {
			return true;
		}
	}
	return false;
}

RZ_API bool rz_file_is_regular(const char *str) {
	StructStat buf = { 0 };
	if (!str || !*str || file_stat(str, &buf) == -1) {
		return false;
	}
	return (buf.st_mode & S_IFMT) == S_IFREG;
}

/**
 * \brief Checks if the given path is a directory.
 *
 * \return true if \p str points to a directory.
 * \return false otherwise.
 */
RZ_API bool rz_file_is_directory(RZ_NULLABLE const char *str) {
	if (RZ_STR_ISEMPTY(str)) {
		return false;
	}
	StructStat buf = { 0 };
	if (file_stat(str, &buf) == -1) {
		return false;
	}
	return (buf.st_mode & S_IFMT) == S_IFDIR;
}

RZ_API bool rz_file_fexists(const char *fmt, ...) {
	RzStrBuf path;
	rz_strbuf_init(&path);
	va_list ap;
	va_start(ap, fmt);
	const char *str = rz_strbuf_vsetf(&path, fmt, ap);
	va_end(ap);
	bool ret = rz_file_exists(str);
	rz_strbuf_fini(&path);
	return ret;
}

/**
 * \brief Checks if the given path points to an existing file.
 *
 * \return true if the file at \p str exists.
 * \return false otherwise.
 */
RZ_API bool rz_file_exists(RZ_NULLABLE const char *str) {
	if (RZ_STR_ISEMPTY(str)) {
		return false;
	}
	char *absfile = rz_file_abspath(str);
	if (!absfile) {
		return false;
	}
	bool ret = rz_file_is_regular(absfile);
	free(absfile);
	return ret;
}

RZ_API ut64 rz_file_size(const char *str) {
	rz_return_val_if_fail(!RZ_STR_ISEMPTY(str), 0);
	StructStat buf = { 0 };
	if (file_stat(str, &buf) == -1) {
		return 0;
	}
	return (ut64)buf.st_size;
}

RZ_API bool rz_file_is_abspath(const char *file) {
	rz_return_val_if_fail(!RZ_STR_ISEMPTY(file), 0);
	return ((*file && file[1] == ':') || *file == '/');
}

RZ_API RZ_OWN char *rz_file_abspath_rel(const char *cwd, const char *file) {
	char *ret = NULL;
	if (RZ_STR_ISEMPTY(file) || !strcmp(file, ".") || !strcmp(file, "./")) {
		return rz_str_dup(cwd);
	}
	if (strstr(file, "://")) {
		return rz_str_dup(file);
	}
	ret = rz_path_home_expand(file);
#if __UNIX__
	if (cwd && *ret != '/') {
		char *tmp = rz_str_newf("%s" RZ_SYS_DIR "%s", cwd, ret);
		if (!tmp) {
			free(ret);
			return NULL;
		}
		free(ret);
		ret = tmp;
	}
#elif __WINDOWS__
	// Network path
	if (!strncmp(ret, "\\\\", 2)) {
		return rz_str_dup(ret);
	}
	if (!strchr(ret, ':')) {
		char *tmp = rz_str_newf("%s" RZ_SYS_DIR "%s", cwd, ret);
		if (!tmp) {
			free(ret);
			return NULL;
		}
		free(ret);
		ret = tmp;
	}
#endif
#if HAVE_REALPATH
	char rp[PATH_MAX] = { 0 };
	char *abspath = realpath(ret, rp); // second arg == NULL is only an extension
	if (abspath) {
		abspath = rz_str_dup(abspath);
		if (abspath) {
			free(ret);
			ret = abspath;
		}
	}
#endif
	return ret;
}

/**
 * \brief Return the absolute path of \p file with all symbolic links resolved, if it exists.
 * \param file Path, which may start with `~`, or an URL, which is returned unchanged.
 * \return The new path. NULL if \p file is relative and there is no current directory.
 */
RZ_API RZ_OWN char *rz_file_abspath(const char *file) {
	rz_return_val_if_fail(file, NULL);
	char *cwd = rz_sys_getdir();
	char *ret = rz_file_abspath_rel(cwd, file);
	if (!cwd && ret && (!*ret || !rz_file_is_abspath(ret))) {
		RZ_FREE(ret);
	}
	free(cwd);
	return ret;
}

/// Length of the path component at the start of \p path.
static size_t component_len(const char *path) {
	size_t len = 0;
	while (path[len] && path[len] != *RZ_SYS_DIR) {
		len++;
	}
	return len;
}

/**
 * \brief Return the path which leads from the directory \p base to \p path.
 *
 * Both paths must be absolute or relative to the same directory. They are only
 * compared as strings, so "." and ".." are not resolved.
 */
RZ_API char *rz_file_relpath(const char *base, const char *path) {
	// skip longest common prefix
	while (*base && *path) {
		while (*base == *RZ_SYS_DIR) {
			base++;
		}
		while (*path == *RZ_SYS_DIR) {
			path++;
		}
		const size_t len = component_len(base);
		if (!len || len != component_len(path) || memcmp(base, path, len)) {
			break;
		}
		base += len;
		path += len;
	}
	while (*path == *RZ_SYS_DIR) {
		path++;
	}

	// count number of ".." needed which is just the number of remaining tokens in base
	size_t ups = 0;
	while (*base) {
		while (*base == *RZ_SYS_DIR) {
			base++;
		}
		if (!*base) {
			break;
		}
		ups++;
		while (*base && *base != *RZ_SYS_DIR) {
			base++;
		}
	}

	// put all the ".."s and append the rest of the path
	size_t suff_len = strlen(path);
	char *r = malloc(ups * 3 + suff_len + 1); // ups * strlen("../") + strlen(path)
	if (!r) {
		return NULL;
	}
	size_t i;
	for (i = 0; i < ups; i++) {
		r[i * 3] = '.';
		r[i * 3 + 1] = '.';
		r[i * 3 + 2] = *RZ_SYS_DIR;
	}
	memcpy(r + i * 3, path, suff_len + 1);
	return r;
}

RZ_API char *rz_file_path_local_to_unix(const char *path) {
	char *r = rz_str_dup(path);
	if (!r) {
		return NULL;
	}
#if __WINDOWS__
	rz_str_replace(r, RZ_SYS_DIR, "/", true);
#endif
	return r;
}

RZ_API char *rz_file_path_unix_to_local(const char *path) {
	char *r = rz_str_dup(path);
	if (!r) {
		return NULL;
	}
#if __WINDOWS__
	rz_str_replace(r, "/", RZ_SYS_DIR, true);
#endif
	return r;
}

/**
 * \brief Search a file in the directories of the environment variable PATH.
 * \param bin The name. It is not searched if it starts with "./".
 * \return The path of the file, or a copy of \p bin if it is not found.
 *         NULL if \p bin starts with "./" and does not exist.
 */
RZ_API char *rz_file_path(const char *bin) {
	rz_return_val_if_fail(bin, NULL);
	const char *extension = "";
	if (!strncmp(bin, "./", 2)) {
		return rz_file_exists(bin)
			? rz_file_abspath(bin)
			: NULL;
	}
	char *path_env = rz_sys_getenv("PATH");
#if __WINDOWS__
	if (!rz_str_endswith(bin, ".exe")) {
		extension = ".exe";
	}
#endif
	char *next = path_env;
	while (next) {
		const char *dir = next;
		next = strchr(next, RZ_SYS_ENVSEP[0]);
		if (next) {
			*next++ = '\0';
		}
		if (!*dir) {
			continue;
		}
		char *file = rz_str_newf(RZ_JOIN_2_PATHS("%s", "%s%s"), dir, bin, extension);
		if (rz_file_exists(file)) {
			free(path_env);
			return file;
		}
		free(file);
	}
	free(path_env);
	return rz_str_dup(bin);
}

RZ_API char *rz_file_binsh(void) {
	char *bin_sh = rz_sys_getenv("SHELL");
	if (RZ_STR_ISNOTEMPTY(bin_sh)) {
		return bin_sh;
	}
	free(bin_sh);
	bin_sh = rz_file_path("sh");
	if (RZ_STR_ISNOTEMPTY(bin_sh)) {
		return bin_sh;
	}
	free(bin_sh);
	bin_sh = rz_str_dup("/bin/sh");
	return bin_sh;
}

/**
 * \brief Read the standard input until its end.
 * \param sz If not NULL, set to the number of bytes.
 * \return The NUL-terminated input. NULL if it is empty, too large for an int or on failure.
 */
RZ_API char *rz_stdin_slurp(int *sz) {
	if (sz) {
		*sz = 0;
	}
#if __UNIX__ || __WINDOWS__
	int len = 0;
	char *buf = NULL;
	for (;;) {
		char *tmp = len <= INT_MAX - BS ? realloc(buf, len + BS) : NULL;
		if (!tmp) {
			eprintf("Cannot allocate more than %d bytes for the standard input\n", len);
			free(buf);
			return NULL;
		}
		buf = tmp;
		int ret = read(0, buf + len, BS);
		if (ret < 1) {
			break;
		}
		len += ret;
	}
	if (!len) {
		free(buf);
		return NULL;
	}
	buf[len] = 0;
	if (sz) {
		*sz = len;
	}
	return buf;
#else
#warning TODO rz_stdin_slurp
	return NULL;
#endif
}

RZ_API RZ_OWN char *rz_file_slurp(const char *str, RZ_NULLABLE size_t *usz) {
	rz_return_val_if_fail(str, NULL);
	if (usz) {
		*usz = 0;
	}
	if (!rz_file_exists(str)) {
		return NULL;
	}
	FILE *fd = rz_sys_fopen(str, "rb");
	if (!fd) {
		return NULL;
	}
	if (fseek(fd, 0, SEEK_END) == -1) {
		// cannot determine the size of the file
	}
	long sz = ftell(fd);
	if (sz < 0) {
		fclose(fd);
		return NULL;
	}
	rewind(fd);
	if (!sz) {
		// The size of files in /proc is only known after reading them.
		char *buf = NULL;
		size_t size = 0;
		do {
			char *nbuf = realloc(buf, size + BS + 1);
			if (!nbuf) {
				break;
			}
			buf = nbuf;
			size += fread(buf + size, 1, BS, fd);
		} while (!feof(fd) && !ferror(fd));
		if (!feof(fd)) {
			free(buf);
			fclose(fd);
			return NULL;
		}
		fclose(fd);
		buf[size] = '\0';
		if (usz) {
			*usz = size;
		}
		return buf;
	}
	char *ret = (char *)malloc(sz + 1);
	if (!ret) {
		fclose(fd);
		return NULL;
	}
	size_t rsz = fread(ret, 1, sz, fd);
	if (rsz != sz) {
		eprintf("Warning: rz_file_slurp: fread: truncated read\n");
		sz = rsz;
	}
	fclose(fd);
	ret[sz] = '\0';
	if (usz) {
		*usz = sz;
	}
	return ret;
}

RZ_API ut8 *rz_file_gzslurp(const char *str, int *outlen, int origonfail) {
	rz_return_val_if_fail(str, NULL);
	if (outlen) {
		*outlen = 0;
	}
	size_t sz;
	ut8 *in = (ut8 *)rz_file_slurp(str, &sz);
	if (!in) {
		return NULL;
	}
	ut8 *out = sz > 0 && sz <= INT_MAX ? rz_inflate(in, (int)sz, NULL, outlen) : NULL;
	if (!out && origonfail) {
		// if uncompression fails, return orig buffer ?
		if (outlen) {
			*outlen = (int)sz;
		}
		in[sz] = 0;
		return in;
	}
	free(in);
	return out;
}

/// Skip white space and comments. Returns false at the end of the file or on failure.
static bool skip_comments(FILE *fd) {
	int c;
	while ((c = fgetc(fd)) != EOF) {
		if (c == '#') {
			while (c != EOF && c != '\n') {
				c = fgetc(fd);
			}
		} else if (!isspace(c)) {
			return ungetc(c, fd) != EOF;
		}
	}
	return false;
}

/**
 * \brief Read a file with hexadecimal bytes of one or two digits.
 *
 * White space between them and comments, which reach from a `#` to the end of the
 * line, are ignored.
 *
 * \param str The file name.
 * \param usz If not NULL, set to the number of bytes.
 * \return The bytes and a terminating NUL. NULL if the file has other content.
 */
RZ_API ut8 *rz_file_slurp_hexpairs(const char *str, int *usz) {
	rz_return_val_if_fail(str, NULL);
	if (usz) {
		*usz = 0;
	}
	FILE *fd = rz_sys_fopen(str, "rb");
	if (!fd) {
		return NULL;
	}
	int bytes = 0, capacity = BS;
	ut8 *ret = malloc(capacity);
	while (ret) {
		unsigned int c;
		const bool at_end = !skip_comments(fd);
		if (at_end && !ferror(fd)) {
			break;
		}
		if (at_end || fscanf(fd, "%02x", &c) != 1) {
			RZ_FREE(ret);
			break;
		}
		ret[bytes++] = c;
		if (bytes == capacity) {
			ut8 *tmp = capacity <= INT_MAX / 2 ? realloc(ret, capacity * 2) : NULL;
			if (!tmp) {
				RZ_FREE(ret);
				break;
			}
			ret = tmp;
			capacity *= 2;
		}
	}
	if (!ret) {
		fclose(fd);
		return NULL;
	}
	ret[bytes] = '\0';
	fclose(fd);
	if (usz) {
		*usz = bytes;
	}
	return ret;
}

/**
 * \brief Reads \p sz bytes from the file \p str at \p off. Note, this function
 * doesn't support files larger than INT_MAX bytes  currently.
 *
 * \param str The file name.
 * \param off The offset to start reading in the file.
 * \param sz The number of bytes to read.
 * \param osz If not NULL, the number of bytes read.
 *
 * \return Buffer with \p sz bytes and a terminating '\0', or NULL on failure.
 * The bytes after the end of the file are 0.
 */
RZ_API RZ_OWN char *rz_file_slurp_range(RZ_NONNULL const char *str, ut64 off, int sz, RZ_OUT RZ_NULLABLE int *osz) {
	rz_return_val_if_fail(str, NULL);
	if (sz < 0) {
		return NULL;
	}
	FILE *fd = rz_sys_fopen(str, "rb");
	if (!fd) {
		return NULL;
	}
	// XXX handle out of bound reads (eof)
	if (fseek(fd, off, SEEK_SET) < 0) {
		fclose(fd);
		return NULL;
	}
	char *ret = malloc((size_t)sz + 1);
	if (ret) {
		const size_t len = fread(ret, 1, sz, fd);
		memset(ret + len, 0, sz - len + 1);
		if (osz) {
			*osz = (int)len;
		}
	}
	fclose(fd);
	return ret;
}

/// Find a line, counted from 1. Returns NULL if there is none and the end of \p str for less than 1.
static char *find_line(char *str, int line) {
	if (line < 1) {
		return str + strlen(str);
	}
	for (; line > 1; line--) {
		str = strchr(str, '\n');
		if (!str) {
			return NULL;
		}
		str++;
	}
	return *str ? str : NULL;
}

/// Return a copy of the line and \p newlines lines after it, or all of them if that is negative.
static RZ_OWN char *dup_lines(RZ_OWN RZ_NULLABLE char *str, int line, int newlines) {
	char *start = str ? find_line(str, line) : NULL;
	if (!start) {
		free(str);
		return NULL;
	}
	char *end = strchr(start, '\n');
	while (end && newlines) {
		if (newlines > 0) {
			newlines--;
		}
		end = strchr(end + 1, '\n');
	}
	if (end) {
		*end = '\0';
	}
	char *ret = rz_str_dup(start);
	free(str);
	return ret;
}

RZ_API char *rz_file_slurp_random_line(const char *file) {
	rz_return_val_if_fail(file, NULL);
	int i = 0;
	return rz_file_slurp_random_line_count(file, &i);
}

/**
 * \brief Select a random line, also from several files with a call for each of them.
 * \param file The file name. Only lines which end with a newline are considered.
 * \param line Number of lines in the previous files. The lines of this file are added.
 * \return The line. NULL if no line of \p file is selected, so the one of a previous
 *         file has to be used.
 */
RZ_API char *rz_file_slurp_random_line_count(const char *file, int *line) {
	rz_return_val_if_fail(file && line, NULL);
	/* Reservoir Sampling */
	const int start = *line;
	char *str = rz_file_slurp(file, NULL);
	if (!str) {
		return NULL;
	}
	int selection = 0; // counted from 1
	rz_num_irand();
	for (const char *it = str; (it = strchr(it, '\n')); it++) {
		// here rand doesn't have any security implication
		//  https://www.securecoding.cert.org/confluence/display/c/MSC30-C.+Do+not+use+the+rand()+function+for+generating+pseudorandom+numbers
		if (!rz_num_rand32(++(*line))) {
			selection = *line - start;
		}
	}
	if (!selection) {
		free(str);
		return NULL;
	}
	return dup_lines(str, selection, 0);
}

/**
 * \brief Read a line of a file.
 * \param file The file name.
 * \param line Number of the line, starting at 1.
 * \param context Ignored.
 * \return The line without its newline. NULL if the file does not have it.
 */
RZ_API char *rz_file_slurp_line(const char *file, int line, int context) {
	rz_return_val_if_fail(file, NULL);
	// TODO: Implement context
	return dup_lines(rz_file_slurp(file, NULL), line, 0);
}

/**
 * \brief Read the last lines of a file.
 * \param file The file name.
 * \param line Number of lines.
 * \return The lines, or the whole file if it does not have more.
 */
RZ_API RZ_OWN char *rz_file_slurp_lines_from_bottom(const char *file, int line) {
	rz_return_val_if_fail(file, NULL);
	char *str = rz_file_slurp(file, NULL);
	if (!str) {
		return NULL;
	}
	char *start = str + strlen(str);
	while (line > 0 && start > str) {
		start--; // the newline of the line, if it has one
		while (start > str && start[-1] != '\n') {
			start--;
		}
		line--;
	}
	char *ret = rz_str_dup(start);
	free(str);
	return ret;
}

/**
 * \brief Read several lines of a file.
 * \param file The file name.
 * \param line Number of the first line, starting at 1.
 * \param count Number of lines to read after the first one, or a negative number for all of them.
 * \return The lines without the last newline. NULL if the file does not have the first one.
 */
RZ_API char *rz_file_slurp_lines(const char *file, int line, int count) {
	rz_return_val_if_fail(file, NULL);
	return dup_lines(rz_file_slurp(file, NULL), line, count);
}

RZ_API char *rz_file_root(const char *root, const char *path) {
	rz_return_val_if_fail(root && path, NULL);
	char *ret, *s = rz_str_replace(rz_str_dup(path), "..", "", 1);
	// XXX ugly hack
	while (strstr(s, "..")) {
		s = rz_str_replace(s, "..", "", 1);
	}
	while (strstr(s, "./")) {
		s = rz_str_replace(s, "./", "", 1);
	}
	while (strstr(s, "//")) {
		s = rz_str_replace(s, "//", "", 1);
	}
	ret = rz_str_append(rz_str_dup(root), RZ_SYS_DIR);
	ret = rz_str_append(ret, s);
	free(s);
	return ret;
}

RZ_API bool rz_file_hexdump(const char *file, const ut8 *buf, int len, int append) {
	FILE *fd;
	int i, j;
	if (!file || !*file || !buf || len < 0) {
		eprintf("rz_file_hexdump file: %s buf: %p\n", file, buf);
		return false;
	}
	if (append) {
		fd = rz_sys_fopen(file, "ab");
	} else {
		rz_sys_truncate(file, 0);
		fd = rz_sys_fopen(file, "wb");
	}
	if (!fd) {
		eprintf("Cannot open '%s' for writing\n", file);
		return false;
	}
	for (i = 0; i < len; i += 16) {
		int l = RZ_MIN(16, len - i);
		fprintf(fd, "0x%08" PFMT64x "  ", (ut64)i);
		for (j = 0; j + 2 <= l; j += 2) {
			fprintf(fd, "%02x%02x ", buf[i + j], buf[i + j + 1]);
		}
		if (j < l) {
			fprintf(fd, "%02x   ", buf[i + j]);
			j += 2;
		}
		if (j < 16) {
			fprintf(fd, "%*s ", (16 - j) / 2 * 5, "");
		}
		for (j = 0; j < 16; j++) {
			fprintf(fd, "%c", j < l && IS_PRINTABLE(buf[i + j]) ? buf[i + j] : '.');
		}
		fprintf(fd, "\n");
	}
	const bool ret = !ferror(fd);
	return !fclose(fd) && ret;
}

RZ_API bool rz_file_touch(const char *file) {
	rz_return_val_if_fail(file, false);
	return rz_file_dump(file, NULL, 0, true);
}

RZ_API bool rz_file_dump(const char *file, const ut8 *buf, int len, bool append) {
	rz_return_val_if_fail(!RZ_STR_ISEMPTY(file), false);
	FILE *fd;
	if (append) {
		fd = rz_sys_fopen(file, "ab");
	} else {
		rz_sys_truncate(file, 0);
		fd = rz_sys_fopen(file, "wb");
	}
	if (!fd) {
		eprintf("Cannot open '%s' for writing\n", file);
		return false;
	}
	if (buf) {
		if (len < 0) {
			len = strlen((const char *)buf);
		}
		if (len > 0 && fwrite(buf, len, 1, fd) != 1) {
			rz_sys_perror("rz_file_dump: fwrite: error\n");
			fclose(fd);
			return false;
		}
	}
	// the data may only be written now
	if (fclose(fd)) {
		rz_sys_perror("rz_file_dump: fclose: error\n");
		return false;
	}
	return true;
}

RZ_API bool rz_file_rm(const char *file) {
	if (RZ_STR_ISEMPTY(file)) {
		return false;
	}
	if (rz_file_is_directory(file)) {
#if __WINDOWS__
		LPWSTR wfile = rz_utf8_to_utf16(file);
		bool ret = RemoveDirectoryW(wfile);

		free(wfile);
		return !ret;
#else
		return !rmdir(file);
#endif
	} else {
#if __WINDOWS__
		LPWSTR wfile = rz_utf8_to_utf16(file);
		bool ret = DeleteFileW(wfile);

		free(wfile);
		return !ret;
#else
		return !unlink(file);
#endif
	}
}

/**
 * \brief Follow symbolic links.
 * \return The target of the last link, or \p path if it is not a link. NULL if there are too many.
 *
 * Relative targets are looked up in the current directory.
 */
RZ_API char *rz_file_readlink(const char *path) {
	rz_return_val_if_fail(!RZ_STR_ISEMPTY(path), NULL);
#if __UNIX__
	char pathbuf[4096] = { 0 };
	strncpy(pathbuf, path, sizeof(pathbuf) - 1);
	for (int i = 0; i <= MAX_LINKS; i++) {
		char target[sizeof(pathbuf)];
		int ret = readlink(i ? pathbuf : path, target, sizeof(target) - 1);
		if (ret == -1) {
			return rz_str_dup(pathbuf);
		}
		memcpy(pathbuf, target, ret);
		pathbuf[ret] = 0;
	}
#endif
	return NULL;
}

/**
 * \brief Map the whole file at \p m->fd.
 * \return false on failure, \p m is not changed in this case.
 *
 * The buffer is NULL if the file is empty.
 */
#if __WINDOWS__
static bool file_mmap(RzMmap *m) {
	bool is_write = (m->perm & O_WRONLY) || (m->perm & O_RDWR);
	HANDLE fh = (HANDLE)_get_osfhandle(m->fd);
	ut64 len = 0;
	len = (DWORD)GetFileSize(fh, (LPDWORD)((char *)&len + sizeof(DWORD)));
	if (len == INVALID_FILE_SIZE) {
		rz_sys_perror("GetFileSize");
		return false;
	}
	void *fm = NULL;
	ut8 *buf = NULL;
	if (len != 0) {
		fm = CreateFileMappingW(fh,
			NULL,
			is_write ? PAGE_READWRITE : PAGE_READONLY,
			0, 0, NULL);
		if (!fm) {
			rz_sys_perror("CreateFileMapping mmap");
			return false;
		}
		buf = MapViewOfFileEx(fm,
			is_write ? (FILE_MAP_READ | FILE_MAP_WRITE) : FILE_MAP_READ,
			0, 0, 0, (void *)m->base);
		if (!buf) {
			rz_sys_perror("MapViewOfFileEx");
			CloseHandle(fm);
			return false;
		}
	}
	m->fm = fm;
	m->buf = buf;
	m->len = len;
	return true;
}
#elif __UNIX__
static bool file_mmap(RzMmap *m) {
	const ut64 len = lseek(m->fd, (off_t)0, SEEK_END);
	ut8 *buf = NULL;
	if (len > 0) {
		bool is_write = (m->perm & O_WRONLY) || (m->perm & O_RDWR);
		buf = mmap((void *)(size_t)m->base,
			len,
			is_write ? PROT_READ | PROT_WRITE : PROT_READ,
			MAP_SHARED, m->fd, 0);
		if (buf == MAP_FAILED) {
			rz_sys_perror("mmap");
			return false;
		}
	}
	m->buf = buf;
	m->len = len;
	return true;
}
#else
static bool file_mmap(RzMmap *m) {
	const ut64 len = lseek(m->fd, (off_t)0, SEEK_END);
	ut8 *buf = malloc(len);
	if (!buf) {
		return false;
	}
	lseek(m->fd, (off_t)0, SEEK_SET);
	rz_xread(m->fd, buf, len);
	m->buf = buf;
	m->len = len;
	return true;
}
#endif

/// Release the mapping and leave an empty one.
static void file_munmap(RzMmap *m) {
#if __WINDOWS__
	if (m->buf) {
		UnmapViewOfFile(m->buf);
	}
	if (m->fm) {
		CloseHandle(m->fm);
	}
	m->fm = NULL;
#elif __UNIX__
	if (m->buf) {
		munmap(m->buf, m->len);
	}
#else
	free(m->buf);
#endif
	m->buf = NULL;
	m->len = 0;
}

RZ_API RzMmap *rz_file_mmap(const char *file, int perm, int mode, ut64 base) {
	RzMmap *m = NULL;
	m = RZ_NEW0(RzMmap);
	if (!m) {
		return NULL;
	}
	m->fd = -1;
	m->base = base;
	m->perm = perm;
	m->len = 0;
	m->filename = rz_str_dup(file);
	m->mode = mode;
	if (!m->filename) {
		rz_file_mmap_free(m);
		return NULL;
	}
	m->fd = rz_sys_open(m->filename, m->perm, m->mode);
	if (m->fd == -1) {
		rz_file_mmap_free(m);
		return NULL;
	}
	if (!file_mmap(m)) {
		rz_file_mmap_free(m);
		return NULL;
	}
	return m;
}

RZ_API void rz_file_mmap_free(RzMmap *m) {
	if (!m) {
		return;
	}
	file_munmap(m);
	if (m->fd != -1) {
		close(m->fd);
	}
	free(m->filename);
	free(m);
}

/**
 * \brief Change the size of a mapped file and map it again.
 * \param m The mapping, which stays valid if the function fails.
 * \param newsize The new size of the file.
 * \return The new address of the content. NULL on failure or if \p newsize is 0.
 *
 * The caller must take the address and the length from \p m after a failure too.
 */
RZ_API void *rz_file_mmap_resize(RzMmap *m, ut64 newsize) {
#if __WINDOWS__
	// a mapped file can't be truncated
	file_munmap(m);
	if (m->fd != -1) {
		close(m->fd);
	}
	const bool truncated = rz_sys_truncate(m->filename, newsize);
	m->fd = rz_sys_open(m->filename, m->perm, m->mode);
	if (m->fd == -1 || !file_mmap(m)) {
		return NULL;
	}
	return truncated ? m->buf : NULL;
#else
	RzMmap old = *m;
	if (!rz_sys_truncate(m->filename, newsize)) {
		return NULL;
	}
	if (!file_mmap(m)) {
		rz_sys_truncate(m->filename, old.len);
		return NULL;
	}
	file_munmap(&old);
	return m->buf;
#endif
}

/**
 * \brief Get a path for a temporary file, which is not created.
 *
 * The name is different for each call and process, but another program can create a file with it
 * first, so prefer rz_file_mkstemp().
 */
RZ_API char *rz_file_temp(const char *prefix) {
	if (!prefix) {
		prefix = "";
	}
	char *path = rz_file_tmpdir();
	char *res = rz_str_newf("%s" RZ_SYS_DIR "%s.%" PFMT64x ".%x.%08x", path, prefix,
		rz_time_now(), rz_sys_getpid(), rz_num_rand32(UT32_MAX));
	free(path);
	return res;
}

/**
 * \brief Create a temporary file with a unique name.
 * \param prefix Start of the name, followed by a `*` and the end of the name if that matters.
 * \param oname If not NULL, set to the path of the file, or to NULL on failure.
 * \return A descriptor of the file, or -1 on failure.
 */
RZ_API int rz_file_mkstemp(RZ_NULLABLE const char *prefix, char **oname) {
	int h = -1;
	char *path = rz_file_tmpdir();
	if (!prefix) {
		prefix = "rz";
	}
#if __WINDOWS__
	LPWSTR wname = malloc(sizeof(WCHAR) * (MAX_PATH + 1));
	LPWSTR wpath = rz_utf8_to_utf16(path);
	LPWSTR wprefix = prefix ? rz_utf8_to_utf16(prefix) : _wcsdup(L"");

	if (!(wname && wpath && wprefix)) {
		goto err_r_file_mkstemp;
	}

	if (GetTempFileNameW(wpath, wprefix, 0, wname)) {
		char *name = rz_utf16_to_utf8(wname);
		h = rz_sys_open(name, O_RDWR | O_EXCL | O_BINARY, 0644);
		if (oname) {
			if (h != -1) {
				*oname = name;
			} else {
				*oname = NULL;
				free(name);
			}
		} else {
			free(name);
		}
	}
err_r_file_mkstemp:
	free(wname);
	free(wpath);
	free(wprefix);
#else
	const char *star = strchr(prefix, '*');
	const char *suffix = star ? star + 1 : "";
	const int prefix_len = star ? (int)(star - prefix) : (int)strlen(prefix);
	char *name = rz_str_newf("%s/rz.%.*s.XXXXXX%s", path, prefix_len, prefix, suffix);
	mode_t mask = umask(S_IWGRP | S_IWOTH);
	h = mkstemps(name, strlen(suffix));
	umask(mask);
	if (oname) {
		*oname = (h != -1) ? rz_str_dup(name) : NULL;
	}
	free(name);
#endif
	free(path);
	return h;
}

RZ_API char *rz_file_tmpdir(void) {
#if __WINDOWS__
	char *path = NULL;
	DWORD len = 0;

	LPWSTR tmpdir = calloc(1, sizeof(WCHAR) * (MAX_PATH + 1));
	if (!tmpdir) {
		return NULL;
	}
	if ((len = GetTempPathW(MAX_PATH + 1, tmpdir)) == 0) {
		path = rz_sys_getenv("TEMP");
		if (!path) {
			path = rz_str_dup("C:\\WINDOWS\\Temp\\");
		}
	} else {
		tmpdir[len] = 0;
		// Windows XP sometimes returns short path name
		GetLongPathNameW(tmpdir, tmpdir, MAX_PATH + 1);
		path = rz_utf16_to_utf8(tmpdir);
	}
	free(tmpdir);
	// Windows 7, stat() function fail if tmpdir ends with '\\'
	if (path) {
		size_t path_len = strlen(path);
		if (path_len > 0 && path[path_len - 1] == '\\') {
			path[path_len - 1] = '\0';
		}
	}
#else
	char *path = rz_sys_getenv("TMPDIR");
	if (path && !*path) {
		RZ_FREE(path);
	}
	if (!path) {
#if __ANDROID__
		path = rz_str_dup("/data/data/org.rizin.rizininstaller/rizin/tmp");
#else
		path = rz_str_dup("/tmp");
#endif
	}
#endif
	if (!rz_file_is_directory(path)) {
		eprintf("Cannot find temporary directory '%s'\n", path);
	}
	return path;
}

/// Check if both paths lead to the same regular file, so that writing to one of them destroys the other.
static bool is_same_file(const char *a, const char *b) {
#if __WINDOWS__
	return false; // there are no inode numbers
#else
	StructStat a_stat, b_stat;
	return !file_stat(a, &a_stat) && !file_stat(b, &b_stat) &&
		(a_stat.st_mode & S_IFMT) == S_IFREG &&
		a_stat.st_dev == b_stat.st_dev && a_stat.st_ino == b_stat.st_ino;
#endif
}

/// Check if the content of \p src would be lost by removing \p dst before it is moved there.
static bool is_lost_without(const char *src, const char *dst) {
	if (!is_same_file(src, dst)) {
		return false;
	}
#if __UNIX__
	struct stat src_stat, dst_stat;
	if (lstat(src, &src_stat) || lstat(dst, &dst_stat)) {
		return true;
	}
	if (S_ISLNK(dst_stat.st_mode)) {
		// src may be a link to the link dst
		return S_ISLNK(src_stat.st_mode);
	}
	if (dst_stat.st_nlink > 1) {
		char *src_real = rz_path_realpath(src);
		char *dst_real = rz_path_realpath(dst);
		bool is_other_hard_link = src_real && dst_real && strcmp(src_real, dst_real);
		free(src_real);
		free(dst_real);
		return !is_other_hard_link;
	}
#endif
	return true;
}

#if !HAVE_COPYFILE && !__WINDOWS__
static bool copy_fd(int srcfd, int dstfd) {
#if HAVE_COPY_FILE_RANGE
	// This does not work between all file systems and copies nothing from files in /proc.
	// The rest is copied below.
	while (copy_file_range(srcfd, NULL, dstfd, NULL, COPY_RANGE_SIZE, 0) > 0) {
	}
#endif
	ut8 buffer[0x10000];
	ssize_t len;
	while ((len = read(srcfd, buffer, sizeof(buffer))) > 0) {
		for (ssize_t done = 0; done < len;) {
			ssize_t ret = write(dstfd, buffer + done, len - done);
			if (ret < 1) {
				return false;
			}
			done += ret;
		}
	}
	return !len;
}
#endif

/**
 * \brief      Copies a file from a source path to a destination.
 *
 * \param[in]  src   The source path
 * \param[in]  dst   The destination ath
 *
 * \return     On success returns true, otherwise false.
 */
RZ_API bool rz_file_copy(RZ_NONNULL const char *src, RZ_NONNULL const char *dst) {
	rz_return_val_if_fail(src && dst, false);

	if (is_same_file(src, dst)) {
		RZ_LOG_ERROR("rz_file_copy: '%s' and '%s' are the same file\n", src, dst);
		return false;
	}
	/* TODO: Use NO_CACHE for iOS dyldcache copying */
#if HAVE_COPYFILE
	return copyfile(src, dst, 0, COPYFILE_DATA | COPYFILE_XATTR) != -1;
#elif __WINDOWS__
	PWCHAR s = rz_utf8_to_utf16(src);
	PWCHAR d = rz_utf8_to_utf16(dst);
	if (!s || !d) {
		RZ_LOG_ERROR("rz_file_copy: Failed to allocate memory\n");
		free(s);
		free(d);
		return false;
	}
	bool ret = CopyFileW(s, d, 0);
	if (!ret) {
		rz_sys_perror("rz_file_copy");
	}
	free(s);
	free(d);
	return ret;
#else
	int srcfd = open(src, O_RDONLY);
	if (srcfd == -1) {
		RZ_LOG_ERROR("rz_file_copy: Failed to open %s\n", src);
		return false;
	}
	int mask = (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	int dstfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, mask);
	if (dstfd == -1) {
		RZ_LOG_ERROR("rz_file_copy: Failed to open %s\n", dst);
		close(srcfd);
		return false;
	}
	bool ret = copy_fd(srcfd, dstfd);
	close(srcfd);
	return !close(dstfd) && ret;
#endif
}

/**
 * \brief      Moves a file from a source path to a destination by copying the contents and later removing the source.
 *
 * The destination can be a link to the source. It fails if the content would be lost, because both paths
 * are the same or the source is a symbolic link to the destination, or if both are symbolic links to one file.
 *
 * \param[in]  src   The source path
 * \param[in]  dst   The destination ath
 *
 * \return     On success returns true, otherwise false.
 */
RZ_API bool rz_file_move(RZ_NONNULL const char *src, RZ_NONNULL const char *dst) {
	rz_return_val_if_fail(src && dst, false);

	if (!rz_file_is_regular(src)) {
		RZ_LOG_ERROR("rz_file_move: '%s' is not a file\n", src);
		return false;
	}

	if (is_lost_without(src, dst)) {
		RZ_LOG_ERROR("rz_file_move: '%s' and '%s' are the same file\n", src, dst);
		return false;
	}

	if (rz_file_exists(dst) && !rz_file_rm(dst)) {
		RZ_LOG_ERROR("rz_file_move: cannot remove '%s' before moving\n", dst);
		return false;
	}

	if (!rz_file_copy(src, dst)) {
		RZ_LOG_ERROR("rz_file_move: cannot copy '%s' to '%s'\n", src, dst);
		return false;
	} else if (!rz_file_rm(src)) {
		RZ_LOG_WARN("rz_file_move: cannot remove '%s'\n", src);
	}

	return true;
}

static void recursive_search_glob(const char *path, const char *glob, RzList /*<char *>*/ *list, int depth) {
	if (depth < 1) {
		return;
	}
	char *file;
	RzListIter *iter;
	RzList *dir = rz_sys_dir(path);
	rz_list_foreach (dir, iter, file) {
		if (!strcmp(file, ".") || !strcmp(file, "..")) {
			continue;
		}
		char *filename = malloc(strlen(path) + strlen(file) + 2);
		if (!filename) {
			rz_list_free(dir);
			return;
		}
		strcpy(filename, path);
		strcat(filename, file);
		if (rz_file_is_directory(filename)) {
			strcat(filename, RZ_SYS_DIR);
			recursive_search_glob(filename, glob, list, depth - 1);
			free(filename);
		} else if (rz_str_glob(file, glob)) {
			rz_list_append(list, filename);
		} else {
			free(filename);
		}
	}
	rz_list_free(dir);
}

RZ_API RzList /*<char *>*/ *rz_file_globsearch(const char *_globbed_path, int maxdepth) {
	char *globbed_path = rz_str_dup(_globbed_path);
	RzList *files = rz_list_newf(free);
	char *glob = strchr(globbed_path, '*');
	if (!glob) {
		rz_list_append(files, rz_str_dup(globbed_path));
	} else {
		*glob = '\0';
		char *last_slash = (char *)rz_str_last(globbed_path, RZ_SYS_DIR);
		*glob = '*';
		char *path, *glob_ptr;
		if (last_slash) {
			glob_ptr = last_slash + 1;
			if (globbed_path[0] == '~' && globbed_path[1] == RZ_SYS_DIR[0]) {
				char *rpath = rz_str_newlen(globbed_path + 2, last_slash - globbed_path - 1);
				path = rz_str_home(rpath ? rpath : "");
				free(rpath);
			} else {
				path = rz_str_newlen(globbed_path, last_slash - globbed_path + 1);
			}
		} else {
			glob_ptr = globbed_path;
			path = rz_str_newf(".%s", RZ_SYS_DIR);
		}

		if (!path) {
			rz_list_free(files);
			free(globbed_path);
			return NULL;
		}

		if (*(glob + 1) == '*') { // "**"
			recursive_search_glob(path, glob_ptr, files, maxdepth);
		} else { // "*"
			recursive_search_glob(path, glob_ptr, files, 1);
		}
		free(path);
	}
	free(globbed_path);
	return files;
}

/**
 * \brief Concatenate two paths to create a new one with s1+s2 with the correct path separator
 *
 * \param s1 First path
 * \param s2 Second path, can be NULL
 * \return Full path
 */
RZ_API RZ_OWN char *rz_file_path_join(RZ_NONNULL const char *s1, RZ_NULLABLE const char *s2) {
	rz_return_val_if_fail(s1, NULL);

	if (s1[0] == 0) {
		return rz_str_dup(s2);
	}
	if (!s2) {
		return rz_str_dup(s1);
	}
	bool ends_with_dir = s1[strlen(s1) - 1] == RZ_SYS_DIR[0];
	const char *sep = ends_with_dir ? "" : RZ_SYS_DIR;
	return rz_str_newf("%s%s%s", s1, sep, s2);
}

/**
 * \brief zip the contents of src and store in dst
 * \param src source file (string containing filename)
 * \param dst destination file (string containing filename)
 * \return true, if successful; false otherwise
 */
RZ_API bool rz_file_deflate(RZ_NONNULL const char *src, RZ_NONNULL const char *dst) {
	rz_return_val_if_fail(src && dst, false);

	if (is_same_file(src, dst)) {
		RZ_LOG_ERROR("'%s' and '%s' are the same file\n", src, dst);
		return false;
	}

	bool ret = false;

	RzBuffer *src_buf = rz_buf_new_file(src, O_RDONLY, 0);
	RzBuffer *dst_buf = rz_buf_new_file(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (!(src_buf && dst_buf)) {
		goto return_goto;
	}

	ut64 block_size = 1 << 18; // 256 KB

	if (!rz_deflate_buf(src_buf, dst_buf, block_size, NULL)) {
		goto return_goto;
	}

	ret = true;

return_goto:
	rz_buf_free(src_buf);
	rz_buf_free(dst_buf);
	return ret;
}

/**
 * \brief unzip the contents of src and store in dst
 * \param src source file (string containing filename)
 * \param dst destination file (string containing filename)
 * \return true, if successful; false otherwise
 */
RZ_API bool rz_file_inflate(RZ_NONNULL const char *src, RZ_NONNULL const char *dst) {
	rz_return_val_if_fail(src && dst, false);

	if (is_same_file(src, dst)) {
		RZ_LOG_ERROR("'%s' and '%s' are the same file\n", src, dst);
		return false;
	}

	bool ret = false;

	RzBuffer *src_buf = rz_buf_new_file(src, O_RDONLY, 0);
	RzBuffer *dst_buf = rz_buf_new_file(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (!(src_buf && dst_buf)) {
		goto return_goto;
	}

	ut64 block_size = 1 << 13; // 8 KB

	if (!rz_inflate_buf(src_buf, dst_buf, block_size, NULL)) {
		goto return_goto;
	}

	ret = true;

return_goto:
	rz_buf_free(src_buf);
	rz_buf_free(dst_buf);
	return ret;
}

/**
 * \brief check whether a file is a deflated (gzip) file
 * \param src source file (string containing filename)
 * \return true, if src is a deflated (gzip) file; false otherwise
 */
RZ_API bool rz_file_is_deflated(RZ_NONNULL const char *src) {
	rz_return_val_if_fail(src, false);

	bool ret = false;
	unsigned char *header = (unsigned char *)rz_file_slurp_range(src, 0, 3, NULL);

	if (!header || rz_str_nlen((char *)header, 3) != 3) {
		goto return_goto;
	}

	ret = (header[0] == 0x1f && header[1] == 0x8b && header[2] == 0x08); // 1f 8b 08

return_goto:
	free(header);
	return ret;
}
