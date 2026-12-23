// SPDX-FileCopyrightText: 2013-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include <rz_types.h>
#include <stdio.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <rz_util/rz_file.h>
#include <rz_util/rz_sys.h>
#include <rz_util/rz_utf8.h>
#include <rz_windows.h>
#include "sdb.h"

RZ_API bool sdb_disk_create(Sdb *s) {
	int nlen;
	char *str;
	const char *dir;
	if (!s || s->fdump >= 0) {
		return false; // cannot re-create
	}
	if (!s->dir && s->name) {
		s->dir = strdup(s->name);
	}
	dir = s->dir ? s->dir : "./";
	RZ_FREE(s->ndump);
	nlen = strlen(dir);
	str = malloc(nlen + 5);
	if (!str) {
		return false;
	}
	memcpy(str, dir, nlen + 1);
	char *dirname = rz_file_dirname(str);
	if (!dirname) {
		free(str);
		return false;
	}
	rz_sys_mkdirp(dirname);
	free(dirname);
	memcpy(str + nlen, ".tmp", 5);
	if (s->fdump != -1) {
		close(s->fdump);
	}
#if __WINDOWS__
	wchar_t *wstr = rz_utf8_to_utf16(str);
	if (wstr) {
		s->fdump = _wopen(wstr, O_BINARY | O_RDWR | O_CREAT | O_TRUNC, SDB_MODE);
		free(wstr);
	} else {
		s->fdump = -1;
	}
#else
	s->fdump = open(str, O_BINARY | O_RDWR | O_CREAT | O_TRUNC, SDB_MODE);
#endif
	if (s->fdump == -1) {
		eprintf("sdb: Cannot open '%s' for writing.\n", str);
		free(str);
		return false;
	}
	cdb_make_start(&s->m, s->fdump);
	s->ndump = str;
	return true;
}

/**
 * \brief Append a pair to the file started with sdb_disk_create().
 * \return false if the pair is too large for the format or could not be written.
 */
RZ_API bool sdb_disk_insert(Sdb *s, const char *key, const char *val) {
	if (!s || s->fdump < 0 || !key || !val) {
		return false;
	}
	// if (!*val) return 0; //undefine variable if no value
	return cdb_make_add(&s->m, key, strlen(key), val, strlen(val));
}

static bool replace_file(const char *from, const char *to) {
#if __WINDOWS__
	wchar_t *from_ = rz_utf8_to_utf16(from);
	wchar_t *to_ = rz_utf8_to_utf16(to);
	bool ret = MoveFileExW(from_, to_, MOVEFILE_REPLACE_EXISTING);
	if (!ret) {
		rz_sys_perror("MoveFileExW SDB file to finale location");
	}
	free(from_);
	free(to_);
	return ret;
#else
	return !rename(from, to);
#endif
}

/**
 * \brief Complete the file started with sdb_disk_create() and open it.
 * \return false if the file could not be written completely. In this case, the
 * previous version of the file is kept and opened again.
 */
RZ_API bool sdb_disk_finish(Sdb *s) {
	if (!s || s->fdump < 0) {
		return false;
	}
	bool ret = cdb_make_finish(&s->m);
#if HAVE_HEADER_SYS_MMAN_H
	ret = !fsync(s->fdump) && ret;
#endif
	ret = !close(s->fdump) && ret;
	s->fdump = -1;
	// close current fd to avoid sharing violations
	if (s->fd != -1) {
		close(s->fd);
		s->fd = -1;
		s->db.fd = -1;
	}
	ret = ret && s->dir && replace_file(s->ndump, s->dir);
	if (!ret) {
		unlink(s->ndump);
	}
	RZ_FREE(s->ndump);
	return sdb_open(s, s->dir) >= 0 && ret;
}

RZ_API bool sdb_disk_unlink(Sdb *s) {
	return (s->dir && *(s->dir) && unlink(s->dir) != -1);
}
