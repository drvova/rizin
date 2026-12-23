// SPDX-FileCopyrightText: 2012-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include <rz_userconf.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <errno.h>
#include <rz_util/rz_sys.h>
#include "sdb.h"
#if __WINDOWS__
#include <windows.h>
#endif

#define BUF_SIZE 128

/**
 * \brief Creates the name of the lock file belonging to \p f.
 *
 * The returned string is \p f with the ".lock" suffix appended.
 *
 * \param f Path of the file to lock. If NULL or empty, NULL is returned.
 * \return The newly allocated lock file name, or NULL on failure.
 */
RZ_API RZ_OWN char *sdb_lock_file(RZ_NULLABLE const char *f) {
	if (!f || !*f) {
		return NULL;
	}
	size_t len = strlen(f);
	if (len + 10 > BUF_SIZE) {
		return NULL;
	}
	char *buf = calloc(BUF_SIZE, sizeof(char));
	if (!buf) {
		return NULL;
	}
	memcpy(buf, f, len);
	strcpy(buf + len, ".lock");
	return buf;
}

RZ_API bool sdb_lock(const char *s) {
	int fd;
	char *pid, pidstr[64];
	if (!s) {
		return false;
	}
	fd = open(s, O_CREAT | O_TRUNC | O_WRONLY | O_EXCL, SDB_MODE);
	if (fd == -1) {
		return false;
	}
	pid = sdb_itoa(rz_sys_getpid(), pidstr, 10);
	if (pid) {
		if ((write(fd, pid, strlen(pid)) < 0) || (write(fd, "\n", 1) < 0)) {
			int saved_errno = errno;
			close(fd);
			unlink(s);
			errno = saved_errno;
			return false;
		}
	}
	close(fd);
	return true;
}

/**
 * \brief Wait until the lock file \p s can be created.
 * \return 1 on success, 0 if it can't be created for another reason than being locked.
 */
RZ_API int sdb_lock_wait(const char *s) {
	if (!s) {
		return 0;
	}
	// TODO use flock() here
	// wait forever here?
	while (!sdb_lock(s)) {
		if (errno != EEXIST) {
			return 0;
		}
		// TODO: if waiting too much return 0
		rz_sys_sleep(1);
	}
	return 1;
}

RZ_API void sdb_unlock(const char *s) {
	// flock (fd, LOCK_UN);
	if (s) {
		unlink(s);
	}
}
