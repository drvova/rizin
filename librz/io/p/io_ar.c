// SPDX-FileCopyrightText: 2017 xarkes <antide.petit@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only
#include <rz_io.h>
#include <rz_lib.h>
#include <rz_util.h>
#include <rz_cons.h>
#include "ar.h"
#include "rz_io_plugins.h"

typedef struct {
	RzArFp *file;
	ut64 offset; ///< Current offset in the file, which is not larger than its size
} RzIOAr;

/// Takes the ownership of \p file
static RzIODesc *ar_desc_new(RzIO *io, const char *uri, int perm, RzArFp *file) {
	RzIOAr *ar = RZ_NEW0(RzIOAr);
	RzIODesc *desc = ar ? rz_io_desc_new(io, &rz_io_plugin_ar, uri, perm, ar) : NULL;
	if (!desc) {
		free(ar);
		ar_close(file);
		return NULL;
	}
	ar->file = file;
	desc->name = rz_str_dup(file->name);
	return desc;
}

static bool rz_io_ar_plugin_open(RzIO *io, const char *file, bool many) {
	return !strncmp("ar://", file, 5) || !strncmp("lib://", file, 6);
}

static int rz_io_ar_close(RzIODesc *fd) {
	if (!fd || !fd->data) {
		return -1;
	}
	RzIOAr *ar = fd->data;
	ar_close(ar->file);
	RZ_FREE(fd->data);
	return 0;
}

static RzList /*<RzIODesc *>*/ *rz_io_ar_open_many(RzIO *io, const char *file, int perm, int mode) {
	const char *arname = strstr(file, "://");
	if (!arname) {
		return NULL;
	}
	arname += 3;

	RzList *all = ar_open_all(arname, rz_sys_open_perms(perm));
	if (!all) {
		RZ_LOG_ERROR("ar: cannot open all .o files in '%s'\n", file);
		return NULL;
	}

	RzList *list_fds = rz_list_new();
	if (!list_fds) {
		rz_list_free(all);
		return NULL;
	}

	RzArFp *arfp;
	RzListIter *it;

	rz_list_foreach (all, it, arfp) {
		char *uri_name = rz_str_newf("%s//%s", file, arfp->name);
		RzIODesc *desc = ar_desc_new(io, uri_name, perm, arfp);
		rz_list_set_val(it, NULL);
		free(uri_name);
		if (desc && !rz_list_append(list_fds, desc)) {
			rz_io_ar_close(desc);
			rz_io_desc_free(desc);
		}
	}
	rz_list_free(all);
	return list_fds;
}

static RzIODesc *rz_io_ar_open(RzIO *io, const char *file, int perm, int mode) {
	rz_return_val_if_fail(io && file, NULL);
	RzIODesc *res = NULL;
	char *uri = rz_str_dup(file);
	if (!uri) {
		return NULL;
	}
	char *arname = strstr(uri, "://");
	if (!arname) {
		goto err;
	}
	arname += 3;

	char *filename = strstr(arname, "//");
	if (!filename) {
		goto err;
	}
	*filename = 0;
	filename += 2;

	RzArFp *arf = ar_open_file(arname, rz_sys_open_perms(perm), filename);
	if (!arf) {
		goto err;
	}
	res = ar_desc_new(io, filename, perm, arf);
err:
	free(uri);
	return res;
}

static ut64 rz_io_ar_lseek(RzIO *io, RzIODesc *fd, ut64 offset, int whence) {
	rz_return_val_if_fail(io && fd && fd->data, -1);

	RzIOAr *ar = fd->data;
	ut64 size = ar->file->end - ar->file->start;
	switch (whence) {
	case SEEK_SET:
		ar->offset = RZ_MIN(size, offset);
		break;
	case SEEK_CUR:
		ar->offset = RZ_MIN(size, ar->offset + offset);
		break;
	case SEEK_END:
		ar->offset = size;
		break;
	default:
		return -1;
	}

	return io->off = ar->offset;
}

static int rz_io_ar_read(RzIO *io, RzIODesc *fd, ut8 *buf, size_t count) {
	if (!fd || !fd->data || !buf) {
		return -1;
	}
	RzIOAr *ar = fd->data;
	int res = ar_read_at(ar->file, ar->offset, buf, RZ_MIN(count, INT_MAX));
	if (res > 0) {
		ar->offset += res;
	}
	return res;
}

static int rz_io_ar_write(RzIO *io, RzIODesc *fd, const ut8 *buf, size_t count) {
	if (!fd || !fd->data || !buf) {
		return -1;
	}
	RzIOAr *ar = fd->data;
	int res = ar_write_at(ar->file, ar->offset, (void *)buf, RZ_MIN(count, INT_MAX));
	if (res > 0) {
		ar->offset += res;
	}
	return res;
}

RzIOPlugin rz_io_plugin_ar = {
	.name = "ar",
	.desc = "Open ar/lib files",
	.license = "LGPL3",
	.author = "xarkes",
	.uris = "ar://,lib://",
	.open = rz_io_ar_open,
	.open_many = rz_io_ar_open_many,
	.write = rz_io_ar_write,
	.read = rz_io_ar_read,
	.close = rz_io_ar_close,
	.lseek = rz_io_ar_lseek,
	.check = rz_io_ar_plugin_open
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_IO,
	.data = &rz_io_plugin_ar,
	.version = RZ_VERSION
};
#endif
