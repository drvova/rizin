// SPDX-FileCopyrightText: 2014-2020 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <string.h>
#include <rz_util.h>
#include <rz_core.h>
#include <rz_windows.h>
#include <rz_socket.h>
#include "pdb_downloader.h"

/**
 * Whether \p name, which can come from an untrusted file, is the name of one file or directory.
 */
static bool is_path_component(const char *name) {
	return RZ_STR_ISNOTEMPTY(name) && !strpbrk(name, "/\\") && strcmp(name, ".") && strcmp(name, "..");
}

/**
 * Encodes all bytes which are special somewhere in a URL or in the HTTP request.
 */
static char *encode_url_component(const char *name) {
	RzStrBuf encoded;
	rz_strbuf_init(&encoded);
	for (const char *p = name; *p; p++) {
		const ut8 c = *p;
		if (IS_ALPHANUM(c) || strchr("-._~", c)) {
			rz_strbuf_append_n(&encoded, p, 1);
		} else {
			rz_strbuf_appendf(&encoded, "%%%02X", c);
		}
	}
	return rz_strbuf_drain_nofree(&encoded);
}

static char *http_get(const SPDBDownloaderOpt *opt, const char *file, int *len) {
	char *name = encode_url_component(opt->dbg_file);
	char *guid = encode_url_component(opt->guid);
	char *encoded_file = encode_url_component(file);
	char *url = rz_str_newf("%s/%s/%s/%s", opt->symbol_server, name, guid, encoded_file);
	int code = 0;
	*len = 0;
	char *data = rz_socket_http_get(url, &code, len);
	free(name);
	free(guid);
	free(encoded_file);
	free(url);
	if (code != 200 || !*len || RZ_STR_ISEMPTY(data)) {
		free(data);
		return NULL;
	}
	return data;
}

static bool write_file(const char *path, const char *data, size_t len) {
	FILE *f = fopen(path, "wb");
	if (!f) {
		return false;
	}
	const bool written = fwrite(data, sizeof(char), len, f) == len;
	if (fclose(f) || !written) {
		// Otherwise the next download takes it for a complete one
		rz_file_rm(path);
		return false;
	}
	return true;
}

static bool download_and_write(SPDBDownloaderOpt *opt, const char *file) {
	char *dir = rz_str_newf("%s%s%s%s%s",
		opt->symbol_store_path, RZ_SYS_DIR,
		opt->dbg_file, RZ_SYS_DIR,
		opt->guid);
	if (!rz_sys_mkdirp(dir)) {
		free(dir);
		return false;
	}
	char *path = rz_str_newf("%s%s%s", dir, RZ_SYS_DIR, opt->dbg_file);
	free(dir);
	if (rz_file_exists(path)) {
		free(path);
		return true;
	}
#if __WINDOWS__
	if (rz_str_startswith(opt->symbol_server, "\\\\")) { // Network path
		char *source = rz_str_newf("%s/%s/%s/%s", opt->symbol_server, opt->dbg_file, opt->guid, file);
		wchar_t *origin = rz_utf8_to_utf16(source);
		wchar_t *dest = rz_utf8_to_utf16(path);
		BOOL ret = CopyFileW(origin, dest, FALSE);
		free(source);
		free(path);
		free(origin);
		free(dest);
		return ret;
	}
#endif
	int len;
	char *data = http_get(opt, file, &len);
	const bool written = data && write_file(path, data, len);
	free(data);
	free(path);
	return written;
}

static char *download(struct SPDBDownloader *pd) {
	SPDBDownloaderOpt *opt = pd->opt;
	bool downloaded = false;

	if (!opt->dbg_file || !*opt->dbg_file) {
		// no pdb debug file
		return NULL;
	}

	char *abspath_to_file = rz_str_newf("%s%s%s%s%s%s%s",
		opt->symbol_store_path, RZ_SYS_DIR,
		opt->dbg_file, RZ_SYS_DIR,
		opt->guid, RZ_SYS_DIR,
		opt->dbg_file);

	if (rz_file_exists(abspath_to_file)) {
		eprintf("File already downloaded.\n");
		return abspath_to_file;
	}

	if (opt->extract == 0) {
		char *extractor_cmd = NULL;
		char *archive_name = rz_str_dup(opt->dbg_file);
		archive_name[strlen(archive_name) - 1] = '_';
		char *abspath_to_archive = rz_str_newf("%s%s%s%s%s%s%s",
			opt->symbol_store_path, RZ_SYS_DIR,
			opt->dbg_file, RZ_SYS_DIR,
			opt->guid, RZ_SYS_DIR,
			archive_name);
		char *abspath_to_dir = rz_file_dirname(abspath_to_archive);

		eprintf("Attempting to download compressed pdb in %s\n", abspath_to_archive);
		downloaded = download_and_write(opt, archive_name);

		if (opt->extract > 0 && downloaded) {
			eprintf("Attempting to decompress pdb\n");
			if (!rz_bin_pdb_extract_in_folder(abspath_to_archive, abspath_to_dir)) {
				downloaded = false;
			}
			rz_file_rm(abspath_to_archive);
		}
		free(archive_name);
		free(abspath_to_dir);
		free(abspath_to_archive);
		free(extractor_cmd);
	}
	if (!downloaded) {
		eprintf("Falling back to uncompressed pdb\n");
		eprintf("Attempting to download uncompressed pdb in %s\n", abspath_to_file);
		downloaded = download_and_write(opt, opt->dbg_file);
		if (!downloaded) {
			RZ_FREE(abspath_to_file);
		}
	}
	return downloaded ? abspath_to_file : NULL;
}

/**
 * \brief initialization of pdb downloader by SPDBDownloaderOpt
 *
 * \param opt PDB options
 * \param pdb_downloader PDB downloader that will be initialized
 */
void init_pdb_downloader(SPDBDownloaderOpt *opt, SPDBDownloader *pd) {
	pd->opt = RZ_NEW0(SPDBDownloaderOpt);
	if (!pd->opt) {
		pd->download = 0;
		eprintf("Cannot allocate memory for SPDBDownloaderOpt.\n");
		return;
	}
	pd->opt->dbg_file = rz_str_dup(opt->dbg_file);
	pd->opt->guid = rz_str_dup(opt->guid);
	pd->opt->symbol_server = rz_str_dup(opt->symbol_server);
	pd->opt->symbol_store_path = rz_str_dup(opt->symbol_store_path);
	pd->opt->extract = opt->extract;
	pd->download = download;
}

/**
 * \brief deinitialization of PDB downloader
 *
 * \param pdb_downloader PDB downloader that will be deinitialized
 */
void deinit_pdb_downloader(SPDBDownloader *pd) {
	RZ_FREE(pd->opt->dbg_file);
	RZ_FREE(pd->opt->guid);
	RZ_FREE(pd->opt->symbol_server);
	RZ_FREE(pd->opt->symbol_store_path);
	RZ_FREE(pd->opt);
	pd->download = 0;
}

static bool is_valid_guid(const char *guid) {
	if (!guid) {
		return false;
	}
	size_t i;
	for (i = 0; guid[i]; i++) {
		if (!isxdigit(guid[i])) {
			return false;
		}
	}
	return i >= 33; // len of GUID and age
}

/**
 * \brief Download PDB file for currently opened RzBin file
 * \param bin RzBin instance
 * \param pj Optional PJ instance for json output
 * \param isradjson Use pj for json output
 * \param options symbol server options for downloading the PDB file
 * \param cons RzCons instance
 */
RZ_API int rz_bin_pdb_download(RZ_NONNULL RzBin *bin, RZ_NULLABLE PJ *pj, int isradjson, RZ_NONNULL SPDBOptions *options, RZ_NULLABLE RzCons *cons) {
	rz_return_val_if_fail(bin && options, 1);
	SPDBDownloaderOpt opt;
	RzBinObject *obj = rz_bin_cur_object(bin);
	RzBinInfo *info = obj ? (RzBinInfo *)rz_bin_object_get_info(obj) : NULL;

	if (!info || !info->debug_file_name) {
		RZ_LOG_ERROR("Can't find debug filename\n");
		return 1;
	}

	if (!is_valid_guid(info->guid)) {
		RZ_LOG_ERROR("Invalid GUID for file\n");
		return 1;
	}

	if (!options->symbol_server || !options->symbol_store_path) {
		RZ_LOG_ERROR("Can't retrieve pdb configurations\n");
		return 1;
	}

	opt.dbg_file = rz_file_dos_basename(info->debug_file_name);
	opt.guid = info->guid;
	opt.symbol_server = options->symbol_server;
	opt.symbol_store_path = options->symbol_store_path;
	opt.extract = options->extract;

	char *path = rz_bin_symserver_download(&opt);

	if (isradjson) {
		pj_ko(pj, "pdb");
		pj_ks(pj, "file", opt.dbg_file);
		pj_ks(pj, "guid", opt.guid);
		pj_ks(pj, "path", path);
		pj_kb(pj, "download", (bool)path);
		pj_end(pj);
	} else if (cons) {
		rz_cons_printf(cons, "PDB \"%s\" download %s\n",
			opt.dbg_file, path ? "success" : "failed");
	}
	free(path);
	return !path;
}

/**
 * \brief downloads file from symbol server
 * \param options options for downloading file
 * \return char* is the path that file was downloaded to or NULL in case of failure
 */
RZ_API RZ_OWN char *rz_bin_symserver_download(RZ_NONNULL const SPDBDownloaderOpt *options) {
	rz_return_val_if_fail(options, NULL);
	if (RZ_STR_ISEMPTY(options->dbg_file) || !options->symbol_server) {
		return NULL;
	}
	if (!is_path_component(options->dbg_file) || !is_path_component(options->guid)) {
		RZ_LOG_ERROR("Refusing to download a file with an invalid name\n");
		return NULL;
	}
	SPDBDownloader downloader;
	SPDBDownloaderOpt opt = *options;
	char *path = NULL;
	char *symbol_server = rz_str_dup(options->symbol_server);
	char *server = strtok(symbol_server, ";");
	while (server && !path) {
		opt.symbol_server = server;
		init_pdb_downloader(&opt, &downloader);
		if (!downloader.download) {
			break;
		}
		path = downloader.download(&downloader);
		deinit_pdb_downloader(&downloader);
		server = strtok(NULL, ";");
	}
	free(symbol_server);
	return path;
}
