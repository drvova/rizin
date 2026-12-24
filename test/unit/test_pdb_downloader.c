// SPDX-FileCopyrightText: 2026 Rizin contributors
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_bin.h>
#include <rz_socket.h>
#include "../../librz/bin/pdb/pdb_downloader.h"
#include "minunit.h"
#if __UNIX__
#include <ftw.h>
#endif

#define GUID "0123456789ABCDEF0123456789ABCDEF1"

#if __UNIX__

/**
 * Sends the given responses, one for each connection, and keeps the requests.
 */
typedef struct {
	RzSocket *sock;
	RzThread *th;
	char url[64];
	const char *responses[4]; ///< the last one is NULL
	char requests[4][1024];
	int count; ///< of the requests
} SymbolServer;

static void *symbol_server_th(void *user) {
	SymbolServer *server = user;
	for (int i = 0; server->responses[i]; i++) {
		RzSocket *client = rz_socket_accept_timeout(server->sock, 5);
		if (!client) {
			break;
		}
		char *request = server->requests[i];
		size_t size = 0;
		while (size < sizeof(server->requests[i]) - 1 && !strstr(request, "\r\n\r\n") &&
			rz_socket_ready(client, 5, 0) == 1) {
			int r = rz_socket_read(client, (ut8 *)request + size, sizeof(server->requests[i]) - 1 - size);
			if (r < 1) {
				break;
			}
			size += r;
		}
		server->count++;
		rz_socket_write(client, (void *)server->responses[i], strlen(server->responses[i]));
		rz_socket_free(client);
	}
	return NULL;
}

static bool symbol_server_start(SymbolServer *server) {
	server->sock = rz_socket_new(false);
	server->sock->local = true;
	for (int i = 0; i < 50; i++) {
		// Below the ports which Linux gives to outgoing connections
		char port[16];
		snprintf(port, sizeof(port), "%d", 20000 + (int)rz_num_rand32(12000));
		if (rz_socket_listen(server->sock, port, NULL)) {
			snprintf(server->url, sizeof(server->url), "http://127.0.0.1:%s/symbols", port);
			server->th = rz_th_new(symbol_server_th, server);
			return server->th;
		}
	}
	return false;
}

static void symbol_server_stop(SymbolServer *server) {
	rz_th_wait(server->th);
	rz_th_free(server->th);
	rz_socket_free(server->sock);
}

#define FOUND(body) "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" body
#define NOT_FOUND   "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n<html>no such file</html>"

static char *store_new(void) {
	char *path = NULL;
	int fd = rz_file_mkstemp("symstore", &path);
	if (fd == -1) {
		return NULL;
	}
	close(fd);
	unlink(path);
	return rz_sys_mkdirp(path) ? path : NULL;
}

static int remove_entry(const char *path, const struct stat *info, int type, struct FTW *position) {
	return remove(path);
}

static void store_free(char *path) {
	nftw(path, remove_entry, 8, FTW_DEPTH | FTW_PHYS);
	free(path);
}

static bool test_download(void) {
	SymbolServer server = { .responses = { FOUND("content") } };
	mu_assert_true(symbol_server_start(&server), "listen");
	char *store = store_new();
	SPDBDownloaderOpt opt = { .symbol_server = server.url, .dbg_file = "some file+#1.pdb", .guid = GUID, .symbol_store_path = store, .extract = true };
	char *path = rz_bin_symserver_download(&opt);
	symbol_server_stop(&server);
	char *expected = rz_str_newf("%s/some file+#1.pdb/" GUID "/some file+#1.pdb", store);
	mu_assert_streq(path, expected, "path");
	mu_assert_streq_free(rz_file_slurp(path, NULL), "content", "content");
	mu_assert_true(rz_str_startswith(server.requests[0],
			       "GET /symbols/some%20file%2B%231.pdb/" GUID "/some%20file%2B%231.pdb HTTP/1.1\r\n"),
		"request");
	free(path);

	// The server does not run any more
	path = rz_bin_symserver_download(&opt);
	mu_assert_streq(path, expected, "already downloaded");
	free(path);
	free(expected);
	store_free(store);
	mu_end;
}

static bool test_download_request_injection(void) {
	SymbolServer server = { .responses = { FOUND("content") } };
	mu_assert_true(symbol_server_start(&server), "listen");
	char *store = store_new();
	SPDBDownloaderOpt opt = { .symbol_server = server.url, .dbg_file = "a HTTP\r\nX-Injected: 1\r\n.pdb", .guid = GUID, .symbol_store_path = store, .extract = true };
	char *path = rz_bin_symserver_download(&opt);
	symbol_server_stop(&server);
	mu_assert_notnull(path, "path");
	mu_assert_null(strstr(server.requests[0], "\nX-Injected"), "a name must not add a header");
	free(path);
	store_free(store);
	mu_end;
}

static bool test_download_not_found(void) {
	SymbolServer server = { .responses = { NOT_FOUND } };
	mu_assert_true(symbol_server_start(&server), "listen");
	char *store = store_new();
	SPDBDownloaderOpt opt = { .symbol_server = server.url, .dbg_file = "a.pdb", .guid = GUID, .symbol_store_path = store, .extract = true };
	mu_assert_null(rz_bin_symserver_download(&opt), "the page of an error is no PDB file");
	symbol_server_stop(&server);
	char *path = rz_str_newf("%s/a.pdb/" GUID "/a.pdb", store);
	mu_assert_false(rz_file_exists(path), "file");
	free(path);

	// The next server of the list has the file
	SymbolServer first = { .responses = { NOT_FOUND } };
	SymbolServer second = { .responses = { FOUND("content") } };
	mu_assert_true(symbol_server_start(&first) && symbol_server_start(&second), "listen");
	char *servers = rz_str_newf("%s;%s", first.url, second.url);
	opt.symbol_server = servers;
	path = rz_bin_symserver_download(&opt);
	symbol_server_stop(&first);
	symbol_server_stop(&second);
	mu_assert_notnull(path, "path");
	mu_assert_streq_free(rz_file_slurp(path, NULL), "content", "content");
	mu_assert_eq(first.count, 1, "requests of the first server");
	mu_assert_eq(second.count, 1, "requests of the second server");
	free(path);
	free(servers);
	store_free(store);
	mu_end;
}

static bool test_download_compressed(void) {
	// Only the compressed file is asked for without extraction, and then the other one
	SymbolServer server = { .responses = { NOT_FOUND, FOUND("content") } };
	mu_assert_true(symbol_server_start(&server), "listen");
	char *store = store_new();
	SPDBDownloaderOpt opt = { .symbol_server = server.url, .dbg_file = "a.pdb", .guid = GUID, .symbol_store_path = store, .extract = false };
	char *path = rz_bin_symserver_download(&opt);
	symbol_server_stop(&server);
	mu_assert_notnull(path, "path");
	mu_assert_true(rz_str_startswith(server.requests[0], "GET /symbols/a.pdb/" GUID "/a.pd_ HTTP/1.1\r\n"), "first request");
	mu_assert_true(rz_str_startswith(server.requests[1], "GET /symbols/a.pdb/" GUID "/a.pdb HTTP/1.1\r\n"), "second request");
	mu_assert_streq_free(rz_file_slurp(path, NULL), "content", "content");
	free(path);
	store_free(store);
	mu_end;
}

static bool test_download_unwritable(void) {
	SymbolServer server = { .responses = { FOUND("content") } };
	mu_assert_true(symbol_server_start(&server), "listen");
	char *store = store_new();
	char *path = rz_str_newf("%s/a.pdb/" GUID "/a.pdb", store);
	mu_assert_true(rz_sys_mkdirp(path), "directory in place of the file");
	SPDBDownloaderOpt opt = { .symbol_server = server.url, .dbg_file = "a.pdb", .guid = GUID, .symbol_store_path = store, .extract = true };
	mu_assert_null(rz_bin_symserver_download(&opt), "nothing was written");
	symbol_server_stop(&server);
	free(path);
	store_free(store);
	mu_end;
}

static bool test_download_path_traversal(void) {
	char *parent = store_new();
	char *store = rz_str_newf("%s/a/b/c", parent);
	mu_assert_true(rz_sys_mkdirp(store), "store");
	static const char *names[] = { "..", ".", "../evil", "/evil", "x/../../evil", "..\\evil" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		// Nothing listens on that port
		SPDBDownloaderOpt opt = { .symbol_server = "http://127.0.0.1:1", .dbg_file = names[i], .guid = GUID, .symbol_store_path = store, .extract = true };
		mu_assert_null(rz_bin_symserver_download(&opt), "name");
		opt.dbg_file = "a.pdb";
		opt.guid = names[i];
		mu_assert_null(rz_bin_symserver_download(&opt), "GUID");
	}
	char *b = rz_str_newf("%s/a/b", parent);
	RzList *files = rz_sys_dir(store);
	mu_assert_eq(rz_list_length(files), 2, "nothing in the store except . and ..");
	rz_list_free(files);
	files = rz_sys_dir(b);
	mu_assert_eq(rz_list_length(files), 3, "nothing next to the store");
	rz_list_free(files);
	free(b);
	free(store);
	store_free(parent);
	mu_end;
}

static bool test_download_bin(void) {
	SymbolServer server = { .responses = { FOUND("content") } };
	mu_assert_true(symbol_server_start(&server), "listen");
	char *store = store_new();
	RzBinInfo info = { .debug_file_name = "C:\\dir/build\\a.pdb", .guid = GUID };
	RzBinObject object = { .info = &info };
	RzBinFile file = { .o = &object };
	RzBin bin = { .cur = &file };
	SPDBOptions options = { .symbol_server = server.url, .symbol_store_path = store, .extract = true };
	PJ *pj = pj_new();
	pj_o(pj);
	mu_assert_eq(rz_bin_pdb_download(&bin, pj, true, &options, NULL), 0, "download");
	pj_end(pj);
	symbol_server_stop(&server);
	char *expected = rz_str_newf("{\"pdb\":{\"file\":\"a.pdb\",\"guid\":\"" GUID "\",\"path\":\"%s/a.pdb/" GUID "/a.pdb\",\"download\":true}}", store);
	mu_assert_streq_free(pj_drain(pj), expected, "JSON");
	free(expected);

	info.guid = "0123456789ABCDEF0123456789ABCDEF";
	mu_assert_eq(rz_bin_pdb_download(&bin, NULL, false, &options, NULL), 1, "GUID without the age");
	info.guid = "../3456789ABCDEF0123456789ABCDEF1";
	mu_assert_eq(rz_bin_pdb_download(&bin, NULL, false, &options, NULL), 1, "invalid GUID");
	info.guid = GUID;
	info.debug_file_name = "C:\\dir\\";
	mu_assert_eq(rz_bin_pdb_download(&bin, NULL, false, &options, NULL), 1, "no name");
	info.debug_file_name = NULL;
	mu_assert_eq(rz_bin_pdb_download(&bin, NULL, false, &options, NULL), 1, "no debug file");
	options.symbol_server = NULL;
	info.debug_file_name = "a.pdb";
	mu_assert_eq(rz_bin_pdb_download(&bin, NULL, false, &options, NULL), 1, "no server");
	store_free(store);
	mu_end;
}

/**
 * A cabinet with one folder without compression that has all files, each with the content "data".
 */
static ut8 *cab_new(const char **names, const ut16 *attributes, size_t count, size_t *size) {
	RzStrBuf files;
	rz_strbuf_init(&files);
	for (size_t i = 0; i < count; i++) {
		ut8 entry[16] = { 0 };
		rz_write_le32(entry, 4);
		rz_write_le32(entry + 4, i * 4);
		rz_write_le16(entry + 14, attributes[i]);
		rz_strbuf_append_n(&files, (const char *)entry, sizeof(entry));
		rz_strbuf_append_n(&files, names[i], strlen(names[i]) + 1);
	}
	const ut32 files_offset = 36 + 8;
	const ut32 data_offset = files_offset + files.len;
	*size = data_offset + 8 + count * 4;
	ut8 *cab = RZ_NEWS0(ut8, *size);
	memcpy(cab, "MSCF", 4);
	rz_write_le32(cab + 8, *size);
	rz_write_le32(cab + 16, files_offset);
	cab[24] = 3; // version 1.3
	cab[25] = 1;
	rz_write_le16(cab + 26, 1); // folders
	rz_write_le16(cab + 28, count);
	rz_write_le32(cab + 36, data_offset);
	rz_write_le16(cab + 40, 1); // blocks
	memcpy(cab + files_offset, rz_strbuf_get(&files), files.len);
	rz_write_le16(cab + data_offset + 4, count * 4);
	rz_write_le16(cab + data_offset + 6, count * 4);
	for (size_t i = 0; i < count; i++) {
		memcpy(cab + data_offset + 8 + i * 4, "data", 4);
	}
	rz_strbuf_fini(&files);
	return cab;
}

static bool check_cab(const char **names, const ut16 *attributes, const char **expected, size_t count) {
	size_t size = 0;
	ut8 *cab = cab_new(names, attributes, count, &size);
	char *dir = store_new();
	char *path = rz_str_newf("%s/x.cab", dir);
	mu_assert_true(rz_file_dump(path, cab, size, false), "write");
	free(cab);
	char *out = rz_str_newf("%s/a/out", dir);
	char *sub = rz_str_newf("%s/sub/__", out);
	mu_assert_true(rz_sys_mkdirp(sub), "output");
	free(sub);
	sub = rz_str_newf("%s/__", out);
	mu_assert_true(rz_sys_mkdirp(sub), "output");
	free(sub);
	mu_assert_true(rz_bin_pdb_extract_in_folder(path, out), "extract");
	for (size_t i = 0; i < count; i++) {
		char *file = rz_str_newf("%s/%s", out, expected[i]);
		mu_assert_streq_free(rz_file_slurp(file, NULL), "data", expected[i]);
		free(file);
	}
	free(out);
	free(path);
	store_free(dir);
	mu_end;
}

static bool test_extract_failure(void) {
	// The directory of the second file does not exist
	const char *names[] = { "a.pdb", "sub\\b.pdb", "c.pdb" };
	const ut16 attributes[3] = { 0 };
	size_t size = 0;
	ut8 *cab = cab_new(names, attributes, 3, &size);
	char *dir = store_new();
	char *path = rz_str_newf("%s/x.cab", dir);
	mu_assert_true(rz_file_dump(path, cab, size, false), "write");
	free(cab);
	mu_assert_false(rz_bin_pdb_extract_in_folder(path, dir), "extract");
	char *file = rz_str_newf("%s/a.pdb", dir);
	mu_assert_true(rz_file_exists(file), "file before the error");
	free(file);
	file = rz_str_newf("%s/c.pdb", dir);
	mu_assert_false(rz_file_exists(file), "file behind the error");
	free(file);
	free(path);
	store_free(dir);
	mu_end;
}

static bool test_extract(void) {
	const ut16 plain[4] = { 0 };
	const ut16 utf8[4] = { 0x80, 0x80, 0x80, 0x80 };
	const char *windows[] = { "a.pdb", "sub\\b.pdb", "..\\c.pdb", "\\\\d.pdb" };
	const char *windows_out[] = { "a.pdb", "sub/b.pdb", "__/c.pdb", "d.pdb" };
	mu_assert_true(check_cab(windows, plain, windows_out, 4), "names with backslashes");
	mu_assert_true(check_cab(windows, utf8, windows_out, 4), "UTF-8 names with backslashes");
	const char *unix_names[] = { "a.pdb", "sub/../b.pdb", "../c.pdb", "/../__/d.pdb" };
	const char *unix_out[] = { "a.pdb", "sub/__/b.pdb", "__/c.pdb" };
	mu_assert_true(check_cab(unix_names, plain, unix_out, 3), "names with slashes");
	// An overlong encoding of a slash, and an invalid byte
	const char *invalid[] = { "..\xc0\xaf"
				  "e.pdb",
		"\xff.pdb" };
	const char *invalid_out[] = { "..\xef\xbf\xbd\xef\xbf\xbd"
				      "e.pdb",
		"\xef\xbf\xbd.pdb" };
	mu_assert_true(check_cab(invalid, utf8, invalid_out, 2), "invalid UTF-8");
	mu_end;
}
#endif

static bool test_extract_errors(void) {
	mu_assert_false(rz_bin_pdb_extract_in_folder("bins/no/such/file", "."), "no file");
	mu_assert_false(rz_bin_pdb_extract_in_folder("unit/test_pdb_downloader.c", "bins/no/such/directory"), "no directory");
	mu_end;
}

static bool test_downloader_null(void) {
	SPDBDownloaderOpt opt = { .symbol_server = NULL, .dbg_file = "a.pdb", .guid = GUID, .symbol_store_path = "." };
	mu_assert_null(rz_bin_symserver_download(&opt), "no server");
	opt.symbol_server = "http://127.0.0.1:1";
	opt.dbg_file = NULL;
	mu_assert_null(rz_bin_symserver_download(&opt), "no name");
	opt.dbg_file = "";
	mu_assert_null(rz_bin_symserver_download(&opt), "empty name");
	mu_end;
}

// The Odin version has the same layouts
static bool test_downloader_layout(void) {
	const size_t word = sizeof(void *);
	mu_assert_eq(rz_offsetof(SPDBOptions, symbol_store_path), word, "symbol_store_path");
	mu_assert_eq(rz_offsetof(SPDBOptions, extract), 2 * word, "extract");
	mu_assert_eq(sizeof(SPDBOptions), 3 * word, "SPDBOptions");
	mu_assert_eq(rz_offsetof(SPDBDownloaderOpt, dbg_file), word, "dbg_file");
	mu_assert_eq(rz_offsetof(SPDBDownloaderOpt, guid), 2 * word, "guid");
	mu_assert_eq(rz_offsetof(SPDBDownloaderOpt, symbol_store_path), 3 * word, "symbol_store_path");
	mu_assert_eq(rz_offsetof(SPDBDownloaderOpt, extract), 4 * word, "extract");
	mu_assert_eq(sizeof(SPDBDownloaderOpt), 5 * word, "SPDBDownloaderOpt");
	mu_end;
}

int all_tests(void) {
#if __UNIX__
	mu_run_test(test_download);
	mu_run_test(test_download_request_injection);
	mu_run_test(test_download_not_found);
	mu_run_test(test_download_compressed);
	mu_run_test(test_download_unwritable);
	mu_run_test(test_download_path_traversal);
	mu_run_test(test_download_bin);
	mu_run_test(test_extract);
	mu_run_test(test_extract_failure);
#endif
	mu_run_test(test_extract_errors);
	mu_run_test(test_downloader_null);
	mu_run_test(test_downloader_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
