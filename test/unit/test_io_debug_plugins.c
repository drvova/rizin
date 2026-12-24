// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_io.h>
#include <rz_util.h>
#include "minunit.h"

#if __linux__

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE ((size_t)sysconf(_SC_PAGESIZE))

/// Number of open files of this process, to find descriptors that were not closed
static int count_files(void) {
	int count = 0;
	DIR *directory = opendir("/proc/self/fd");
	while (directory && readdir(directory)) {
		count++;
	}
	if (directory) {
		closedir(directory);
	}
	return count;
}

static void stop_child(pid_t child) {
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
}

static int capture_printf(void *user, const char *format, ...) {
	va_list args;
	va_start(args, format);
	rz_strbuf_vappendf(user, format, args);
	va_end(args);
	return 0;
}

/**
 * Run a command of the plugin
 *
 * \return What it has printed
 */
static char *run_system(RzIO *io, RzIODesc *desc, const char *command) {
	RzStrBuf output;
	rz_strbuf_init(&output);
	io->cb_printf = capture_printf;
	io->cb_printf_user = &output;
	free(desc->plugin->system(io, desc, command));
	return rz_strbuf_drain_nofree(&output);
}

/**
 * Start a process that accepts one connection on 127.0.0.1 and passes it to \p serve
 */
static pid_t start_server(void (*serve)(int client), int *port) {
	int server = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in address = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t length = sizeof(address);
	if (server < 0 || bind(server, (struct sockaddr *)&address, length) || listen(server, 1) || getsockname(server, (struct sockaddr *)&address, &length)) {
		perror("start_server");
		return -1;
	}
	*port = ntohs(address.sin_port);
	pid_t child = fork();
	if (!child) {
		alarm(60);
		int client = accept(server, NULL, NULL);
		serve(client);
		close(client);
		_exit(0);
	}
	close(server);
	return child;
}

static void send_text(int client, const char *text) {
	(void)!send(client, text, strlen(text), MSG_NOSIGNAL);
}

static bool write_script(const char *path, const char *text) {
	return rz_file_dump(path, (const ut8 *)text, strlen(text), false);
}

// The plugin runs "sh -f <script> -q"
#define BOCHS_SCRIPT \
	"printf 'Bochs x86 Emulator\\n<boc'\n" \
	"sleep 0.1\n" \
	"printf 'hs:1> '\n" \
	"while read -r line; do\n" \
	"  echo \"$line\" >> \"$0.log\"\n" \
	"  case \"$line\" in\n" \
	"  xp*0x20) printf '[bochs]:\\n0x20 <bogus+ 0>:\\t0x41\\t0x42\\n0x22 <bogus+ 2>:\\t0x43\\t0x44\\n';;\n" \
	"  xp*0x30) printf '[bochs]:\\n0x30 <bogus+ 0>:\\t0x41\\t0x4\\n';;\n" \
	"  long*) printf '%s\\n' \"${#line}\";;\n" \
	"  exit) exit 0;;\n" \
	"  esac\n" \
	"  printf '<bochs:2> '\n" \
	"done\n"

static bool test_io_bochs(void) {
	char *directory = rz_file_tmpdir();
	char *script = rz_str_newf("%s/rz_test_bochs_%d", directory, (int)getpid());
	char *log = rz_str_newf("%s.log", script);
	mu_assert_true(write_script(script, BOCHS_SCRIPT), "script");
	char *uri = rz_str_newf("bochs:///bin/sh#%s", script);

	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open_nomap(io, uri, RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open with a prompt in two parts");

	ut8 data[4] = { 0 };
	mu_assert_eq(rz_io_desc_read_at(desc, 0x20, data, 4), 4, "read");
	mu_assert_memeq(data, (const ut8 *)"ABCD", 4, "data");
	memset(data, 0, sizeof(data));
	mu_assert_eq(rz_io_desc_read_at(desc, 0x20, data, 2), 0, "more bytes than requested");
	mu_assert_memeq(data + 2, (const ut8 *)"\0\0", 2, "bytes behind the buffer");
	mu_assert_eq(rz_io_desc_read_at(desc, 0x30, data, 2), 0, "incomplete byte");
	mu_assert_eq(rz_io_desc_write_at(desc, 0x100, (const ut8 *)"wxyz", 4), 4, "write");

	char command[600];
	memset(command, 'a', sizeof(command));
	memcpy(command, "long", 4);
	command[sizeof(command) - 1] = '\0';
	char *output = run_system(io, desc, command);
	mu_assert_streq_free(output, "599\n\n", "long command");

	mu_assert_eq(rz_io_desc_write_at(desc, 0, (const ut8 *)"", 0), 0, "nothing to write");
	free(run_system(io, desc, "exit"));
	mu_assert_eq(rz_io_desc_read_at(desc, 0x20, data, 4), 0, "read after the end");
	mu_assert_eq(rz_io_desc_write_at(desc, 0x20, data, 4), -1, "write after the end");
	mu_assert_true(rz_io_desc_close(desc), "close");
	rz_io_free(io);

	char *commands = rz_file_slurp(log, NULL);
	mu_assert_notnull(commands, "log");
	mu_assert_strcontains(commands,
		"setpmem 0x100 1 0x77\nsetpmem 0x101 1 0x78\nsetpmem 0x102 1 0x79\nsetpmem 0x103 1 0x7a\n",
		"addresses of the written bytes");
	free(commands);
	rz_file_rm(script);
	rz_file_rm(log);
	free(uri);
	free(script);
	free(log);
	free(directory);
	mu_end;
}

static bool test_io_bochs_exits(void) {
	RzIO *io = rz_io_new();
	mu_assert_null(rz_io_open_nomap(io, "bochs:///bin/true#config", RZ_PERM_RW, 0), "program without a prompt");
	rz_io_free(io);
	mu_end;
}

static bool test_io_dmp_close(void) {
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open_nomap(io, "dmp://malloc://512", RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open");
	mu_assert_eq(rz_io_desc_write_at(desc, 4, (const ut8 *)"abc", 3), 3, "write");
	ut8 data[3];
	mu_assert_eq(rz_io_desc_read_at(desc, 4, data, 3), 3, "read");
	mu_assert_memeq(data, (const ut8 *)"abc", 3, "data");
	mu_assert_true(rz_io_desc_close(desc), "close");
	int files = count_files();
	desc = rz_io_open_nomap(io, "dmp:///proc/self/status", RZ_PERM_R, 0);
	mu_assert_notnull(desc, "open file");
	mu_assert_true(rz_io_desc_close(desc), "close file");
	mu_assert_eq(count_files(), files, "file of the backend is closed");
	rz_io_free(io);
	mu_end;
}

static void serve_http(int client) {
	char request[1024];
	(void)!recv(client, request, sizeof(request), 0);
	send_text(client, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
}

static void serve_http_empty(int client) {
	char request[1024];
	(void)!recv(client, request, sizeof(request), 0);
	send_text(client, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
}

static void serve_text(int client) {
	send_text(client, "hello");
}

static void serve_nothing(int client) {
}

static RzIODesc *open_server(RzIO *io, const char *format, void (*serve)(int client), pid_t *child) {
	int port = 0;
	*child = start_server(serve, &port);
	char uri[64];
	snprintf(uri, sizeof(uri), format, port);
	return rz_io_open_nomap(io, uri, RZ_PERM_RW, 0);
}

static bool test_io_download(void) {
	static const struct {
		const char *format;
		void (*serve)(int client);
		void (*serve_empty)(int client);
	} tests[] = {
		{ "http://127.0.0.1:%d/file", serve_http, serve_http_empty },
		{ "tcp://127.0.0.1:%d", serve_text, serve_nothing },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tests); i++) {
		pid_t child;
		RzIO *io = rz_io_new();
		RzIODesc *desc = open_server(io, tests[i].format, tests[i].serve, &child);
		waitpid(child, NULL, 0);
		mu_assert_notnull(desc, "open");
		ut8 data[8];
		mu_assert_eq(rz_io_desc_read_at(desc, 0, data, 5), 5, "read");
		mu_assert_memeq(data, (const ut8 *)"hello", 5, "data");
		mu_assert_true(rz_io_desc_close(desc), "close");
		mu_assert_null(open_server(io, tests[i].format, tests[i].serve_empty, &child), "empty");
		waitpid(child, NULL, 0);
		rz_io_free(io);
	}
	rz_sys_signal(SIGINT, SIG_DFL);
	mu_end;
}

/**
 * Start a process that waits
 *
 * \param end Set to the end of its last readable page, which is filled with 'a' to 'z'
 */
static pid_t start_inferior(ut8 **end) {
	ut8 *pages = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pages == MAP_FAILED) {
		return -1;
	}
	munmap(pages + PAGE, PAGE);
	*end = pages + PAGE;
	for (int i = 0; i < 26; i++) {
		pages[PAGE - 26 + i] = 'a' + i;
	}
	pid_t child = fork();
	if (!child) {
		alarm(60);
		while (true) {
			pause();
		}
	}
	munmap(pages, PAGE);
	return child;
}

static bool test_io_procpid(void) {
	ut8 *end = NULL;
	pid_t child = start_inferior(&end);
	mu_assert_true(child > 0, "fork");
	const int files = count_files();
	RzIO *io = rz_io_new();
	char uri[64];
	RzIODesc *desc = rz_io_open_nomap(io, rz_strf(uri, "procpid://%d", (int)child), RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open");
	mu_assert_eq(desc->perm, RZ_PERM_RW, "permissions");
	const ut64 address = (size_t)end - 26;
	ut8 data[4];
	mu_assert_eq(rz_io_desc_read_at(desc, address, data, 4), 4, "read");
	mu_assert_memeq(data, (const ut8 *)"abcd", 4, "data");
	mu_assert_eq(rz_io_desc_write_at(desc, address + 1, (const ut8 *)"XY", 2), 2, "write");
	mu_assert_eq(rz_io_desc_read_at(desc, address, data, 4), 4, "read again");
	mu_assert_memeq(data, (const ut8 *)"aXYd", 4, "written data");
	mu_assert_true(rz_io_desc_close(desc), "close");
	mu_assert_eq(count_files(), files, "file of the memory is closed");
	rz_io_free(io);
	stop_child(child);
	mu_end;
}

static bool test_io_ptrace_last_page(void) {
	ut8 *end = NULL;
	pid_t child = start_inferior(&end);
	mu_assert_true(child > 0, "fork");
	RzIO *io = rz_io_new();
	char uri[64];
	RzIODesc *desc = rz_io_open_nomap(io, rz_strf(uri, "ptrace://%d", (int)child), RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open");

	ut8 expected[32];
	memset(expected, 0xff, sizeof(expected));
	for (int i = 0; i < 26; i++) {
		expected[i] = 'a' + i;
	}
	for (int length = 1; length <= 26; length++) {
		ut8 data[32];
		mu_assert_eq(rz_io_desc_read_at(desc, (size_t)end - length, data, length), length, "read");
		mu_assert_memeq(data, expected + 26 - length, length, "last bytes of the page");
	}
	ut8 data[32];
	mu_assert_eq(rz_io_desc_read_at(desc, (size_t)end - 8, data, 12), 12, "read behind the page");
	mu_assert_memeq(data, expected + 18, 12, "bytes that can't be read");

	for (int length = 1; length <= 26; length++) {
		ut8 written[32];
		memset(written, '0' + length % 10, sizeof(written));
		mu_assert_eq(rz_io_desc_write_at(desc, (size_t)end - length, written, length), length, "write");
		memcpy(expected + 26 - length, written, length);
		mu_assert_eq(rz_io_desc_read_at(desc, (size_t)end - 26, data, 26), 26, "read");
		mu_assert_memeq(data, expected, 26, "only the written bytes have changed");
	}
	mu_assert_neq(rz_io_desc_write_at(desc, (size_t)end - 8, data, 12), 12, "write behind the page");
	mu_assert_neq(rz_io_desc_write_at(desc, (size_t)end, data, 3), 3, "write to a missing page");

	mu_assert_true(rz_io_desc_close(desc), "close");
	rz_io_free(io);
	stop_child(child);
	mu_end;
}

#define SELF_MAPS 1100

static bool test_io_self(void) {
	// Pages with alternating permissions can't be merged
	ut8 *pages = mmap(NULL, SELF_MAPS * PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	mu_assert_true(pages != MAP_FAILED, "mmap");
	for (size_t i = 0; i < SELF_MAPS; i += 2) {
		mprotect(pages + i * PAGE, PAGE, PROT_READ | PROT_WRITE);
	}
	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open_nomap(io, "self://", RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open");

	ut8 *last = pages + (SELF_MAPS - 2) * PAGE;
	memcpy(last, "abc", 3);
	ut8 data[3];
	mu_assert_eq(rz_io_desc_read_at(desc, (size_t)last, data, 3), 3, "read");
	mu_assert_memeq(data, (const ut8 *)"abc", 3, "data");
	mu_assert_eq(rz_io_desc_write_at(desc, (size_t)last + 1, (const ut8 *)"XY", 2), 2, "write");
	mu_assert_memeq(last, (const ut8 *)"aXY", 3, "written data");
	mu_assert_eq(rz_io_desc_write_at(desc, (size_t)last + PAGE, data, 3), -1, "write to a read-only page");

	char *pid = desc->plugin->system(io, desc, "pid");
	char expected[32];
	mu_assert_streq_free(pid, rz_strf(expected, "%d", (int)getpid()), "pid");

	mode_t mask = umask(022);
	free(desc->plugin->system(io, desc, "call umask 63"));
	mode_t called = umask(mask);
	mu_assert_eq(called, 077, "function was called with its argument");

	struct itimerval timer = { 0 };
	free(desc->plugin->system(io, desc, "alarm 1000"));
	getitimer(ITIMER_REAL, &timer);
	mu_assert_true(timer.it_value.tv_sec > 0, "alarm");
	mu_assert_true(!timer.it_interval.tv_sec && !timer.it_interval.tv_usec, "alarm is not repeated");
	memset(&timer, 0, sizeof(timer));
	setitimer(ITIMER_REAL, &timer, NULL);
	rz_sys_signal(SIGALRM, SIG_DFL);

	mu_assert_true(rz_io_desc_close(desc), "close");
	rz_io_free(io);
	munmap(pages, SELF_MAPS * PAGE);
	mu_end;
}

/// Whether this process has mapped the shared memory
static bool is_mapped(const char *name) {
	char *maps = rz_file_slurp("/proc/self/maps", NULL);
	bool found = maps && strstr(maps, name);
	free(maps);
	return found;
}

static bool test_io_shm(void) {
	char name[64], uri[96];
	snprintf(name, sizeof(name), "/rz_test_shm_%d", (int)getpid());
	int file = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
	mu_assert_true(file >= 0, "shm_open");
	mu_assert_eq(ftruncate(file, 100), 0, "size");

	RzIO *io = rz_io_new();
	RzIODesc *desc = rz_io_open_nomap(io, rz_strf(uri, "shm:/%s", name), RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open");
	mu_assert_eq(rz_io_desc_size(desc), 100, "size");
	ut8 *large = calloc(1, 2 * PAGE);
	mu_assert_eq(rz_io_desc_write_at(desc, 98, large, 2 * PAGE), 2, "write behind the end");
	mu_assert_eq(rz_io_desc_write_at(desc, 101, large, 1), 0, "write after the end");
	mu_assert_eq(rz_io_desc_write_at(desc, 95, (const ut8 *)"hello", 5), 5, "write");
	mu_assert_eq(rz_io_desc_read_at(desc, 95, large, 2 * PAGE), 5, "read behind the end");
	mu_assert_eq(rz_io_plugin_read_at(desc, UT64_MAX - 3, large, 16), -1, "read where the end address overflows");
	mu_assert_memeq(large, (const ut8 *)"hello", 5, "data");
	mu_assert_true(rz_io_desc_close(desc), "close");
	mu_assert_false(is_mapped(name), "memory is not mapped after closing it");

	desc = rz_io_open_nomap(io, rz_strf(uri, "shm:/%s/%d", name, (int)(4 * PAGE)), RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open with a size that is too large");
	mu_assert_eq(rz_io_desc_size(desc), 100, "real size");
	mu_assert_eq(rz_io_desc_read_at(desc, 2 * PAGE, large, 16), 0, "read behind the object");
	mu_assert_true(rz_io_desc_close(desc), "close");
	desc = rz_io_open_nomap(io, rz_strf(uri, "shm:/%s/50", name), RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open with a smaller size");
	mu_assert_eq(rz_io_desc_size(desc), 50, "given size");
	rz_io_free(io);
	free(large);
	close(file);
	shm_unlink(name);
	mu_end;
}

static void send_packet(int client, const char *text) {
	ut8 checksum = 0;
	for (const char *c = text; *c; c++) {
		checksum += *c;
	}
	char *packet = rz_str_newf("+$%s#%02x", text, checksum);
	send_text(client, packet);
	free(packet);
}

/// A minimal gdbserver
static void serve_gdb(int client) {
	char packet[4096];
	size_t length = 0;
	bool inside = false;
	char c;
	while (recv(client, &c, 1, 0) == 1) {
		if (c == '$') {
			inside = true;
			length = 0;
			continue;
		}
		if (!inside) {
			continue;
		}
		if (c != '#') {
			packet[length] = c;
			length = RZ_MIN(length + 1, sizeof(packet) - 1);
			continue;
		}
		inside = false;
		packet[length] = '\0';
		(void)!recv(client, &c, 1, MSG_WAITALL);
		(void)!recv(client, &c, 1, MSG_WAITALL);
		if (rz_str_startswith(packet, "qSupported")) {
			send_packet(client, "PacketSize=400;ReverseStep+");
		} else if (!strcmp(packet, "?")) {
			send_packet(client, "S05");
		} else if (!strcmp(packet, "qC")) {
			send_packet(client, "QC1");
		} else if (packet[0] == 'H') {
			send_packet(client, "OK");
		} else if (packet[0] == 'M' || packet[0] == 'X') {
			send_packet(client, "OK");
		} else {
			send_packet(client, "");
		}
	}
}

static bool test_io_gdb(void) {
	RzIO *io = rz_io_new();
	const int files = count_files();
	pid_t child;
	mu_assert_null(open_server(io, "gdb://127.0.0.1:%d/123", serve_gdb, &child), "process that can't be attached");
	int still_open = count_files() - files;
	stop_child(child);
	mu_assert_eq(still_open, 0, "connection is closed");

	RzIODesc *desc = open_server(io, "gdb://127.0.0.1:%d", serve_gdb, &child);
	mu_assert_notnull(desc, "open");
	char *output = run_system(io, desc, "rd");
	mu_assert_streq_free(output, "{\"reverse-continue\":false,\"reverse-step\":true}\n", "reverse debugging");
	free(run_system(io, desc, "retries 7"));
	output = run_system(io, desc, "retries");
	mu_assert_streq_free(output, "num_retries: 7\n", "retries");
	mu_assert_eq(rz_io_desc_write_at(desc, 0x100, (const ut8 *)"abc", 3), 3, "write");
	stop_child(child);
	mu_assert_eq(rz_io_desc_write_at(desc, 0x100, (const ut8 *)"abc", 3), -1, "write after the connection is lost");

	// The descriptor remains, because the debugger still refers to it
	const int fd = desc->fd;
	rz_io_desc_close(desc);
	mu_assert_eq(count_files(), files, "connection is closed");
	mu_assert_ptreq(rz_io_desc_get(io, fd), desc, "descriptor remains");
	mu_assert_null(desc->data, "descriptor has no connection");
	rz_io_free(io);
	mu_end;
}

static bool test_io_qnx_refused(void) {
	RzIO *io = rz_io_new();
	const int files = count_files();
	pid_t child;
	mu_assert_null(open_server(io, "qnx://127.0.0.1:%d", serve_nothing, &child), "server without an answer");
	waitpid(child, NULL, 0);
	mu_assert_eq(count_files(), files, "connection is closed");
	rz_io_free(io);
	mu_end;
}

static bool test_io_winkd_close(void) {
	struct sockaddr_un address = { .sun_family = AF_UNIX };
	char *directory = rz_file_tmpdir();
	snprintf(address.sun_path, sizeof(address.sun_path), "%s/rz_test_kd_%d", directory, (int)getpid());
	int server = socket(AF_UNIX, SOCK_STREAM, 0);
	mu_assert_eq(bind(server, (struct sockaddr *)&address, sizeof(address)), 0, "bind");
	mu_assert_eq(listen(server, 1), 0, "listen");
	RzIO *io = rz_io_new();
	char uri[160];
	const int files = count_files();
	RzIODesc *desc = rz_io_open_nomap(io, rz_strf(uri, "winkd://%s", address.sun_path), RZ_PERM_RW, 0);
	mu_assert_notnull(desc, "open");
	const int fd = desc->fd;
	mu_assert_true(rz_io_desc_close(desc), "close");
	mu_assert_null(rz_io_desc_get(io, fd), "descriptor is removed");
	mu_assert_eq(count_files(), files, "connection is closed");
	rz_io_free(io);
	close(server);
	rz_file_rm(address.sun_path);
	free(directory);
	mu_end;
}

#define WINEDBG_PROMPT "Wine-dbg>"

/**
 * Behave like rz-run which runs winedbg with 64 bytes of memory. This program is started again
 * with another name for this.
 */
static int run_winedbg(int argc, char **argv) {
	alarm(60);
	int port = 0;
	for (int i = 1; i < argc; i++) {
		sscanf(argv[i], "listen=%d", &port);
	}
	struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int server = socket(AF_INET, SOCK_STREAM, 0);
	int reuse = 1;
	setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
	if (bind(server, (struct sockaddr *)&address, sizeof(address)) || listen(server, 1)) {
		return 1;
	}
	int client = accept(server, NULL, NULL);
	send_text(client, "WineDbg starting\nWine-");
	rz_sys_usleep(100000);
	send_text(client, "dbg>");

	ut32 memory[16];
	for (int i = 0; i < 16; i++) {
		memory[i] = 0x41414141 + i * 0x01010101;
	}
	char last_break[256] = "";
	FILE *input = fdopen(client, "r");
	char line[256];
	while (fgets(line, sizeof(line), input)) {
		ut32 index = 0, value = 0;
		char *reply = NULL;
		if (sscanf(line, "x 0x%x", &index) == 1) {
			reply = index / 4 < 16 ? rz_str_newf("%08x\n", memory[index / 4]) : rz_str_dup("*** Invalid address ***\n");
		} else if (sscanf(line, "set *0x%x = 0x%x", &index, &value) == 2 && index / 4 < 16) {
			memory[index / 4] = value;
		} else if (rz_str_startswith(line, "break ")) {
			rz_str_ncpy(last_break, line, sizeof(last_break));
		} else if (rz_str_startswith(line, "last")) {
			reply = rz_str_dup(last_break);
		} else if (rz_str_startswith(line, "quit")) {
			break;
		}
		if (reply) {
			send_text(client, reply);
			free(reply);
		}
		send_text(client, WINEDBG_PROMPT);
	}
	fclose(input);
	return 0;
}

static bool test_io_winedbg(void) {
	char *program = rz_file_readlink("/proc/self/exe");
	char *temporary = rz_file_tmpdir();
	char *directory = rz_str_newf("%s/rz_test_winedbg_%d", temporary, (int)getpid());
	char *runner = rz_str_newf("%s/rz-run", directory);
	char *pkill = rz_str_newf("%s/pkill", directory);
	mu_assert_eq(mkdir(directory, 0700), 0, "mkdir");
	mu_assert_eq(symlink(program, runner), 0, "rz-run");
	mu_assert_eq(symlink("/bin/true", pkill), 0, "pkill");
	char *path = rz_sys_getenv("PATH");
	char *changed_path = rz_str_newf("%s:%s", directory, path);
	rz_sys_setenv("PATH", changed_path);

	RzIO *io = rz_io_new();
	const int files = count_files();
	for (int i = 0; i < 2; i++) {
		RzIODesc *desc = rz_io_open_nomap(io, "winedbg:///proc/self/status", RZ_PERM_RW, 0);
		mu_assert_notnull(desc, i ? "open again" : "open");
		if (!i) {
			ut8 data[7];
			mu_assert_eq(rz_io_desc_read_at(desc, 0, data, 7), 7, "read");
			mu_assert_memeq(data, (const ut8 *)"AAAABBB", 7, "data");
			mu_assert_eq(rz_io_desc_write_at(desc, 0, (const ut8 *)"uvwxyz", 6), 6, "write");
			mu_assert_eq(rz_io_desc_read_at(desc, 4, data, 4), 4, "read again");
			mu_assert_memeq(data, (const ut8 *)"yzBB", 4, "bytes behind the written ones");
			mu_assert_eq(rz_io_desc_read_at(desc, 0x100, data, 3), 3, "read invalid address");
			mu_assert_memeq(data, (const ut8 *)"\xff\xff\xff", 3, "bytes that can't be read");
			free(run_system(io, desc, "db 0x1234"));
			char *output = run_system(io, desc, "last");
			mu_assert_streq_free(output, "break *0x1234\n\n", "address of the breakpoint");
		} else {
			free(run_system(io, desc, "quit"));
			ut8 data[3];
			mu_assert_eq(rz_io_desc_read_at(desc, 0, data, 3), 3, "read after the end");
			mu_assert_memeq(data, (const ut8 *)"\xff\xff\xff", 3, "no data");
		}
		mu_assert_true(rz_io_desc_close(desc), "close");
		mu_assert_eq(count_files(), files, "connection is closed");
	}
	rz_io_free(io);

	rz_sys_setenv("PATH", path);
	unlink(runner);
	unlink(pkill);
	rmdir(directory);
	free(changed_path);
	free(path);
	free(pkill);
	free(runner);
	free(directory);
	free(temporary);
	free(program);
	mu_end;
}

/**
 * Redirect a stream to a new file
 *
 * \param path Template of the file name for mkstemp()
 * \return Copy of the original file descriptor for end_capture()
 */
static int begin_capture(FILE *stream, char *path) {
	int file = mkstemp(path);
	fflush(stream);
	int saved = dup(fileno(stream));
	dup2(file, fileno(stream));
	close(file);
	return saved;
}

/// Restore the stream and return what was written to it
static char *end_capture(FILE *stream, char *path, int saved) {
	fflush(stream);
	dup2(saved, fileno(stream));
	close(saved);
	char *output = rz_file_slurp(path, NULL);
	unlink(path);
	return output;
}

/**
 * Open a debugged program that ends before it runs
 *
 * \param profile File name of the rz-run profile or NULL
 * \param output Set to the text that was written to stdout
 * \param errors Set to the text that was written to stderr
 * \return Whether it was opened
 */
static bool open_failing_program(const char *profile, char **output, char **errors) {
	char out_path[] = "/tmp/rz_test_output_XXXXXX";
	char err_path[] = "/tmp/rz_test_errors_XXXXXX";
	int saved_out = begin_capture(stdout, out_path);
	int saved_err = begin_capture(stderr, err_path);
	// The child process has a copy of the output that is not written yet
	printf("once");
	RzIO *io = rz_io_new();
	io->runprofile = rz_str_dup(profile);
	bool opened = rz_io_open_nomap(io, "dbg:///nonexistent/program", RZ_PERM_RX, 0) != NULL;
	RZ_FREE(io->runprofile);
	rz_io_free(io);
	*errors = end_capture(stderr, err_path, saved_err);
	*output = end_capture(stdout, out_path, saved_out);
	return opened;
}

static bool test_io_debug_failing_program(void) {
	// Without the profile the child process ends with 1
	static const char *profiles[] = { NULL, "/nonexistent/profile" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(profiles); i++) {
		char *output, *errors;
		mu_assert_false(open_failing_program(profiles[i], &output, &errors), "open");
		mu_assert_streq_free(output, "once", "output");
		mu_assert_strcontains(errors, "Killing child process", "the process has ended");
		mu_assert_null(strstr(errors, "started..."), "the program was not started");
		free(errors);
	}
	mu_end;
}

#define WAIT_ARGUMENT "--wait"

static bool test_io_pidof(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_null(rz_io_open_nomap(core->io, "pidof://no process has this name", RZ_PERM_R, 0), "no match");

	char name[64], uri[96];
	snprintf(name, sizeof(name), "rz_test_waitfor_%d", (int)getpid());
	pid_t child = fork();
	if (!child) {
		rz_sys_usleep(20000);
		execl("/proc/self/exe", name, WAIT_ARGUMENT, NULL);
		_exit(1);
	}
	RzIODesc *desc = rz_io_open_nomap(core->io, rz_strf(uri, "waitfor://%s", name), RZ_PERM_R, 0);
	mu_assert_notnull(desc, "wait for a process");
	mu_assert_eq(desc->plugin->getpid(desc), child, "pid");
	mu_assert_true(rz_io_desc_close(desc), "close");
	stop_child(child);

	mu_assert_true(rz_debug_use(core->dbg, "null"), "debugger that can't list processes");
	mu_assert_null(rz_io_open_nomap(core->io, "pidof://name", RZ_PERM_R, 0), "no processes");
	rz_core_free(core);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_io_bochs);
	mu_run_test(test_io_bochs_exits);
	mu_run_test(test_io_dmp_close);
	mu_run_test(test_io_download);
	mu_run_test(test_io_procpid);
	mu_run_test(test_io_shm);
	mu_run_test(test_io_gdb);
	if (WITH_GPL) {
		mu_run_test(test_io_qnx_refused);
	}
	mu_run_test(test_io_winkd_close);
	mu_run_test(test_io_winedbg);
	// These plugins are only placeholders without the native debugger.
	if (DEBUGGER) {
		mu_run_test(test_io_ptrace_last_page);
		mu_run_test(test_io_self);
		mu_run_test(test_io_debug_failing_program);
		mu_run_test(test_io_pidof);
	}
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	if (!strcmp(rz_file_basename(argv[0]), "rz-run")) {
		return run_winedbg(argc, argv);
	}
	if (argc == 2 && !strcmp(argv[1], WAIT_ARGUMENT)) {
		alarm(60);
		while (true) {
			pause();
		}
	}
	return all_tests();
}

#else

bool all_tests(void) {
	return tests_passed != tests_run;
}

mu_main(all_tests)

#endif
