// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_socket.h>
#include "minunit.h"

// Listen on a port which no other program or copy of this test uses, and write it to the string.
static bool listen_on_free_port(RzSocket *sock, char port[16]) {
	for (int i = 0; i < 50; i++) {
		// Below the ports which Linux gives to outgoing connections
		snprintf(port, 16, "%d", 20000 + (int)rz_num_rand32(12000));
		if (rz_socket_listen(sock, port, NULL)) {
			return true;
		}
	}
	return false;
}

static void *ping_back_th(void *user) {
	rz_sys_usleep(10000);
	RzSocket *sock = rz_socket_new(false);
	if (!sock) {
		eprintf("ping back: !sock\n");
		return NULL;
	}
	sock->local = true;
	rz_sys_usleep(10000);
	bool succ = rz_socket_connect_tcp(sock, "127.0.0.1", user, 1);
	if (!succ) {
		eprintf("ping back: connect failed\n");
		return NULL;
	}
	rz_sys_usleep(10000);
	char *data = "hello";
	int r = rz_socket_write(sock, data, strlen(data));
	if (r != strlen(data)) {
		eprintf("ping back: write failed\n");
		return NULL;
	}
	rz_sys_usleep(10000);
	rz_socket_close(sock);
	rz_socket_free(sock);
	return (void *)(size_t)1;
}

typedef struct {
	const char *address;
	const char *host;
	const char *port;
	const char *joined;
} Address;

bool test_socket_address(void) {
	static const Address addresses[] = {
		{ "localhost:80", "localhost", "80", "localhost:80" },
		{ "127.0.0.1:80/7", "127.0.0.1", "80/7", "127.0.0.1:80/7" },
		{ "localhost", "localhost", NULL, "localhost" },
		{ "", "", NULL, "" },
		{ ":80", "", "80", ":80" },
		{ "host:", "host", "", "host:" },
		{ "[::1]:80", "::1", "80", "[::1]:80" },
		{ "[fe80::1%eth0]:80:key", "fe80::1%eth0", "80:key", "[fe80::1%eth0]:80:key" },
		{ "[::1]", "::1", NULL, "[::1]" },
		{ "[127.0.0.1]:80", "127.0.0.1", "80", "127.0.0.1:80" },
		{ "[::1", "[", ":1", "[::1" },
		{ "[::1]x:80", "[", ":1]x:80", "[::1]x:80" },
		{ "[]:1", "", "1", ":1" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(addresses); i++) {
		const Address *expect = &addresses[i];
		char *text = rz_str_dup(expect->address);
		char *host = text;
		char *port = rz_socket_split_address(&host);
		mu_assert_streq(host, expect->host, expect->address);
		mu_assert_nullable_streq(port, expect->port, expect->address);
		char *joined = rz_socket_join_address(host, port);
		mu_assert_streq_free(joined, expect->joined, expect->address);
		free(text);
	}
	mu_end;
}

bool test_socket_tcp() {
	char port[16];

	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	mu_assert_notnull(sock, "rz_socket_new()");
	bool succ = listen_on_free_port(sock, port);
	mu_assert_true(succ, "rz_socket_listen()");

	RzThread *th = rz_th_new(ping_back_th, port);

	RzSocket *ch = rz_socket_accept(sock);
	mu_assert_notnull(ch, "accept");
	char buf[6] = { 0 };
	int r = rz_socket_read_block(ch, (ut8 *)buf, sizeof(buf));
	mu_assert_eq(r, sizeof(buf) - 1, "read");
	mu_assert_streq(buf, "hello", "read contents");
	rz_socket_close(ch);
	rz_socket_free(ch);

	rz_socket_close(sock);
	rz_socket_free(sock);

	rz_th_wait(th);
	mu_assert_notnull(rz_th_get_retv(th), "ping back");
	rz_th_free(th);
	mu_end;
}

bool test_stop_pipe_nostop() {
	char port[16];

	RzStopPipe *sp = rz_stop_pipe_new();
	mu_assert_notnull(sp, "rz_stop_pipe_new()");

	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	mu_assert_notnull(sock, "rz_socket_new()");
	bool succ = listen_on_free_port(sock, port);
	mu_assert_true(succ, "rz_socket_listen()");

	RzThread *th = rz_th_new(ping_back_th, port);

	RzStopPipeSelectResult spr = rz_stop_pipe_select_single(sp, sock, false, UT64_MAX);
	mu_assert_eq(spr, RZ_STOP_PIPE_SOCKET_READY, "stop pipe select");

	RzSocket *ch = rz_socket_accept(sock);
	mu_assert_notnull(ch, "accept");
	char buf[6] = { 0 };
	int r_sz = 0;
	while (r_sz < sizeof(buf) - 1) {
		spr = rz_stop_pipe_select_single(sp, ch, false, UT64_MAX);
		mu_assert_eq(spr, RZ_STOP_PIPE_SOCKET_READY, "stop pipe select");
		int r = rz_socket_read(ch, (ut8 *)buf + r_sz, sizeof(buf));
		if (r <= 0) {
			break;
		}
		r_sz += r;
	}
	mu_assert_eq(r_sz, sizeof(buf) - 1, "read");
	mu_assert_streq(buf, "hello", "read contents");
	rz_socket_close(ch);
	rz_socket_free(ch);

	rz_socket_close(sock);
	rz_socket_free(sock);

	rz_th_wait(th);
	mu_assert_notnull(rz_th_get_retv(th), "ping back");
	rz_th_free(th);

	rz_stop_pipe_free(sp);
	mu_end;
}

bool test_stop_pipe_stop() {
	char port[16];

	RzStopPipe *sp = rz_stop_pipe_new();
	mu_assert_notnull(sp, "rz_stop_pipe_new()");

	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	mu_assert_notnull(sock, "rz_socket_new()");
	bool succ = listen_on_free_port(sock, port);
	mu_assert_true(succ, "rz_socket_listen()");

	rz_stop_pipe_stop(sp);

	RzStopPipeSelectResult spr = rz_stop_pipe_select_single(sp, sock, false, UT64_MAX);
	mu_assert_eq(spr, RZ_STOP_PIPE_STOPPED, "stop pipe select");

	rz_socket_close(sock);
	rz_socket_free(sock);
	rz_stop_pipe_free(sp);
	mu_end;
}

bool test_stop_pipe_timeout() {
	char port[16];

	RzStopPipe *sp = rz_stop_pipe_new();
	mu_assert_notnull(sp, "rz_stop_pipe_new()");

	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	mu_assert_notnull(sock, "rz_socket_new()");
	bool succ = listen_on_free_port(sock, port);
	mu_assert_true(succ, "rz_socket_listen()");

	RzStopPipeSelectResult spr = rz_stop_pipe_select_single(sp, sock, false, 10);
	mu_assert_eq(spr, RZ_STOP_PIPE_TIMEOUT, "stop pipe select");

	rz_socket_close(sock);
	rz_socket_free(sock);
	rz_stop_pipe_free(sp);
	mu_end;
}

#define USE_PERTURBATOR !__WINDOWS__

#if USE_PERTURBATOR
/*
 * Run a thread that will spam our test process with (caught) signals,
 * so EINTRs are very likely to occur and we can test for them.
 */
static pid_t my_pid;
static bool perturbator_stop = false;
static RzThreadLock *perturbator_stop_lock;

static void *perturbator_th(void *user) {
	while (true) {
		rz_th_lock_enter(perturbator_stop_lock);
		bool stop = perturbator_stop;
		rz_th_lock_leave(perturbator_stop_lock);
		if (stop) {
			break;
		}
		kill(my_pid, SIGUSR1);
		usleep(20);
	}
	return NULL;
}

static void signal_handler(int sig) {}
#endif

#if __UNIX__
#include <termios.h>
#include <sys/resource.h>
#include <sys/stat.h>

#if __linux__
#include <dlfcn.h>
#include <sys/syscall.h>

static bool kill_all_requested = false;

// Overrides the function of libc, so that a test which kills every process only fails.
int kill(pid_t pid, int sig) {
	if (pid <= 0) {
		kill_all_requested = true;
		errno = EPERM;
		return -1;
	}
	return syscall(SYS_kill, pid, sig);
}
#endif

static void make_socket_pair(RzSocket **a, RzSocket **b) {
	int fds[2] = { -1, -1 };
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
		perror("socketpair");
	}
	*a = rz_socket_new_from_fd(fds[0]);
	*b = rz_socket_new_from_fd(fds[1]);
}

// Create a socket on address and a free port, and write the port to the string.
static int bind_free_port(int type, const char *address, char port[16]) {
	int fd = socket(AF_INET, type, 0);
	struct sockaddr_in sa = { 0 };
	socklen_t sl = sizeof(sa);
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = inet_addr(address);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) {
		perror("bind");
	}
	snprintf(port, 16, "%d", ntohs(sa.sin_port));
	return fd;
}

static int lowest_free_fd(void) {
	int fd = dup(0);
	close(fd);
	return fd;
}

static bool is_open(int fd) {
	return fcntl(fd, F_GETFD) != -1;
}

static off_t file_size(const char *path) {
	struct stat st;
	return stat(path, &st) == 0 ? st.st_size : -1;
}

#define LONG_WRITE_SIZE (1024 * 1024)

static void *slow_reader_th(void *user) {
	ut8 *buf = malloc(LONG_WRITE_SIZE);
	rz_sys_usleep(50000);
	int r = rz_socket_read_block(user, buf, LONG_WRITE_SIZE);
	free(buf);
	return (void *)(size_t)(r == LONG_WRITE_SIZE);
}

// These tests are only run while signals interrupt the calls
static bool test_socket_write_interrupted(void) {
	RzSocket *a, *b;
	make_socket_pair(&a, &b);
	RzThread *th = rz_th_new(slow_reader_th, b);
	ut8 *data = calloc(1, LONG_WRITE_SIZE);
	int written = rz_socket_write(a, data, LONG_WRITE_SIZE);
	rz_socket_close(a);
	rz_th_wait(th);
	mu_assert_eq(written, LONG_WRITE_SIZE, "write while interrupted by signals");
	mu_assert_notnull(rz_th_get_retv(th), "everything arrived");
	rz_th_free(th);
	free(data);
	rz_socket_free(a);
	rz_socket_free(b);
	mu_end;
}

static void *slow_reply_th(void *user) {
	rz_sys_usleep(20000);
	(void)!write(*(int *)user, "hello", 6);
	return NULL;
}

// Open the pipe like a program which was started by rzpipe_open().
// Data which is written to it can be read from *commands, *replies is for the answers.
static RzPipe *open_inherited_pipe(int *commands, int *replies) {
	int c[2], r[2];
	if (rz_sys_pipe(c, true) || rz_sys_pipe(r, true)) {
		return NULL;
	}
	char number[16];
	rz_sys_setenv("RZ_PIPE_OUT", rz_strf(number, "%d", c[1]));
	rz_sys_setenv("RZ_PIPE_IN", rz_strf(number, "%d", r[0]));
	RzPipe *rzp = rzpipe_open(NULL);
	rz_sys_setenv("RZ_PIPE_OUT", NULL);
	rz_sys_setenv("RZ_PIPE_IN", NULL);
	*commands = c[0];
	*replies = r[1];
	return rzp;
}

static bool test_rzpipe_read_interrupted(void) {
	int commands, replies;
	RzPipe *rzp = open_inherited_pipe(&commands, &replies);
	mu_assert_notnull(rzp, "open");
	RzThread *th = rz_th_new(slow_reply_th, &replies);
	char *reply = rzpipe_cmd(rzp, "?");
	rz_th_wait(th);
	rz_th_free(th);
	mu_assert_streq_free(reply, "hello", "reply while interrupted by signals");
	rzpipe_close(rzp);
	close(commands);
	close(replies);
	mu_end;
}

static bool test_socket_proc_close_interrupted(void) {
	char *args[] = { "/bin/cat", NULL };
	for (int i = 0; i < 20; i++) {
		RzSocketProc *proc = rz_socket_proc_open(args);
		mu_assert_notnull(proc, "open");
		rz_socket_proc_close(proc);
		int status, pid = waitpid(proc->pid, &status, WNOHANG);
		close(proc->fd1[0]);
		free(proc);
		mu_assert_eq(pid, -1, "process was waited for");
	}
	mu_end;
}

static bool test_socket_write_length(void) {
	RzSocket *a, *b;
	make_socket_pair(&a, &b);
	ut8 data[4000] = { 0 }, received[4000];
	data[3999] = 0x42;
	mu_assert_eq(rz_socket_write(a, data, sizeof(data)), sizeof(data), "length of all parts");
	mu_assert_eq(rz_socket_read_block(b, received, sizeof(received)), sizeof(received), "read");
	mu_assert_memeq(received, data, sizeof(data), "contents");
	mu_assert_eq(rz_socket_write(a, data, 1500), 1500, "one part");
	mu_assert_eq(rz_socket_write(a, data, 0), 0, "nothing");
	rz_socket_free(a);
	mu_assert_eq(rz_socket_write(b, data, 1), -1, "peer is closed");
	rz_socket_free(b);
	mu_end;
}

static bool test_socket_gets(void) {
	RzSocket *a, *b;
	make_socket_pair(&a, &b);
	rz_socket_puts(a, "ab\r\nabcdefgh\nxy");
	rz_socket_close(a);
	char buf[8];
	memset(buf, 'G', sizeof(buf));
	mu_assert_eq(rz_socket_gets(b, buf, 5), 2, "carriage return");
	mu_assert_streq(buf, "ab", "carriage return");
	mu_assert_eq(rz_socket_gets(b, buf, 5), 0, "newline");
	mu_assert_streq(buf, "", "newline");
	mu_assert_eq(rz_socket_gets(b, buf, 5), 4, "long line");
	mu_assert_streq(buf, "abcd", "long line");
	mu_assert_eq(buf[5], 'G', "end of the buffer");
	mu_assert_eq(rz_socket_gets(b, buf, 5), 4, "rest of the line");
	mu_assert_streq(buf, "efgh", "rest of the line");
	mu_assert_eq(rz_socket_gets(b, buf, 5), 0, "end of the line");
	memset(buf, 'G', sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = 0;
	mu_assert_eq(rz_socket_gets(b, buf, 5), 2, "line without an end");
	mu_assert_streq(buf, "xy", "line without an end");
	mu_assert_eq(rz_socket_gets(b, buf, 5), -1, "no more data");
	rz_socket_free(a);
	rz_socket_free(b);
	mu_end;
}

static bool test_socket_slurp(void) {
	RzSocket *a, *b;
	make_socket_pair(&a, &b);
	ut8 data[5000];
	for (size_t i = 0; i < sizeof(data); i++) {
		data[i] = i;
	}
	rz_socket_write(a, data, sizeof(data));
	rz_socket_close(a);
	int len = 0;
	ut8 *received = rz_socket_slurp(b, &len);
	mu_assert_eq(len, sizeof(data), "length");
	mu_assert_memeq(received, data, sizeof(data), "contents");
	free(received);
	mu_assert_null(rz_socket_slurp(b, &len), "no more data");
	mu_assert_eq(len, 0, "no more data");
	rz_socket_free(a);
	rz_socket_free(b);
	mu_end;
}

static bool test_socket_unix(void) {
	char *dir = rz_file_tmpdir();
	char path[1024], truncated[1024];
	int len = snprintf(path, sizeof(path), "%s/rz_socket_%d_", dir, getpid());
	free(dir);

	RzSocket *sock = rz_socket_new(false);
	mu_assert_false(rz_socket_connect_unix(sock, path), "connect to a missing file");
	rz_socket_free(sock);

	RzSocket *server = rz_socket_new(false);
	server->proto = RZ_SOCKET_PROTO_UNIX;
	mu_assert_true(rz_socket_listen(server, path, NULL), "listen");
	RzSocket *client = rz_socket_new(false);
	mu_assert_true(rz_socket_connect_unix(client, path), "connect");
	RzSocket *peer = rz_socket_accept_timeout(server, 5);
	mu_assert_notnull(peer, "accept");
	mu_assert_true(rz_socket_is_connected(client), "is connected");
	mu_assert_eq(rz_socket_ready(peer, 0, 0), 0, "nothing to read");
	rz_socket_printf(client, "%s %d\n", "answer", 42);
	mu_assert_eq(rz_socket_ready(peer, 5, 0), 1, "ready");
	char line[32];
	mu_assert_eq(rz_socket_gets(peer, line, sizeof(line)), 9, "read");
	mu_assert_streq(line, "answer 42", "contents");
	rz_socket_free(peer);
	rz_socket_free(client);
	rz_socket_free(server);
	unlink(path);

	// The address of a socket has no space for it
	const int max_len = sizeof(((struct sockaddr_un *)NULL)->sun_path) - 1;
	mu_assert_true(len < max_len, "directory for temporary files");
	memset(path + len, 'a', 200);
	path[len + 200] = 0;
	rz_str_ncpy(truncated, path, max_len + 1);
	mu_assert_true(rz_file_dump(truncated, (const ut8 *)"x", 1, false), "file");
	server = rz_socket_new(false);
	server->proto = RZ_SOCKET_PROTO_UNIX;
	mu_assert_false(rz_socket_listen(server, path, NULL), "path is too long");
	rz_socket_free(server);
	client = rz_socket_new(false);
	mu_assert_false(rz_socket_connect_unix(client, path), "path is too long");
	rz_socket_free(client);
	mu_assert_eq(file_size(truncated), 1, "other file is not replaced");
	unlink(truncated);
	mu_end;
}

static bool test_socket_failure_closes_once(void) {
	char port[16];
	int used = bind_free_port(SOCK_STREAM, "127.0.0.1", port);
	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	int fd = lowest_free_fd();
	mu_assert_false(rz_socket_listen(sock, port, NULL), "listen on a used port");
	int other = dup(0);
	mu_assert_eq(other, fd, "socket was closed");
	rz_socket_free(sock);
	mu_assert_true(is_open(other), "listen: file of another owner");
	close(used);

	used = bind_free_port(SOCK_DGRAM, "127.0.0.1", port);
	sock = rz_socket_new(false);
	sock->local = true;
	sock->port = atoi(port);
	mu_assert_false(rz_socket_connect_udp(sock, "127.0.0.1", port, 1), "connect from a used port");
	mu_assert_false(is_open(sock->fd) && sock->fd != -1, "socket was closed");
	int another = dup(0);
	rz_socket_free(sock);
	mu_assert_true(is_open(another), "connect: file of another owner");
	close(used);
	close(another);

	RzSocket *a, *b;
	make_socket_pair(&a, &b);
	mu_assert_eq(rz_socket_close_fd(a), 0, "close_fd");
	another = dup(0);
	rz_socket_free(a);
	mu_assert_true(is_open(another), "close_fd: file of another owner");
	rz_socket_free(b);
	close(another);
	close(other);
	mu_end;
}

static bool test_socket_udp(void) {
	char port[16];
	int peer = bind_free_port(SOCK_DGRAM, "127.0.0.1", port);
	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	mu_assert_true(rz_socket_connect_udp(sock, "127.0.0.1", port, 1), "connect to a peer on the same host");
	mu_assert_eq(rz_socket_write(sock, "ping", 4), 4, "write");
	char buf[8] = { 0 };
	struct sockaddr_in sa;
	socklen_t sl = sizeof(sa);
	mu_assert_eq(recvfrom(peer, buf, sizeof(buf), 0, (struct sockaddr *)&sa, &sl), 4, "received");
	mu_assert_eq(sendto(peer, "answer", 6, 0, (struct sockaddr *)&sa, sl), 6, "answer");
	mu_assert_eq(rz_socket_read_block(sock, (ut8 *)buf, 6), 6, "answer received");
	mu_assert_streq(buf, "answer", "contents");
	rz_socket_free(sock);
	close(peer);
	mu_end;
}

static bool test_socket_udp_ipv6(void) {
	int peer = socket(AF_INET6, SOCK_DGRAM, 0);
	struct sockaddr_in6 address = { 0 };
	address.sin6_family = AF_INET6;
	address.sin6_addr = in6addr_loopback;
	if (peer < 0 || bind(peer, (struct sockaddr *)&address, sizeof(address)) < 0) {
		// This system has no IPv6
		close(peer);
		mu_end;
	}
	socklen_t length = sizeof(address);
	mu_assert_eq(getsockname(peer, (struct sockaddr *)&address, &length), 0, "getsockname");
	char port[16];
	snprintf(port, sizeof(port), "%d", ntohs(address.sin6_port));
	int local_port = 0;
	// First with a port which the system chooses, then with the same one from the options
	for (int i = 0; i < 2; i++) {
		RzSocket *sock = rz_socket_new(false);
		sock->local = true;
		sock->port = local_port;
		mu_assert_true(rz_socket_connect_udp(sock, "::1", port, 1), "connect");
		mu_assert_eq(rz_socket_write(sock, "ping", 4), 4, "write");
		char buf[8] = { 0 };
		struct sockaddr_in6 sender;
		length = sizeof(sender);
		mu_assert_eq(recvfrom(peer, buf, sizeof(buf), 0, (struct sockaddr *)&sender, &length), 4, "received");
		mu_assert_streq(buf, "ping", "contents");
		if (local_port) {
			mu_assert_eq(ntohs(sender.sin6_port), local_port, "local port");
		}
		local_port = ntohs(sender.sin6_port);
		mu_assert_eq(sendto(peer, "answer", 6, 0, (struct sockaddr *)&sender, length), 6, "answer");
		mu_assert_eq(rz_socket_read_block(sock, (ut8 *)buf, 6), 6, "answer received");
		mu_assert_streq(buf, "answer", "contents of the answer");
		rz_socket_free(sock);
	}
	close(peer);
	mu_end;
}

#if __linux__
// Only Linux has more than one loopback address by default
static bool test_socket_udp_local_port(void) {
	char port[16];
	int peer = bind_free_port(SOCK_DGRAM, "127.0.0.2", port);
	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	sock->port = atoi(port);
	mu_assert_true(rz_socket_connect_udp(sock, "127.0.0.2", port, 1), "connect");
	struct sockaddr_in sa;
	socklen_t sl = sizeof(sa);
	mu_assert_eq(getsockname(sock->fd, (struct sockaddr *)&sa, &sl), 0, "getsockname");
	mu_assert_eq(ntohs(sa.sin_port), sock->port, "local port");
	mu_assert_false(fcntl(sock->fd, F_GETFL) & O_NONBLOCK, "blocking mode");
	mu_assert_eq(rz_socket_write(sock, "ping", 4), 4, "write");
	char buf[8] = { 0 };
	mu_assert_eq(recv(peer, buf, sizeof(buf), 0), 4, "received");
	mu_assert_streq(buf, "ping", "contents");
	rz_socket_free(sock);
	close(peer);
	mu_end;
}
#endif

static void *slow_accept_th(void *user) {
	int fd = *(int *)user;
	rz_sys_usleep(200000);
	struct pollfd p = { .fd = fd, .events = POLLIN };
	while (poll(&p, 1, 5000) == 1) {
		int peer = accept(fd, NULL, NULL);
		char c;
		// The connection of the test is the only one with data
		bool stop = recv(peer, &c, 1, MSG_DONTWAIT) == 1 || (poll(&(struct pollfd){ .fd = peer, .events = POLLIN }, 1, 200) == 1 && recv(peer, &c, 1, MSG_DONTWAIT) == 1);
		close(peer);
		if (stop) {
			return (void *)(size_t)1;
		}
	}
	return NULL;
}

// The number of microseconds of the timeout does not fit into 32 bits, and its low bits are only 33 ms.
static bool test_socket_connect_long_timeout(void) {
	char port[16];
	int server = bind_free_port(SOCK_STREAM, "127.0.0.1", port);
	mu_assert_eq(listen(server, 0), 0, "listen");
	struct sockaddr_in sa;
	socklen_t sl = sizeof(sa);
	getsockname(server, (struct sockaddr *)&sa, &sl);
	// Fill the queue of the server
	int clients[8], count = 0;
	bool is_full = false;
	while (!is_full && count < 8) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		fcntl(fd, F_SETFL, O_NONBLOCK);
		clients[count++] = fd;
		struct pollfd p = { .fd = fd, .events = POLLOUT };
		is_full = connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 && poll(&p, 1, 100) == 0;
	}
	mu_assert_true(is_full, "queue is full");
	close(clients[--count]);

	RzThread *th = rz_th_new(slow_accept_th, &server);
	RzSocket *sock = rz_socket_new(false);
	bool connected = rz_socket_connect_tcp(sock, "127.0.0.1", port, 4295);
	if (connected) {
		rz_socket_write(sock, "x", 1);
	}
	rz_socket_free(sock);
	while (count > 0) {
		close(clients[--count]);
	}
	rz_th_wait(th);
	rz_th_free(th);
	close(server);
	mu_assert_true(connected, "connect");
	mu_end;
}

static bool test_socket_large_fd(void) {
	struct rlimit limit, larger;
	getrlimit(RLIMIT_NOFILE, &limit);
	larger = limit;
	if (larger.rlim_cur < FD_SETSIZE + 100) {
		larger.rlim_cur = FD_SETSIZE + 100;
	}
	mu_assert_eq(setrlimit(RLIMIT_NOFILE, &larger), 0, "setrlimit");
	RzSocket *a, *b;
	make_socket_pair(&a, &b);
	int fd = fcntl(a->fd, F_DUPFD, FD_SETSIZE + 64);
	mu_assert_true(fd >= FD_SETSIZE + 64, "large number");
	close(a->fd);
	a->fd = fd;
	RzStopPipe *sp = rz_stop_pipe_new();
	mu_assert_eq(rz_socket_ready(a, 0, 0), -1, "ready");
	mu_assert_null(rz_socket_accept_timeout(a, 0), "accept");
	mu_assert_eq(rz_stop_pipe_select_single(sp, a, false, 0), RZ_STOP_PIPE_ERROR, "stop pipe for reading");
	mu_assert_eq(rz_stop_pipe_select_single(sp, a, true, 0), RZ_STOP_PIPE_ERROR, "stop pipe for writing");
	mu_assert_eq(rz_socket_write(a, "x", 1), 1, "write");
	rz_stop_pipe_free(sp);
	rz_socket_free(a);
	rz_socket_free(b);
	setrlimit(RLIMIT_NOFILE, &limit);
	mu_end;
}

static void *slow_stop_th(void *user) {
	rz_sys_usleep(20000);
	rz_stop_pipe_stop(user);
	return NULL;
}

static bool test_stop_pipe_long_timeout(void) {
	RzSocket *a, *b;
	make_socket_pair(&a, &b);
	const ut64 timeouts[] = { UT64_MAX - 1, UT64_MAX / 1000 + 1, UT64_MAX / 1000 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(timeouts); i++) {
		RzStopPipe *sp = rz_stop_pipe_new();
		RzThread *th = rz_th_new(slow_stop_th, sp);
		RzStopPipeSelectResult r = rz_stop_pipe_select_single(sp, a, false, timeouts[i]);
		rz_th_wait(th);
		rz_th_free(th);
		rz_stop_pipe_free(sp);
		mu_assert_eq(r, RZ_STOP_PIPE_STOPPED, "wait until it is stopped");
	}
	rz_socket_free(a);
	rz_socket_free(b);
	mu_end;
}

static bool test_socket_serial(void) {
	int master = posix_openpt(O_RDWR | O_NOCTTY);
	mu_assert_true(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0, "terminal");
	RzSocket *sock = rz_socket_new(false);
	// Nothing can exist below a file which is not a directory
	mu_assert_eq(rz_socket_connect_serial(sock, "/dev/null/missing", 9600, 0), -1, "missing file");
	const struct {
		int speed;
		speed_t expected;
	} speeds[] = { { 115200, B115200 }, { 0, B9600 }, { 19200, B19200 }, { 50, B50 } };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(speeds); i++) {
		int fd = rz_socket_connect_serial(sock, ptsname(master), speeds[i].speed, 1);
		mu_assert_true(fd >= 0, "connect");
		mu_assert_eq(sock->fd, fd, "file descriptor");
		struct termios tty;
		mu_assert_eq(tcgetattr(fd, &tty), 0, "attributes");
		mu_assert_eq(cfgetospeed(&tty), speeds[i].expected, "speed");
		mu_assert_eq(tty.c_lflag & (ICANON | ECHO | ISIG), 0, "raw mode");
		mu_assert_eq(rz_socket_write(sock, "ping", 4), 4, "write");
		char buf[8] = { 0 };
		mu_assert_eq(read(master, buf, sizeof(buf)), 4, "written");
		mu_assert_streq(buf, "ping", "written contents");
		mu_assert_eq(write(master, "pong\n", 5), 5, "answer");
		mu_assert_eq(rz_socket_gets(sock, buf, sizeof(buf)), 4, "read");
		mu_assert_streq(buf, "pong", "contents");
		if (i + 1 < RZ_ARRAY_SIZE(speeds)) {
			close(fd);
		}
	}
	rz_socket_free(sock);
	close(master);
	mu_end;
}

static bool test_socket_proc(void) {
	char *args[] = { "/bin/cat", NULL };
	RzSocketProc *proc = rz_socket_proc_open(args);
	mu_assert_notnull(proc, "open");
	mu_assert_eq(rz_socket_proc_write(proc, "hello\n", 6), 6, "write");
	char buf[32];
	mu_assert_eq(rz_socket_proc_gets(proc, buf, sizeof(buf)), 5, "gets");
	mu_assert_streq(buf, "hello", "gets");
	rz_socket_proc_printf(proc, "%d %s", 42, "answer");
	mu_assert_eq(rz_socket_proc_ready(proc, 5, 0), 1, "ready");
	mu_assert_eq(rz_socket_proc_read(proc, (ut8 *)buf, sizeof(buf)), 9, "read");
	buf[9] = 0;
	mu_assert_streq(buf, "42 answer", "read");
	mu_assert_eq(rz_socket_proc_ready(proc, 0, 0), 0, "nothing to read");
	rz_socket_proc_close(proc);
	close(proc->fd1[0]);
	free(proc);
	mu_end;
}

static bool test_socket_proc_failure(void) {
	// The buffered data must only be written once if the child process fails
	char *path = NULL;
	int tmp = rz_file_mkstemp("socket", &path);
	mu_assert_neq(tmp, -1, "temporary file");
	close(tmp);
	FILE *f = fopen(path, "wb");
	fputc('x', f);
	char *args[] = { "/nonexistent", NULL };
	RzSocketProc *proc = rz_socket_proc_open(args);
	mu_assert_notnull(proc, "open");
	rz_sys_usleep(300000);
	rz_socket_proc_close(proc);
	close(proc->fd1[0]);
	free(proc);
	fclose(f);
	mu_assert_eq(file_size(path), 1, "buffered data");
	unlink(path);
	free(path);

	// The first pipe must be closed if there is no second one
	struct rlimit limit, smaller;
	getrlimit(RLIMIT_NOFILE, &limit);
	int fd = lowest_free_fd();
	smaller = limit;
	smaller.rlim_cur = fd + 2;
	mu_assert_eq(setrlimit(RLIMIT_NOFILE, &smaller), 0, "setrlimit");
	proc = rz_socket_proc_open(args);
	setrlimit(RLIMIT_NOFILE, &limit);
	mu_assert_null(proc, "no second pipe");
	mu_assert_eq(lowest_free_fd(), fd, "first pipe was closed");
#if __linux__
	// The number of the process after fork() failed
	RzSocketProc none = { .fd0 = { -1, -1 }, .fd1 = { -1, -1 }, .pid = -1 };
	kill_all_requested = false;
	rz_socket_proc_close(&none);
	mu_assert_false(kill_all_requested, "other processes were not killed");
#endif
	mu_end;
}

static bool test_rzpipe_inherited(void) {
	int commands, replies;
	RzPipe *rzp = open_inherited_pipe(&commands, &replies);
	mu_assert_notnull(rzp, "open");
	mu_assert_eq(write(replies, "one\0two", 8), 8, "replies");
	mu_assert_streq_free(rzpipe_cmd(rzp, "first"), "one", "first reply");
	mu_assert_streq_free(rzpipe_cmdf(rzp, "%s", "second"), "two", "second reply");
	char buf[2048];
	mu_assert_eq(read(commands, buf, sizeof(buf)), 15, "commands");
	mu_assert_memeq((ut8 *)buf, (ut8 *)"first\n\0second\n\0", 15, "commands");
	for (int len = 1021; len < 1027; len++) {
		mu_assert_eq(write(replies, "", 1), 1, "reply");
		mu_assert_streq_free(rzpipe_cmdf(rzp, "%0*d", len, 7), "", "reply");
		mu_assert_eq(read(commands, buf, sizeof(buf)), len + 2, "length of the command");
		mu_assert_eq(buf[len - 1], '7', "end of the command");
	}
	errno = 0;
	rzpipe_close(rzp);
	mu_assert_neq(errno, EBADF, "every file is closed once");
	close(commands);
	close(replies);
	mu_assert_null(rzpipe_open(NULL), "not started by rzpipe_open");
	mu_end;
}

static bool test_rzpipe_spawn(void) {
	RzPipe *rzp = rzpipe_open("printf '\\000'; tr '\\n' '!' 2>/dev/null");
	mu_assert_notnull(rzp, "open");
	mu_assert_eq(rzpipe_write(rzp, "hello"), 1, "write");
	rz_sys_pipe_close(rzp->input[1]);
	rzp->input[1] = -1;
	mu_assert_streq_free(rzpipe_read(rzp), "hello!", "output");
	rzpipe_close(rzp);

	mu_assert_null(rzpipe_open("true"), "command does not start the connection");

	char *path = NULL;
	int tmp = rz_file_mkstemp("rzpipe", &path);
	mu_assert_neq(tmp, -1, "temporary file");
	close(tmp);
	FILE *f = fopen(path, "wb");
	fputc('x', f);
	rzp = rzpipe_open("printf '\\000'");
	mu_assert_notnull(rzp, "open");
	rz_sys_usleep(300000);
	rzpipe_close(rzp);
	fclose(f);
	mu_assert_eq(file_size(path), 1, "buffered data is only written once");
	unlink(path);
	free(path);
	mu_end;
}

static bool test_rzpipe_open_dl(void) {
	RzPipe *rzp = rzpipe_open_dl("/nonexistent/library");
	mu_assert_null(rzp, "library does not exist");
#if __GLIBC__
	const char *library = "libBrokenLocale.so.1";
	mu_assert_null(rzpipe_open_dl(library), "library without the functions");
	mu_assert_null(dlopen(library, RTLD_NOW | RTLD_NOLOAD), "library was closed");
#endif
	mu_end;
}
#endif

static char *echo_cmdstr(void *core, const char *cmd) {
	return rz_str_newf("%s:%s", (const char *)core, cmd);
}

static bool test_rzpipe_corebind(void) {
	RzCoreBind bind = { .core = "core", .cmdstr = echo_cmdstr };
	RzPipe *rzp = rzpipe_open_corebind(&bind);
	mu_assert_notnull(rzp, "open");
	mu_assert_streq_free(rzpipe_cmd(rzp, "?"), "core:?", "command");
	mu_assert_streq_free(rzpipe_cmdf(rzp, "%d", 7), "core:7", "formatted command");
	rzpipe_close(rzp);
	mu_end;
}

// The Odin version has the same layouts
static bool test_socket_layout(void) {
#if __UNIX__ && !HAVE_LIB_SSL
	mu_assert_eq(rz_offsetof(RzSocket, fd), 0, "fd");
	mu_assert_eq(rz_offsetof(RzSocket, is_ssl), 4, "is_ssl");
	mu_assert_eq(rz_offsetof(RzSocket, proto), 8, "proto");
	mu_assert_eq(rz_offsetof(RzSocket, local), 12, "local");
	mu_assert_eq(rz_offsetof(RzSocket, port), 16, "port");
	mu_assert_eq(rz_offsetof(RzSocket, sa), 20, "sa");
	mu_assert_eq(sizeof(RzSocket), 36, "RzSocket");
	mu_assert_eq(rz_offsetof(RzPipe, input), 4, "input");
	mu_assert_eq(rz_offsetof(RzPipe, output), 12, "output");
	mu_assert_eq(rz_offsetof(RzPipe, coreb), 16 + sizeof(void *), "coreb");
	mu_assert_eq(sizeof(RzCoreBind), 27 * sizeof(void *), "RzCoreBind");
	mu_assert_eq(rz_offsetof(RzCoreBind, cmdstr), 3 * sizeof(void *), "cmdstr");
#endif
	mu_assert_eq(rz_offsetof(RzSocketProc, fd1), 8, "fd1");
	mu_assert_eq(rz_offsetof(RzSocketProc, pid), 16, "pid");
	mu_assert_eq(sizeof(RzSocketProc), 20, "RzSocketProc");
	mu_end;
}

static bool test_socket_http_layout(void) {
	const size_t word = sizeof(void *);
	mu_assert_eq(offsetof(RzSocketHTTPOptions, timeout), word + 4, "timeout");
	mu_assert_eq(offsetof(RzSocketHTTPOptions, httpauth), word + 8, "httpauth");
	mu_assert_eq(offsetof(RzSocketHTTPOptions, breaked), word + 9, "breaked");
	mu_assert_eq(offsetof(RzSocketHTTPRequest, path), word, "path");
	mu_assert_eq(offsetof(RzSocketHTTPRequest, data), 6 * word, "data");
	mu_assert_eq(offsetof(RzSocketHTTPRequest, data_length), 7 * word, "data_length");
	mu_assert_eq(offsetof(RzSocketHTTPRequest, auth), 7 * word + 4, "auth");
	mu_assert_eq(sizeof(RzSocketHTTPRequest), 8 * word, "size");
	mu_end;
}

/**
 * A server which sends one fixed response to each connection.
 */
typedef struct {
	RzSocket *sock;
	const char *responses[8]; ///< the last one is NULL
	size_t sizes[8]; ///< 0 for strlen()
	char request[4096]; ///< the last one
} FixedServer;

static void *fixed_server_th(void *user) {
	FixedServer *server = user;
	for (int i = 0; server->responses[i]; i++) {
		RzSocket *client = rz_socket_accept_timeout(server->sock, 10);
		if (!client) {
			break;
		}
		rz_socket_block_time(client, true, 1, 0);
		size_t size = 0;
		// The request is sent as a whole, its data in another packet
		while (size < sizeof(server->request) - 1 && rz_socket_ready(client, size ? 0 : 5, 50000) == 1) {
			int r = rz_socket_read(client, (ut8 *)server->request + size, sizeof(server->request) - 1 - size);
			if (r < 1) {
				break;
			}
			size += r;
		}
		server->request[size] = 0;
		const char *response = server->responses[i];
		rz_socket_write(client, (void *)response, server->sizes[i] ? server->sizes[i] : strlen(response));
		rz_socket_free(client);
	}
	return NULL;
}

static RzThread *fixed_server_start(FixedServer *server) {
	server->sock = rz_socket_new(false);
	server->sock->local = true;
	return rz_socket_listen(server->sock, "22591", NULL) ? rz_th_new(fixed_server_th, server) : NULL;
}

static void fixed_server_stop(FixedServer *server, RzThread *th) {
	rz_th_wait(th);
	rz_th_free(th);
	rz_socket_free(server->sock);
}

#define TEST_URL "http://127.0.0.1:22591"

#if !__WINDOWS__
// WinInet is used on Windows, which handles responses in its own way
static bool check_http_get(const char *url, const char *response, const char *expected, int expected_code) {
	FixedServer server = { .responses = { response } };
	RzThread *th = fixed_server_start(&server);
	mu_assert_notnull(th, "listen");
	int code = -1, len = -1;
	char *body = rz_socket_http_get(url, &code, &len);
	fixed_server_stop(&server, th);
	mu_assert_streq_free(body, expected, "body");
	mu_assert_eq(len, expected ? strlen(expected) : 0, "length");
	mu_assert_eq(code, expected_code, "status");
	mu_end;
}

static bool test_socket_http_get(void) {
	mu_assert_true(check_http_get(TEST_URL, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody and more", "body", 200), "limited by the length");
	mu_assert_true(check_http_get(TEST_URL "/", "HTTP/1.0 404 no\n\nno length", "no length", 404), "no length");
	mu_assert_true(check_http_get(TEST_URL, "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\nshort", "short", 200), "shorter than the length");
	mu_assert_true(check_http_get(TEST_URL, "HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nbody", "", 200), "negative length");
	mu_assert_true(check_http_get(TEST_URL, "HTTP/1.1 200 OK\r\nX-Content-Length: 1\r\ncontent-length:3\r\n\r\nbody", "bod", 200), "names of headers");
	mu_assert_true(check_http_get(TEST_URL, "HTTP/1.1 200 OK\r\nContent-Location: /a\r\nX: y\r\n\r\nbody", "body", 200), "no redirect");
	mu_assert_true(check_http_get(TEST_URL, "HTTP/1.1 200 OK\r\n", NULL, 0), "no end of the headers");
	mu_assert_null(rz_socket_http_get("127.0.0.1", NULL, NULL), "no protocol");
	mu_end;
}

static bool test_socket_http_get_large(void) {
	FixedServer server = { 0 };
	const char *header = "HTTP/1.0 200 OK\r\n\r\n";
	const size_t size = 30000;
	char *response = malloc(size);
	memset(response, 'x', size);
	memcpy(response, header, strlen(header));
	server.responses[0] = response;
	server.sizes[0] = size;
	RzThread *th = fixed_server_start(&server);
	mu_assert_notnull(th, "listen");
	int len = 0;
	char *body = rz_socket_http_get(TEST_URL, NULL, &len);
	fixed_server_stop(&server, th);
	mu_assert_notnull(body, "body");
	mu_assert_eq(len, size - strlen(header), "the body ends with the connection");
	mu_assert_memeq((ut8 *)body, (ut8 *)response + strlen(header), len, "body");
	mu_assert_eq(strlen(body), len, "terminated");
	free(body);
	free(response);
	mu_end;
}

static bool test_socket_http_redirect(void) {
	const char *redirect = "HTTP/1.1 302 Found\r\nLocation: " TEST_URL "/next:1\r\n\r\n";
	FixedServer server = { .responses = { redirect, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody" } };
	RzThread *th = fixed_server_start(&server);
	mu_assert_notnull(th, "listen");
	char *body = rz_socket_http_get(TEST_URL "/first", NULL, NULL);
	fixed_server_stop(&server, th);
	mu_assert_streq_free(body, "body", "the last header is a redirect");
	mu_assert_true(rz_str_startswith(server.request, "GET /next:1 HTTP/1.1\r\n"), "path of the redirect");

	server = (FixedServer){ .responses = { redirect, redirect, redirect, redirect, redirect, redirect } };
	th = fixed_server_start(&server);
	mu_assert_notnull(th, "listen");
	body = rz_socket_http_get(TEST_URL, NULL, NULL);
	fixed_server_stop(&server, th);
	mu_assert_null(body, "too many redirects");
	mu_end;
}
#endif

static bool test_socket_http_post(void) {
	FixedServer server = { .responses = { "HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nposted" } };
	RzThread *th = fixed_server_start(&server);
	mu_assert_notnull(th, "listen");
	int code = -1, len = -1;
	char *body = rz_socket_http_post(TEST_URL "/some/path", "a=b", &code, &len);
	fixed_server_stop(&server, th);
	mu_assert_streq_free(body, "posted", "body");
	mu_assert_eq(len, 6, "length");
	mu_assert_eq(code, 200, "status");
	mu_assert_true(rz_str_startswith(server.request, "POST /some/path HTTP/1.0\r\n"), "path");
	mu_assert_notnull(strstr(server.request, "Content-Length: 3\r\n"), "length of the data");
	mu_assert_true(rz_str_endswith(server.request, "\r\n\r\na=b"), "data");

	// nothing listens
	mu_assert_null(rz_socket_http_post(TEST_URL, "", &code, &len), "no connection");
	mu_assert_eq(code, 0, "status");
	mu_assert_eq(len, 0, "length");
	mu_end;
}

/**
 * Sends the text \p user and returns the response.
 */
static void *http_client_th(void *user) {
	RzSocket *client = rz_socket_new(false);
	if (!rz_socket_connect_tcp(client, "127.0.0.1", "22592", 5)) {
		rz_socket_free(client);
		return NULL;
	}
	rz_socket_write(client, user, strlen(user));
	shutdown(client->fd, SD_SEND);
	rz_socket_block_time(client, true, 5, 0);
	char *response = calloc(1, 4096);
	rz_socket_read_block(client, (ut8 *)response, 4095);
	rz_socket_free(client);
	return response;
}

static RzSocketHTTPRequest *accept_http_request(const char *text, RzSocketHTTPOptions *options, char **response) {
	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	if (!rz_socket_listen(sock, "22592", NULL)) {
		rz_socket_free(sock);
		return NULL;
	}
	RzThread *th = rz_th_new(http_client_th, (void *)text);
	RzSocketHTTPRequest *request = rz_socket_http_accept(sock, options);
	if (request) {
		rz_socket_http_response(request, 404, "gone", 0, "X: y\r\n");
		rz_socket_close(request->s);
	}
	rz_socket_free(sock);
	rz_th_wait(th);
	*response = rz_th_get_retv(th);
	rz_th_free(th);
	return request;
}

static bool test_socket_http_accept(void) {
	RzSocketHTTPOptions options = { .timeout = 2, .accept_timeout = true };
	char *response = NULL;
	RzSocketHTTPRequest *rs = accept_http_request("POST /cmd/x y HTTP/1.1\r\nHost: h\r\nReferer: r\r\nUser-Agent: u\r\n"
						      "Content-Length: 4\r\n\r\ndata",
		&options, &response);
	mu_assert_notnull(rs, "request");
	mu_assert_streq(rs->method, "POST", "method");
	mu_assert_streq(rs->path, "/cmd/x y", "path");
	mu_assert_streq(rs->host, "h", "host");
	mu_assert_streq(rs->referer, "r", "referer");
	mu_assert_streq(rs->agent, "u", "agent");
	mu_assert_eq(rs->data_length, 4, "length");
	mu_assert_streq((char *)rs->data, "data", "data");
	mu_assert_true(rs->auth, "no authentication is needed");
	mu_assert_streq_free(response, "HTTP/1.0 404 not found\r\nX: y\r\nConnection: close\r\nContent-Length: 4\r\n\r\ngone", "response");
	rz_socket_http_close(rs);

	rs = accept_http_request("POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\nshort", &options, &response);
	mu_assert_notnull(rs, "request");
	mu_assert_eq(rs->data_length, 5, "only the received data");
	mu_assert_streq((char *)rs->data, "short", "data");
	free(response);
	rz_socket_http_close(rs);
	mu_end;
}

static bool test_socket_http_accept_incomplete(void) {
	RzSocketHTTPOptions options = { .timeout = 2 };
	char *response = NULL;
	RzSocketHTTPRequest *rs = accept_http_request("GET /path HTTP/1.1\r\n", &options, &response);
	mu_assert_notnull(rs, "the connection ends in the headers");
	mu_assert_streq(rs->path, "/path", "path");
	free(response);
	rz_socket_http_close(rs);

	char *text = rz_str_newf("GET /%04000d HTTP/1.1\r\nHost: h\r\n\r\n", 0);
	rs = accept_http_request(text, &options, &response);
	free(text);
	mu_assert_notnull(rs, "a line which is longer than the buffer");
	mu_assert_streq(rs->host, "h", "host");
	free(response);
	rz_socket_http_close(rs);

	rs = accept_http_request("\r\n", &options, &response);
	mu_assert_null(rs, "no request");
	free(response);
	mu_end;
}

static bool test_socket_http_auth(void) {
	RzSocketHTTPOptions options = { .timeout = 2, .httpauth = true, .authtokens = rz_list_new() };
	rz_list_append(options.authtokens, "user:other");
	rz_list_append(options.authtokens, "user:password");
	char *response = NULL;
	RzSocketHTTPRequest *rs = accept_http_request("GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNzd29yZA==\r\n\r\n", &options, &response);
	mu_assert_notnull(rs, "request");
	mu_assert_true(rs->auth, "known user");
	free(response);
	rz_socket_http_close(rs);
	rs = accept_http_request("GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Basic dXNlcjo=\r\n\r\n", &options, &response);
	mu_assert_notnull(rs, "request");
	mu_assert_false(rs->auth, "wrong password");
	free(response);
	rz_socket_http_close(rs);
	rz_list_free(options.authtokens);
	mu_end;
}

static bool test_socket_http_upload(void) {
	const char *head = "-----------------------------0123456789\r\n"
			   "Content-Disposition: form-data; name=\"f\"\r\n"
			   "Content-Type: text/plain\r\n\r\n";
	char *form = rz_str_newf("%sthe data\r\n-----------------------------0123456789--\r\n", head);
	int len = -1;
	ut8 *data = rz_socket_http_handle_upload((ut8 *)form, strlen(form), &len);
	mu_assert_streq((char *)data, "the data", "data");
	mu_assert_eq(len, 8, "length");
	free(data);
	// the end of the data is found from the end of the form, which may be incomplete
	for (int i = strlen(form) - 1; i >= 0; i--) {
		char *part = rz_str_ndup(form, i);
		data = rz_socket_http_handle_upload((ut8 *)part, i, &len);
		mu_assert_true(data ? len >= 0 && len <= i : !len, "length");
		free(data);
		free(part);
	}
	free(form);
	mu_assert_null(rz_socket_http_handle_upload(NULL, 0, &len), "a request without data");
	mu_end;
}

bool all_tests() {
#if USE_PERTURBATOR
	my_pid = getpid();
	perturbator_stop_lock = rz_th_lock_new(false);
	rz_sys_signal(SIGUSR1, signal_handler);
	RzThread *pert = rz_th_new(perturbator_th, NULL);
#endif

	mu_run_test(test_socket_address);
	mu_run_test(test_socket_tcp);
	mu_run_test(test_stop_pipe_nostop);
	mu_run_test(test_stop_pipe_stop);
	mu_run_test(test_stop_pipe_timeout);
#if __UNIX__
	mu_run_test(test_socket_write_interrupted);
	mu_run_test(test_rzpipe_read_interrupted);
	mu_run_test(test_socket_proc_close_interrupted);
#endif

#if USE_PERTURBATOR
	rz_th_lock_enter(perturbator_stop_lock);
	perturbator_stop = true;
	rz_th_lock_leave(perturbator_stop_lock);
	rz_th_wait(pert);
	rz_th_free(pert);
	rz_th_lock_free(perturbator_stop_lock);
#endif

	mu_run_test(test_socket_layout);
	mu_run_test(test_rzpipe_corebind);
#if __UNIX__
	mu_run_test(test_socket_write_length);
	mu_run_test(test_socket_gets);
	mu_run_test(test_socket_slurp);
	mu_run_test(test_socket_unix);
	mu_run_test(test_socket_failure_closes_once);
	mu_run_test(test_socket_udp);
	mu_run_test(test_socket_udp_ipv6);
#if __linux__
	mu_run_test(test_socket_udp_local_port);
#endif
	mu_run_test(test_socket_connect_long_timeout);
	mu_run_test(test_socket_large_fd);
	mu_run_test(test_stop_pipe_long_timeout);
	mu_run_test(test_socket_serial);
	mu_run_test(test_socket_proc);
	mu_run_test(test_socket_proc_failure);
	mu_run_test(test_rzpipe_inherited);
	mu_run_test(test_rzpipe_spawn);
	mu_run_test(test_rzpipe_open_dl);
#endif
	mu_run_test(test_socket_http_layout);
#if !__WINDOWS__
	mu_run_test(test_socket_http_get);
	mu_run_test(test_socket_http_get_large);
	mu_run_test(test_socket_http_redirect);
#endif
	mu_run_test(test_socket_http_post);
	mu_run_test(test_socket_http_accept);
	mu_run_test(test_socket_http_accept_incomplete);
	mu_run_test(test_socket_http_auth);
	mu_run_test(test_socket_http_upload);
	return tests_passed != tests_run;
}

mu_main(all_tests)
