// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2006-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

/* must be included first because of winsock2.h and windows.h */
#include <rz_socket.h>
#include <rz_types.h>
#include <rz_util.h>
#include <errno.h>

#if EMSCRIPTEN
#define NETWORK_DISABLED 1
#else
#define NETWORK_DISABLED 0
#endif

#define D if (0)

RZ_LIB_VERSION(rz_socket);

/**
 * \brief Split `host:port`, where the host can be in brackets like `[::1]:port`, as in a URI
 * \param address Text to split, which is modified. It is set to the host without the brackets.
 * \return The text behind the colon, or NULL if there is no port
 *
 * An IPv6 address needs the brackets, because the text is split at its first colon otherwise.
 */
RZ_API RZ_BORROW RZ_NULLABLE char *rz_socket_split_address(RZ_NONNULL RZ_INOUT char **address) {
	rz_return_val_if_fail(address && *address, NULL);
	char *end = **address == '[' ? strchr(*address, ']') : NULL;
	if (end && (!end[1] || end[1] == ':')) {
		(*address)++;
		*end++ = '\0';
	} else {
		end = strchr(*address, ':');
	}
	if (!end || !*end) {
		return NULL;
	}
	*end = '\0';
	return end + 1;
}

/**
 * \brief Get `host:port`, or only the host if there is no port, with an IPv6 address in brackets
 */
RZ_API RZ_OWN char *rz_socket_join_address(RZ_NONNULL const char *host, RZ_NULLABLE const char *port) {
	rz_return_val_if_fail(host, NULL);
	const bool brackets = strchr(host, ':');
	return rz_str_newf("%s%s%s%s%s", brackets ? "[" : "", host, brackets ? "]" : "", port ? ":" : "", rz_str_get(port));
}

#if NETWORK_DISABLED
/* no network */
RZ_API RzSocket *rz_socket_new(bool is_ssl) {
	return NULL;
}
RZ_API bool rz_socket_is_connected(RzSocket *s) {
	return false;
}
RZ_API bool rz_socket_connect(RzSocket *s, const char *host, const char *port, int proto, unsigned int timeout) {
	return false;
}
RZ_API bool rz_socket_spawn(RzSocket *s, const char *cmd, unsigned int timeout) {
	return -1;
}
RZ_API int rz_socket_close_fd(RzSocket *s) {
	return -1;
}
RZ_API int rz_socket_close(RzSocket *s) {
	return -1;
}
RZ_API int rz_socket_free(RzSocket *s) {
	return -1;
}
RZ_API int rz_socket_port_by_name(const char *name) {
	return -1;
}
RZ_API bool rz_socket_listen(RzSocket *s, const char *port, const char *certfile) {
	return false;
}
RZ_API RzSocket *rz_socket_accept(RzSocket *s) {
	return NULL;
}
RZ_API RzSocket *rz_socket_accept_timeout(RzSocket *s, unsigned int timeout) {
	return NULL;
}
RZ_API bool rz_socket_block_time(RzSocket *s, bool block, int sec, int usec) {
	return false;
}
RZ_API int rz_socket_flush(RzSocket *s) {
	return -1;
}
RZ_API int rz_socket_ready(RzSocket *s, int secs, int usecs) {
	return -1;
}
RZ_API char *rz_socket_to_string(RzSocket *s) {
	return NULL;
}
RZ_API int rz_socket_write(RzSocket *s, void *buf, int len) {
	return -1;
}
RZ_API int rz_socket_puts(RzSocket *s, char *buf) {
	return -1;
}
RZ_API void rz_socket_printf(RzSocket *s, const char *fmt, ...) {
	/* nothing here */
}
RZ_API int rz_socket_read(RzSocket *s, unsigned char *buf, int len) {
	return -1;
}
RZ_API int rz_socket_read_block(RzSocket *s, unsigned char *buf, int len) {
	return -1;
}
RZ_API int rz_socket_gets(RzSocket *s, char *buf, int size) {
	return -1;
}
RZ_API RzSocket *rz_socket_new_from_fd(int fd) {
	return NULL;
}
RZ_API ut8 *rz_socket_slurp(RzSocket *s, int *len) {
	return NULL;
}
#else

#if 0
winsock api notes
=================
close: closes the socket without flushing the data
WSACleanup: closes all network connections
#endif
#define BUFFER_SIZE 4096

/**
 * Add \p fd to \p set, unless select() can't handle it because it is invalid or
 * not less than FD_SETSIZE. FD_SET() would write out of bounds then.
 */
static bool add_to_fd_set(RzSocketFd fd, fd_set *set) {
#if !__WINDOWS__
	if (fd < 0 || fd >= FD_SETSIZE) {
		errno = EINVAL;
		return false;
	}
#endif
	FD_SET(fd, set);
	return true;
}

/**
 * Multiply a timeout, or return UT64_MAX, which disables it, if the result is too large.
 */
static ut64 scale_timeout(ut64 timeout, ut64 factor) {
	return timeout > UT64_MAX / factor ? UT64_MAX : timeout * factor;
}

/**
 * Like recv(), but also reads from a pipe or a terminal.
 */
static int receive_bytes(RzSocketFd fd, void *buf, int len) {
	int r = recv(fd, (char *)buf, len, 0);
#if __UNIX__
	if (r < 0 && errno == ENOTSOCK) {
		r = read(fd, buf, len);
	}
#endif
	return r;
}

/**
 * Like send(), but also writes to a pipe or a terminal.
 */
static int send_bytes(RzSocketFd fd, const void *buf, int len) {
	int r = send(fd, (const char *)buf, len, 0);
#if __UNIX__
	if (r < 0 && errno == ENOTSOCK) {
		r = write(fd, buf, len);
	}
#endif
	return r;
}

/**
 * Like select() but retries on EINTR and properly waits for only the remaining timeout in such cases.
 *
 * If the return value is -1, then errno can be read to get the errno from the underlying select().
 *
 * \p optional timeout in microseconds, disabled if UT64_MAX is passed
 */
static int select_no_eintr(int nfds, fd_set *readfds, fd_set *writefds, fd_set *errorfds, ut64 timeout_us) {
	ut64 start_us = rz_time_now_mono();
	ut64 timeout_abs_us = timeout_us < UT64_MAX - start_us ? start_us + timeout_us : UT64_MAX;
	int r;
	fd_set readfds_tmp;
	fd_set writefds_tmp;
	fd_set errorfds_tmp;
	do {
		// Must always recalculate the timeout to not start over at 0 on EINTR
		struct timeval timeout_s;
		struct timeval *timeout = NULL;
		if (timeout_abs_us != UT64_MAX) {
			ut64 now_us = rz_time_now_mono();
			ut64 rest_us = timeout_abs_us - now_us;
			if (now_us >= timeout_abs_us) {
				rest_us = 0;
			}
			timeout_s.tv_sec = rest_us / 1000000;
			timeout_s.tv_usec = rest_us % 1000000;
			timeout = &timeout_s;
		}
		// fd sets must be reinitialized before all select calls because
		// they will be modified in-place.
		if (readfds) {
			readfds_tmp = *readfds;
		}
		if (writefds) {
			writefds_tmp = *writefds;
		}
		if (errorfds) {
			errorfds_tmp = *errorfds;
		}
		r = select(nfds,
			readfds ? &readfds_tmp : NULL,
			writefds ? &writefds_tmp : NULL,
			errorfds ? &errorfds_tmp : NULL,
			timeout);
#if __WINDOWS__
	} while (false);
#else
	} while (r < 0 && errno == EINTR);
#endif
	if (readfds) {
		*readfds = readfds_tmp;
	}
	if (writefds) {
		*writefds = writefds_tmp;
	}
	if (errorfds) {
		*errorfds = errorfds_tmp;
	}
	return r;
}

RZ_API bool rz_socket_is_connected(RzSocket *s) {
	struct sockaddr sa;
	socklen_t sl = sizeof(sa);
	return getpeername(s->fd, &sa, &sl) == 0;
}

#if __UNIX__
/**
 * Store \p file in \p addr. Fails if it is too long, because a truncated path
 * is the one of another file.
 */
static bool set_unix_address(struct sockaddr_un *addr, const char *file) {
	size_t len = strlen(file);
	memset(addr, 0, sizeof(*addr));
	addr->sun_family = AF_UNIX;
	if (len >= sizeof(addr->sun_path)) {
		errno = ENAMETOOLONG;
		return false;
	}
	memcpy(addr->sun_path, file, len);
	return true;
}

static bool __connect_unix(RzSocket *s, const char *file) {
	struct sockaddr_un addr;
	if (!set_unix_address(&addr, file)) {
		return false;
	}
	int sock = socket(PF_UNIX, SOCK_STREAM, 0);
	if (sock < 0) {
		return false;
	}
	// TODO: set socket options
	if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == -1) {
		close(sock);
		return false;
	}
	s->fd = sock;
	s->is_ssl = false;
	return true;
}

static bool __listen_unix(RzSocket *s, const char *file) {
	struct sockaddr_un unix_name;
	if (!set_unix_address(&unix_name, file)) {
		return false;
	}
	int sock = socket(PF_UNIX, SOCK_STREAM, 0);
	if (sock < 0) {
		return false;
	}
	// TODO: set socket options

	/* just to make sure there is no other socket file */
	unlink(unix_name.sun_path);

	if (bind(sock, (struct sockaddr *)&unix_name, sizeof(unix_name)) < 0) {
		close(sock);
		return false;
	}
	rz_sys_signal(SIGPIPE, SIG_IGN);

	/* change permissions */
	if (chmod(unix_name.sun_path, 0777) != 0) {
		close(sock);
		return false;
	}
	if (listen(sock, 1)) {
		close(sock);
		return false;
	}
	s->fd = sock;
	return true;
}
#endif

RZ_API RzSocket *rz_socket_new(bool is_ssl) {
	RzSocket *s = RZ_NEW0(RzSocket);
	if (!s) {
		return NULL;
	}
	s->is_ssl = is_ssl;
	s->port = 0;
#if __UNIX_
	rz_sys_signal(SIGPIPE, SIG_IGN);
#endif
	s->local = 0;
	s->fd = RZ_INVALID_SOCKET;
#if HAVE_LIB_SSL
	if (is_ssl) {
		s->sfd = NULL;
		s->ctx = NULL;
		s->bio = NULL;
#if OPENSSL_VERSION_NUMBER < 0x1010000fL
		if (!SSL_library_init()) {
			rz_socket_free(s);
			return NULL;
		}
		SSL_load_error_strings();
#endif
	}
#endif
	return s;
}

RZ_API bool rz_socket_spawn(RzSocket *s, const char *cmd, unsigned int timeout) {
	// XXX TODO: dont use sockets, we can achieve the same with pipes
	const int port = 2000 + rz_num_rand32(2000);
	int childPid = rz_sys_fork();
	if (childPid == 0) {
		char *a = rz_str_replace(rz_str_dup(cmd), "\\", "\\\\", true);
		int res = rz_sys_cmdf("rz-run system=\"%s\" listen=%d", a, port);
		free(a);
#if 0
		// TODO: use the api
		char *profile = rz_str_newf (
				"system=%s\n"
				"listen=%d\n", cmd, port);
		RzRunProfile *rp = rz_run_new (profile);
		rz_run_start (rp);
		rz_run_free (rp);
		free (profile);
#endif
		if (res != 0) {
			eprintf("rz_socket_spawn: rz-run failed\n");
			rz_sys_exit(1, true);
		}
		eprintf("rz_socket_spawn: %s is dead\n", cmd);
		rz_sys_exit(0, true);
	}
	rz_sys_sleep(1);
	rz_sys_usleep(timeout);

	char aport[32];
	sprintf(aport, "%d", port);
	// redirect stdin/stdout/stderr
	bool sock = rz_socket_connect(s, "127.0.0.1", aport, RZ_SOCKET_PROTO_TCP, 2000);
	if (!sock) {
		return false;
	}
#if __UNIX__
	rz_sys_sleep(4);
	rz_sys_usleep(timeout);

	int status = 0;
	int ret = waitpid(childPid, &status, WNOHANG);
	if (ret != 0) {
		rz_socket_close(s);
		return false;
	}
#endif
	return true;
}

/**
 * \brief Get the address to try after \p current, or the first one if it is NULL.
 *
 * A connection with UDP succeeds without a peer, so only its first address counts. That is one of
 * IPv4 if there is any, because rz_socket_listen() only knows IPv4.
 */
static struct addrinfo *next_address(struct addrinfo *addresses, struct addrinfo *current, int proto) {
	struct addrinfo *next = current ? current->ai_next : addresses;
	if (proto != RZ_SOCKET_PROTO_UDP) {
		return next;
	}
	const bool is_ipv4 = !current || current->ai_family == AF_INET;
	while (next && (next->ai_family == AF_INET) != is_ipv4) {
		next = next->ai_next;
	}
	if (!next && is_ipv4) {
		for (next = addresses; next && next->ai_family == AF_INET; next = next->ai_next) {
		}
	}
	return next;
}

/**
 * \brief Bind \p s to \p s->port of the loopback device or of all devices.
 */
static bool bind_local_port(RzSocket *s, int family) {
	if (family == AF_INET6) {
		struct sockaddr_in6 sa = { 0 };
		sa.sin6_family = AF_INET6;
		sa.sin6_addr = s->local ? in6addr_loopback : in6addr_any;
		sa.sin6_port = htons(s->port);
		return bind(s->fd, (struct sockaddr *)&sa, sizeof(sa)) == 0;
	}
	memset(&s->sa, 0, sizeof(s->sa));
	s->sa.sin_family = AF_INET;
	s->sa.sin_addr.s_addr = htonl(s->local ? INADDR_LOOPBACK : INADDR_ANY);
	s->sa.sin_port = htons(s->port);
	return bind(s->fd, (struct sockaddr *)&s->sa, sizeof(s->sa)) == 0;
}

/**
 * \brief Connect \p s, which is in blocking mode afterwards.
 * \param host Name or address of the host, or the path for RZ_SOCKET_PROTO_UNIX
 * \param port Number or name of the port, not used for RZ_SOCKET_PROTO_UNIX
 * \param proto One of the RZ_SOCKET_PROTO_* values
 * \param timeout Seconds to wait for each address of the host, or 0 to wait without a limit
 * \return false on failure. The caller has to free \p s in any case.
 *
 * The system chooses the local port. Only for RZ_SOCKET_PROTO_UDP, \p s->port selects one if it is
 * not 0, for a peer which sends to a fixed port.
 */
RZ_API bool rz_socket_connect(RzSocket *s, const char *host, const char *port, int proto, unsigned int timeout) {
	rz_return_val_if_fail(s, false);
#if __WINDOWS__
#define gai_strerror gai_strerrorA
	WSADATA wsadata;

	if (WSAStartup(MAKEWORD(1, 1), &wsadata) == SOCKET_ERROR) {
		eprintf("Error creating socket.");
		return false;
	}
#endif
	int ret;
	struct addrinfo hints = { 0 };
	struct addrinfo *res, *rp;
	if (proto == RZ_SOCKET_PROTO_NONE) {
		proto = RZ_SOCKET_PROTO_DEFAULT;
	}
#if __UNIX__
	rz_sys_signal(SIGPIPE, SIG_IGN);
#endif
	if (proto == RZ_SOCKET_PROTO_UNIX) {
#if __UNIX__
		if (!__connect_unix(s, host)) {
			return false;
		}
#endif
	} else {
		hints.ai_family = AF_UNSPEC; // Allow IPv4 or IPv6
		hints.ai_protocol = proto;
		int gai = getaddrinfo(host, port, &hints, &res);
		if (gai != 0) {
			eprintf("rz_socket_connect: Error in getaddrinfo: %s (%s:%s)\n",
				gai_strerror(gai), host, port);
			return false;
		}
		for (rp = next_address(res, NULL, proto); rp; rp = next_address(res, rp, proto)) {
			s->fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
			if (s->fd == -1) {
				perror("socket");
				continue;
			}
			// We always do a non-blocking socket connect and select. That is because
			// connect on blocking sockets can still fail with EINTR and restarting it with
			// the same args is not possible on all Unixes, so select is needed anyway.
			// See also http://www.madore.org/~david/computers/connect-intr.html
			rz_socket_block_time(s, false, 0, 0);

			switch (proto) {
			case RZ_SOCKET_PROTO_TCP:
				ret = connect(s->fd, rp->ai_addr, rp->ai_addrlen);
				break;
			case RZ_SOCKET_PROTO_UDP:
				if (s->port && !bind_local_port(s, rp->ai_family)) {
					rz_sys_perror("bind");
					rz_socket_close(s);
					continue;
				}
				ret = connect(s->fd, rp->ai_addr, rp->ai_addrlen);
				break;
			default:
				rz_socket_block_time(s, false, 0, 0);
				ret = connect(s->fd, rp->ai_addr, rp->ai_addrlen);
				break;
			}

			if (ret == 0) {
				rz_socket_block_time(s, true, 0, 0);
				freeaddrinfo(res);
				goto success;
			}
#if __WINDOWS__
			if (WSAGetLastError() == WSAEWOULDBLOCK) {
#else
			if (errno == EINPROGRESS) {
#endif
				fd_set wfds;
				FD_ZERO(&wfds);
				ut64 timeout_us = timeout ? scale_timeout(timeout, 1000000) : UT64_MAX;
				if (add_to_fd_set(s->fd, &wfds) && select_no_eintr(s->fd + 1, NULL, &wfds, NULL, timeout_us) != -1) {
					if (rz_socket_is_connected(s)) {
						// reset to blocking since that is the usually expected default for new sockets
						rz_socket_block_time(s, true, 0, 0);
						freeaddrinfo(res);
						goto success;
					}
				} else {
					perror("connect/select");
				}
			}
			rz_socket_close(s);
		}
		freeaddrinfo(res);
		if (!rp) {
			eprintf("Could not resolve address '%s' or failed to connect\n", host);
			return false;
		}
	}
success:
#if HAVE_LIB_SSL
	if (s->is_ssl) {
		s->ctx = SSL_CTX_new(SSLv23_client_method());
		if (!s->ctx) {
			rz_socket_close(s);
			return false;
		}
		s->sfd = SSL_new(s->ctx);
		SSL_set_fd(s->sfd, s->fd);
		int ret = SSL_connect(s->sfd);
		if (ret != 1) {
			int error = SSL_get_error(s->sfd, ret);
			int tries = 10;
			while (tries && ret && (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)) {
				struct timeval tv = { 1, 0 };
				fd_set rfds, wfds;
				FD_ZERO(&rfds);
				FD_ZERO(&wfds);
				if (error == SSL_ERROR_WANT_READ) {
					FD_SET(s->fd, &rfds);
				} else {
					FD_SET(s->fd, &wfds);
				}
				if ((ret = select(s->fd + 1, &rfds, &wfds, NULL, &tv)) < 1) {
					rz_socket_close(s);
					return false;
				}
				ret = SSL_connect(s->sfd);
				if (ret == 1) {
					return true;
				}
				error = SSL_get_error(s->sfd, ret);
				tries--;
			}
			rz_socket_close(s);
			return false;
		}
	}
#endif
	return true;
}

/**
 * \brief Close the file descriptor of \p s, but keep the connection for copies of it in other processes.
 * \return 0 on success or if it is closed already
 */
RZ_API int rz_socket_close_fd(RzSocket *s) {
	RzSocketFd fd = s->fd;
	if (fd == RZ_INVALID_SOCKET) {
		return 0;
	}
	// It must not be closed again by rz_socket_free(), another file may have the same number then.
	s->fd = RZ_INVALID_SOCKET;
#if __WINDOWS__
	return closesocket(fd);
#else
	return close(fd);
#endif
}

/* shutdown the socket and close the file descriptor */
RZ_API int rz_socket_close(RzSocket *s) {
	int ret = false;
	if (!s) {
		return false;
	}
	if (s->fd != RZ_INVALID_SOCKET) {
#if __UNIX__
		shutdown(s->fd, SHUT_RDWR);
#endif
#if __WINDOWS__
		// https://msdn.microsoft.com/en-us/library/windows/desktop/ms740481(v=vs.85).aspx
		shutdown(s->fd, SD_SEND);
		if (rz_socket_ready(s, 0, 250)) {
			do {
				char buf = 0;
				ret = recv(s->fd, &buf, 1, 0);
			} while (ret != 0 && ret != SOCKET_ERROR);
		}
		ret = closesocket(s->fd);
#else
		ret = close(s->fd);
#endif
		s->fd = RZ_INVALID_SOCKET;
	}
#if HAVE_LIB_SSL
	if (s->is_ssl && s->sfd) {
		SSL_free(s->sfd);
		s->sfd = NULL;
	}
#endif
	return ret;
}

/* shutdown the socket, close the file descriptor and free the RzSocket */
RZ_API int rz_socket_free(RzSocket *s) {
	int res = rz_socket_close(s);
#if HAVE_LIB_SSL
	if (s && s->is_ssl) {
		if (s->sfd) {
			SSL_free(s->sfd);
		}
		if (s->ctx) {
			SSL_CTX_free(s->ctx);
		}
	}
#endif
	free(s);
	return res;
}

RZ_API int rz_socket_port_by_name(const char *name) {
	struct servent *p = getservbyname(name, "tcp");
	return (p && p->s_port) ? ntohs(p->s_port) : rz_num_get(NULL, name);
}

RZ_API bool rz_socket_listen(RzSocket *s, const char *port, const char *certfile) {
	int optval = 1;
	int ret;
	struct linger linger = { 0 };

	if (s->proto == RZ_SOCKET_PROTO_UNIX) {
#if __UNIX__
		return __listen_unix(s, port);
#endif
		return false;
	}

#if __WINDOWS__
	WSADATA wsadata;
	if (WSAStartup(MAKEWORD(1, 1), &wsadata) == SOCKET_ERROR) {
		eprintf("Error creating socket.");
		return false;
	}
#endif
	if (s->proto == RZ_SOCKET_PROTO_NONE) {
		s->proto = RZ_SOCKET_PROTO_DEFAULT;
	}
	switch (s->proto) {
	case RZ_SOCKET_PROTO_TCP:
		if ((s->fd = socket(AF_INET, SOCK_STREAM, RZ_SOCKET_PROTO_TCP)) == RZ_INVALID_SOCKET) {
			return false;
		}
		break;
	case RZ_SOCKET_PROTO_UDP:
		if ((s->fd = socket(AF_INET, SOCK_DGRAM, RZ_SOCKET_PROTO_UDP)) == RZ_INVALID_SOCKET) {
			return false;
		}
		break;
	default:
		eprintf("Invalid protocol for socket\n");
		return false;
	}

	linger.l_onoff = 1;
	linger.l_linger = 1;
	ret = setsockopt(s->fd, SOL_SOCKET, SO_LINGER, (void *)&linger, sizeof(linger));
	if (ret < 0) {
		return false;
	}
	{ // fix close after write bug //
		int x = 1500; // FORCE MTU
		ret = setsockopt(s->fd, SOL_SOCKET, SO_SNDBUF, (void *)&x, sizeof(int));
		if (ret < 0) {
			return false;
		}
	}
	ret = setsockopt(s->fd, SOL_SOCKET, SO_REUSEADDR, (void *)&optval, sizeof optval);
	if (ret < 0) {
		return false;
	}

	memset(&s->sa, 0, sizeof(s->sa));
	s->sa.sin_family = AF_INET;
	s->sa.sin_addr.s_addr = htonl(s->local ? INADDR_LOOPBACK : INADDR_ANY);
	s->port = rz_socket_port_by_name(port);
	if (s->port < 1) {
		return false;
	}
	s->sa.sin_port = htons(s->port); // TODO honor etc/services
	do {
		ret = bind(s->fd, (struct sockaddr *)&s->sa, sizeof(s->sa));
#if __WINDOWS__
	} while (false);
#else
	} while (ret < 0 && errno == EINTR);
#endif
	if (ret < 0) {
		rz_sys_perror("bind");
		rz_socket_close(s);
		return false;
	}
#if __UNIX__
	rz_sys_signal(SIGPIPE, SIG_IGN);
#endif
	if (s->proto == RZ_SOCKET_PROTO_TCP) {
		do {
			ret = listen(s->fd, 32);
#if __WINDOWS__
		} while (false);
#else
		} while (ret < 0 && errno == EINTR);
#endif
		if (ret < 0) {
			rz_sys_perror("listen");
			rz_socket_close(s);
			return false;
		}
	}
#if HAVE_LIB_SSL
	if (s->is_ssl) {
		s->ctx = SSL_CTX_new(SSLv23_method());
		if (!s->ctx) {
			rz_socket_free(s);
			return false;
		}
		if (!SSL_CTX_use_certificate_chain_file(s->ctx, certfile)) {
			rz_socket_free(s);
			return false;
		}
		if (!SSL_CTX_use_PrivateKey_file(s->ctx, certfile, SSL_FILETYPE_PEM)) {
			rz_socket_free(s);
			return false;
		}
		SSL_CTX_set_verify_depth(s->ctx, 1);
	}
#endif
	return true;
}

RZ_API RzSocket *rz_socket_accept(RzSocket *s) {
	RzSocket *sock;
	socklen_t salen = sizeof(s->sa);
	if (!s) {
		return NULL;
	}
	sock = RZ_NEW0(RzSocket);
	if (!sock) {
		return NULL;
	}
	// signal (SIGPIPE, SIG_DFL);
	do {
		sock->fd = accept(s->fd, (struct sockaddr *)&s->sa, &salen);
#if __WINDOWS__
	} while (false);
#else
	} while (sock->fd < 0 && errno == EINTR);
#endif
	if (sock->fd == RZ_INVALID_SOCKET) {
		if (errno != EWOULDBLOCK) {
			// not just a timeout
			rz_sys_perror("accept");
		}
		free(sock);
		return NULL;
	}
#if HAVE_LIB_SSL
	sock->is_ssl = s->is_ssl;
	if (sock->is_ssl) {
		sock->sfd = NULL;
		sock->ctx = NULL;
		sock->bio = NULL;
		BIO *sbio = BIO_new_socket(sock->fd, BIO_NOCLOSE);
		sock->sfd = SSL_new(s->ctx);
		SSL_set_bio(sock->sfd, sbio, sbio);
		if (SSL_accept(sock->sfd) <= 0) {
			rz_socket_free(sock);
			return NULL;
		}
		sock->bio = BIO_new(BIO_f_buffer());
		sbio = BIO_new(BIO_f_ssl());
		BIO_set_ssl(sbio, sock->sfd, BIO_CLOSE);
		BIO_push(sock->bio, sbio);
	}
#else
	sock->is_ssl = 0;
#endif
	return sock;
}

RZ_API RzSocket *rz_socket_accept_timeout(RzSocket *s, unsigned int timeout) {
	fd_set read_fds;
	fd_set except_fds;

	FD_ZERO(&read_fds);
	FD_ZERO(&except_fds);
	if (!add_to_fd_set(s->fd, &read_fds) || !add_to_fd_set(s->fd, &except_fds)) {
		perror("select");
		return NULL;
	}

	struct timeval t = { timeout, 0 };

	int r = select(s->fd + 1, &read_fds, NULL, &except_fds, &t);
	if (r < 0) {
		perror("select");
	} else if (r > 0 && FD_ISSET(s->fd, &read_fds)) {
		return rz_socket_accept(s);
	}

	return NULL;
}

// Only applies to read in UNIX
RZ_API bool rz_socket_block_time(RzSocket *s, bool block, int sec, int usec) {
#if __UNIX__
	int ret, flags;
#endif
	if (!s) {
		return false;
	}
#if __UNIX__
	flags = fcntl(s->fd, F_GETFL, 0);
	if (flags < 0) {
		return false;
	}
	ret = fcntl(s->fd, F_SETFL, block ? (flags & ~O_NONBLOCK) : (flags | O_NONBLOCK));
	if (ret < 0) {
		return false;
	}
#elif __WINDOWS__
	u_long winblock = block ? 0 : 1; // 0 = blocking, 1 = non-blocking on windows
	ioctlsocket(s->fd, FIONBIO, &winblock);
#endif
	if (sec > 0 || usec > 0) {
		struct timeval tv = { sec, usec };
		if (setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, (char *)&tv, sizeof(tv)) < 0) {
			return false;
		}
	}
	return true;
}

RZ_API int rz_socket_flush(RzSocket *s) {
#if HAVE_LIB_SSL
	if (s->is_ssl && s->bio) {
		return BIO_flush(s->bio);
	}
#endif
	return true;
}

/* waits secs until new data is received.	  */
/* returns -1 on error, 0 is false, 1 is true */
RZ_API int rz_socket_ready(RzSocket *s, int secs, int usecs) {
	fd_set rfds;
	struct timeval tv = { secs, usecs };
	if (s->fd == RZ_INVALID_SOCKET) {
		return -1;
	}
	FD_ZERO(&rfds);
	if (!add_to_fd_set(s->fd, &rfds)) {
		return -1;
	}
	return select(s->fd + 1, &rfds, NULL, NULL, &tv);
}

RZ_API char *rz_socket_to_string(RzSocket *s) {
#if __WINDOWS__
	return rz_str_newf("fd%d", (int)(size_t)s->fd);
#elif __UNIX__
	char *str = NULL;
	struct sockaddr sa;
	socklen_t sl = sizeof(sa);
	memset(&sa, 0, sizeof(sa));
	if (!getpeername(s->fd, &sa, &sl)) {
		struct sockaddr_in *sain = (struct sockaddr_in *)&sa;
		ut8 *a = (ut8 *)&(sain->sin_addr);
		if ((str = malloc(32))) {
			sprintf(str, "%d.%d.%d.%d:%d",
				a[0], a[1], a[2], a[3], ntohs(sain->sin_port));
		}
	} else {
		eprintf("getperrname: failed\n"); // rz_sys_perror ("getpeername");
	}
	return str;
#else
				return NULL;
#endif
}

/* Read/Write functions */

/**
 * \brief Send \p len bytes
 * \return the number of sent bytes, or -1 on failure, even if some of them were sent
 */
RZ_API int rz_socket_write(RzSocket *s, void *buf, int len) {
	D {
		eprintf("WRITE ");
		int i;
		ut8 *b = buf;
		for (i = 0; i < len; i++) {
			eprintf("%02x ", b[i]);
		}
		eprintf("\n");
	}
	int ret, delta = 0;
#if __UNIX__
	rz_sys_signal(SIGPIPE, SIG_IGN);
#endif
	for (;;) {
		int b = 1500; // 65536; // Use MTU 1500?
		if (b > len) {
			b = len;
		}
#if HAVE_LIB_SSL
		if (s->is_ssl) {
			if (s->bio) {
				ret = BIO_write(s->bio, buf + delta, b);
			} else {
				ret = SSL_write(s->sfd, buf + delta, b);
			}
		} else
#endif
		{
			do {
				ret = send_bytes(s->fd, (char *)buf + delta, b);
#if __WINDOWS__
			} while (false);
#else
			} while (ret < 0 && errno == EINTR);
#endif
		}
		// if (ret == 0) return -1;
		if (ret < 1) {
			break;
		}
		if (ret == len) {
			return delta + ret;
		}
		delta += ret;
		len -= ret;
	}
	return (ret == -1) ? -1 : delta;
}

RZ_API int rz_socket_puts(RzSocket *s, char *buf) {
	return rz_socket_write(s, buf, strlen(buf));
}

RZ_API void rz_socket_printf(RzSocket *s, const char *fmt, ...) {
	char buf[BUFFER_SIZE];
	va_list ap;
	if (s->fd != RZ_INVALID_SOCKET) {
		va_start(ap, fmt);
		vsnprintf(buf, BUFFER_SIZE, fmt, ap);
		(void)rz_socket_write(s, buf, strlen(buf));
		va_end(ap);
	}
}

RZ_API int rz_socket_read(RzSocket *s, unsigned char *buf, int len) {
	if (!s) {
		return -1;
	}
#if HAVE_LIB_SSL
	if (s->is_ssl) {
		if (s->bio) {
			return BIO_read(s->bio, buf, len);
		}
		return SSL_read(s->sfd, buf, len);
	}
#endif
	int r;
	do {
		r = receive_bytes(s->fd, buf, len);
#if __WINDOWS__
	} while (false);
#else
	} while (r < 0 && errno == EINTR);
#endif
	D {
		eprintf("READ ");
		int i;
		for (i = 0; i < len; i++) {
			eprintf("%02x ", buf[i]);
		}
		eprintf("\n");
	}
	return r;
}

RZ_API int rz_socket_read_block(RzSocket *s, ut8 *buf, int len) {
	int ret = 0;
	for (ret = 0; ret < len;) {
		int r = rz_socket_read(s, buf + ret, len - ret);
		if (r == -1) {
#if HAVE_LIB_SSL
			if (s->is_ssl && SSL_get_error(s->sfd, r) == SSL_ERROR_WANT_READ) {
				if (rz_socket_ready(s, 1, 0) == 1) {
					continue;
				}
			}
#endif
			return -1;
		}
		if (r < 1) {
			break;
		}
		ret += r;
	}
	return ret;
}

/**
 * \brief Read a line, which ends with a carriage return or a newline
 * \param buf Receives the line without its end. It is always terminated, unless \p size is 0.
 * \param size Size of \p buf. The rest of a longer line can be read by the next call.
 * \return the length of the line, or -1 if there is no more data or on failure, which also closes \p s
 */
RZ_API int rz_socket_gets(RzSocket *s, char *buf, int size) {
	int i = 0;
	int ret = 0;

	if (size > 0) {
		buf[0] = '\0';
	}
	if (s->fd == RZ_INVALID_SOCKET) {
		return -1;
	}
	while (i < size - 1) {
		char c;
		ret = rz_socket_read(s, (ut8 *)&c, 1);
		if (ret < 1) {
			if (ret < 0) {
				rz_socket_close(s);
			}
			return i == 0 ? -1 : i;
		}
		if (c == '\r' || c == '\n') {
			break;
		}
		buf[i++] = c;
		buf[i] = '\0';
	}
	return i;
}

RZ_API RzSocket *rz_socket_new_from_fd(int fd) {
	RzSocket *s = RZ_NEW0(RzSocket);
	if (s) {
		s->fd = fd;
		s->proto = RZ_SOCKET_PROTO_DEFAULT;
	}
	return s;
}

RZ_API ut8 *rz_socket_slurp(RzSocket *s, int *len) {
	int blockSize = 4096;
	ut8 *ptr, *buf = malloc(blockSize);
	if (!buf) {
		return NULL;
	}
	int copied = 0;
	if (len) {
		*len = 0;
	}
	for (;;) {
		int rc = rz_socket_read(s, buf + copied, blockSize);
		if (rc > 0) {
			copied += rc;
		}
		ptr = realloc(buf, copied + blockSize);
		if (!ptr) {
			break;
		}
		buf = ptr;
		if (rc < 1) {
			break;
		}
	}
	if (copied == 0) {
		RZ_FREE(buf);
	}
	if (len) {
		*len = copied;
	}
	return buf;
}

struct rz_stop_pipe_t {
#if __WINDOWS__
	WSAEVENT event;
#else
	int fds[2];
#endif
}; // RzStopPipe

RZ_API RzStopPipe *rz_stop_pipe_new(void) {
	RzStopPipe *stop_pipe = RZ_NEW0(RzStopPipe);
	if (!stop_pipe) {
		return NULL;
	}
#if __WINDOWS__
	stop_pipe->event = WSACreateEvent();
	if (stop_pipe->event == WSA_INVALID_EVENT) {
		free(stop_pipe);
		return NULL;
	}
#else
	int r = pipe(stop_pipe->fds);
	if (r < 0) {
		free(stop_pipe);
		return NULL;
	}
	r = fcntl(stop_pipe->fds[0], F_SETFL, O_NONBLOCK);
	if (r == -1) {
		close(stop_pipe->fds[0]);
		close(stop_pipe->fds[1]);
		free(stop_pipe);
		return NULL;
	}
#endif
	return stop_pipe;
}

RZ_API void rz_stop_pipe_free(RzStopPipe *stop_pipe) {
	if (!stop_pipe) {
		return;
	}
#if __WINDOWS__
	WSACloseEvent(stop_pipe->event);
#else
	close(stop_pipe->fds[0]);
	close(stop_pipe->fds[1]);
#endif
	free(stop_pipe);
}

/**
 * Trigger a stop on the stop pipe, causing rz_stop_pipe_select_single() on
 * it to return with RZ_STOP_PIPE_STOPPED.
 * This function is async-signal-safe.
 */
RZ_API void rz_stop_pipe_stop(RzStopPipe *stop_pipe) {
	// No rz_return_if_fail because that would not be async-signal-safe!
#if __WINDOWS__
	WSASetEvent(stop_pipe->event);
#else
	(void)!write(stop_pipe->fds[1], "\x00", 1); // no print on err for async-signal-safety
#endif
}

/**
 * Block until one of the following events has happened and return:
 * * \p stop_pipe has been stopped with `rz_stop_pipe_stop()` => `RZ_STOP_PIPE_STOPPED`
 * * \p sock is ready for read or write (depending on \p sock_write) => `RZ_STOP_PIPE_SOCKET_READY`
 * * \p timeout_ms milliseconds have passed => `RZ_STOP_PIPE_TIMEOUT`
 *
 * This is only supported for non-ssl sockets.
 *
 * \param timeout_ms optional timeout in milliseconds, disabled if UT64_MAX is passed.
 */
RZ_API RzStopPipeSelectResult rz_stop_pipe_select_single(RzStopPipe *stop_pipe, RzSocket *sock, bool sock_write, ut64 timeout_ms) {
	rz_return_val_if_fail(stop_pipe && sock && !sock->is_ssl, RZ_STOP_PIPE_ERROR);
#if __WINDOWS__
	WSAEVENT events[2];
	DWORD events_count = 2;
	events[0] = stop_pipe->event;

	events[1] = WSACreateEvent();
	if (events[1] == WSA_INVALID_EVENT) {
		return RZ_STOP_PIPE_ERROR;
	}
	int sr = WSAEventSelect(sock->fd, events[1], sock_write ? FD_WRITE : FD_READ | FD_ACCEPT);
	if (sr == SOCKET_ERROR) {
		WSACloseEvent(events[1]);
		return RZ_STOP_PIPE_ERROR;
	}

	DWORD r = WSAWaitForMultipleEvents(events_count, events, FALSE, timeout_ms == UT64_MAX ? WSA_INFINITE : (DWORD)timeout_ms, FALSE);

	WSAEventSelect(sock->fd, events[1], 0); // must reset, otherwise WSACloseEvent may close the socket
	WSACloseEvent(events[1]);

	switch (r) {
	case WSA_WAIT_EVENT_0:
		return RZ_STOP_PIPE_STOPPED;
	case WSA_WAIT_EVENT_0 + 1:
		return RZ_STOP_PIPE_SOCKET_READY;
	case WSA_WAIT_TIMEOUT:
		return RZ_STOP_PIPE_TIMEOUT;
	default:
		return RZ_STOP_PIPE_ERROR;
	}
#else
	fd_set rfds;
	FD_ZERO(&rfds);
	int stop_fd = stop_pipe->fds[0];
	int nfds = stop_fd;

	fd_set wfds;
	FD_ZERO(&wfds);
	if (!add_to_fd_set(stop_fd, &rfds) || !add_to_fd_set(sock->fd, sock_write ? &wfds : &rfds)) {
		return RZ_STOP_PIPE_ERROR;
	}
	if (sock->fd > nfds) {
		nfds = sock->fd;
	}
	nfds++;

	int r = select_no_eintr(nfds, &rfds, sock_write ? &wfds : NULL, NULL, scale_timeout(timeout_ms, 1000));
	if (r < 0) {
		return RZ_STOP_PIPE_ERROR;
	}
	if (FD_ISSET(stop_fd, &rfds)) {
		return RZ_STOP_PIPE_STOPPED;
	}
	if (FD_ISSET(sock->fd, sock_write ? &wfds : &rfds)) {
		return RZ_STOP_PIPE_SOCKET_READY;
	}
	return RZ_STOP_PIPE_TIMEOUT;
#endif
}

#endif // EMSCRIPTEN
