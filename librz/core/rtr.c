// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz_core.h"
#include "rz_socket.h"
#include <libgdbr.h>
#include <gdbserver/core.h>
#include "core_private.h"

// SECURITY IMPLICATIONS
// =====================
// - no ssl
// - no auth
// - commands can be executed by anyone
// - default is to listen on localhost
// - can access full filesystem
// - follow symlinks

#define rtr_n    core->rtr_n
#define rtr_host core->rtr_host

// SIGINT only sets a flag, it neither ends a system call nor runs the callback of the interrupt
#define INTERRUPT_POLL_MS 100

struct rz_core_rtr_host_t {
	int proto;
	char host[512];
	int port;
	char file[1024];
	RzSocket *fd;
};

typedef struct {
	const char *host;
	int port;
} TextLog;

typedef struct {
	RzCore *core;
	char *input;
	RzAtomicBool *loop;
} RapThread;

RZ_API void rz_core_wait(RzCore *core) {
	rz_interrupt_set_breaked(core->intr, true);
}

static void http_logf(RzCore *core, const char *fmt, ...) {
	bool http_log_enabled = rz_config_get_i(core->config, "http.log");
	va_list ap;
	va_start(ap, fmt);
	if (http_log_enabled) {
		const char *http_log_file = rz_config_get(core->config, "http.logfile");
		if (http_log_file && *http_log_file) {
			char *msg = calloc(4096, 1);
			if (msg) {
				vsnprintf(msg, 4095, fmt, ap);
				rz_file_dump(http_log_file, (const ut8 *)msg, -1, true);
				free(msg);
			}
		} else {
			vfprintf(stderr, fmt, ap);
		}
	}
	va_end(ap);
}

/// \p encoded_cmd is encoded as a part of an URI
static RZ_OWN char *http_command_uri(RZ_NONNULL const char *host, int port, RZ_NULLABLE const char *encoded_cmd) {
	char *address = rz_socket_join_address(host, NULL);
	char *uri = rz_str_newf("http://%s:%d/cmd/%s", rz_str_get(address), port, rz_str_get(encoded_cmd));
	free(address);
	return uri;
}

static RZ_OWN char *rtrcmd(TextLog T, const char *str) {
	char *cmd = rz_str_uri_encode(str);
	char *uri = http_command_uri(T.host, T.port, cmd);
	free(cmd);
	char *res = rz_socket_http_get(uri, NULL, NULL);
	free(uri);
	return res;
}

static void showcursor(RzCore *core, int x) {
	if (core && core->vmode) {
		rz_cons_show_cursor(core->cons, x);
		rz_cons_enable_mouse(core->cons, x ? rz_config_get_i(core->config, "scr.wheel") : false);
	} else {
		rz_cons_enable_mouse(core->cons, false);
	}
	rz_cons_flush(core->cons);
}

// The links are relative to a request which ends in a slash.
static char *rtr_dir_files(const char *path) {
	char *ptr = rz_str_dup("<html><body>\n");
	const char *file;
	RzListIter *iter;
	// list files
	RzList *files = rz_sys_dir(path);
	RZ_LOG_WARN("core: listing directory %s\n", path);
	rz_list_foreach (files, iter, file) {
		if (file[0] == '.') {
			continue;
		}
		ptr = rz_str_appendf(ptr, "<a href=\"%s\">%s</a><br />\n", file, file);
	}
	rz_list_free(files);
	return rz_str_append(ptr, "</body></html>\n");
}

#if __UNIX__
static void dietime(int sig) {
	RZ_LOG_ERROR("core: it's die time!\n");
	exit(0);
}
#endif

static void activateDieTime(RzCore *core) {
	int dt = rz_config_get_i(core->config, "http.stop.after");
	if (dt > 0) {
#if __UNIX__
		rz_sys_signal(SIGALRM, dietime);
		alarm(dt);
#else
		RZ_LOG_ERROR("core: http.stop.after only works on *nix systems\n");
#endif
	}
}

#include "rtr_http.c"
#include "rtr_shell.c"

/**
 * Write the bytes of a register in the order of the target as hexadecimal digits
 *
 * \param size Bytes of the register in the profile of the client, those without a value are written as "xx"
 * \return The count of the digits, -1 if \p buf is too small
 */
static int write_register(RzReg *reg, RZ_NULLABLE RzRegItem *item, int size, bool big_endian, char *buf, size_t buf_size) {
	size_t digits = (size_t)size * 2;
	if (size < 1 || digits >= buf_size) {
		return -1;
	}
	memset(buf, 'x', digits);
	buf[digits] = '\0';
	RzBitVector *value = item ? rz_reg_get_bv(reg, item) : NULL;
	if (!value) {
		return digits;
	}
	size_t value_size = rz_bv_len_bytes(value);
	ut8 *bytes = calloc(RZ_MAX(value_size, size), 1);
	if (!bytes) {
		rz_bv_free(value);
		return -1;
	}
	rz_bv_set_to_bytes_le(value, bytes);
	rz_bv_free(value);
	for (int i = 0; i < size; i++) {
		sprintf(buf + i * 2, "%02x", bytes[big_endian ? size - 1 - i : i]);
	}
	free(bytes);
	return digits;
}

/**
 * Set a register to the hexadecimal digits of its bytes in the order of the target
 */
static bool read_register(RzReg *reg, RzRegItem *item, bool big_endian, const char *digits) {
	size_t value_size = RZ_MAX((item->size + 7) / 8, strlen(digits) / 2 + 1);
	ut8 *bytes = calloc(value_size, 1);
	if (!bytes) {
		return false;
	}
	bool result = false;
	int size = rz_hex_str2bin(digits, bytes);
	if (size > 0) {
		if (big_endian) {
			rz_mem_reverse(bytes, size);
		}
		RzBitVector *value = rz_bv_new_from_bytes_le(bytes, 0, item->size);
		result = value && rz_reg_set_bv(reg, item, value);
		rz_bv_free(value);
	}
	free(bytes);
	return result;
}

/**
 * Size in bytes of the register \p name in the profile of the client, 0 if it has none
 */
static int client_register_size(libgdbr_t *g, const char *name) {
	for (gdb_reg_t *r = g->registers; r && *r->name; r++) {
		if (!strcmp(r->name, name)) {
			return r->size / 8;
		}
	}
	return 0;
}

/**
 * Write all registers at their places in the profile of the client
 *
 * \return The count of the digits, -1 if \p buf is too small
 */
static int write_all_registers(libgdbr_t *g, RzReg *reg, bool big_endian, char *buf, size_t buf_size) {
	size_t end = 0;
	for (gdb_reg_t *r = g->registers; *r->name; r++) {
		end = RZ_MAX(end, (r->offset + r->size) / 4);
	}
	if (end >= buf_size) {
		return -1;
	}
	memset(buf, 'x', end);
	for (gdb_reg_t *r = g->registers; *r->name; r++) {
		size_t place = r->offset / 4;
		// the terminating zero belongs to the next register
		char next = buf[place + r->size / 4];
		if (write_register(reg, rz_reg_get(reg, r->name, -1), r->size / 8, big_endian, buf + place, buf_size - place) < 0) {
			return -1;
		}
		buf[place + r->size / 4] = next;
	}
	buf[end] = '\0';
	return end;
}

/**
 * Select a thread of the program, so that a client is told if it does not exist
 *
 * Any thread is accepted if the debugger can not list them.
 */
static bool select_thread(RzDebug *dbg, int tid) {
	RzList *threads = dbg->cur && dbg->cur->threads ? dbg->cur->threads(dbg, dbg->pid) : NULL;
	if (!threads) {
		return rz_debug_select(dbg, dbg->pid, tid);
	}
	bool found = false;
	RzListIter *iter;
	RzDebugPid *thread;
	rz_list_foreach (threads, iter, thread) {
		found |= thread->pid == tid;
	}
	rz_list_free(threads);
	return found && rz_debug_select(dbg, dbg->pid, tid);
}

/**
 * Run dc, dck, ds or `dsk <signal>`, which is a step that passes the signal
 */
static int resume_program(RzCore *core, const char *cmd) {
	RzDebug *dbg = core->dbg;
	int ret;
	if (rz_str_startswith(cmd, "dsk")) {
		rz_reg_arena_swap(dbg->reg, true);
		ret = rz_debug_step_kill(dbg, atoi(cmd + 3)) ? 0 : -1;
	} else {
		ret = rz_core_cmd(core, cmd, 0);
	}
	if (dbg->reason.type == RZ_DEBUG_REASON_EXIT_PID && !rz_debug_is_dead(dbg)) {
		// The protocol has no stop for a program that is about to exit, only for its end
		rz_debug_continue(dbg);
	}
	return ret;
}

static int rz_core_rtr_gdb_cb(libgdbr_t *g, void *core_ptr, const char *cmd,
	char *out_buf, size_t max_len) {
	int ret;
	RzList *list;
	RzListIter *iter;
	RzRegItem *r;
	ut64 m_off;
	bool be;
	RzDebugPid *dbgpid;
	if (!core_ptr || !cmd) {
		return -1;
	}
	RzCore *core = (RzCore *)core_ptr;
	switch (cmd[0]) {
	case '?': // Stop reason
		if (!out_buf) {
			return -1;
		}
		if (rz_debug_is_dead(core->dbg)) {
			ret = core->dbg->reason.exit_status;
			return snprintf(out_buf, max_len - 1, "%c%02x", ret < 0 ? 'X' : 'W', ret < 0 ? gdbr_signal_from_host(-ret) : ret);
		}
		// Breakpoints, steps and debuggers without signals are reported as SIGTRAP
		ret = core->dbg->reason.signum > 0 ? gdbr_signal_from_host(core->dbg->reason.signum) : GDBR_SIGNAL_TRAP;
		// dbg->reason.tid is not correct for the native debugger
		return snprintf(out_buf, max_len - 1, "T%02xthread:%x;", ret, core->dbg->tid);
	case 'd':
		switch (cmd[1]) {
		case 'm': // dm
			if (snprintf(out_buf, max_len - 1, "%" PFMT64x, rz_debug_get_baddr(core->dbg, NULL)) < 0) {
				return -1;
			}
			return 0;
		case 'p': // dp
			switch (cmd[2]) {
			case '\0': // dp
				// TODO support multiprocess
				snprintf(out_buf, max_len - 1, "QC%x", core->dbg->tid);
				return 0;
			case 't':
				switch (cmd[3]) {
				case '\0': // dpt
					if (!core->dbg->cur->threads) {
						return -1;
					}
					if (!(list = core->dbg->cur->threads(core->dbg, core->dbg->pid))) {
						return -1;
					}
					memset(out_buf, 0, max_len);
					out_buf[0] = 'm';
					ret = 1;
					rz_list_foreach (list, iter, dbgpid) {
						// Max length of a hex pid = 8?
						if (ret >= max_len - 9) {
							break;
						}
						snprintf(out_buf + ret, max_len - ret - 1, "%x,", dbgpid->pid);
						ret = strlen(out_buf);
					}
					if (ret > 1) {
						ret--;
						out_buf[ret] = '\0';
					}
					rz_list_free(list);
					return 0;
				case 'r': // dptr -> return current tid as int
					return core->dbg->tid;
				case '=': // dpt=<tid>
					return select_thread(core->dbg, atoi(cmd + 4)) ? 0 : -1;
				default:
					return rz_core_cmd(core, cmd, 0);
				}
			}
			break;
		case 'r': // dr
			rz_debug_reg_sync(core->dbg, RZ_REG_TYPE_ANY, false);
			be = rz_config_get_b(core->config, "cfg.bigendian");
			if (isspace((ut8)cmd[2])) { // dr reg
				const char *digits = strchr(cmd, '=');
				char *name = digits ? rz_str_ndup(cmd + 3, digits - cmd - 3) : rz_str_dup(cmd + 3);
				if (!name) {
					return -1;
				}
				r = rz_reg_get(core->dbg->reg, name, -1);
				int size = client_register_size(g, name);
				free(name);
				if (!digits) {
					if (!size && r) {
						size = (r->size + 7) / 8;
					}
					return write_register(core->dbg->reg, r, size, be, out_buf, max_len);
				}
				digits++;
				if (rz_str_startswith(digits, "0x")) {
					digits += 2;
				}
				if (!r || !read_register(core->dbg->reg, r, be, digits)) {
					return -1;
				}
				return rz_debug_reg_sync(core->dbg, r->arena, true) ? 0 : -1;
			}
			// dr - Print all registers
			if (!g->registers) {
				return -1;
			}
			return write_all_registers(g, core->dbg->reg, be, out_buf, max_len);
		case 'c': // dc and dck
		case 's': // ds and dsk
			return resume_program(core, cmd);
		default:
			return rz_core_cmd(core, cmd, 0);
		}
		break;
	case 'i':
		switch (cmd[1]) {
		case 'f': {
			ut64 off, len, sz, namelen;
			RzIODesc *desc = core && core->file ? rz_io_desc_get(core->io, core->file->fd) : NULL;
			if (sscanf(cmd + 2, "%" PFMT64x ",%" PFMT64x, &off, &len) != 2) {
				strcpy(out_buf, "E00");
				return 0;
			}
			namelen = desc ? strlen(desc->name) : 0;
			if (off >= namelen) {
				strcpy(out_buf, "l");
				return 0;
			}
			sz = RZ_MIN(max_len - 2, len) + 2;
			len = snprintf(out_buf, sz, "l%s", desc ? (desc->name + off) : "");
			if (len >= sz) {
				// There's more left
				out_buf[0] = 'm';
			}
			return 0;
		}
		}
		break;
	case 'm':
		if (sscanf(cmd + 1, "%" PFMT64x ",%x", &m_off, &ret) != 2 || ret < 1) {
			return -1;
		} else if (ret > max_len) {
			ret = max_len;
		}
		if (rz_io_read_at_mapped(core->io, m_off, (ut8 *)out_buf, ret)) {
			return ret;
		}
		return -1;
	default:
		return rz_core_cmd(core, cmd, 0);
	}
	return -1;
}

// path = "<port> <file_name>"
static bool rz_core_rtr_gdb_run(RzCore *core, ut32 port, const char *file_path, const char *gdb_args, bool debug_msg) {
	RzSocket *sock;
	libgdbr_t *g;
	char port_str[11] = { 0 };
	snprintf(port_str, sizeof(port_str) - 1, "%" PFMT32d, port);

	if (!core || !file_path) {
		return false;
	}
	if (port > 65535 || !port) {
		RZ_LOG_ERROR("core: gdbserver: Invalid port: %" PFMT32d "\n", port);
		return false;
	}

	if (!rz_core_file_open(core, file_path, RZ_PERM_R, 0)) {
		RZ_LOG_ERROR("core: cannot open file (%s)\n", file_path);
		return false;
	}
	ut64 baddr = rz_config_get_i(core->config, "bin.baddr");
	rz_core_bin_load(core, NULL, baddr);
	rz_core_file_reopen_debug(core, gdb_args);

	if (!(sock = rz_socket_new(false))) {
		RZ_LOG_ERROR("core: gdbserver: Could not open socket for listening\n");
		return false;
	}
	if (!rz_socket_listen(sock, port_str, NULL)) {
		rz_socket_free(sock);
		RZ_LOG_ERROR("core: gdbserver: Cannot listen on port: %s\n", port_str);
		return false;
	}
	if (!(g = RZ_NEW0(libgdbr_t))) {
		rz_socket_free(sock);
		RZ_LOG_ERROR("core: gdbserver: Cannot alloc libgdbr instance\n");
		return false;
	}
	gdbr_init(g, true);
	gdbr_set_interrupt(g, core->intr);
	g->server_debug = debug_msg;
	int arch = rz_sys_arch_id(rz_config_get(core->config, "asm.arch"));
	int bits = rz_config_get_i(core->config, "asm.bits");
	gdbr_set_architecture(g, arch, bits);
	core->gdbserver_up = 1;
	// created by gdbr_init(), but not needed by a server
	rz_socket_free(g->sock);
	RZ_LOG_ERROR("core: gdbserver: started on port %" PFMT32d ", file: %s\n", port, file_path);

	for (;;) {
		if (!(g->sock = rz_socket_accept(sock))) {
			break;
		}
		g->connected = 1;
		int ret = gdbr_server_serve(g, rz_core_rtr_gdb_cb, (void *)core);
		rz_socket_free(g->sock);
		g->sock = NULL;
		g->connected = 0;
		if (ret < 0) {
			break;
		}
	}
	core->gdbserver_up = 0;
	gdbr_cleanup(g);
	free(g);
	rz_socket_free(sock);
	return true;
}

RZ_API bool rz_core_rtr_gdb(RzCore *core, ut32 port, const char *file_path, RZ_NULLABLE const char *gdb_args, bool debug_msg) {
	// TODO: do stuff with launch
	if (core->gdbserver_up) {
		RZ_LOG_ERROR("core: gdbserver is already running\n");
		return false;
	}
	return rz_core_rtr_gdb_run(core, port, file_path, gdb_args, debug_msg);
}

RZ_API void rz_core_rtr_pushout(RzCore *core, const char *input) {
	int fd = atoi(input);
	const char *cmd = NULL;
	char *str = NULL;
	if (fd) {
		int i;
		for (i = 0; i < RTR_MAX_HOSTS; i++) {
			if (rtr_host[i].fd && rtr_host[i].fd->fd == fd) {
				break;
			}
		}
		if (i == RTR_MAX_HOSTS) {
			RZ_LOG_ERROR("core: unknown host\n");
			return;
		}
		rtr_n = i;
		if (!(cmd = strchr(input, ' '))) {
			RZ_LOG_ERROR("core: cannot find ' ' in the input\n");
			return;
		}
	} else {
		cmd = input;
	}

	RzCoreRtrHost *rh = &rtr_host[rtr_n];
	if (!rh->fd || !rh->fd->fd) {
		RZ_LOG_ERROR("core: unknown host\n");
		return;
	}

	if (!(str = rz_core_cmd_str(core, cmd))) {
		RZ_LOG_ERROR("core: rizin_cmd_str returned NULL\n");
		return;
	}

	switch (rh->proto) {
	case RTR_PROTOCOL_HTTP:
		RZ_LOG_WARN("core: RTR_PROTOCOL_HTTP has not been implemented\n");
		break;
	case RTR_PROTOCOL_UNIX:
	case RTR_PROTOCOL_TCP:
	case RTR_PROTOCOL_UDP:
		// the command can have removed the connection or selected another one
		if (rh->fd) {
			rz_socket_write(rh->fd, str, strlen(str));
		}
		break;
	default:
		RZ_LOG_ERROR("core: unknown protocol\n");
		break;
	}
	free(str);
}

RZ_API void rz_core_rtr_list(RzCore *core) {
	int i;
	for (i = 0; i < RTR_MAX_HOSTS; i++) {
		if (!rtr_host[i].fd) {
			continue;
		}
		// a colon in the path of a socket has no meaning
		const bool is_path = rtr_host[i].proto == RTR_PROTOCOL_UNIX;
		char *host = is_path ? rz_str_dup(rtr_host[i].host) : rz_socket_join_address(rtr_host[i].host, NULL);
		rz_cons_printf(core->cons, "%d fd:%i %s://%s:%i/%s\n",
			i, (int)rtr_host[i].fd->fd, rtr_protocol_name(rtr_host[i].proto), rz_str_get(host),
			rtr_host[i].port, rtr_host[i].file);
		free(host);
	}
}

RZ_API void rz_core_rtr_add(RzCore *core, const char *_input) {
	char *port, input[1024], *file = NULL;
	int i, timeout, ret;
	RzSocket *fd;

	timeout = rz_config_get_i(core->config, "http.timeout");
	strncpy(input, _input, sizeof(input) - 4);
	input[sizeof(input) - 4] = '\0';

	int proto = RTR_PROTOCOL_HTTP;
	char *host = (char *)rz_str_trim_head_ro(input);
	char *pikaboo = strstr(host, "://");
	if (pikaboo) {
		struct {
			const char *name;
			int protocol;
		} uris[7] = {
			{ "tcp", RTR_PROTOCOL_TCP },
			{ "udp", RTR_PROTOCOL_UDP },
			{ "http", RTR_PROTOCOL_HTTP },
			{ "unix", RTR_PROTOCOL_UNIX },
			{ NULL, 0 }
		};
		char *s = rz_str_ndup(input, pikaboo - input);
		// int nlen = pikaboo - input;
		for (i = 0; uris[i].name; i++) {
			if (rz_str_endswith(s, uris[i].name)) {
				proto = uris[i].protocol;
				host = pikaboo + 3;
				break;
			}
		}
		free(s);
	}
	if (proto == RTR_PROTOCOL_UNIX) {
		// the rest is the path of the socket
		port = "";
		file = "";
	} else {
		file = strchr(host, '/');
		if (file) {
			*file = 0;
			file = (char *)rz_str_trim_head_ro(file + 1);
		} else {
			file = "cmd/";
			RZ_LOG_ERROR("core: Missing '/'\n");
		}
		port = rz_socket_split_address(&host);
		if (port) {
			rz_str_trim(port);
		} else {
			port = "80";
		}
	}

	for (i = 0; i < RTR_MAX_HOSTS && rtr_host[i].fd; i++) {
	}
	if (i == RTR_MAX_HOSTS) {
		RZ_LOG_ERROR("core: Too many open connections\n");
		return;
	}

	fd = rz_socket_new(false);
	if (!fd) {
		RZ_LOG_ERROR("core: Cannot create new socket\n");
		return;
	}
	switch (proto) {
	case RTR_PROTOCOL_HTTP: {
		int len;
		char *address = rz_socket_join_address(host, port);
		char *uri = rz_str_newf("http://%s/%s", rz_str_get(address), file);
		free(address);
		char *str = rz_socket_http_get(uri, NULL, &len);
		free(uri);
		if (!str) {
			RZ_LOG_ERROR("core: cannot find peer\n");
			rz_socket_free(fd);
			return;
		}
		core->num->value = 0;
		// eprintf ("Connected to: 'http://%s:%s'\n", host, port);
		free(str);
	} break;
	case RTR_PROTOCOL_UNIX:
		if (!rz_socket_connect_unix(fd, host)) {
			core->num->value = 1;
			RZ_LOG_ERROR("core: Cannot connect to 'unix://%s'\n", host);
			rz_socket_free(fd);
			return;
		}
		core->num->value = 0;
		RZ_LOG_INFO("core: Connected to: 'unix://%s'\n", host);
		break;
	case RTR_PROTOCOL_TCP:
		if (!rz_socket_connect_tcp(fd, host, port, timeout)) {
			core->num->value = 1;
			RZ_LOG_ERROR("core: Cannot connect to '%s' (%s)\n", host, port);
			rz_socket_free(fd);
			return;
		}
		core->num->value = 0;
		RZ_LOG_INFO("core: Connected to: %s at port %s\n", host, port);
		break;
	case RTR_PROTOCOL_UDP:
		if (!rz_socket_connect_udp(fd, host, port, timeout)) {
			core->num->value = 1;
			RZ_LOG_ERROR("core: Cannot connect to '%s' (%s)\n", host, port);
			rz_socket_free(fd);
			return;
		}
		core->num->value = 0;
		RZ_LOG_INFO("core: Connected to: %s at port %s\n", host, port);
		break;
	}
	ret = core->num->value;
	rtr_host[i].proto = proto;
	strncpy(rtr_host[i].host, host, sizeof(rtr_host[i].host) - 1);
	rtr_host[i].port = rz_num_get(core->num, port);
	strncpy(rtr_host[i].file, file, sizeof(rtr_host[i].file) - 1);
	rtr_host[i].fd = fd;
	rtr_n = i;
	core->num->value = ret;
}

RZ_API void rz_core_rtr_remove(RzCore *core, const char *input) {
	int i;

	if (IS_DIGIT(input[0])) {
		i = rz_num_math(core->num, input);
		if (i >= 0 && i < RTR_MAX_HOSTS) {
			rz_socket_free(rtr_host[i].fd);
			rtr_host[i].fd = NULL;
		}
	} else {
		for (i = 0; i < RTR_MAX_HOSTS; i++) {
			if (rtr_host[i].fd) {
				rz_socket_free(rtr_host[i].fd);
				rtr_host[i].fd = NULL;
			}
		}
		memset(rtr_host, '\0', RTR_MAX_HOSTS * sizeof(RzCoreRtrHost));
		rtr_n = 0;
	}
}

RZ_API void rz_core_rtr_session(RzCore *core, const char *input) {
	__rtr_shell(core, atoi(input));
}

RZ_API void rz_core_rtr_cmd(RzCore *core, const char *input) {
	unsigned int cmd_len = 0;
	char tmpbuf[8];
	int fd = atoi(input);
	if (!fd && *input != '0') {
		fd = -1;
	}
	const char *cmd = strchr(rz_str_trim_head_ro(input), ' ');
	if (cmd) {
		cmd++;
		cmd_len = strlen(cmd);
	}
	if (fd != -1) {
		if (fd >= 0 && fd < RTR_MAX_HOSTS) {
			rtr_n = fd;
		}
	} else {
		// XXX
		cmd = input;
		cmd_len = strlen(cmd);
	}

	if (!rtr_host[rtr_n].fd) {
		RZ_LOG_ERROR("core: Unknown host\n");
		core->num->value = 1; // fail
		return;
	}

	if (rtr_host[rtr_n].proto == RTR_PROTOCOL_TCP) {
		RzCoreRtrHost *rh = &rtr_host[rtr_n];
		RzSocket *s = rh->fd;
		if (cmd_len < 1 || cmd_len > 16384) {
			return;
		}
		rz_socket_close(s);
		if (!rz_socket_connect(s, rh->host, rz_strf(tmpbuf, "%d", rh->port), RZ_SOCKET_PROTO_TCP, 0)) {
			RZ_LOG_ERROR("core: Cannot connect to '%s' (%d)\n", rh->host, rh->port);
			return;
		}
		rz_socket_write(s, (ut8 *)cmd, cmd_len);
		rz_socket_write(s, "\n", 1);
		// the peer closes the connection after the output
		int len = 0;
		char *cmd_output = (char *)rz_socket_slurp(s, &len);
		rz_socket_close(s);
		rz_cons_printf(core->cons, "%.*s\n", len, rz_str_get(cmd_output));
		free(cmd_output);
		return;
	}

	if (rtr_host[rtr_n].proto == RTR_PROTOCOL_HTTP) {
		RzCoreRtrHost *rh = &rtr_host[rtr_n];
		if (cmd_len < 1 || cmd_len > 16384) {
			return;
		}
		int len;
		char *encoded = rz_str_uri_encode(cmd);
		char *uri = http_command_uri(rh->host, rh->port, encoded);
		free(encoded);
		char *str = rz_socket_http_get(uri, NULL, &len);
		if (!str) {
			RZ_LOG_ERROR("core: cannot find '%s'\n", uri);
			free(uri);
			return;
		}
		core->num->value = 0;
		str[len] = 0;
		rz_cons_print(core->cons, str);
		free((void *)str);
		free((void *)uri);
		return;
	}

	RZ_LOG_ERROR("core: unknown protocol\n");
}

// TODO: support len for binary data?
RZ_API char *rz_core_rtr_cmds_query(RzCore *core, const char *host, const char *port, const char *cmd) {
	RzSocket *s = rz_socket_new(0);
	const int timeout = 0;
	char *rbuf = NULL;
	int retries = 6;
	ut8 buf[1024];

	if (!s) {
		return NULL;
	}
	for (; retries > 0; rz_sys_usleep(10 * 1000)) {
		if (rz_socket_connect(s, host, port, RZ_SOCKET_PROTO_TCP, timeout)) {
			break;
		}
		retries--;
	}
	if (retries > 0) {
		rbuf = rz_str_dup("");
		// the command server waits for the end of the line
		rz_socket_write(s, (void *)cmd, strlen(cmd));
		rz_socket_write(s, "\n", 1);
		for (;;) {
			int ret = rz_socket_read(s, buf, sizeof(buf) - 1);
			if (ret < 1) {
				break;
			}
			buf[ret] = 0;
			rbuf = rz_str_append(rbuf, (const char *)buf);
		}
	} else {
		eprintf("Cannot connect\n");
	}
	rz_socket_free(s);
	return rbuf;
}

/**
 * \brief Allocates core rtr structure
 *
 * \param core RzCore to initialize rtr structure
 */
RZ_API bool rz_core_rtr_init(RZ_NONNULL RzCore *core) {
	rz_return_val_if_fail(core, false);
	rtr_host = RZ_NEWS0(RzCoreRtrHost, RTR_MAX_HOSTS);
	return rtr_host;
}

/**
 * Wait until \p sock can be read, or until \p sp or an interrupt stops the server
 */
static RzStopPipeSelectResult wait_for_socket(RzCore *core, RzStopPipe *sp, RzSocket *sock) {
	RzStopPipeSelectResult result;
	do {
		result = rz_stop_pipe_select_single(sp, sock, false, INTERRUPT_POLL_MS);
	} while (result == RZ_STOP_PIPE_TIMEOUT && !rz_interrupt_is_breaked(core->intr));
	return result == RZ_STOP_PIPE_TIMEOUT ? RZ_STOP_PIPE_STOPPED : result;
}

/**
 * Command TCP Server
 *
 * Listen for tcp connections on the given port (respecting tcp.islocal).
 * Once a client connects, a rizin command followed by a single \n is expected.
 * The command will be run, the result sent to the client and the connection closed.
 */
RZ_API void rz_core_rtr_cmds(RzCore *core, const char *port) {
	RzStopPipe *sp = rz_stop_pipe_new();
	if (!sp) {
		return;
	}
	RzSocket *s = rz_socket_new(false);
	if (!s) {
		goto err_sp;
	}
	s->local = rz_config_get_i(core->config, "tcp.islocal");

	if (!rz_socket_listen(s, port, NULL)) {
		RZ_LOG_ERROR("Cannot listen on port %s\n", port);
		goto err_socket;
	}

	RZ_LOG_INFO("core: listening for commands on port %s\n", port);
	rz_interrupt_break_push(core->intr, (RzInterruptBreakCallback)rz_stop_pipe_stop, sp);
	for (;;) {
		// wait for connection
		if (rz_interrupt_is_breaked(core->intr)) {
			break;
		}
		void *bed = rz_interrupt_sleep_begin(core->intr);
		RzStopPipeSelectResult spr = wait_for_socket(core, sp, s);
		if (spr != RZ_STOP_PIPE_SOCKET_READY) {
			rz_interrupt_sleep_end(core->intr, bed);
			if (spr == RZ_STOP_PIPE_ERROR) {
				RZ_LOG_ERROR("Failed to select on stop pipe and listening socket\n");
			}
			break;
		}
		RzSocket *ch = rz_socket_accept(s);
		if (!ch) {
			rz_interrupt_sleep_end(core->intr, bed);
			RZ_LOG_ERROR("Failed to accept\n");
			break;
		}

		// read command
		char buf[4096];
		size_t buf_filled = 0;
		while (buf_filled < sizeof(buf) - 1) {
			RzStopPipeSelectResult spr = wait_for_socket(core, sp, ch);
			if (spr != RZ_STOP_PIPE_SOCKET_READY) {
				rz_interrupt_sleep_end(core->intr, bed);
				if (spr == RZ_STOP_PIPE_ERROR) {
					RZ_LOG_ERROR("Failed to select on stop pipe and child socket\n");
				}
				rz_socket_close(ch);
				rz_socket_free(ch);
				goto break_outer;
			}
			int ret = rz_socket_read(ch, (ut8 *)buf + buf_filled, sizeof(buf) - buf_filled - 1);
			if (ret <= 0) {
				buf_filled = 0; // If the peer has already closed or an error happened, no need to handle any command
				if (ret < 0) {
					RZ_LOG_ERROR("Failed to read from socket\n");
				}
				break;
			}
			// As soon as '\n' is received, the command is considered completed
			buf[buf_filled + ret] = '\0';
			char *end = strchr(buf + buf_filled, '\n');
			buf_filled += ret;
			if (end) {
				*end = '\0';
				break;
			}
		}
		rz_interrupt_sleep_end(core->intr, bed);

		// run command and reply
		if (buf_filled > 0) {
			char *str = rz_core_cmd_str(core, (const char *)buf);
			bed = rz_interrupt_sleep_begin(core->intr);
			if (str && *str) {
				rz_socket_write(ch, str, strlen(str));
			} else {
				rz_socket_write(ch, "\n", 1);
			}
			rz_interrupt_sleep_end(core->intr, bed);
			free(str);
		}
		rz_socket_close(ch);
		rz_socket_free(ch);
	}
break_outer:
	rz_interrupt_break_pop(core->intr);
err_socket:
	rz_socket_free(s);
err_sp:
	rz_stop_pipe_free(sp);
}
