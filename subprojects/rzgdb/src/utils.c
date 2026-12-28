// SPDX-FileCopyrightText: 2014 defragger <rlaemmert@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz_types.h"
#include "rz_util.h"
#include "utils.h"
#include "libgdbr.h"
#include <signal.h>

// XXX: most of those functions are already implemented in rz_util. reuse!

/**
 * Function creates the checksum
 * for the given command
 * - command : is used to calculate the checksum needs to be null terminated
 * \returns : calculated checksum
 */
uint8_t cmd_checksum(const char *command) {
	uint8_t sum = 0;
	while (*command != '\0') {
		sum += *command++;
	}
	return sum;
}

/**
 * Converts str to uint64_t
 */
uint64_t unpack_uint64(char *buff, int len) {
	int nibble;
	uint64_t retval = 0;
	while (len) {
		nibble = hex2int(*buff++);
		retval |= nibble;
		len--;
		if (len) {
			retval = retval << 4;
		}
	}
	return retval;
}

/**
 * Changed byte order and
 * converts the value into uint64_t
 */
uint64_t unpack_uint64_co(char *buff, int len) {
	uint64_t result = 0;
	int i;
	for (i = len - 2; i >= 0; i -= 2) {
		result |= unpack_uint64(&buff[i], 2);
		if (i) {
			result <<= 8;
		}
	}
	return result;
}

/**
 * Converts a given hex character into its int value
 * \returns value of hex or -1 on error
 */
int hex2int(int ch) {
	if (ch >= 'a' && ch <= 'f') {
		return ch - 'a' + 10;
	}
	if (ch >= 'A' && ch <= 'F') {
		return ch - 'A' + 10;
	}
	if (ch >= '0' && ch <= '9') {
		return ch - '0';
	}
	return -1;
}

/**
 * Converts a given nibble (4bit) into its hex representation
 * \returns hex char or -1 on error
 */
int int2hex(int i) {
	if (i >= 0 && i <= 9) {
		return i + 48;
	}
	if (i >= 10 && i <= 15) {
		return i + 87;
	}
	return -1;
}

char hex2char(char *hex) {
	uint8_t result = hex2int((int)hex[0]);
	result <<= 4;
	result |= hex2int(hex[1]);
	return (char)result;
}

int unpack_hex(const char *src, ut64 len, char *dst) {
	int i = 0;
	while (i < (len / 2)) {
		int val = hex2int(src[(i * 2)]);
		if (val > 0) {
			val <<= 4;
		} else {
			val = 0;
		}
		val |= hex2int(src[(i * 2) + 1]);
		dst[i++] = val;
	}
	dst[i] = '\0';
	return len;
}

int pack_hex(const char *src, ut64 len, char *dst) {
	int i = 0;
	int x = 0;
	while (i < (len * 2)) {
		int val = (src[x] & 0xf0) >> 4;
		dst[i++] = int2hex(val);
		dst[i++] = int2hex(src[x++] & 0x0f);
	}
	dst[i] = '\0';
	return (len / 2);
}

void hexdump(void *ptr, ut64 len, ut64 offset) {
	unsigned char *data = (unsigned char *)ptr;
	int x = 0;
	char hex[49], *p;
	char txt[17], *c;
	ut64 curr_offset;
	while (x < len) {
		p = hex;
		c = txt;
		curr_offset = x + offset;

		do {
			p += sprintf(p, "%02x ", data[x]);
			*c++ = (data[x] >= 32 && data[x] <= 127) ? data[x] : '.';
		} while (++x % 16 && x < len);

		*c = '\0';
		eprintf("0x%016" PFMT64x ": %-48s- %s\n", (curr_offset), hex, txt);
	}
}

int write_thread_id(char *dest, int len, int pid, int tid, bool multiprocess) {
	if (!multiprocess) {
		if (tid < 0) {
			strncpy(dest, "-1", len);
			return 0;
		}
		return snprintf(dest, len, "%x", tid);
	}
	if (pid <= 0) {
		return -1;
	}
	if (tid < 0) {
		return snprintf(dest, len, "p%x.-1", pid);
	}
	return snprintf(dest, len, "p%x.%x", pid, tid);
}

int read_thread_id(const char *src, int *pid, int *tid, bool multiprocess) {
	char *ptr1;
	if (multiprocess && *src == 'p') {
		src++;
		if (!(ptr1 = strchr(src, '.'))) {
			return -1;
		}
		ptr1++;
		if (rz_str_startswith(src, "-1")) {
			if (rz_str_startswith(ptr1, "-1")) {
				*pid = *tid = -1;
				return 0;
			}
			return -1;
		}
		if (!isxdigit(*src)) {
			return -1;
		}
		if (rz_str_startswith(ptr1, "-1")) {
			*pid = (int)strtol(src, NULL, 16);
			*tid = -1;
			return 0;
		}
		if (!isxdigit(*ptr1)) {
			return -1;
		}
		*pid = (int)strtol(src, NULL, 16);
		*tid = (int)strtol(ptr1, NULL, 16);
		return 0;
	}
	if (rz_str_startswith(src, "-1")) {
		*tid = -1;
		return 0;
	}
	if (!isxdigit(*src)) {
		return -1;
	}
	*pid = *tid = (int)strtol(src, NULL, 16);
	return 0;
}

/// Numbers of the signals in the protocol, which do not depend on the system of the target
static const struct {
	int protocol;
	int host;
} signal_numbers[] = {
	{ 2, SIGINT },
	{ 4, SIGILL },
	{ 6, SIGABRT },
	{ 8, SIGFPE },
	{ 11, SIGSEGV },
	{ 15, SIGTERM },
#if !__WINDOWS__
	{ 1, SIGHUP },
	{ 3, SIGQUIT },
	{ 9, SIGKILL },
	{ 10, SIGBUS },
	{ 12, SIGSYS },
	{ 13, SIGPIPE },
	{ 14, SIGALRM },
	{ 16, SIGURG },
	{ 17, SIGSTOP },
	{ 18, SIGTSTP },
	{ 19, SIGCONT },
	{ 20, SIGCHLD },
	{ 21, SIGTTIN },
	{ 22, SIGTTOU },
	{ 24, SIGXCPU },
	{ 25, SIGXFSZ },
	{ 26, SIGVTALRM },
	{ 27, SIGPROF },
	{ 30, SIGUSR1 },
	{ 31, SIGUSR2 },
#endif
#ifdef SIGTRAP
	{ GDBR_SIGNAL_TRAP, SIGTRAP },
#else
	{ GDBR_SIGNAL_TRAP, GDBR_SIGNAL_TRAP }, // reported for each breakpoint and step
#endif
#ifdef SIGEMT
	{ 7, SIGEMT },
#endif
#ifdef SIGIO
	{ 23, SIGIO },
#endif
#ifdef SIGWINCH
	{ 28, SIGWINCH },
#endif
#ifdef SIGPWR
	{ 32, SIGPWR },
#endif
#ifdef SIGPOLL
	{ 33, SIGPOLL },
#endif
#ifdef SIGINFO
	{ 142, SIGINFO },
#endif
};

#ifdef SIGRTMAX
/// Ranges of the real-time signals in the protocol. The host has the same ones up to SIGRTMAX.
static const struct {
	int protocol;
	int first;
	int last;
} realtime_signals[] = {
	{ 77, 32, 32 },
	{ 45, 33, 63 },
	{ 78, 64, 127 },
};
#endif

/**
 * \brief Get the number that this system has for a signal of the protocol
 * \return the number, or 0 if there is no signal or the system does not have it
 */
int gdbr_signal_to_host(int protocol) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(signal_numbers); i++) {
		if (signal_numbers[i].protocol == protocol) {
			return signal_numbers[i].host;
		}
	}
#ifdef SIGRTMAX
	for (size_t i = 0; i < RZ_ARRAY_SIZE(realtime_signals); i++) {
		const int host = protocol - realtime_signals[i].protocol + realtime_signals[i].first;
		if (host >= realtime_signals[i].first && host <= RZ_MIN(realtime_signals[i].last, SIGRTMAX)) {
			return host;
		}
	}
#endif
	if (protocol) {
		RZ_LOG_WARN("gdb: this system does not have the signal %d of the protocol\n", protocol);
	}
	return 0;
}

/**
 * \brief Get the number that the protocol has for a signal of this system
 * \return the number, or GDBR_SIGNAL_UNKNOWN if the protocol does not have the signal
 */
int gdbr_signal_from_host(int host) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(signal_numbers); i++) {
		if (signal_numbers[i].host == host) {
			return signal_numbers[i].protocol;
		}
	}
#ifdef SIGRTMAX
	for (size_t i = 0; i < RZ_ARRAY_SIZE(realtime_signals); i++) {
		if (host >= realtime_signals[i].first && host <= realtime_signals[i].last) {
			return realtime_signals[i].protocol + host - realtime_signals[i].first;
		}
	}
#endif
	return GDBR_SIGNAL_UNKNOWN;
}

/**
 * \brief Get the number that this system has for a signal which the server reports
 *
 * The servers of LLDB do not use the numbers of the protocol, but those of their own system, which
 * is taken to be the same as this one.
 */
int gdbr_signal_from_server(const libgdbr_t *g, int signal) {
	return g->remote_type == GDB_REMOTE_TYPE_LLDB ? signal : gdbr_signal_to_host(signal);
}

/**
 * \brief Get the number that the server has for a signal of this system, see gdbr_signal_from_server()
 * \return the number, or GDBR_SIGNAL_UNKNOWN if the protocol does not have the signal
 */
int gdbr_signal_to_server(const libgdbr_t *g, int host) {
	return g->remote_type == GDB_REMOTE_TYPE_LLDB ? host : gdbr_signal_from_host(host);
}
