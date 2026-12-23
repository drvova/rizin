// SPDX-FileCopyrightText: 2022 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file io_bochs.c
 * Spawns a bochs session with the given configuration file.
 *
 * Website: https://bochs.sourceforge.io/
 *
 * Bochs is a highly portable open source IA-32 (x86) PC emulator written in C++,
 * that runs on most popular platforms.
 * It includes emulation of the Intel x86 CPU, common I/O devices, and a custom BIOS.
 *
 * This plugin spawns via rz_subprocess the bochs binary and provides methods
 * to read and write the memory of the debugger/emulator.
 *
 * Bochs always spawns a GUI which emulates the framebuffer and the terminal
 * allows to input commands.
 *
 * This IO plugins uses the following commands to read and write the memory of the emulator:
 *
 * - `setpmem <addr> <word len> <value>` is used to write at a given address a word/half/byte
 *   to avoid endianness problems, the io plugins write 1 byte per command
 *
 * - `xp /<n bytes>mb <addr>` is used to dump memory at a given address; it outputs bytes
 *   which are then parsed and written into a ut8 buffer.
 *
 * The emulator does not allow to seek at an address therefore the lseek method always
 * returns whatever offset the user requests and outputs `UT32_MAX + offset` when RZ_IO_SEEK_END
 * is used.
 */

#include <rz_io.h>
#include <rz_lib.h>
#include <rz_util.h>

#include "rz_io_plugins.h"

#define BOCHS_URI_PREFIX "bochs://"
#define BOCHS_URI_SIZE   strlen(BOCHS_URI_PREFIX)
#define BOCHS_PROMPT     "<bochs:"
#define BOCHS_LINE_SIZE  64

extern RzIOPlugin rz_io_plugin_bochs;

static void io_bochs_uri_usage(void) {
	RZ_LOG_ERROR("io: bochs: Expected 'bochs://<path to bochs bin>#<path to bochs rc file>\n");
	RZ_LOG_ERROR("io: bochs: Usage example: 'rizin bochs:///bin/bochs#/path/to/bochsrc\n");
}

static bool io_bochs_is_uri(RzIO *io, const char *file, bool many) {
	return !strncmp(file, BOCHS_URI_PREFIX, BOCHS_URI_SIZE);
}

/**
 * Read one line, or a part of it after a timeout
 *
 * \return NULL if bochs has closed its output
 */
static RZ_BORROW RzStrBuf *io_bochs_read_line(RzSubprocess *bochs, ut64 timeout_ms) {
	const ut64 start = rz_time_now_mono();
	RzStrBuf *line = rz_subprocess_stdout_readline(bochs, timeout_ms);
	// There is also no output after a timeout, but that takes longer
	if (!line || (rz_strbuf_is_empty(line) && rz_time_now_mono() - start < timeout_ms * RZ_USEC_PER_MSEC)) {
		return NULL;
	}
	return line;
}

/**
 * Wait until bochs expects a command
 *
 * \param show Print the lines when they are complete
 * \return All lines before the prompt, or NULL if bochs has ended
 */
static RZ_OWN char *io_bochs_read_until_prompt(RzSubprocess *bochs, ut64 timeout_ms, bool show) {
	RzStrBuf *output = rz_strbuf_new("");
	if (!output) {
		return NULL;
	}
	size_t line_start = 0;
	RzStrBuf *part = NULL;
	while ((part = io_bochs_read_line(bochs, timeout_ms))) {
		if (rz_strbuf_is_empty(part)) {
			continue;
		}
		rz_strbuf_append_n(output, rz_strbuf_get(part), rz_strbuf_length(part));
		const char *line = rz_strbuf_get(output) + line_start;
		if (strstr(line, BOCHS_PROMPT)) {
			rz_strbuf_slice(output, 0, line_start);
			return rz_strbuf_drain(output);
		}
		const size_t length = rz_strbuf_length(output);
		if (rz_strbuf_get(output)[length - 1] != '\n') {
			continue;
		}
		if (show) {
			eprintf("%s", line);
		}
		line_start = length;
	}
	if (show) {
		eprintf("%s", rz_strbuf_get(output) + line_start);
	}
	rz_strbuf_free(output);
	return NULL;
}

/**
 * \param command The command with its newline
 * \return The output of the command, or NULL if bochs has ended
 */
static RZ_OWN char *io_bochs_send_command(RzSubprocess *bochs, const char *command) {
	if (rz_subprocess_stdin_write(bochs, (const ut8 *)command, strlen(command)) < 0) {
		return NULL;
	}
	return io_bochs_read_until_prompt(bochs, 10, false);
}

static RzIODesc *io_bochs_open(RzIO *io, const char *file, int rw, int mode) {
	if (!io_bochs_is_uri(io, file, 0)) {
		return NULL;
	} else if (RZ_STR_ISEMPTY(file + BOCHS_URI_SIZE)) {
		io_bochs_uri_usage();
		return NULL;
	}

	const char *hashtag = strchr(file + BOCHS_URI_SIZE, '#');
	if (!hashtag) {
		io_bochs_uri_usage();
		return NULL;
	}

	size_t bin_path_length = hashtag - file - BOCHS_URI_SIZE;
	RzSubprocess *bochs = NULL;
	char *bochs_bin_path = rz_str_ndup(file + BOCHS_URI_SIZE, bin_path_length);
	char *bochs_cfg_path = rz_str_dup(hashtag + 1);

	const char *args[3] = {
		"-f",
		bochs_cfg_path,
		"-q",
	};

	RzSubprocessOpt opt = {
		.file = bochs_bin_path,
		.args = (const char **)args,
		.args_size = 3,
		.envvars = NULL,
		.envvals = NULL,
		.env_size = 0,
		.stdin_pipe = RZ_SUBPROCESS_PIPE_CREATE,
		.stdout_pipe = RZ_SUBPROCESS_PIPE_CREATE,
		.stderr_pipe = RZ_SUBPROCESS_PIPE_STDOUT,
	};
	rz_subprocess_init();

	bochs = rz_subprocess_start_opt(&opt);
	if (!bochs) {
		RZ_LOG_ERROR("io: bochs: Failed to spawn program '%s'.\n", bochs_bin_path);
		goto fail;
	}

	char *output = io_bochs_read_until_prompt(bochs, 5, true);
	if (!output) {
		RZ_LOG_ERROR("io: bochs: '%s' has ended.\n", bochs_bin_path);
		goto fail;
	}
	free(output);

	RzIODesc *iodesc = rz_io_desc_new(io, &rz_io_plugin_bochs, file, rw, bochs);
	if (!iodesc) {
		RZ_LOG_ERROR("io: bochs: Failed create RzIODesc.\n");
		goto fail;
	}
	free(bochs_bin_path);
	free(bochs_cfg_path);
	return iodesc;

fail:
	rz_subprocess_free(bochs);
	rz_subprocess_fini();
	free(bochs_bin_path);
	free(bochs_cfg_path);
	return NULL;
}

static int io_bochs_no_write(RzIO *io, RzIODesc *fd, const ut8 *buf, size_t count) {
	if (!fd || !fd->data) {
		return -1;
	}

	RzSubprocess *bochs = fd->data;

	for (size_t i = 0; i < count; ++i) {
		char command[BOCHS_LINE_SIZE];
		char *output = io_bochs_send_command(bochs, rz_strf(command, "setpmem 0x%" PFMT64x " 1 0x%02x\n", io->off + i, buf[i]));
		if (!output) {
			return i ? i : -1;
		}
		free(output);
	}
	return count;
}

static ut64 io_bochs_no_lseek(RzIO *io, RzIODesc *fd, ut64 offset, int whence) {
	// bochs does not need to seek at address.

	switch (whence) {
	case RZ_IO_SEEK_SET:
		io->off = offset;
		break;
	case RZ_IO_SEEK_CUR:
		io->off += offset;
		break;
	case RZ_IO_SEEK_END:
		io->off = offset + UT32_MAX;
		break;
	}
	return io->off;
}

static bool io_bochs_read_memory(RzSubprocess *bochs, ut64 address, ut8 *buf, size_t count) {
	char command[BOCHS_LINE_SIZE];
	char *raw = io_bochs_send_command(bochs, rz_strf(command, "xp /%dmb 0x%" PFMT64x "\n", (int)count, address));

	char *output = raw ? strstr(raw, "[bochs]:") : NULL;
	if (!output) {
		free(raw);
		RZ_LOG_ERROR("io: bochs: Failed to read memory at 0x%" PFMT64x ".\n", address);
		return false;
	}

	// Every byte needs at least two characters
	ut8 *bytes = malloc(strlen(output) / 2 + 1);
	if (!bytes) {
		free(raw);
		return false;
	}
	char *newline = NULL;
	char *begin = output + 7;
	size_t written = 0;
	while ((begin = strchr(begin + 1, ':'))) {
		if ((newline = strchr(begin, '\n'))) {
			*newline = 0;
		}
		const int length = rz_hex_str2bin(begin + 1, bytes);
		if (length < 0 || length > count - written) {
			written = 0;
			break;
		}
		memcpy(buf + written, bytes, length);
		written += length;
		if (newline) {
			*newline = '\n';
		}
	}
	free(bytes);
	free(raw);
	return written == count;
}

static int io_bochs_read(RzIO *io, RzIODesc *fd, ut8 *buf, size_t count) {
	if (!fd || !fd->data) {
		return -1;
	}
	memset(buf, 0xff, count);

	RzSubprocess *bochs = fd->data;
	ut64 address = io->off;
	size_t copied = 0;
	while (copied < count) {
		size_t increase = RZ_MIN(512, count - copied);
		if (!io_bochs_read_memory(bochs, address + copied, buf + copied, increase)) {
			break;
		}
		copied += increase;
	}
	return copied;
}

static int io_bochs_close(RzIODesc *fd) {
	RzSubprocess *bochs = fd->data;
	if (!bochs) {
		return -1;
	}
	rz_subprocess_free(bochs);
	rz_subprocess_fini();
	fd->data = NULL;
	return 0;
}

static char *io_bochs_command(RzIO *io, RzIODesc *fd, const char *cmd) {
	if (!strncmp(cmd, "pid ", strlen("pid "))) {
		return NULL;
	}

	RzSubprocess *bochs = fd->data;
	char *line = rz_str_newf("%s\n", cmd);
	if (!line) {
		return NULL;
	}
	char *output = io_bochs_send_command(bochs, line);
	free(line);
	if (!output) {
		RZ_LOG_ERROR("io: bochs: Failed to send command '%s'.\n", cmd);
		return NULL;
	}

	io->cb_printf(io->cb_printf_user, "%s\n", output);
	free(output);
	return NULL;
}

RzIOPlugin rz_io_plugin_bochs = {
	.name = "bochs",
	.desc = "Attach to a BOCHS debugger instance",
	.license = "LGPL3",
	.uris = "bochs://",
	.open = io_bochs_open,
	.close = io_bochs_close,
	.read = io_bochs_read,
	.write = io_bochs_no_write,
	.check = io_bochs_is_uri,
	.lseek = io_bochs_no_lseek,
	.system = io_bochs_command,
	.isdbg = true
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_IO,
	.data = &rz_io_plugin_bochs,
	.version = RZ_VERSION
};
#endif
