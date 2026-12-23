// SPDX-FileCopyrightText: 2015-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_core.h>
#include <rz_lang.h>
#if __WINDOWS__
#include <windows.h>
#endif
#ifdef _MSC_VER
#include <process.h>
#endif
#include "pipe_helper.h"
#if __UNIX__
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#endif

#if __WINDOWS__
static HANDLE myCreateChildProcess(const char *szCmdline) {
	PROCESS_INFORMATION piProcInfo = { 0 };
	STARTUPINFO siStartInfo = { 0 };
	BOOL bSuccess = FALSE;
	siStartInfo.cb = sizeof(STARTUPINFO);
	siStartInfo.dwFlags |= STARTF_USESTDHANDLES;
	siStartInfo.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
	siStartInfo.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
	siStartInfo.hStdError = GetStdHandle(STD_ERROR_HANDLE);

	LPTSTR cmdline_ = rz_sys_conv_utf8_to_win(szCmdline);
	bSuccess = CreateProcess(NULL, cmdline_, NULL, NULL,
		TRUE, 0, NULL, NULL, &siStartInfo, &piProcInfo);
	free(cmdline_);
	return bSuccess ? piProcInfo.hProcess : NULL;
}

static HANDLE hPipeInOut = NULL;
static HANDLE hproc = NULL;
#define PIPE_BUF_SIZE 8192

static void lang_pipe_run_win(RzLang *lang) {
	CHAR buf[PIPE_BUF_SIZE];
	BOOL bSuccess = TRUE;
	int i;
	DWORD dwRead = 0, dwWritten = 0, dwEvent;
	HANDLE hRead = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!hRead) {
		rz_sys_perror("lang_pipe_run_win/CreateEvent hRead");
		return;
	}
	HANDLE hWritten = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!hWritten) {
		rz_sys_perror("lang_pipe_run_win/CreateEvent hWritten");
		CloseHandle(hRead);
		return;
	}
	rz_interrupt_break_push(lang->intr, NULL, NULL);
	do {
		if (rz_interrupt_is_breaked(lang->intr)) {
			TerminateProcess(hproc, 0);
			break;
		}
		OVERLAPPED oRead = { 0 };
		oRead.hEvent = hRead;
		memset(buf, 0, PIPE_BUF_SIZE);
		ReadFile(hPipeInOut, buf, PIPE_BUF_SIZE, NULL, &oRead);
		HANDLE hReadEvents[] = { hRead, hproc };
		dwEvent = WaitForMultipleObjects(RZ_ARRAY_SIZE(hReadEvents), hReadEvents,
			FALSE, INFINITE);
		if (dwEvent == WAIT_OBJECT_0 + 1) { // hproc
			break;
		} else if (dwEvent == WAIT_FAILED) {
			rz_sys_perror("lang_pipe_run_win/WaitForMultipleObjects read");
			break;
		}
		bSuccess = GetOverlappedResult(hPipeInOut, &oRead, &dwRead, TRUE);
		if (!bSuccess) {
			break;
		}
		if (bSuccess && dwRead > 0) {
			buf[sizeof(buf) - 1] = 0;
			OVERLAPPED oWrite = { 0 };
			oWrite.hEvent = hWritten;
			char *res = lang->cmd_str((RzCore *)lang->user, buf);
			if (res) {
				int res_len = strlen(res) + 1;
				for (i = 0; i < res_len; i++) {
					memset(buf, 0, PIPE_BUF_SIZE);
					dwWritten = 0;
					int writelen = res_len - i;
					WriteFile(hPipeInOut, res + i,
						writelen > PIPE_BUF_SIZE ? PIPE_BUF_SIZE : writelen,
						NULL, &oWrite);
					HANDLE hWriteEvents[] = { hWritten, hproc };
					dwEvent = WaitForMultipleObjects(RZ_ARRAY_SIZE(hWriteEvents), hWriteEvents,
						FALSE, INFINITE);
					if (dwEvent == WAIT_OBJECT_0 + 1) { // hproc
						break;
					} else if (dwEvent == WAIT_FAILED) {
						rz_sys_perror("lang_pipe_run_win/WaitForMultipleObjects write");
					}
					BOOL rc = GetOverlappedResult(hPipeInOut, &oWrite, &dwWritten, TRUE);
					if (!rc) {
						rz_sys_perror("lang_pipe_run_win/WriteFile res");
					}
					if (dwWritten > 0) {
						i += dwWritten - 1;
					} else {
						// send null termination // chop
						rz_sys_perror("lang_pipe_run_win/dwWritten");
						// WriteFile (hPipeInOut, "", 1, &dwWritten, NULL);
						// break;
					}
				}
				free(res);
			} else {
				WriteFile(hPipeInOut, "", 1, NULL, &oWrite);
				if (!GetOverlappedResult(hPipeInOut, &oWrite, &dwWritten, TRUE)) {
					rz_sys_perror("lang_pipe_run_win/WriteFile nul");
				}
			}
		}
	} while (true);
	rz_interrupt_break_pop(lang->intr);
	CloseHandle(hWritten);
	CloseHandle(hRead);
}
#else
#define PIPE_READ_SIZE       8191
// How long the rest of a command that fills the buffer may take to arrive
#define PIPE_REST_TIMEOUT_MS 100

/**
 * Sets an environment variable to the number of a file and returns its previous value.
 */
static char *env_replace(const char *name, int fd) {
	char number[32];
	char *previous = rz_sys_getenv(name);
	rz_sys_setenv(name, rz_strf(number, "%d", fd));
	return previous;
}

static void env_restore(const char *name, RZ_OWN char *previous) {
	rz_sys_setenv(name, previous);
	free(previous);
}

static bool wait_for_rest(int fd) {
	struct pollfd rest = { .fd = fd, .events = POLLIN };
	int ready;
	do {
		ready = poll(&rest, 1, PIPE_REST_TIMEOUT_MS);
	} while (ready == -1 && errno == EINTR);
	return ready == 1;
}

/**
 * Reads the next command. The clients do not agree on a terminator, so it is what they write at once.
 * \return false if the program ended or this was interrupted
 */
static bool read_command(RzInterrupt *intr, int fd, RzStrBuf *command) {
	char buf[PIPE_READ_SIZE];
	rz_strbuf_set(command, "");
	for (;;) {
		void *bed = rz_interrupt_sleep_begin(intr);
		ssize_t size = read(fd, buf, sizeof(buf));
		int error = errno;
		rz_interrupt_sleep_end(intr, bed);
		if (size < 0 && error == EINTR) {
			// Other signals than the one that interrupts Rizin arrive too, such as SIGWINCH
			if (rz_interrupt_is_breaked(intr)) {
				return false;
			}
			continue;
		}
		if (size < 1) {
			return rz_strbuf_length(command) > 0;
		}
		rz_strbuf_append_n(command, buf, size);
		if (size < sizeof(buf) || !buf[sizeof(buf) - 1] || !wait_for_rest(fd)) {
			return true;
		}
	}
}

/**
 * Sends the reply with its terminator. The program may have ended without reading it.
 */
static void write_reply(RzInterrupt *intr, int fd, const char *reply) {
	// SIGPIPE is only suppressed in this thread, because its disposition belongs to the application
	sigset_t sigpipe, previous, pending;
	sigemptyset(&sigpipe);
	sigaddset(&sigpipe, SIGPIPE);
	sigpending(&pending);
	bool was_pending = sigismember(&pending, SIGPIPE) == 1;
	rz_signal_sigmask(SIG_BLOCK, &sigpipe, &previous);
	size_t size = strlen(reply) + 1;
	while (size) {
		ssize_t written = write(fd, reply, size);
		if (written >= 0) {
			reply += written;
			size -= written;
		} else if (errno != EINTR || rz_interrupt_is_breaked(intr)) {
			break;
		}
	}
	sigpending(&pending);
	if (!was_pending && sigismember(&pending, SIGPIPE) == 1) {
		int sig;
		sigwait(&sigpipe, &sig);
	}
	rz_signal_sigmask(SIG_SETMASK, &previous, NULL);
}

/**
 * Runs the commands of the program until it ends.
 * \return false if this was interrupted
 */
static bool serve_commands(RzLang *lang, int command_fd, int reply_fd) {
	RzStrBuf command;
	rz_strbuf_init(&command);
	rz_interrupt_break_push(lang->intr, NULL, NULL);
	while (!rz_interrupt_is_breaked(lang->intr) && read_command(lang->intr, command_fd, &command)) {
		const char *text = rz_strbuf_get(&command);
		if (RZ_STR_ISEMPTY(text)) {
			continue;
		}
		char *reply = lang->cmd_str(lang->user, text);
		if (!reply) {
			eprintf("rz_lang_pipe: NULL reply for (%s)\n", text);
		}
		write_reply(lang->intr, reply_fd, reply ? reply : "");
		free(reply);
	}
	bool interrupted = rz_interrupt_is_breaked(lang->intr);
	rz_interrupt_break_pop(lang->intr);
	rz_strbuf_fini(&command);
	return !interrupted;
}

/**
 * Workaround to avoid that stdin stays closed if the program closed the terminal.
 */
static void reopen_terminal(void) {
	char *path = ttyname(STDIN_FILENO);
	if (!path) {
		return;
	}
	int fd = open(path, O_RDONLY);
	if (fd == -1) {
		eprintf("Cannot open ttyname(0) %s\n", path);
		return;
	}
	dup2(fd, STDIN_FILENO);
	close(fd);
}

static void close_pipe(int fds[2]) {
	rz_sys_pipe_close(fds[0]);
	rz_sys_pipe_close(fds[1]);
}

static RZ_OWN char *private_directory_new(void) {
	char *parent = rz_file_tmpdir();
	char *path = parent ? rz_str_newf("%s/rz.lang.XXXXXX", parent) : NULL;
	free(parent);
	if (!path || !mkdtemp(path)) {
		eprintf("Cannot create a temporary directory\n");
		RZ_FREE(path);
	}
	return path;
}

/**
 * Finds the source file, whose extension may be omitted.
 */
static RZ_OWN char *find_source(const char *file) {
	const char *slash = rz_str_lchr(file, '/');
	const char *name = slash ? slash + 1 : file;
	// The compiler takes a leading dash for an option
	const char *prefix = *file == '-' ? "./" : "";
	char *path = rz_str_newf("%s%s%s", prefix, file, strstr(name, ".c") ? "" : ".c");
	if (path && !rz_file_exists(path)) {
		eprintf("file not found (%s)\n", path);
		RZ_FREE(path);
	}
	return path;
}

/**
 * \brief Compile and link a file written in C.
 * \param file Path of the source file, with or without its extension
 * \param options Options for the compiler, as text for the shell
 * \param package Library for pkg-config that the program uses
 * \return Path of the result in a private directory to release with lang_c_remove(), or NULL on failure
 */
RZ_IPI RZ_OWN char *lang_c_build(RzLang *lang, const char *file, const char *options, const char *package) {
	char *source = find_source(file);
	if (!source) {
		return NULL;
	}
	char *directory = private_directory_new();
	if (!directory) {
		free(source);
		return NULL;
	}
	char *output = rz_file_path_join(directory, "script");
	char *cc = rz_sys_getenv("CC");
	if (RZ_STR_ISEMPTY(cc)) {
		free(cc);
		cc = rz_str_dup("gcc");
	}
	char *libdir = rz_path_libdir(lang->sys_path);
	char *pkgconf_path = rz_file_path_join(libdir, "pkgconfig");
	char *pkgconf_path_esc = rz_str_escape_sh(pkgconf_path);
	char *source_esc = rz_str_escape_sh(source);
	char *output_esc = rz_str_escape_sh(output);
	// The compiler does not know the extension of cpipe
	bool is_c2 = rz_str_endswith(source, ".c2");
	char *command = rz_str_newf("%s %s %s\"%s\"%s -o \"%s\""
				    " $(PKG_CONFIG_PATH=\"%s\" pkg-config --cflags --libs %s)",
		cc, options, is_c2 ? "-x c " : "", source_esc, is_c2 ? " -x none" : "", output_esc,
		pkgconf_path_esc, package);
	if (rz_sys_system(command) != 0) {
		lang_c_remove(output);
		output = NULL;
	}
	free(command);
	free(output_esc);
	free(source_esc);
	free(pkgconf_path_esc);
	free(pkgconf_path);
	free(libdir);
	free(cc);
	free(directory);
	free(source);
	return output;
}

/**
 * \brief Write a source file for lang_c_build().
 * \return Path of the file in a private directory to release with lang_c_remove(), or NULL on failure
 */
RZ_IPI RZ_OWN char *lang_c_write_source(const char *prologue, const char *code) {
	char *directory = private_directory_new();
	if (!directory) {
		return NULL;
	}
	char *path = rz_file_path_join(directory, "script.c");
	free(directory);
	FILE *file = rz_sys_fopen(path, "w");
	bool written = file && fputs(prologue, file) >= 0 && fputs(code, file) >= 0 && fputs("\n}\n", file) >= 0;
	if (file && fclose(file) != 0) {
		written = false;
	}
	if (!written) {
		eprintf("Cannot write %s\n", path);
		lang_c_remove(path);
		return NULL;
	}
	return path;
}

/**
 * \brief Delete a file together with its private directory.
 */
RZ_IPI void lang_c_remove(RZ_OWN RZ_NULLABLE char *path) {
	if (!path) {
		return;
	}
	rz_file_rm(path);
	char *directory = rz_file_dirname(path);
	rz_file_rm(directory);
	free(directory);
	free(path);
}
#endif

/**
 * \brief Run a program that sends commands to Rizin, and answer them until it ends.
 *
 * The program finds the numbers of the files for the replies and for its commands in the environment
 * variables RZ_PIPE_IN and RZ_PIPE_OUT. An interrupted program continues without them.
 *
 * \param code Command for the shell
 * \param len Ignored, \p code is NUL-terminated
 * \return false if the program could not be started
 */
RZ_IPI int lang_pipe_run(RzLang *lang, const char *code, int len) {
#if __UNIX__
	int input[2];
	int output[2];
	if (rz_sys_pipe(input, true) != 0) {
		eprintf("rz_lang_pipe: pipe failed on input\n");
		return false;
	}
	if (rz_sys_pipe(output, true) != 0) {
		eprintf("rz_lang_pipe: pipe failed on output\n");
		close_pipe(input);
		return false;
	}

	// The new process must not have a copy of buffered output
	fflush(stdout);
	char *previous_in = env_replace("RZ_PIPE_IN", input[0]);
	char *previous_out = env_replace("RZ_PIPE_OUT", output[1]);
	int child = rz_sys_fork();
	if (!child) {
		// Other processes would keep the pipes open, so the program only gets its own ends
		rz_sys_pipe_close(input[1]);
		rz_sys_pipe_close(output[0]);
		fcntl(input[0], F_SETFD, 0);
		fcntl(output[1], F_SETFD, 0);
		rz_sys_xsystem(code);
		rz_sys_exit(0, true);
		return false;
	}
	env_restore("RZ_PIPE_IN", previous_in);
	env_restore("RZ_PIPE_OUT", previous_out);
	if (child == -1) {
		perror("pipe run");
		close_pipe(input);
		close_pipe(output);
		return false;
	}

	// Their numbers can belong to files that a command opens from now on
	rz_sys_pipe_close(input[0]);
	rz_sys_pipe_close(output[1]);
	bool finished = serve_commands(lang, output[0], input[1]);
	rz_sys_pipe_close(input[1]);
	rz_sys_pipe_close(output[0]);
	reopen_terminal();
	if (!finished) {
		// This process only waits for the program
		kill(child, SIGKILL);
	}
	while (waitpid(child, NULL, 0) == -1 && errno == EINTR) {
	}
	return true;
#else
#if __WINDOWS__
	char *rzpipe_var = rz_str_newf("RZ_PIPE_IN%x", _getpid());
	char *rzpipe_paz = rz_str_newf("\\\\.\\pipe\\%s", rzpipe_var);
	LPTSTR rzpipe_paz_ = rz_sys_conv_utf8_to_win(rzpipe_paz);

	SetEnvironmentVariable(TEXT("RZ_PIPE_PATH"), rzpipe_paz_);
	hPipeInOut = CreateNamedPipe(rzpipe_paz_,
		PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
		PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, PIPE_UNLIMITED_INSTANCES,
		PIPE_BUF_SIZE,
		PIPE_BUF_SIZE,
		0, NULL);
	if (hPipeInOut == INVALID_HANDLE_VALUE) {
		rz_sys_perror("lang_pipe_run/CreateNamedPipe");
		goto beach;
	}
	HANDLE hConnected = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!hConnected) {
		rz_sys_perror("lang_pipe_run/CreateEvent hConnected");
		goto pipe_cleanup;
	}
	OVERLAPPED oConnect = { 0 };
	oConnect.hEvent = hConnected;
	hproc = myCreateChildProcess(code);
	BOOL connected = FALSE;
	if (hproc) {
		connected = ConnectNamedPipe(hPipeInOut, &oConnect);
		DWORD err = GetLastError();
		if (!connected && err != ERROR_PIPE_CONNECTED) {
			if (err == ERROR_IO_PENDING) {
				HANDLE hEvents[] = { hConnected, hproc };
				DWORD dwEvent = WaitForMultipleObjects(RZ_ARRAY_SIZE(hEvents), hEvents,
					FALSE, INFINITE);
				if (dwEvent == WAIT_OBJECT_0 + 1) { // hproc
					goto cleanup;
				} else if (dwEvent == WAIT_FAILED) {
					rz_sys_perror("lang_pipe_run/WaitForMultipleObjects connect");
					goto cleanup;
				}
				DWORD dummy;
				connected = GetOverlappedResult(hPipeInOut, &oConnect, &dummy, TRUE);
				err = GetLastError();
			}
			if (!connected && err != ERROR_PIPE_CONNECTED) {
				rz_sys_perror("lang_pipe_run/ConnectNamedPipe");
				goto cleanup;
			}
		}
		lang_pipe_run_win(lang);
	}
cleanup:
	CloseHandle(hConnected);
pipe_cleanup:
	DeleteFile(rzpipe_paz_);
	CloseHandle(hPipeInOut);
beach:
	free(rzpipe_var);
	free(rzpipe_paz);
	free(rzpipe_paz_);
	return hproc != NULL;
#endif
#endif
}
