// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include <rz_util.h>

#define BUFFER_SIZE 0x500

#if __WINDOWS__
#include <rz_windows.h>

#if NTDDI_VERSION >= NTDDI_VISTA
typedef _Success_(return != FALSE) BOOL(WINAPI *InitializeProcThreadAttributeList_t)(
	_Out_writes_bytes_to_opt_(*lpSize, *lpSize) LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList,
	_In_ DWORD dwAttributeCount,
	_Reserved_ DWORD dwFlags,
	_When_(lpAttributeList == nullptr, _Out_) _When_(lpAttributeList != nullptr, _Inout_) PSIZE_T lpSize);

typedef BOOL(WINAPI *UpdateProcThreadAttribute_t)(
	_Inout_ LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList,
	_In_ DWORD dwFlags,
	_In_ DWORD_PTR Attribute,
	_In_reads_bytes_opt_(cbSize) PVOID lpValue,
	_In_ SIZE_T cbSize,
	_Out_writes_bytes_opt_(cbSize) PVOID lpPreviousValue,
	_In_opt_ PSIZE_T lpReturnSize);

typedef VOID(WINAPI *DeleteProcThreadAttributeList_t)(
	_Inout_ LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList);

static InitializeProcThreadAttributeList_t lpInitializeProcThreadAttributeList = NULL;
static UpdateProcThreadAttribute_t lpUpdateProcThreadAttribute = NULL;
static DeleteProcThreadAttributeList_t lpDeleteProcThreadAttributeList = NULL;
#endif

struct rz_subprocess_t {
	HANDLE stdin_write;
	HANDLE stdout_read;
	HANDLE stderr_read;
	HANDLE proc;
	int ret;
	RzThreadSemaphore *ret_sem;
	RzStrBuf out;
	RzStrBuf err;
};

#define INVALID_POINTER_VALUE ((void *)PTRDIFF_MAX)

static RzThreadLock *subproc_mutex = NULL;
static long refcount = 0;
static bool has_procthreadattr = false;
static volatile long pipe_id = 0;
static DWORD mode_stdin;
static DWORD mode_stdout;
static DWORD mode_stderr;

static bool create_pipe_overlap(HANDLE *pipe_read, HANDLE *pipe_write, LPSECURITY_ATTRIBUTES attrs, DWORD sz, DWORD read_mode, DWORD write_mode) {
	// see https://stackoverflow.com/a/419736
	if (!sz) {
		sz = 4096;
	}
	WCHAR name[MAX_PATH];
	_snwprintf_s(name, _countof(name), sizeof(name), L"\\\\.\\pipe\\rz-pipe-subproc.%d.%ld", (int)GetCurrentProcessId(), (long)InterlockedIncrement(&pipe_id));
	*pipe_read = CreateNamedPipeW(name, PIPE_ACCESS_INBOUND | read_mode, PIPE_TYPE_BYTE | PIPE_WAIT, 1, sz, sz, 120 * 1000, attrs);
	if (!*pipe_read) {
		return FALSE;
	}
	*pipe_write = CreateFileW(name, GENERIC_WRITE, 0, attrs, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | write_mode, NULL);
	if (*pipe_write == INVALID_HANDLE_VALUE) {
		CloseHandle(*pipe_read);
		return FALSE;
	}

	SetEnvironmentVariableW(L"RZ_PIPE_PATH", name);
	return true;
}

static RzThreadLock *get_subprocess_lock(void) {
	RzThreadLock *lock;
	do {
		lock = InterlockedCompareExchangePointer((void **)&subproc_mutex, INVALID_POINTER_VALUE, INVALID_POINTER_VALUE);
	} while (!lock);
	return lock;
}

RZ_API bool rz_subprocess_init(void) {
	long ref = InterlockedIncrement(&refcount);
	RzThreadLock *lock = NULL;
	if (ref == 1) {
		lock = rz_th_lock_new(false);
		if (!lock) {
			InterlockedExchangePointer((void **)&subproc_mutex, INVALID_POINTER_VALUE);
			InterlockedDecrement(&refcount);
			return false;
		}
		// Enter lock before making it available, so we are the first to run
		rz_th_lock_enter(lock);
		InterlockedExchangePointer((void **)&subproc_mutex, lock);
	} else {
		// Spin until theres a lock available or lock initialization failed
		lock = get_subprocess_lock();
		if (lock == INVALID_POINTER_VALUE) {
			InterlockedDecrement(&refcount);
			return false;
		}
		rz_th_lock_enter(lock);
	}

	if (ref > 1) {
		// This is not the first call to this function, just leave
		goto leave;
	}

	// Save current console mode
	GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode_stdin);
	GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode_stdout);
	GetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), &mode_stderr);

#if NTDDI_VERSION >= NTDDI_VISTA
	if (!has_procthreadattr && IsWindowsVistaOrGreater()) {
		HMODULE kernel32 = LoadLibraryW(L"kernel32");
		if (!kernel32) {
			rz_sys_perror("LoadLibraryW(L\"kernel32\")");
			goto leave;
		}
		lpInitializeProcThreadAttributeList = (InitializeProcThreadAttributeList_t)GetProcAddress(kernel32, "InitializeProcThreadAttributeList");
		lpUpdateProcThreadAttribute = (UpdateProcThreadAttribute_t)GetProcAddress(kernel32, "UpdateProcThreadAttribute");
		lpDeleteProcThreadAttributeList = (DeleteProcThreadAttributeList_t)GetProcAddress(kernel32, "DeleteProcThreadAttributeList");
		if (lpInitializeProcThreadAttributeList && lpUpdateProcThreadAttribute && lpDeleteProcThreadAttributeList) {
			has_procthreadattr = true;
		}
		FreeLibrary(kernel32);
	}
#endif
leave:
	rz_th_lock_leave(lock);
	return true;
}
RZ_API void rz_subprocess_fini(void) {
	RzThreadLock *lock = NULL;
	do {
		if (InterlockedCompareExchange(&refcount, -1, -1) == 0) {
			// Shouldn't happen, someone called this function excessively
			rz_warn_if_reached();
			return;
		}
		lock = InterlockedExchangePointer((void **)&subproc_mutex, NULL);
	} while (!lock);
	if (InterlockedDecrement(&refcount) > 0) {
		InterlockedExchangePointer((void **)&subproc_mutex, lock);
		return;
	}
	SetEnvironmentVariableW(L"RZ_PIPE_PATH", NULL);
	// Restore console mode
	SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), mode_stdin);
	SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), mode_stdout);
	SetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), mode_stderr);
	rz_th_lock_free(lock);
}

// Create an env block that inherits the current vars but overrides the given ones
static LPWCH override_env(const char *envvars[], const char *envvals[], size_t env_size) {
	LPWCH ret = NULL;
	LPWCH parent_env = NULL;
	size_t i;
	LPWSTR *wenvvars = calloc(env_size, sizeof(LPWSTR));
	LPWSTR *wenvvals = calloc(env_size, sizeof(LPWSTR));
	parent_env = GetEnvironmentStringsW();
	if (!wenvvars || !wenvvals || !parent_env) {
		goto error;
	}

	for (i = 0; i < env_size; i++) {
		wenvvars[i] = rz_utf8_to_utf16(envvars[i]);
		wenvvals[i] = rz_utf8_to_utf16(envvals[i]);
		if (!wenvvars[i] || !wenvvals[i]) {
			goto error;
		}
	}

	RzVector buf;
	rz_vector_init(&buf, sizeof(wchar_t), NULL, NULL);
	LPWCH cur = parent_env;
	while (true) {
		LPWCH var_begin = cur;
		// wprintf (L"ENV: %s\n", cur);
		while (*cur && *cur != L'=') {
			cur++;
		}
		if (!*cur) {
			cur++;
			if (!*cur) {
				break;
			}
			continue;
		}
		bool overridden = false;
		for (i = 0; i < env_size; i++) {
			size_t overlen = lstrlenW(wenvvars[i]);
			size_t curlen = cur - var_begin;
			if (overlen == curlen && !memcmp(var_begin, wenvvars[i], overlen)) {
				overridden = true;
				break;
			}
		}
		while (*cur) {
			cur++;
		}
		if (!overridden) {
			rz_vector_insert_range(&buf, buf.len, var_begin, cur - var_begin + 1);
		}
		cur++;
		if (!*cur) {
			// \0\0 marks the end
			break;
		}
	}

	wchar_t c;
	for (i = 0; i < env_size; i++) {
		rz_vector_insert_range(&buf, buf.len, wenvvars[i], lstrlenW(wenvvars[i]));
		c = L'=';
		rz_vector_push(&buf, &c);
		rz_vector_insert_range(&buf, buf.len, wenvvals[i], lstrlenW(wenvvals[i]));
		c = L'\0';
		rz_vector_push(&buf, &c);
	}
	c = '\0';
	rz_vector_push(&buf, &c);
	ret = buf.a;

error:
	if (parent_env) {
		FreeEnvironmentStringsW(parent_env);
	}
	for (i = 0; i < env_size; i++) {
		if (wenvvars) {
			free(wenvvars[i]);
		}
		if (wenvvals) {
			free(wenvvals[i]);
		}
	}
	free(wenvvars);
	free(wenvvals);
	return ret;
}

/**
 * \brief Start a subprocess, using the options provided in \p opt
 *
 * \param opt RzSubprocessOpt struct
 * \return RzSubprocess* The newly created subprocess
 */
RZ_API RZ_OWN RzSubprocess *rz_subprocess_start_opt(RZ_NONNULL const RzSubprocessOpt *opt) {
	RzSubprocess *proc = NULL;
	const HANDLE curr_stdin_handle = (HANDLE)_get_osfhandle(fileno(stdin));
	const HANDLE curr_stdout_handle = (HANDLE)_get_osfhandle(fileno(stdout));
	const HANDLE curr_stderr_handle = (HANDLE)_get_osfhandle(fileno(stderr));
	HANDLE stdin_read = curr_stdin_handle;
	HANDLE stdout_write = curr_stdout_handle;
	HANDLE stderr_write = curr_stderr_handle;
	PWCHAR cmd_exe = RZ_NEWS0(WCHAR, MAX_PATH);
#if NTDDI_VERSION >= NTDDI_VISTA
	LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
#endif
	RzThreadLock *lock = NULL;

	PWCHAR file = rz_utf8_to_utf16(opt->file);
	if (!file) {
		return NULL;
	}

	if (!rz_file_exists(opt->file)) {
		DWORD len;
		if ((len = SearchPathW(NULL, file, L".exe", MAX_PATH, cmd_exe, NULL)) < 1) {
			if ((len = SearchPathW(NULL, file, L".com", MAX_PATH, cmd_exe, NULL)) < 1) {
				RZ_LOG_DEBUG("SearchPath failed for %s\n", opt->file);
				free(file);
				return NULL;
			}
		}
		if (len > MAX_PATH) {
			PWCHAR tmp = realloc(cmd_exe, sizeof(WCHAR) * len);
			if (!tmp) {
				free(cmd_exe);
				free(file);
				return NULL;
			}
			cmd_exe = tmp;
			SearchPathW(NULL, file, L".exe", len, cmd_exe, NULL);
		}
		free(file);
	} else {
		cmd_exe = file;
	}

	char **argv = calloc(opt->args_size + 1, sizeof(char *));
	if (!argv) {
		return NULL;
	}
	argv[0] = ""; // a space is required to work correctly.
	if (opt->args_size) {
		memcpy(argv + 1, opt->args, sizeof(char *) * opt->args_size);
	}
	char *cmd = rz_str_format_msvc_argv(opt->args_size + 1, (const char **)argv);
	free(argv);
	if (!cmd) {
		return NULL;
	}
	PWCHAR cmdline = rz_utf8_to_utf16(cmd);
	if (!cmdline) {
		goto error;
	}

	{
		char *log_executable = rz_utf16_to_utf8(cmd_exe);
		if (log_executable) {
			RZ_LOG_DEBUG("%s%s\n", log_executable, cmd);
			free(log_executable);
		}
	}

	proc = RZ_NEW0(RzSubprocess);
	if (!proc) {
		goto error;
	}
	proc->ret = -1;
	proc->ret_sem = rz_th_sem_new(0);
	if (!proc->ret_sem) {
		rz_sys_perror("rz_th_sem_new");
		goto error;
	}
	proc->stdout_read = NULL;
	proc->stderr_read = NULL;
	proc->stdin_write = NULL;

	SECURITY_ATTRIBUTES sattrs;
	sattrs.nLength = sizeof(sattrs);
	sattrs.bInheritHandle = TRUE;
	sattrs.lpSecurityDescriptor = NULL;

	if (opt->stdout_pipe == RZ_SUBPROCESS_PIPE_CREATE) {
		if (!create_pipe_overlap(&proc->stdout_read, &stdout_write, &sattrs, 0, FILE_FLAG_OVERLAPPED, 0)) {
			proc->stdout_read = stdout_write = NULL;
			goto error;
		}
		if (!SetHandleInformation(proc->stdout_read, HANDLE_FLAG_INHERIT, 0)) {
			goto error;
		}
	}
	if (opt->stderr_pipe == RZ_SUBPROCESS_PIPE_CREATE) {
		if (!create_pipe_overlap(&proc->stderr_read, &stderr_write, &sattrs, 0, FILE_FLAG_OVERLAPPED, 0)) {
			proc->stdout_read = stderr_write = NULL;
			goto error;
		}
		if (!SetHandleInformation(proc->stderr_read, HANDLE_FLAG_INHERIT, 0)) {
			goto error;
		}
	} else if (opt->stderr_pipe == RZ_SUBPROCESS_PIPE_STDOUT) {
		proc->stderr_read = proc->stdout_read;
		stderr_write = stdout_write;
	}

	if (opt->stdin_pipe == RZ_SUBPROCESS_PIPE_CREATE) {
		if (!CreatePipe(&stdin_read, &proc->stdin_write, &sattrs, 0)) {
			stdin_read = proc->stdin_write = NULL;
			goto error;
		}
		if (!SetHandleInformation(proc->stdin_write, HANDLE_FLAG_INHERIT, 0)) {
			goto error;
		}
	}

	PROCESS_INFORMATION proc_info = { 0 };
	DWORD dwCreationFlags = CREATE_UNICODE_ENVIRONMENT;
	STARTUPINFOW start_info_short = { .cb = sizeof(STARTUPINFOW) };
	STARTUPINFOW *start_info = &start_info_short;
#if NTDDI_VERSION >= NTDDI_VISTA
	STARTUPINFOEXW start_infoex = { .StartupInfo.cb = sizeof(STARTUPINFOEXW) };
	if (has_procthreadattr) {
		SIZE_T attr_list_size = 0;
		if (!lpInitializeProcThreadAttributeList(NULL, 1, 0, &attr_list_size) &&
			GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
			goto error;
		}
		attr_list = malloc(attr_list_size);
		if (!attr_list) {
			goto error;
		}
		if (!lpInitializeProcThreadAttributeList(attr_list, 1, 0, &attr_list_size)) {
			goto error;
		}
		HANDLE handle_list[3] = { stdin_read, stdout_write };
		if (opt->stderr_pipe != RZ_SUBPROCESS_PIPE_STDOUT) {
			handle_list[2] = stderr_write;
		}
		const int num_handles = opt->stderr_pipe != RZ_SUBPROCESS_PIPE_STDOUT ? 3 : 2;
		if (!lpUpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handle_list, num_handles * sizeof(HANDLE), NULL, NULL)) {
			goto error;
		}
		start_info = (STARTUPINFOW *)&start_infoex;
		start_infoex.lpAttributeList = attr_list;
		dwCreationFlags |= EXTENDED_STARTUPINFO_PRESENT;
	} else {
		lock = get_subprocess_lock();
	}
#else
	lock = get_subprocess_lock();
#endif

	start_info->hStdError = stderr_write;
	start_info->hStdOutput = stdout_write;
	start_info->hStdInput = stdin_read;
	start_info->dwFlags = STARTF_USESTDHANDLES;

	LPWSTR env = override_env(opt->envvars, opt->envvals, opt->env_size);
	if (!CreateProcessW(
		    cmd_exe, // exe
		    cmdline, // command line
		    NULL, // process security attributes
		    NULL, // primary thread security attributes
		    TRUE, // handles are inherited
		    dwCreationFlags, // creation flags
		    env, // use parent's environment
		    NULL, // use parent's current directory
		    start_info, // STARTUPINFO pointer
		    &proc_info)) { // receives PROCESS_INFORMATION
		free(env);
		rz_sys_perror("CreateProcess");
		goto error;
	}
	free(env);

	CloseHandle(proc_info.hThread);
	proc->proc = proc_info.hProcess;

beach:

	if (lock) {
		rz_th_lock_leave(lock);
	}
#if NTDDI_VERSION >= NTDDI_VISTA
	if (attr_list) {
		lpDeleteProcThreadAttributeList(attr_list);
		free(attr_list);
	}
#endif

	if (stdin_read && stdin_read != curr_stdin_handle) {
		CloseHandle(stdin_read);
	}
	if (stderr_write && stderr_write != curr_stderr_handle && stderr_write != stdout_write) {
		CloseHandle(stderr_write);
	}
	if (stdout_write && stdout_write != curr_stdout_handle) {
		CloseHandle(stdout_write);
	}
	free(cmd_exe);
	free(cmdline);
	return proc;
error:
	if (proc) {
		rz_th_sem_free(proc->ret_sem);
		if (proc->stderr_read && proc->stderr_read != proc->stdout_read) {
			CloseHandle(proc->stderr_read);
		}
		if (proc->stdout_read) {
			CloseHandle(proc->stdout_read);
		}
		if (proc->stdin_write) {
			CloseHandle(proc->stdin_write);
		}
		free(proc);
		proc = NULL;
	}
	goto beach;
}

static bool do_read(HANDLE *f, char *buf, size_t buf_size, size_t n_bytes, OVERLAPPED *overlapped) {
	size_t to_read = buf_size;
	if (n_bytes && to_read > n_bytes) {
		to_read = n_bytes;
	}
	if (!ReadFile(f, buf, to_read, NULL, overlapped)) {
		if (GetLastError() != ERROR_IO_PENDING) { /* EOF or some other error */
			return true;
		}
	}
	return false;
}

static void cancel_read(HANDLE *f, RzStrBuf *sb, char *buf, OVERLAPPED *overlapped) {
	if (!CancelIo(f)) {
		rz_sys_perror("CancelIo");
	}
	DWORD bytes_transferred;
	if (GetOverlappedResult(f, overlapped, &bytes_transferred, TRUE) || GetLastError() == ERROR_OPERATION_ABORTED) {
		rz_strbuf_append_n(sb, buf, bytes_transferred);
	} else {
		rz_sys_perror("GetOverlappedResult");
	}
	CloseHandle(overlapped->hEvent);
}

static RzSubprocessWaitReason subprocess_wait(RzSubprocess *proc, ut64 timeout_ms, int pipe_fd, size_t n_bytes) {
	OVERLAPPED stdout_overlapped = { 0 };
	OVERLAPPED stderr_overlapped = { 0 };
	ut64 timeout_us_abs = UT64_MAX;
	if (timeout_ms != UT64_MAX) {
		timeout_us_abs = rz_time_now_mono() + timeout_ms * RZ_USEC_PER_MSEC;
	}

	char stdout_buf[BUFFER_SIZE + 1];
	char stderr_buf[BUFFER_SIZE + 1];
	bool stdout_enabled = (pipe_fd & RZ_SUBPROCESS_STDOUT) && proc->stdout_read;
	bool stderr_enabled = (pipe_fd & RZ_SUBPROCESS_STDERR) && proc->stderr_read && proc->stderr_read != proc->stdout_read;
	bool stdout_eof = false;
	bool stderr_eof = false;
	bool child_dead = false;
	bool bytes_enabled = n_bytes != 0;

	if (stdout_enabled) {
		stdout_overlapped.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
		if (!stdout_overlapped.hEvent) {
			return RZ_SUBPROCESS_DEAD;
		}
	}
	if (stderr_enabled) {
		stderr_overlapped.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
		if (!stderr_overlapped.hEvent) {
			CloseHandle(stdout_overlapped.hEvent);
			return RZ_SUBPROCESS_DEAD;
		}
	}
	if (stdout_enabled) {
		stdout_eof = do_read(proc->stdout_read, stdout_buf, sizeof(stdout_buf) - 1, n_bytes, &stdout_overlapped);
	}
	if (stderr_enabled) {
		stderr_eof = do_read(proc->stderr_read, stderr_buf, sizeof(stderr_buf) - 1, n_bytes, &stderr_overlapped);
	}
	DWORD timeout = timeout_us_abs == UT64_MAX
		? INFINITE
		: (DWORD)(timeout_us_abs / RZ_USEC_PER_MSEC);
	RzVector handles;
	bool did_once = false;
	rz_vector_init(&handles, sizeof(HANDLE), NULL, NULL);
	while ((!bytes_enabled || n_bytes) && !child_dead) {
		rz_vector_clear(&handles);
		size_t stdout_index = 0;
		size_t stderr_index = 0;
		size_t proc_index = 0;
		if (stdout_enabled && !stdout_eof) {
			stdout_index = handles.len;
			rz_vector_push(&handles, &stdout_overlapped.hEvent);
		}
		if (stderr_enabled && !stderr_eof) {
			stderr_index = handles.len;
			rz_vector_push(&handles, &stderr_overlapped.hEvent);
		}
		if (!child_dead) {
			proc_index = handles.len;
			rz_vector_push(&handles, &proc->proc);
		}

		if (timeout_us_abs != UT64_MAX) {
			ut64 now = rz_time_now_mono();
			if (now >= timeout_us_abs) {
				if (did_once) {
					rz_vector_clear(&handles);
					if (stdout_enabled) {
						cancel_read(proc->stderr_read, &proc->out, stdout_buf, &stderr_overlapped);
					}
					if (stderr_enabled) {
						cancel_read(proc->stderr_read, &proc->err, stderr_buf, &stderr_overlapped);
					}
					return RZ_SUBPROCESS_TIMEDOUT;
				}
				timeout = 0;
			} else {
				timeout = (DWORD)((timeout_us_abs - now) / RZ_USEC_PER_MSEC);
			}
		}
		did_once = true;
		DWORD signaled = WaitForMultipleObjects(handles.len, handles.a, FALSE, timeout);
		if (stdout_enabled && !stdout_eof && signaled == stdout_index) {
			DWORD r;
			BOOL res = GetOverlappedResult(proc->stdout_read, &stdout_overlapped, &r, TRUE);
			if (!res) {
				stdout_eof = true;
				continue;
			}
			rz_strbuf_append_n(&proc->out, (const char *)stdout_buf, r);
			ResetEvent(stdout_overlapped.hEvent);
			if (r >= 0 && n_bytes) {
				n_bytes -= r;
				if (n_bytes <= 0) {
					break;
				}
			}
			stdout_eof = do_read(proc->stdout_read, stdout_buf, sizeof(stdout_buf) - 1, n_bytes, &stdout_overlapped);
			continue;
		}
		if (stderr_enabled && !stderr_eof && signaled == stderr_index) {
			DWORD r;
			BOOL res = GetOverlappedResult(proc->stderr_read, &stderr_overlapped, &r, TRUE);
			if (!res) {
				stderr_eof = true;
				continue;
			}
			rz_strbuf_append_n(&proc->err, (const char *)stderr_buf, r);
			if (r >= 0 && n_bytes) {
				n_bytes -= r;
				if (n_bytes <= 0) {
					break;
				}
			}
			ResetEvent(stderr_overlapped.hEvent);
			stderr_eof = do_read(proc->stderr_read, stderr_buf, sizeof(stderr_buf) - 1, n_bytes, &stderr_overlapped);
			continue;
		}
		if (!child_dead && signaled == proc_index) {
			child_dead = true;
			DWORD exit_code;
			if (GetExitCodeProcess(proc->proc, &exit_code)) {
				proc->ret = exit_code;
			}
			rz_th_sem_post(proc->ret_sem);
			continue;
		}
		break;
	}
	rz_vector_clear(&handles);
	if (stdout_overlapped.hEvent) {
		CloseHandle(stdout_overlapped.hEvent);
	}
	if (stderr_overlapped.hEvent) {
		CloseHandle(stderr_overlapped.hEvent);
	}
	return child_dead ? RZ_SUBPROCESS_DEAD : RZ_SUBPROCESS_BYTESREAD;
}

RZ_API RzSubprocessWaitReason rz_subprocess_wait(RzSubprocess *proc, ut64 timeout_ms) {
	CloseHandle(proc->stdin_write);
	proc->stdin_write = NULL;
	// Empty buffers and read everything we can
	rz_strbuf_fini(&proc->out);
	rz_strbuf_init(&proc->out);
	rz_strbuf_fini(&proc->err);
	rz_strbuf_init(&proc->err);
	return subprocess_wait(proc, timeout_ms, RZ_SUBPROCESS_STDOUT | RZ_SUBPROCESS_STDERR, 0);
}

RZ_API void rz_subprocess_kill(RzSubprocess *proc) {
	TerminateProcess(proc->proc, 255);
}

RZ_API ssize_t rz_subprocess_stdin_write(RzSubprocess *proc, const ut8 *buf, size_t buf_size) {
	if (!proc->stdin_write) {
		return -1;
	}
	DWORD read;
	return WriteFile(proc->stdin_write, buf, buf_size, &read, NULL) ? buf_size : -1;
}

RZ_API RzStrBuf *rz_subprocess_stdout_read(RzSubprocess *proc, size_t n, ut64 timeout_ms) {
	rz_strbuf_fini(&proc->out);
	rz_strbuf_init(&proc->out);
	if (proc->stdout_read) {
		subprocess_wait(proc, timeout_ms, RZ_SUBPROCESS_STDOUT, n);
	}
	return &proc->out;
}

RZ_API RzStrBuf *rz_subprocess_stdout_readline(RzSubprocess *proc, ut64 timeout_ms) {
	rz_strbuf_fini(&proc->out);
	rz_strbuf_init(&proc->out);
	if (proc->stdout_read) {
		char c = '\0';
		RzSubprocessWaitReason reason;
		// FIXME: the timeout should also be checked globally here
		do {
			reason = subprocess_wait(proc, timeout_ms, RZ_SUBPROCESS_STDOUT, 1);
			c = rz_strbuf_get(&proc->out)[rz_strbuf_length(&proc->out) - 1];
		} while (c != '\n' && reason == RZ_SUBPROCESS_BYTESREAD);
	}
	return &proc->out;
}

RZ_API RzSubprocessOutput *rz_subprocess_drain(RzSubprocess *proc) {
	RzSubprocessOutput *out = RZ_NEW(RzSubprocessOutput);
	if (!out) {
		return NULL;
	}
	out->ret = rz_subprocess_ret(proc);
	out->out = rz_subprocess_out(proc, &out->out_len);
	out->err = rz_subprocess_err(proc, &out->err_len);
	return out;
}

RZ_API void rz_subprocess_free(RzSubprocess *proc) {
	if (!proc) {
		return;
	}
	rz_th_sem_free(proc->ret_sem);
	if (proc->stdin_write) {
		CloseHandle(proc->stdin_write);
	}
	if (proc->stderr_read && proc->stderr_read != proc->stdout_read) {
		CloseHandle(proc->stderr_read);
	}
	if (proc->stdout_read) {
		CloseHandle(proc->stdout_read);
	}
	CloseHandle(proc->proc);
	free(proc);
}

/**
 * \brief Unimplemented on Windows
 *
 * \return RzPty* NULL pointer until it has been implemented
 */
RZ_API RZ_OWN RzPty *rz_subprocess_openpty(RZ_BORROW RZ_NULLABLE char *slave_name, RZ_NULLABLE void /* const struct termios */ *term_params, RZ_NULLABLE void /* const struct winsize */ *win_params) {
	RZ_LOG_ERROR("openpty: Not implemented for Windows!\n");
	return NULL;
}

/**
 * \brief Unimplemented on Windows
 *
 * \return bool false
 */
RZ_API bool rz_subprocess_login_tty(RZ_BORROW RZ_NONNULL const RzPty *pty) {
	RZ_LOG_ERROR("login_tty: Not implemented for Windows!\n");
	return false;
}

#else // !__WINDOWS__

#include <errno.h>
#include <pthread.h>
#include <sys/wait.h>
#if __APPLE__
#include <sys/select.h>
#else
#include <poll.h>
#endif

/**
 * Output which was read while writing to stdin. It is returned by the next read.
 */
typedef struct {
	RzStrBuf data;
	size_t taken; ///< Number of bytes which were already returned
} EarlyOutput;

struct rz_subprocess_t {
	pid_t pid;
	int stdin_fd;
	int stdout_fd;
	int stderr_fd;
	int ret;
	RzThreadSemaphore *ret_sem;
	RzStrBuf out;
	RzStrBuf err;
	EarlyOutput early_out;
	EarlyOutput early_err;
	int master_fd; ///< Needed to check whether PTY
	int slave_fd;
	bool reaped; ///< The PID is not ours anymore, protected by \p subprocs_mutex
	bool detached; ///< Freed before the process was reaped, so \p subprocs is the owner
	bool timed_out; ///< The last operation expired, so rz_subprocess_ret() does not wait
};

/**
 * Processes which were not freed or not reaped yet. It outlives rz_subprocess_fini() as long as
 * there are any, the next rz_subprocess_init() goes on with them.
 */
static RzPVector /*<RzSubprocess *>*/ subprocs = { .v = { .elem_size = sizeof(void *) } };
static pthread_mutex_t subprocs_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t init_mutex = PTHREAD_MUTEX_INITIALIZER;
static size_t refcount = 0; ///< Protected by \p init_mutex
static pid_t init_pid; ///< Process in which \p sigchld_thread runs, protected by \p init_mutex
static int sigchld_pipe[2];
static RzThread *sigchld_thread;

static void subprocess_lock(void) {
	pthread_mutex_lock(&subprocs_mutex);
}

static void subprocess_unlock(void) {
	pthread_mutex_unlock(&subprocs_mutex);
}

#if HAVE_SIGACTION
static struct sigaction sigchld_previous;
#else
static void (*sigchld_previous)(int);
#endif

static void handle_sigchld(int sig) {
	int saved_errno = errno;
	ut8 b = 1;
	rz_xwrite(sigchld_pipe[1], &b, 1);
	errno = saved_errno;
}

static bool hook_sigchld(void) {
#if HAVE_SIGACTION
	struct sigaction action = { 0 };
	action.sa_handler = handle_sigchld;
	sigemptyset(&action.sa_mask);
	return !sigaction(SIGCHLD, &action, &sigchld_previous);
#else
	sigchld_previous = signal(SIGCHLD, handle_sigchld);
	return sigchld_previous != SIG_ERR;
#endif
}

static void unhook_sigchld(void) {
#if HAVE_SIGACTION
	sigaction(SIGCHLD, &sigchld_previous, NULL);
#else
	signal(SIGCHLD, sigchld_previous);
#endif
}

/**
 * Collect the subprocesses which have ended. Other children of this process are left alone, because
 * the code which started them waits for them itself.
 */
static void reap_subprocs(void) {
	subprocess_lock();
	for (size_t i = rz_pvector_len(&subprocs); i-- > 0;) {
		RzSubprocess *proc = rz_pvector_at(&subprocs, i);
		if (proc->reaped) {
			continue;
		}
		int wstat;
		pid_t pid = waitpid(proc->pid, &wstat, WNOHANG);
		if (!pid) {
			continue;
		}
		// It fails if somebody else has reaped the process. The return value is unknown then.
		if (pid > 0) {
			if (WIFEXITED(wstat)) {
				proc->ret = WEXITSTATUS(wstat);
			} else if (WIFSIGNALED(wstat)) {
				proc->ret = -(WTERMSIG(wstat));
			} else {
				proc->ret = -128;
			}
		}
		proc->reaped = true;
		if (proc->detached) {
			rz_pvector_remove_at(&subprocs, i);
			free(proc);
		} else {
			rz_th_sem_post(proc->ret_sem);
		}
	}
	subprocess_unlock();
}

static void *sigchld_th(void *th) {
	while (true) {
		ut8 b;
		ssize_t rd = read(sigchld_pipe[0], &b, 1);
		if (rd <= 0) {
			if (rd < 0) {
				if (errno == EINTR) {
					continue;
				}
				perror("read");
			}
			break;
		}
		if (!b) {
			break;
		}
		reap_subprocs();
	}
	return NULL;
}

/**
 * Open files in place of closed standard ones, so that the files which are opened next do not become
 * stdin, stdout or stderr of this process and are not overwritten by dup2() in the child.
 *
 * \return Number of files in \p fds, which have to be closed again
 */
static int occupy_stdio(int fds[3]) {
	int n = 0;
	for (int i = STDIN_FILENO; i <= STDERR_FILENO; i++) {
		if (fcntl(i, F_GETFD) != -1) {
			continue;
		}
		int fd = open("/dev/null", O_RDWR);
		if (fd != -1) {
			fds[n++] = fd;
		}
	}
	return n;
}

static void release_stdio(int fds[3], int n) {
	int saved_errno = errno;
	for (int i = 0; i < n; i++) {
		close(fds[i]);
	}
	errno = saved_errno;
}

/**
 * A child created by fork() inherits \p refcount, but not the thread.
 */
static bool is_initialized(void) {
	return refcount && init_pid == getpid();
}

/**
 * \brief Set up the handling of subprocesses
 *
 * SIGCHLD is handled until the matching rz_subprocess_fini(). Calls can be nested.
 *
 * \return false on failure. rz_subprocess_fini() must not be called in this case.
 */
RZ_API bool rz_subprocess_init(void) {
	pthread_mutex_lock(&init_mutex);
	if (is_initialized()) {
		refcount++;
		pthread_mutex_unlock(&init_mutex);
		return true;
	}
	if (refcount) {
		refcount = 0;
		unhook_sigchld();
		rz_sys_pipe_close(sigchld_pipe[0]);
		rz_sys_pipe_close(sigchld_pipe[1]);
	}
	int stdio[3];
	int n_stdio = occupy_stdio(stdio);
	int res = rz_sys_pipe(sigchld_pipe, true);
	release_stdio(stdio, n_stdio);
	if (res == -1) {
		perror("pipe");
		goto leave;
	}
	if (!hook_sigchld()) {
		perror("sigaction");
		goto close_pipe;
	}
	sigchld_thread = rz_th_new(sigchld_th, NULL);
	if (!sigchld_thread) {
		unhook_sigchld();
		goto close_pipe;
	}
	refcount = 1;
	init_pid = getpid();
	pthread_mutex_unlock(&init_mutex);
	reap_subprocs();
	return true;

close_pipe:
	rz_sys_pipe_close(sigchld_pipe[0]);
	rz_sys_pipe_close(sigchld_pipe[1]);
leave:
	pthread_mutex_unlock(&init_mutex);
	return false;
}

/**
 * \brief Undo one call of rz_subprocess_init()
 *
 * The last one restores the disposition of SIGCHLD.
 */
RZ_API void rz_subprocess_fini(void) {
	pthread_mutex_lock(&init_mutex);
	if (!is_initialized()) {
		// Somebody called this function excessively
		pthread_mutex_unlock(&init_mutex);
		rz_warn_if_reached();
		return;
	}
	if (--refcount) {
		pthread_mutex_unlock(&init_mutex);
		return;
	}
	unhook_sigchld();
	ut8 b = 0;
	rz_xwrite(sigchld_pipe[1], &b, 1);
	rz_sys_pipe_close(sigchld_pipe[1]);
	rz_th_wait(sigchld_thread);
	rz_sys_pipe_close(sigchld_pipe[0]);
	rz_th_free(sigchld_thread);
	reap_subprocs();
	subprocess_lock();
	if (rz_pvector_empty(&subprocs)) {
		rz_pvector_clear(&subprocs);
	}
	subprocess_unlock();
	pthread_mutex_unlock(&init_mutex);
}

static char **create_child_env(const char *envvars[], const char *envvals[], size_t env_size) {
	char **ep;
	size_t new_env_size = env_size, size = 0;
	size_t *positions = RZ_NEWS(size_t, env_size);
	if (!positions) {
		return NULL;
	}
	for (size_t i = 0; i < env_size; i++) {
		positions[i] = SIZE_MAX;
	}

	char **environ = rz_sys_get_environ();
	for (ep = environ; *ep; ep++, size++) {
		size_t j;

		for (j = 0; j < env_size; j++) {
			if (positions[j] != SIZE_MAX) {
				continue;
			}
			size_t namelen = strlen(envvars[j]);
			if (!strncmp(*ep, envvars[j], namelen) && (*ep)[namelen] == '=') {
				positions[j] = size;
				new_env_size--;
				break;
			}
		}
	}

	char **new_env = RZ_NEWS(char *, size + new_env_size + 1);
	if (!new_env) {
		free(positions);
		return NULL;
	}
	for (size_t i = 0; i < size; i++) {
		new_env[i] = rz_str_dup(environ[i]);
	}
	for (size_t i = 0; i <= new_env_size; i++) {
		new_env[size + i] = NULL;
	}

	for (size_t i = 0; i < env_size; i++) {
		char *new_var = rz_str_newf("%s=%s", envvars[i], envvals[i]);
		if (positions[i] == SIZE_MAX) {
			// No env var exists with the same name, add it at the end
			free(new_env[size]);
			new_env[size++] = new_var;
		} else {
			// Replace the existing env var
			free(new_env[positions[i]]);
			new_env[positions[i]] = new_var;
		}
	}
	free(positions);
	for (size_t i = 0; i < size; i++) {
		if (!new_env[i]) {
			// A missing entry would end the environment
			for (size_t j = 0; j < size; j++) {
				free(new_env[j]);
			}
			free(new_env);
			return NULL;
		}
	}
	return new_env;
}

static void destroy_child_env(char **child_env) {
	if (!child_env) {
		return;
	}
	char **ep;
	for (ep = child_env; *ep; ep++) {
		free(*ep);
	}
	free(child_env);
}

static bool init_pipes(RzSubprocess *proc, const RzSubprocessOpt *opt, int stdin_pipe[], int stdout_pipe[], int stderr_pipe[], RzPty **new_pty) {
	RzPty *pty = opt->pty;
	if (new_pty) {
		*new_pty = NULL;
	}

	/* If we need to use a PTY, we should create one right now */
	if (!pty && (opt->stdin_pipe == RZ_SUBPROCESS_PIPE_PTY || opt->stdout_pipe == RZ_SUBPROCESS_PIPE_PTY || opt->stderr_pipe == RZ_SUBPROCESS_PIPE_PTY)) {
		pty = rz_subprocess_openpty(NULL, NULL, NULL);
		if (!pty) {
			return false;
		}
		if (new_pty) {
			*new_pty = pty;
		}
	}

	if (pty) {
		proc->master_fd = pty->master_fd;
		proc->slave_fd = pty->slave_fd;
		// The child uses duplicates, and other subprocesses must not keep the PTY open
		fcntl(pty->master_fd, F_SETFD, FD_CLOEXEC);
		fcntl(pty->slave_fd, F_SETFD, FD_CLOEXEC);
	}

	switch (opt->stdin_pipe) {
	case RZ_SUBPROCESS_PIPE_CREATE:
		if (rz_sys_pipe(stdin_pipe, true) == -1) {
			perror("pipe");
			goto abort;
		}
		if (fcntl(stdin_pipe[1], F_SETFL, O_NONBLOCK) < 0) {
			perror("fcntl");
			goto abort;
		}
		proc->stdin_fd = stdin_pipe[1];
		break;
	case RZ_SUBPROCESS_PIPE_PTY:
		stdin_pipe[0] = pty->slave_fd;
		stdin_pipe[1] = pty->master_fd;
		proc->stdin_fd = stdin_pipe[1];
		break;
	case RZ_SUBPROCESS_PIPE_STDOUT:
		RZ_LOG_ERROR("Invalid pipe option 'RZ_SUBPROCESS_PIPE_STDOUT' for stdin. Ignoring...\n");
		break;
	case RZ_SUBPROCESS_PIPE_NONE:
		break;
	}

	switch (opt->stdout_pipe) {
	case RZ_SUBPROCESS_PIPE_CREATE:
		if (rz_sys_pipe(stdout_pipe, true) == -1) {
			perror("pipe");
			goto abort;
		}
		if (fcntl(stdout_pipe[0], F_SETFL, O_NONBLOCK) < 0) {
			perror("fcntl");
			goto abort;
		}
		proc->stdout_fd = stdout_pipe[0];
		break;
	case RZ_SUBPROCESS_PIPE_PTY:
		stdout_pipe[0] = pty->master_fd;
		stdout_pipe[1] = pty->slave_fd;
		proc->stdout_fd = stdout_pipe[0];
		break;
	case RZ_SUBPROCESS_PIPE_STDOUT:
		RZ_LOG_ERROR("Invalid pipe option 'RZ_SUBPROCESS_PIPE_STDOUT' for stdout. Ignoring...\n");
		break;
	case RZ_SUBPROCESS_PIPE_NONE:
		break;
	}

	switch (opt->stderr_pipe) {
	case RZ_SUBPROCESS_PIPE_CREATE:
		if (rz_sys_pipe(stderr_pipe, true) == -1) {
			perror("pipe");
			goto abort;
		}
		if (fcntl(stderr_pipe[0], F_SETFL, O_NONBLOCK) < 0) {
			perror("fcntl");
			goto abort;
		}
		proc->stderr_fd = stderr_pipe[0];
		break;
	case RZ_SUBPROCESS_PIPE_PTY:
		stderr_pipe[0] = pty->master_fd;
		stderr_pipe[1] = pty->slave_fd;
		proc->stderr_fd = stderr_pipe[0];
		break;
	case RZ_SUBPROCESS_PIPE_STDOUT:
		stderr_pipe[0] = stdout_pipe[0];
		stderr_pipe[1] = stdout_pipe[1];
		proc->stderr_fd = proc->stdout_fd;
		break;
	case RZ_SUBPROCESS_PIPE_NONE:
		break;
	}

	return true;

abort:
	// The files are closed by the caller, but a provided PTY still belongs to the user
	if (new_pty) {
		rz_subprocess_pty_free(*new_pty);
		*new_pty = NULL;
	}
	return false;
}

/**
 * Change the terminal attributes so that writes are not read back, and data is not translated
 */
static void make_raw(int fd) {
#if HAVE_FORKPTY && HAVE_OPENPTY && HAVE_LOGIN_TTY
	struct termios term_params;
	if (tcgetattr(fd, &term_params) != 0) {
		perror("tcgetattr");
		return;
	}
	cfmakeraw(&term_params);
	if (tcsetattr(fd, TCSANOW, &term_params) != 0) {
		perror("tcsetattr");
	}
#endif
}

/**
 * \brief Start a subprocess, using the options provided in \p opt
 *
 * \param opt RzSubprocessOpt struct
 * \return RzSubprocess* The newly created subprocess
 */
RZ_API RZ_OWN RzSubprocess *rz_subprocess_start_opt(RZ_NONNULL const RzSubprocessOpt *opt) {
	rz_return_val_if_fail(opt, NULL);

	RzSubprocess *proc = NULL;
	char **child_env = NULL;
	char **argv = calloc(opt->args_size + 2, sizeof(char *));
	RzPty *new_pty = NULL;
	int stdin_pipe[2] = { -1, -1 };
	int stdout_pipe[2] = { -1, -1 };
	int stderr_pipe[2] = { -1, -1 };
	if (!argv) {
		return NULL;
	}
	argv[0] = (char *)opt->file;
	if (opt->args_size) {
		memcpy(argv + 1, opt->args, sizeof(char *) * opt->args_size);
	}
	// done by calloc: argv[args_size + 1] = NULL;
	subprocess_lock();
	proc = RZ_NEW0(RzSubprocess);
	if (!proc) {
		goto error;
	}
	proc->ret = -1;
	proc->stdin_fd = -1;
	proc->stdout_fd = -1;
	proc->stderr_fd = -1;
	proc->master_fd = -1;
	proc->slave_fd = -1;
	rz_strbuf_init(&proc->out);
	rz_strbuf_init(&proc->err);
	rz_strbuf_init(&proc->early_out.data);
	rz_strbuf_init(&proc->early_err.data);
	proc->ret_sem = rz_th_sem_new(0);
	if (!proc->ret_sem) {
		perror("rz_th_sem_new");
		goto error;
	}

	int stdio[3];
	int n_stdio = occupy_stdio(stdio);
	bool has_pipes = init_pipes(proc, opt, stdin_pipe, stdout_pipe, stderr_pipe, &new_pty);
	release_stdio(stdio, n_stdio);
	if (!has_pipes) {
		goto error;
	}

	// The child could already write something before the parent runs again after the fork
	if (opt->make_raw && proc->slave_fd != -1) {
		make_raw(proc->slave_fd);
	}

	// Let's create the environment for the child in the parent, with malloc,
	// because we can't use functions that lock after fork
	child_env = create_child_env(opt->envvars, opt->envvals, opt->env_size);
	if (!child_env || !rz_pvector_reserve(&subprocs, rz_pvector_len(&subprocs) + 1)) {
		goto error;
	}
	proc->pid = rz_sys_fork();

	if (proc->pid == -1) {
		// fail
		perror("fork");
		goto error;
	} else if (proc->pid == 0) {
		// child

		if (stderr_pipe[1] != -1) {
			while ((dup2(stderr_pipe[1], STDERR_FILENO) == -1) && (errno == EINTR)) {
			}
			if (proc->stderr_fd != proc->stdout_fd && proc->stderr_fd != proc->master_fd) {
				rz_sys_pipe_close(stderr_pipe[1]);
				rz_sys_pipe_close(stderr_pipe[0]);
			}
		}

		if (stdout_pipe[1] != -1) {
			while ((dup2(stdout_pipe[1], STDOUT_FILENO) == -1) && (errno == EINTR)) {
			}
			if (proc->stdout_fd != proc->master_fd) {
				rz_sys_pipe_close(stdout_pipe[1]);
				rz_sys_pipe_close(stdout_pipe[0]);
			}
		}
		if (stdin_pipe[0] != -1) {
			while ((dup2(stdin_pipe[0], STDIN_FILENO) == -1) && (errno == EINTR)) {
			}
			if (proc->stdin_fd != proc->master_fd) {
				rz_sys_pipe_close(stdin_pipe[0]);
				rz_sys_pipe_close(stdin_pipe[1]);
			}
		}

		if (proc->master_fd != -1 && close(proc->master_fd)) {
			perror("close");
		}
		if (proc->slave_fd != -1 && close(proc->slave_fd)) {
			perror("close");
		}

		// Use the previously created environment
		rz_sys_set_environ(child_env);

		rz_sys_execvp(opt->file, argv);
		perror("exec");
		rz_sys_exit(-1, true);
	}
	destroy_child_env(child_env);
	free(argv);

	if (proc->slave_fd != -1 && close(proc->slave_fd) == -1) {
		perror("close");
	}

	if (new_pty) {
		/* Free the RzPTY if we created it */
		rz_subprocess_pty_free(new_pty);
	}

	if (stdin_pipe[0] != -1 && stdin_pipe[0] != proc->slave_fd) {
		rz_sys_pipe_close(stdin_pipe[0]);
	}
	if (stdout_pipe[1] != -1 && stdout_pipe[1] != proc->slave_fd) {
		rz_sys_pipe_close(stdout_pipe[1]);
	}
	if (stderr_pipe[1] != -1 && proc->stderr_fd != proc->stdout_fd && stderr_pipe[1] != proc->slave_fd) {
		rz_sys_pipe_close(stderr_pipe[1]);
	}

	rz_pvector_push(&subprocs, proc);
	subprocess_unlock();

	return proc;
error:
	free(argv);
	if (proc) {
		rz_th_sem_free(proc->ret_sem);
	}
	if (stderr_pipe[0] != -1 && stderr_pipe[0] != stdout_pipe[0] && !(proc && stderr_pipe[0] == proc->master_fd)) {
		rz_sys_pipe_close(stderr_pipe[0]);
	}
	if (stderr_pipe[1] != -1 && stderr_pipe[1] != stdout_pipe[1] && !(proc && stderr_pipe[1] == proc->slave_fd)) {
		rz_sys_pipe_close(stderr_pipe[1]);
	}
	if (stdout_pipe[0] != -1 && !(proc && stdout_pipe[0] == proc->master_fd)) {
		rz_sys_pipe_close(stdout_pipe[0]);
	}
	if (stdout_pipe[1] != -1 && !(proc && stdout_pipe[1] == proc->slave_fd)) {
		rz_sys_pipe_close(stdout_pipe[1]);
	}
	if (stdin_pipe[0] != -1 && !(proc && stdin_pipe[0] == proc->slave_fd)) {
		rz_sys_pipe_close(stdin_pipe[0]);
	}
	if (stdin_pipe[1] != -1 && !(proc && stdin_pipe[1] == proc->master_fd)) {
		rz_sys_pipe_close(stdin_pipe[1]);
	}
	if (proc && proc->master_fd != -1) {
		close(proc->master_fd);
	}
	if (proc && proc->slave_fd != -1) {
		close(proc->slave_fd);
	}
	free(proc);

	if (new_pty) {
		/* Free the RzPTY if we created it */
		rz_subprocess_pty_free(new_pty);
	}

	destroy_child_env(child_env);
	subprocess_unlock();
	return NULL;
}

static size_t read_to_strbuf(RzStrBuf *sb, int fd, bool *fd_eof, size_t n_bytes, bool is_pty) {
	char buf[BUFFER_SIZE];
	size_t to_read = sizeof(buf);
	if (n_bytes && to_read > n_bytes) {
		to_read = n_bytes;
	}
	ssize_t sz = read(fd, buf, to_read);
	size_t received = 0;
	if (sz == 0 || (is_pty && sz == -1 && errno == EIO)) {
		/* In case of PTY, EIO (input/output error) denotes EOF, hence the manual checking */
		*fd_eof = true;
	} else if (sz < 0) {
		perror("read");
	} else {
		rz_strbuf_append_n(sb, buf, sz);
		received = sz;
	}
	return received;
}

/**
 * Move up to \p n_bytes bytes of early output to \p sb, or all of it if \p n_bytes is 0
 *
 * \return Number of bytes that were moved
 */
static size_t take_early_output(RzStrBuf *sb, EarlyOutput *early, size_t n_bytes) {
	size_t size = 0;
	const ut8 *data = rz_strbuf_getbin(&early->data, &size);
	size -= early->taken;
	if (n_bytes && size > n_bytes) {
		size = n_bytes;
	}
	if (!size) {
		return 0;
	}
	rz_strbuf_append_n(sb, (const char *)data + early->taken, size);
	early->taken += size;
	if (early->taken == rz_strbuf_length(&early->data)) {
		rz_strbuf_fini(&early->data);
		early->taken = 0;
	}
	return size;
}

/// Index of the only file which wait_ready() checks for writing
#define WAIT_STDIN 2
#define WAIT_COUNT 3

/**
 * Wait until stdout or stderr can be read, or stdin can be written, without blocking. A file is
 * also ready if the other side was closed.
 *
 * \param fds stdout, stderr and stdin, or -1 to ignore one of them
 * \param ready Set to true for each file that is ready
 * \param timeout_us Number of microseconds to wait at most, or UT64_MAX. It may return earlier.
 * \return Number of ready files, 0 after a timeout, or -1 and errno
 */
static int wait_ready(const int fds[WAIT_COUNT], bool ready[WAIT_COUNT], ut64 timeout_us) {
	int r;
#if __APPLE__
	// poll() does not support terminals there
	fd_set rfds, wfds;
	FD_ZERO(&rfds);
	FD_ZERO(&wfds);
	int nfds = 0;
	for (size_t i = 0; i < WAIT_COUNT; i++) {
		if (fds[i] >= FD_SETSIZE) {
			errno = EINVAL;
			return -1;
		}
		if (fds[i] != -1) {
			FD_SET(fds[i], i == WAIT_STDIN ? &wfds : &rfds);
			nfds = RZ_MAX(nfds, fds[i] + 1);
		}
	}
	struct timeval timeout = {
		.tv_sec = RZ_MIN(timeout_us / RZ_USEC_PER_SEC, ST32_MAX),
		.tv_usec = timeout_us % RZ_USEC_PER_SEC,
	};
	r = select(nfds, &rfds, &wfds, NULL, timeout_us != UT64_MAX ? &timeout : NULL);
	for (size_t i = 0; i < WAIT_COUNT; i++) {
		ready[i] = r > 0 && fds[i] != -1 && FD_ISSET(fds[i], i == WAIT_STDIN ? &wfds : &rfds);
	}
#else
	// select() can only handle small file descriptors
	struct pollfd files[WAIT_COUNT];
	for (size_t i = 0; i < WAIT_COUNT; i++) {
		files[i].fd = fds[i];
		files[i].events = i == WAIT_STDIN ? POLLOUT : POLLIN;
		files[i].revents = 0;
	}
	int timeout_ms = -1;
	if (timeout_us != UT64_MAX) {
		// Rounded up, in order not to poll without waiting at the end
		timeout_ms = (int)RZ_MIN(timeout_us / RZ_USEC_PER_MSEC + 1, ST32_MAX);
	}
	r = poll(files, WAIT_COUNT, timeout_ms);
	for (size_t i = 0; i < WAIT_COUNT; i++) {
		if (r > 0 && files[i].revents & POLLNVAL) {
			errno = EBADF;
			return -1;
		}
		ready[i] = r > 0 && files[i].revents;
	}
#endif
	return r;
}

/**
 * \brief Wait for subprocess to do something, for a maximum of \p timeout_ms millisecond.
 *
 * This function can be used to wait for some action from the subprocess, which
 * includes terminating or sending output to stdout/stderr. If \p n_bytes is
 * not 0, the function terminates as soon as \p n_bytes bytes have been read or
 * the timeout expires.
 *
 * \param proc Subprocess to interact with
 * \param timeout_ms Number of millisecond to wait before stopping the operation. If UT64_MAX no timeout is set
 * \param pipe_fds One of \p RZ_SUBPROCESS_STDOUT , \p RZ_SUBPROCESS_STDERR or a combination of them. Bytes are read only from those.
 * \param n_bytes Number of bytes to read. If \p pipe_fds references multiple FDs, this indicates the number to read in either of them.
 */
static RzSubprocessWaitReason subprocess_wait(RzSubprocess *proc, ut64 timeout_ms, int pipe_fd, size_t n_bytes) {
	ut64 timeout_abs = UT64_MAX;
	const ut64 start = rz_time_now_mono();
	if (timeout_ms < (UT64_MAX - start) / RZ_USEC_PER_MSEC) {
		timeout_abs = start + timeout_ms * RZ_USEC_PER_MSEC;
	}

	int r = 0;
	bool stdout_enabled = (pipe_fd & RZ_SUBPROCESS_STDOUT) && proc->stdout_fd != -1;
	bool stderr_enabled = (pipe_fd & RZ_SUBPROCESS_STDERR) && proc->stderr_fd != -1 && proc->stderr_fd != proc->stdout_fd;
	bool stdout_eof = false;
	bool stderr_eof = false;
	bool child_dead = false;
	bool timedout = true;
	bool bytes_enabled = n_bytes != 0;
	proc->timed_out = false;
	if (stdout_enabled) {
		size_t taken = take_early_output(&proc->out, &proc->early_out, n_bytes);
		timedout = timedout && !taken;
		n_bytes = n_bytes ? n_bytes - taken : 0;
	}
	if (stderr_enabled && (!bytes_enabled || n_bytes)) {
		size_t taken = take_early_output(&proc->err, &proc->early_err, n_bytes);
		timedout = timedout && !taken;
		n_bytes = n_bytes ? n_bytes - taken : 0;
	}

	/* Check if stdout and stderr are connected to a PTY */
	bool stdout_pty = proc->stdout_fd != -1 && proc->stdout_fd == proc->master_fd;
	bool stderr_pty = proc->stderr_fd != -1 && proc->stderr_fd == proc->master_fd;

	while ((!bytes_enabled || n_bytes) && ((stdout_enabled && !stdout_eof) || (stderr_enabled && !stderr_eof))) {
		ut64 remaining = UT64_MAX;
		if (timeout_abs != UT64_MAX) {
			ut64 now = rz_time_now_mono();
			if (now >= timeout_abs) {
				timedout = true;
				proc->timed_out = true;
				break;
			}
			remaining = timeout_abs - now;
		}
		const int fds[WAIT_COUNT] = {
			stdout_enabled && !stdout_eof ? proc->stdout_fd : -1,
			stderr_enabled && !stderr_eof ? proc->stderr_fd : -1,
			-1,
		};
		bool ready[WAIT_COUNT];
		r = wait_ready(fds, ready, remaining);
		if (r < 0) {
			if (errno == EINTR) {
				continue;
			}
			perror("poll");
			break;
		}
		if (!r) {
			continue;
		}

		timedout = false;
		if (ready[0]) {
			size_t received = read_to_strbuf(&proc->out, proc->stdout_fd, &stdout_eof, n_bytes, stdout_pty);
			if (n_bytes) {
				n_bytes -= received;
			}
		}
		if (ready[1]) {
			size_t received = read_to_strbuf(&proc->err, proc->stderr_fd, &stderr_eof, n_bytes, stderr_pty);
			if (n_bytes) {
				n_bytes -= received;
			}
		}
		if (stdout_eof && stderr_eof) {
			child_dead = true;
		}
	}
	if (child_dead) {
		return RZ_SUBPROCESS_DEAD;
	} else if (timedout) {
		return RZ_SUBPROCESS_TIMEDOUT;
	} else {
		return RZ_SUBPROCESS_BYTESREAD;
	}
}

/**
 * Wait until process dies or timeout expires and collect stdout + stderr.
 * No more input can be sent after this call.
 *
 * \param proc Subprocess to communicate with
 * \param timeout_ms Wait for at most this amount of millisecond
 */
RZ_API RzSubprocessWaitReason rz_subprocess_wait(RzSubprocess *proc, ut64 timeout_ms) {
	/* Should not close proc->stdin_fd if the fork mode was PTY
	(because it might point to the master fd, which needs to stay open to get the std{out,err}) */
	if (proc->stdin_fd != -1 && proc->stdin_fd != proc->master_fd) {
		// Close subprocess stdin to tell it that no more input will come from us
		rz_sys_pipe_close(proc->stdin_fd);
		proc->stdin_fd = -1;
	}
	// Empty buffers and read everything we can
	rz_strbuf_fini(&proc->out);
	rz_strbuf_init(&proc->out);
	rz_strbuf_fini(&proc->err);
	rz_strbuf_init(&proc->err);
	return subprocess_wait(proc, timeout_ms, RZ_SUBPROCESS_STDOUT | RZ_SUBPROCESS_STDERR, 0);
}

/**
 * Write everything, and keep the output that the subprocess creates in the meantime. Otherwise it
 * could stop reading its stdin, because nobody reads its output.
 */
static ssize_t write_stdin(RzSubprocess *proc, const ut8 *buf, size_t buf_size) {
	bool stdout_eof = proc->stdout_fd == -1;
	bool stderr_eof = proc->stderr_fd == -1 || proc->stderr_fd == proc->stdout_fd;
	size_t written = 0;
	do {
		ssize_t w = write(proc->stdin_fd, buf + written, buf_size - written);
		if (w >= 0) {
			written += w;
			continue;
		}
		if (errno == EAGAIN) {
			const int fds[WAIT_COUNT] = {
				stdout_eof ? -1 : proc->stdout_fd,
				stderr_eof ? -1 : proc->stderr_fd,
				proc->stdin_fd,
			};
			bool ready[WAIT_COUNT];
			if (wait_ready(fds, ready, UT64_MAX) >= 0) {
				if (ready[0]) {
					read_to_strbuf(&proc->early_out.data, proc->stdout_fd, &stdout_eof, 0, proc->stdout_fd == proc->master_fd);
				}
				if (ready[1]) {
					read_to_strbuf(&proc->early_err.data, proc->stderr_fd, &stderr_eof, 0, proc->stderr_fd == proc->master_fd);
				}
				continue;
			}
		}
		if (errno != EINTR) {
			return written ? (ssize_t)written : -1;
		}
	} while (written < buf_size);
	return written;
}

/**
 * Sends some data to the stdin of the subprocess and returns the number of bytes sent.
 *
 * It waits until the subprocess has read enough to send everything. The result is only smaller than
 * \p buf_size if the subprocess closes its stdin, and -1 if nothing could be sent.
 *
 * \param proc Subprocess to communicate with
 * \param buf Data that needs to be send to the subprocess stdin
 * \param buf_size Number of bytes to send
 */
RZ_API ssize_t rz_subprocess_stdin_write(RzSubprocess *proc, const ut8 *buf, size_t buf_size) {
	if (proc->stdin_fd == -1) {
		return -1;
	}
	// SIGPIPE is only suppressed in this thread, because its disposition belongs to the application
	sigset_t sigpipe, previous, pending;
	sigemptyset(&sigpipe);
	sigaddset(&sigpipe, SIGPIPE);
	sigpending(&pending);
	bool was_pending = sigismember(&pending, SIGPIPE) == 1;
	rz_signal_sigmask(SIG_BLOCK, &sigpipe, &previous);
	ssize_t written = write_stdin(proc, buf, buf_size);
	int saved_errno = errno;
	sigpending(&pending);
	if (!was_pending && sigismember(&pending, SIGPIPE) == 1) {
		int sig;
		sigwait(&sigpipe, &sig);
	}
	rz_signal_sigmask(SIG_SETMASK, &previous, NULL);
	errno = saved_errno;
	return written;
}

/**
 * Read some data from the stdout of the subprocess and returns a \p RzStrBuf
 * containing it. Callers must not free the returned pointer.
 *
 * \param proc Subprocess to communicate with
 * \param n Number of bytes to read from the subprocess' stdout
 * \param timeout_ms Wait for at most this amount of millisecond to read subprocess' stdout
 */
RZ_API RzStrBuf *rz_subprocess_stdout_read(RzSubprocess *proc, size_t n, ut64 timeout_ms) {
	rz_strbuf_fini(&proc->out);
	rz_strbuf_init(&proc->out);
	if (proc->stdout_fd != -1) {
		subprocess_wait(proc, timeout_ms, RZ_SUBPROCESS_STDOUT, n);
	}
	return &proc->out;
}

/**
 * Read one line from the stdout of the subprocess and returns a \p RzStrBuf
 * containing it. Callers must not free the returned pointer.
 * The line is incomplete after a timeout or at the end of the output.
 *
 * \param proc Subprocess to communicate with
 * \param timeout_ms Wait for at most this amount of millisecond to read subprocess' stdout
 */
RZ_API RZ_BORROW RzStrBuf *rz_subprocess_stdout_readline(RzSubprocess *proc, ut64 timeout_ms) {
	rz_strbuf_fini(&proc->out);
	rz_strbuf_init(&proc->out);
	if (proc->stdout_fd != -1) {
		size_t length;
		// FIXME: the timeout should also be checked globally here
		do {
			length = rz_strbuf_length(&proc->out);
			subprocess_wait(proc, timeout_ms, RZ_SUBPROCESS_STDOUT, 1);
		} while (rz_strbuf_length(&proc->out) > length && rz_strbuf_get(&proc->out)[length] != '\n');
	}
	return &proc->out;
}

/**
 * \brief Kill the subprocess, unless it has already ended
 */
RZ_API void rz_subprocess_kill(RzSubprocess *proc) {
	subprocess_lock();
	if (!proc->reaped) {
		kill(proc->pid, SIGKILL);
	}
	subprocess_unlock();
}

RZ_API RzSubprocessOutput *rz_subprocess_drain(RzSubprocess *proc) {
	RzSubprocessOutput *out = RZ_NEW(RzSubprocessOutput);
	if (out) {
		out->ret = rz_subprocess_ret(proc);
		out->out = rz_subprocess_out(proc, &out->out_len);
		out->err = rz_subprocess_err(proc, &out->err_len);
		out->timeout = false;
	}
	return out;
}

/**
 * \brief Close the pipes and free \p proc
 *
 * The process itself is not stopped if it is still running.
 */
RZ_API void rz_subprocess_free(RzSubprocess *proc) {
	if (!proc) {
		return;
	}
	rz_strbuf_fini(&proc->out);
	rz_strbuf_fini(&proc->err);
	rz_strbuf_fini(&proc->early_out.data);
	rz_strbuf_fini(&proc->early_err.data);

	if (proc->master_fd != -1) {
		rz_sys_pipe_close(proc->master_fd);
	}
	if (proc->stdin_fd != -1 && proc->stdin_fd != proc->master_fd) {
		rz_sys_pipe_close(proc->stdin_fd);
	}
	if (proc->stdout_fd != -1 && proc->stdout_fd != proc->master_fd) {
		rz_sys_pipe_close(proc->stdout_fd);
	}
	if (proc->stderr_fd != -1 && proc->stderr_fd != proc->stdout_fd && proc->stderr_fd != proc->master_fd) {
		rz_sys_pipe_close(proc->stderr_fd);
	}

	subprocess_lock();
	rz_th_sem_free(proc->ret_sem);
	if (proc->reaped) {
		rz_pvector_remove_data(&subprocs, proc);
		free(proc);
	} else {
		proc->detached = true;
	}
	subprocess_unlock();
}

/**
 * \brief Call openpty(3) with the provided arguments
 *
 * \param slave_name The name of the slave PTY is stored in this
 * This is marked as RZ_BORROW, so it's ownership no longer stays with the caller
 * and is now owned by the returned RzPty struct
 *
 * \param term_params Terminal attributes (struct termios) for the forked process
 * \param win_params Window attributes (struct winsize) for the forked process
 *
 * \return RzPty*
 */
RZ_API RZ_OWN RzPty *rz_subprocess_openpty(RZ_BORROW RZ_NULLABLE char *slave_name, RZ_NULLABLE void /* const struct termios */ *term_params, RZ_NULLABLE void /* const struct winsize */ *win_params) {
	RzPty *pty = RZ_NEW0(RzPty);
	if (!pty) {
		return NULL;
	}
	int stdio[3];
	int n_stdio = occupy_stdio(stdio);
	int ret = rz_sys_openpty(&pty->master_fd, &pty->slave_fd, slave_name, term_params, win_params);
	release_stdio(stdio, n_stdio);

	if (ret == -1) {
		perror("openpty");
		RZ_FREE(pty);
		return NULL;
	}

	return pty;
}

/**
 * \brief Call login_tty(3) on the provided \p pty
 *
 * \param pty RzPty struct
 * \return bool true if login_tty succeeded, false otherwise
 */
RZ_API bool rz_subprocess_login_tty(RZ_BORROW RZ_NONNULL const RzPty *pty) {
	rz_return_val_if_fail(pty, false);

	int ret = rz_sys_login_tty(pty->slave_fd);
	if (ret == -1) {
		perror("login_tty");
		return false;
	}

	return true;
}

/**
 * \brief Closes the file descriptors associated with \p pty
 *
 * \param pty RzPty struct
 * \return void
 *
 * No need to call this after you've used the \p pty in `rz_subprocess_start_opt`,
 * since the file descriptors would already have been correctly closed
 */
RZ_API void rz_subprocess_close_pty(RZ_BORROW RZ_NONNULL const RzPty *pty) {
	if (close(pty->master_fd) == -1) {
		perror("close");
	}
	if (close(pty->slave_fd) == -1) {
		perror("close");
	}
}

/**
 * \brief Free the \p pty
 *
 * \param pty RzPty struct
 * \return void
 */
RZ_API void rz_subprocess_pty_free(RZ_OWN RzPty *pty) {
	if (!pty) {
		return;
	}

	RZ_FREE(pty->name);
	free(pty);
}

#endif

/**
 * \brief Get the exit code of the subprocess, or the negated number of the signal which ended it
 *
 * This waits until the process ends, unless the last operation on it has timed out.
 *
 * \return -1 if the process is still running or its exit code is not known
 */
RZ_API int rz_subprocess_ret(RzSubprocess *proc) {
#if !__WINDOWS__
	if (proc->timed_out) {
		subprocess_lock();
		int current = proc->ret;
		subprocess_unlock();
		return current;
	}
#endif
	rz_th_sem_wait(proc->ret_sem);
	int ret = proc->ret;
	rz_th_sem_post(proc->ret_sem);
	return ret;
}

RZ_API ut8 *rz_subprocess_out(RzSubprocess *proc, int *length) {
	size_t bin_len = 0;
	const ut8 *bin = rz_strbuf_getbin(&proc->out, &bin_len);
	ut8 *buf = (ut8 *)rz_str_newlen((const char *)bin, bin_len);
	if (length) {
		*length = bin_len;
	}
	rz_strbuf_fini(&proc->out);
	return buf;
}

RZ_API ut8 *rz_subprocess_err(RzSubprocess *proc, int *length) {
	size_t bin_len = 0;
	const ut8 *bin = rz_strbuf_getbin(&proc->err, &bin_len);
	ut8 *buf = (ut8 *)rz_str_newlen((const char *)bin, bin_len);
	if (length) {
		*length = bin_len;
	}
	rz_strbuf_fini(&proc->err);
	return buf;
}

RZ_API void rz_subprocess_output_free(RzSubprocessOutput *out) {
	if (!out) {
		return;
	}
	free(out->out);
	free(out->err);
	free(out);
}

/**
 * Start a program in a new child process with the specified parameters.
 *
 * \param file Name of the program to start. It is also evaluated against PATH
 * \param args Array of arguments to pass to the new program. It does not include argv[0]
 * \param args_size Number of arguments in the \p args array
 * \param envvars Name of environment variables that the newprocess has different from the parent
 * \param envvals Values of environment variables that the newprocess has
 * different from the parent. Elements are evaluated in parallel with \p
 * envvars, so envvals[0] specifies the value of the environment variable named
 * envvars[0] and so on.
 * \param env_size Number of environment variables in arrays \p envvars and \p envvals
 */
RZ_API RzSubprocess *rz_subprocess_start(
	const char *file, const char *args[], size_t args_size,
	const char *envvars[], const char *envvals[], size_t env_size) {
	RzSubprocessOpt opt = {
		.file = file,
		.args = args,
		.args_size = args_size,
		.envvars = envvars,
		.envvals = envvals,
		.env_size = env_size,
		.stdin_pipe = RZ_SUBPROCESS_PIPE_CREATE,
		.stdout_pipe = RZ_SUBPROCESS_PIPE_CREATE,
		.stderr_pipe = RZ_SUBPROCESS_PIPE_CREATE,
		.pty = NULL,
		.make_raw = /* does not matter */ false
	};
	return rz_subprocess_start_opt(&opt);
}
