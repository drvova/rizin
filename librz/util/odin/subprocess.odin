// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Creation and end of subprocesses. subprocess_io.odin communicates with them.
package rz_util

import "core:c"
import "core:sys/posix"

// The C version for Windows is a separate implementation, and poll() does not
// support terminals on macOS.
when ODIN_OS != .Linux {
	#panic("Subprocesses were only ported for Linux")
}

// Mirrors RzSubprocessPipeCreate in rz_subprocess.h.
Subprocess_Pipe :: enum c.int {
	None,
	Create,
	Pty,
	// Only valid for stderr.
	Stdout,
}

// Mirrors RzPty. The name is owned.
Pty :: struct {
	master_fd: posix.FD,
	slave_fd:  posix.FD,
	name:      [^]u8,
}

// Mirrors RzSubprocessOpt.
Subprocess_Options :: struct {
	file:        cstring,
	// Without the name of the program.
	args:        [^]cstring,
	args_size:   c.size_t,
	// Names and values of the variables which differ from this process.
	envvars:     [^]cstring,
	envvals:     [^]cstring,
	env_size:    c.size_t,
	stdin_pipe:  Subprocess_Pipe,
	stdout_pipe: Subprocess_Pipe,
	stderr_pipe: Subprocess_Pipe,
	// Used instead of a new one. Its files are closed, but it is not freed.
	pty:         ^Pty,
	make_raw:    bool,
}

// test_subprocess_layout checks the C side of the same layouts.
#assert(offset_of(Pty, master_fd) == 0)
#assert(offset_of(Pty, slave_fd) == 4)
#assert(offset_of(Pty, name) == 8)
#assert(size_of(Pty) == 8 + size_of(rawptr))

@(private = "file")
PTY_OFFSET :: 64 when size_of(rawptr) == 8 else 36

#assert(offset_of(Subprocess_Options, file) == 0)
#assert(offset_of(Subprocess_Options, args) == size_of(rawptr))
#assert(offset_of(Subprocess_Options, args_size) == 2 * size_of(rawptr))
#assert(offset_of(Subprocess_Options, envvars) == 3 * size_of(rawptr))
#assert(offset_of(Subprocess_Options, envvals) == 4 * size_of(rawptr))
#assert(offset_of(Subprocess_Options, env_size) == 5 * size_of(rawptr))
#assert(offset_of(Subprocess_Options, stdin_pipe) == 6 * size_of(rawptr))
#assert(offset_of(Subprocess_Options, stdout_pipe) == 6 * size_of(rawptr) + 4)
#assert(offset_of(Subprocess_Options, stderr_pipe) == 6 * size_of(rawptr) + 8)
#assert(offset_of(Subprocess_Options, pty) == PTY_OFFSET)
#assert(offset_of(Subprocess_Options, make_raw) == PTY_OFFSET + size_of(rawptr))
#assert(size_of(Subprocess_Options) == PTY_OFFSET + 2 * size_of(rawptr))

// Output which was read while writing to stdin. The next read returns it.
Early_Output :: struct {
	data:  String_Buffer,
	// Number of bytes which were already returned.
	taken: c.size_t,
}

// Opaque in C. Files are -1 if they are not used.
Subprocess :: struct {
	pid:             posix.pid_t,
	stdin_fd:        posix.FD,
	stdout_fd:       posix.FD,
	// Equal to stdout_fd if both share a pipe or a PTY.
	stderr_fd:       posix.FD,
	// Files above are equal to master_fd if they use the PTY.
	master_fd:       posix.FD,
	slave_fd:        posix.FD,
	// Exit code or negated signal, -1 while it is not known.
	result:          c.int,
	// Available as soon as the process was reaped.
	ended:           ^Subprocess_Semaphore,
	out, err:        String_Buffer,
	early_out:       Early_Output,
	early_err:       Early_Output,
	// The PID is not ours anymore. Protected by processes_lock.
	reaped:          bool,
	// Freed by the user, so processes is the owner. Protected by processes_lock.
	detached:        bool,
	// The last operation has expired, so rz_subprocess_ret() does not wait.
	timed_out:       bool,
}

// Opaque types of the thread functions.
@(private)
Subprocess_Semaphore :: struct {}
@(private = "file")
Reaper_Thread :: struct {}

@(private = "file")
READ_END :: 0
@(private = "file")
WRITE_END :: 1

// Both ends of a pipe, or of a PTY in the direction in which it is used.
@(private = "file")
Pipe :: [2]posix.FD

@(private = "file")
NO_PIPE :: Pipe{-1, -1}

@(private = "file", default_calling_convention = "c")
foreign _ {
	pthread_mutex_lock :: proc(mutex: ^posix.pthread_mutex_t) -> c.int ---
	pthread_mutex_unlock :: proc(mutex: ^posix.pthread_mutex_t) -> c.int ---
	cfmakeraw :: proc(parameters: ^posix.termios) ---

	rz_sys_pipe :: proc(fds: ^[2]c.int, close_on_exec: c.bool) -> c.int ---
	rz_sys_pipe_close :: proc(fd: c.int) -> c.int ---
	rz_sys_fork :: proc() -> c.int ---
	execvp :: proc(file: cstring, argv: [^]cstring) -> c.int ---
	rz_sys_exit :: proc(status: c.int, no_cleanup: c.bool) -> ! ---
	rz_sys_get_environ :: proc() -> [^]cstring ---
	rz_sys_set_environ :: proc(environment: [^]cstring) ---
	rz_sys_openpty :: proc(master, slave: ^c.int, name: [^]u8, attributes, size: rawptr) -> c.int ---
	rz_sys_login_tty :: proc(fd: c.int) -> c.int ---

	rz_th_new :: proc(function: proc "c" (user: rawptr) -> rawptr, user: rawptr) -> ^Reaper_Thread ---
	rz_th_wait :: proc(thread: ^Reaper_Thread) -> c.bool ---
	rz_th_free :: proc(thread: ^Reaper_Thread) ---
	rz_th_sem_new :: proc(initial: c.uint) -> ^Subprocess_Semaphore ---
	rz_th_sem_free :: proc(semaphore: ^Subprocess_Semaphore) ---
	rz_th_sem_post :: proc(semaphore: ^Subprocess_Semaphore) ---
	rz_th_sem_wait :: proc(semaphore: ^Subprocess_Semaphore) ---
}

// All processes which were not freed or not reaped yet, as ^Subprocess. It
// outlives rz_subprocess_fini() as long as there are any, and the next
// rz_subprocess_init() goes on with them.
@(private = "file")
processes := Pointer_Vector {
	v = {elem_size = size_of(rawptr)},
}

// Zero is the initial value of a mutex in glibc and musl.
@(private = "file")
processes_lock: posix.pthread_mutex_t

// Protects everything below.
@(private = "file")
init_lock: posix.pthread_mutex_t

@(private = "file")
init_count: c.size_t

// The process in which the reaper runs.
@(private = "file")
init_pid: posix.pid_t

// Wakes the reaper with a byte that is not 0, and stops it with 0.
@(private = "file")
reaper_pipe: Pipe

@(private = "file")
reaper: ^Reaper_Thread

@(private = "file")
previous_sigchld: posix.sigaction_t

@(private = "file")
process_list :: proc "contextless" () -> []^Subprocess {
	return ([^]^Subprocess)(processes.v.a)[:processes.v.len]
}

@(private = "file")
handle_sigchld :: proc "c" (_: posix.Signal) {
	saved := posix.get_errno()
	wake := [1]u8{1}
	posix.write(reaper_pipe[WRITE_END], raw_data(&wake), len(wake))
	posix.set_errno(saved)
}

@(private = "file")
decode_status :: proc "contextless" (status: c.int) -> c.int {
	switch {
	case posix.WIFEXITED(status):
		return posix.WEXITSTATUS(status)
	case posix.WIFSIGNALED(status):
		return -c.int(posix.WTERMSIG(status))
	}
	return -128
}

// Collect the processes which have ended. Other children of this process are left
// alone, because the code which started them waits for them itself.
@(private = "file")
reap_processes :: proc "contextless" () {
	pthread_mutex_lock(&processes_lock)
	defer pthread_mutex_unlock(&processes_lock)
	#reverse for process, index in process_list() {
		if process.reaped {
			continue
		}
		status: c.int
		pid := posix.waitpid(process.pid, &status, {.NOHANG})
		if pid == 0 {
			continue
		}
		// It fails if somebody else has reaped the process, and the result is
		// unknown then.
		if pid > 0 {
			process.result = decode_status(status)
		}
		process.reaped = true
		if process.detached {
			rz_pvector_remove_at(&processes, c.size_t(index))
			free(process)
		} else {
			rz_th_sem_post(process.ended)
		}
	}
}

@(private = "file")
reaper_main :: proc "c" (_: rawptr) -> rawptr {
	for {
		wake: [1]u8
		length := posix.read(reaper_pipe[READ_END], raw_data(&wake), len(wake))
		if length < 0 {
			if posix.get_errno() == .EINTR {
				continue
			}
			posix.perror("read")
		}
		if length <= 0 || wake[0] == 0 {
			return nil
		}
		reap_processes()
	}
}

// Placeholders for closed standard files. Files which are opened while they exist
// do not become stdin, stdout or stderr of this process, and are not overwritten
// by dup2() in the child.
@(private = "file")
Placeholders :: struct {
	fds:   [3]posix.FD,
	count: int,
}

@(private = "file")
occupy_standard_files :: proc "contextless" () -> (placeholders: Placeholders) {
	for fd in posix.FD(posix.STDIN_FILENO) ..= posix.STDERR_FILENO {
		if posix.fcntl(fd, .GETFD) != -1 {
			continue
		}
		placeholder := posix.open("/dev/null", {.RDWR})
		if placeholder != -1 {
			placeholders.fds[placeholders.count] = placeholder
			placeholders.count += 1
		}
	}
	return placeholders
}

@(private = "file")
release_standard_files :: proc "contextless" (placeholders: Placeholders) {
	saved := posix.get_errno()
	for index in 0 ..< placeholders.count {
		posix.close(placeholders.fds[index])
	}
	posix.set_errno(saved)
}

// A child created by fork() inherits init_count, but not the thread.
@(private = "file")
is_initialized :: proc "contextless" () -> bool {
	return init_count > 0 && init_pid == posix.getpid()
}

// Prepare to handle SIGCHLD until the matching rz_subprocess_fini(). Calls can be
// nested. rz_subprocess_fini() must not be called after a failure.
@(export)
rz_subprocess_init :: proc "c" () -> c.bool {
	pthread_mutex_lock(&init_lock)
	defer pthread_mutex_unlock(&init_lock)
	if is_initialized() {
		init_count += 1
		return true
	}
	if init_count > 0 {
		init_count = 0
		posix.sigaction(.SIGCHLD, &previous_sigchld, nil)
		close_pipe(reaper_pipe)
	}
	if !start_reaper() {
		return false
	}
	init_count = 1
	init_pid = posix.getpid()
	return true
}

@(private = "file")
start_reaper :: proc "contextless" () -> bool {
	placeholders := occupy_standard_files()
	created := rz_sys_pipe((^[2]c.int)(&reaper_pipe), true) != -1
	release_standard_files(placeholders)
	if !created {
		posix.perror("pipe")
		return false
	}
	action := posix.sigaction_t{}
	action.sa_handler = handle_sigchld
	posix.sigemptyset(&action.sa_mask)
	if posix.sigaction(.SIGCHLD, &action, &previous_sigchld) != .OK {
		posix.perror("sigaction")
		close_pipe(reaper_pipe)
		return false
	}
	reaper = rz_th_new(reaper_main, nil)
	if reaper == nil {
		posix.sigaction(.SIGCHLD, &previous_sigchld, nil)
		close_pipe(reaper_pipe)
		return false
	}
	reap_processes()
	return true
}

close_pipe_end :: proc "contextless" (fd: posix.FD) {
	rz_sys_pipe_close(c.int(fd))
}

@(private = "file")
close_pipe :: proc "contextless" (pipe: Pipe) {
	close_pipe_end(pipe[READ_END])
	close_pipe_end(pipe[WRITE_END])
}

// Undo one call of rz_subprocess_init(). The last one restores the disposition of
// SIGCHLD.
@(export)
rz_subprocess_fini :: proc "c" () {
	pthread_mutex_lock(&init_lock)
	defer pthread_mutex_unlock(&init_lock)
	if !is_initialized() {
		warn_if_reached()
		return
	}
	init_count -= 1
	if init_count > 0 {
		return
	}
	posix.sigaction(.SIGCHLD, &previous_sigchld, nil)
	stop: [1]u8
	posix.write(reaper_pipe[WRITE_END], raw_data(&stop), len(stop))
	close_pipe_end(reaper_pipe[WRITE_END])
	rz_th_wait(reaper)
	close_pipe_end(reaper_pipe[READ_END])
	rz_th_free(reaper)
	reap_processes()

	pthread_mutex_lock(&processes_lock)
	defer pthread_mutex_unlock(&processes_lock)
	if processes.v.len == 0 {
		rz_pvector_clear(&processes)
	}
}

// Checks if entry of an environment is the variable name.
@(private = "file")
is_variable :: proc "contextless" (entry, name: cstring) -> bool {
	entry, name := ([^]u8)(entry), ([^]u8)(name)
	index := 0
	for name[index] != 0 {
		if entry[index] != name[index] {
			return false
		}
		index += 1
	}
	return entry[index] == '='
}

// Returns a copy of the environment in which the variables of the options are
// replaced or added at the end, or nil if there is not enough memory.
@(private = "file")
create_environment :: proc "contextless" (options: ^Subprocess_Options) -> [^]cstring {
	current := rz_sys_get_environ()
	count := c.size_t(0)
	for current[count] != nil {
		count += 1
	}
	environment := ([^]cstring)(calloc(count + options.env_size + 1, size_of(cstring)))
	if environment == nil {
		return nil
	}
	// A variable replaces only one entry, and an entry is only replaced once.
	used := ([^]bool)(calloc(options.env_size + 1, size_of(bool)))
	if used == nil {
		free(environment)
		return nil
	}
	defer free(used)
	for entry, index in current[:count] {
		source := entry
		for variable in 0 ..< options.env_size {
			if !used[variable] && is_variable(entry, options.envvars[variable]) {
				used[variable] = true
				source = nil
				environment[index] = rz_str_newf("%s=%s", options.envvars[variable], options.envvals[variable])
				break
			}
		}
		if source != nil {
			environment[index] = rz_str_dup(source)
		}
	}
	for variable in 0 ..< options.env_size {
		if !used[variable] {
			environment[count] = rz_str_newf("%s=%s", options.envvars[variable], options.envvals[variable])
			count += 1
		}
	}
	// A missing entry would end the environment.
	for entry in environment[:count] {
		if entry == nil {
			for allocated in environment[:count] {
				free(rawptr(allocated))
			}
			free(environment)
			return nil
		}
	}
	return environment
}

@(private = "file")
destroy_environment :: proc "contextless" (environment: [^]cstring) {
	if environment == nil {
		return
	}
	for index := 0; environment[index] != nil; index += 1 {
		free(rawptr(environment[index]))
	}
	free(environment)
}

@(private = "file")
create_argv :: proc "contextless" (options: ^Subprocess_Options) -> [^]cstring {
	argv := ([^]cstring)(calloc(options.args_size + 2, size_of(cstring)))
	if argv != nil {
		argv[0] = options.file
		for index in 0 ..< options.args_size {
			argv[index + 1] = options.args[index]
		}
	}
	return argv
}

// The files of the child for stdin, stdout and stderr. They can be parts of the
// same pipe or PTY.
@(private = "file")
Child_Pipes :: struct {
	stdin, stdout, stderr: Pipe,
}

@(private = "file")
create_pipe :: proc "contextless" (pipe: ^Pipe, nonblocking_end: int) -> bool {
	if rz_sys_pipe((^[2]c.int)(pipe), true) == -1 {
		pipe^ = NO_PIPE
		posix.perror("pipe")
		return false
	}
	if posix.fcntl(pipe[nonblocking_end], .SETFL, posix.O_Flags{.NONBLOCK}) < 0 {
		posix.perror("fcntl")
		return false
	}
	return true
}

@(private = "file")
report_invalid_pipe :: proc "contextless" (name: cstring) {
	rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Invalid pipe option 'RZ_SUBPROCESS_PIPE_STDOUT' for %s. Ignoring...\n",
		name,
	)
}

// Create the pipes and, if needed, a PTY. Files which were created before a
// failure are left in process and pipes.
@(private = "file")
create_pipes :: proc "contextless" (process: ^Subprocess, options: ^Subprocess_Options, pipes: ^Child_Pipes) -> bool {
	pty := options.pty
	new_pty: ^Pty
	defer rz_subprocess_pty_free(new_pty)
	needs_pty := options.stdin_pipe == .Pty || options.stdout_pipe == .Pty || options.stderr_pipe == .Pty
	if pty == nil && needs_pty {
		new_pty = rz_subprocess_openpty(nil, nil, nil)
		if new_pty == nil {
			return false
		}
		pty = new_pty
	}
	if pty != nil {
		process.master_fd = pty.master_fd
		process.slave_fd = pty.slave_fd
		// The child uses duplicates, and other subprocesses must not keep the PTY
		// open.
		posix.fcntl(pty.master_fd, .SETFD, posix.FD_CLOEXEC)
		posix.fcntl(pty.slave_fd, .SETFD, posix.FD_CLOEXEC)
	}

	switch options.stdin_pipe {
	case .Create:
		if !create_pipe(&pipes.stdin, WRITE_END) {
			return false
		}
	case .Pty:
		pipes.stdin = {pty.slave_fd, pty.master_fd}
	case .Stdout:
		report_invalid_pipe("stdin")
	case .None:
	}
	process.stdin_fd = pipes.stdin[WRITE_END]

	switch options.stdout_pipe {
	case .Create:
		if !create_pipe(&pipes.stdout, READ_END) {
			return false
		}
	case .Pty:
		pipes.stdout = {pty.master_fd, pty.slave_fd}
	case .Stdout:
		report_invalid_pipe("stdout")
	case .None:
	}
	process.stdout_fd = pipes.stdout[READ_END]

	switch options.stderr_pipe {
	case .Create:
		if !create_pipe(&pipes.stderr, READ_END) {
			return false
		}
	case .Pty:
		pipes.stderr = {pty.master_fd, pty.slave_fd}
	case .Stdout:
		pipes.stderr = pipes.stdout
	case .None:
	}
	process.stderr_fd = pipes.stderr[READ_END]
	return true
}

// Change the terminal attributes so that writes are not read back, and data is
// not translated.
@(private = "file")
make_raw :: proc "contextless" (fd: posix.FD) {
	parameters: posix.termios
	if posix.tcgetattr(fd, &parameters) != .OK {
		posix.perror("tcgetattr")
		return
	}
	cfmakeraw(&parameters)
	if posix.tcsetattr(fd, .TCSANOW, &parameters) != .OK {
		posix.perror("tcsetattr")
	}
}

// Errors of execve(), dup2() and close(), with the same text as in perror(),
// which is not async-signal-safe.
@(private = "file")
error_text :: proc "contextless" (error: posix.Errno) -> string {
	#partial switch error {
	case .E2BIG:
		return "Argument list too long"
	case .EACCES:
		return "Permission denied"
	case .EAGAIN:
		return "Resource temporarily unavailable"
	case .EBADF:
		return "Bad file descriptor"
	case .EFAULT:
		return "Bad address"
	case .EINVAL:
		return "Invalid argument"
	case .EIO:
		return "Input/output error"
	case .EISDIR:
		return "Is a directory"
	case .ELOOP:
		return "Too many levels of symbolic links"
	case .EMFILE:
		return "Too many open files"
	case .ENAMETOOLONG:
		return "File name too long"
	case .ENFILE:
		return "Too many open files in system"
	case .ENODEV:
		return "No such device"
	case .ENOENT:
		return "No such file or directory"
	case .ENOEXEC:
		return "Exec format error"
	case .ENOMEM:
		return "Cannot allocate memory"
	case .ENOTDIR:
		return "Not a directory"
	case .EPERM:
		return "Operation not permitted"
	case .ETXTBSY:
		return "Text file busy"
	}
	return "Unknown error"
}

// Counterpart of perror() for the child.
@(private = "file")
report_child_error :: proc "contextless" (function: string) {
	text := error_text(posix.get_errno())
	message: [64]u8
	length := 0
	for part in ([4]string{function, ": ", text, "\n"}) {
		length += copy(message[length:], part)
	}
	posix.write(posix.STDERR_FILENO, raw_data(&message), c.size_t(length))
}

@(private = "file")
redirect :: proc "contextless" (from: posix.FD, to: posix.FD) {
	for from != -1 && posix.dup2(from, to) == -1 && posix.get_errno() == .EINTR {
	}
}

// Runs in the child after fork(), where other threads could have held any lock.
// So this and everything it calls must be async-signal-safe.
@(private = "file")
run_child :: proc "contextless" (
	process: ^Subprocess,
	pipes: ^Child_Pipes,
	file: cstring,
	argv, environment: [^]cstring,
) -> ! {
	redirect(pipes.stderr[WRITE_END], posix.STDERR_FILENO)
	redirect(pipes.stdout[WRITE_END], posix.STDOUT_FILENO)
	redirect(pipes.stdin[READ_END], posix.STDIN_FILENO)

	if process.stderr_fd != -1 && process.stderr_fd != process.stdout_fd && process.stderr_fd != process.master_fd {
		close_pipe(pipes.stderr)
	}
	if process.stdout_fd != -1 && process.stdout_fd != process.master_fd {
		close_pipe(pipes.stdout)
	}
	if process.stdin_fd != -1 && process.stdin_fd != process.master_fd {
		close_pipe(pipes.stdin)
	}
	if process.master_fd != -1 && posix.close(process.master_fd) != .OK {
		report_child_error("close")
	}
	if process.slave_fd != -1 && posix.close(process.slave_fd) != .OK {
		report_child_error("close")
	}

	rz_sys_set_environ(environment)
	execvp(file, argv)
	report_child_error("exec")
	rz_sys_exit(-1, true)
}

@(private = "file")
create_process :: proc "contextless" () -> ^Subprocess {
	process := (^Subprocess)(calloc(1, size_of(Subprocess)))
	if process == nil {
		return nil
	}
	process.stdin_fd = -1
	process.stdout_fd = -1
	process.stderr_fd = -1
	process.master_fd = -1
	process.slave_fd = -1
	process.result = -1
	process.ended = rz_th_sem_new(0)
	if process.ended == nil {
		posix.perror("rz_th_sem_new")
		free(process)
		return nil
	}
	return process
}

// Close the files of this process and free everything except for process itself.
@(private = "file")
release_resources :: proc "contextless" (process: ^Subprocess) {
	rz_strbuf_fini(&process.out)
	rz_strbuf_fini(&process.err)
	rz_strbuf_fini(&process.early_out.data)
	rz_strbuf_fini(&process.early_err.data)
	if process.master_fd != -1 {
		posix.close(process.master_fd)
	}
	if process.stdin_fd != -1 && process.stdin_fd != process.master_fd {
		close_pipe_end(process.stdin_fd)
	}
	if process.stdout_fd != -1 && process.stdout_fd != process.master_fd {
		close_pipe_end(process.stdout_fd)
	}
	if process.stderr_fd != -1 && process.stderr_fd != process.stdout_fd && process.stderr_fd != process.master_fd {
		close_pipe_end(process.stderr_fd)
	}
	rz_th_sem_free(process.ended)
}

// Close the files which only the child uses.
@(private = "file")
close_child_ends :: proc "contextless" (process: ^Subprocess, pipes: ^Child_Pipes) {
	if pipes.stdin[READ_END] != -1 && pipes.stdin[READ_END] != process.slave_fd {
		close_pipe_end(pipes.stdin[READ_END])
	}
	if pipes.stdout[WRITE_END] != -1 && pipes.stdout[WRITE_END] != process.slave_fd {
		close_pipe_end(pipes.stdout[WRITE_END])
	}
	if pipes.stderr[WRITE_END] != -1 &&
	   pipes.stderr[WRITE_END] != pipes.stdout[WRITE_END] &&
	   pipes.stderr[WRITE_END] != process.slave_fd {
		close_pipe_end(pipes.stderr[WRITE_END])
	}
	if process.slave_fd != -1 && posix.close(process.slave_fd) != .OK {
		posix.perror("close")
	}
}

// Start a subprocess, whose program is searched in PATH. A failure to execute it
// is only known to the child, which exits with 255 then.
// Returns nil on failure. The files of a provided PTY are then closed as well, unless
// memory was too short to begin.
@(export)
rz_subprocess_start_opt :: proc "c" (options: ^Subprocess_Options) -> ^Subprocess {
	if !precondition(options != nil) {
		return nil
	}
	argv := create_argv(options)
	if argv == nil {
		return nil
	}
	defer free(argv)

	// Held until the process is in the list, so that it can not be reaped before.
	pthread_mutex_lock(&processes_lock)
	defer pthread_mutex_unlock(&processes_lock)
	process := create_process()
	if process == nil {
		return nil
	}
	pipes := Child_Pipes{NO_PIPE, NO_PIPE, NO_PIPE}
	if !fork_child(process, options, &pipes, argv) {
		close_child_ends(process, &pipes)
		// A pipe whose creation failed half-way has no other owner.
		process.stdin_fd = pipes.stdin[WRITE_END]
		process.stdout_fd = pipes.stdout[READ_END]
		process.stderr_fd = pipes.stderr[READ_END]
		release_resources(process)
		free(process)
		return nil
	}
	close_child_ends(process, &pipes)
	// It can not fail, because fork_child() has reserved the memory.
	element := process
	rz_vector_push(&processes.v, &element)
	return process
}

@(private = "file")
fork_child :: proc "contextless" (
	process: ^Subprocess,
	options: ^Subprocess_Options,
	pipes: ^Child_Pipes,
	argv: [^]cstring,
) -> bool {
	placeholders := occupy_standard_files()
	has_pipes := create_pipes(process, options, pipes)
	release_standard_files(placeholders)
	if !has_pipes {
		return false
	}
	// The child could already write something before the parent runs again after
	// the fork.
	if options.make_raw && process.slave_fd != -1 {
		make_raw(process.slave_fd)
	}
	// Everything that allocates must happen before the fork.
	environment := create_environment(options)
	defer destroy_environment(environment)
	if environment == nil || rz_vector_reserve(&processes.v, processes.v.len + 1) == nil {
		return false
	}
	pid := rz_sys_fork()
	switch pid {
	case -1:
		posix.perror("fork")
		return false
	case 0:
		run_child(process, pipes, options.file, argv, environment)
	}
	process.pid = posix.pid_t(pid)
	return true
}

// Start a subprocess with pipes for all standard files.
@(export)
rz_subprocess_start :: proc "c" (
	file: cstring,
	args: [^]cstring,
	args_size: c.size_t,
	envvars, envvals: [^]cstring,
	env_size: c.size_t,
) -> ^Subprocess {
	options := Subprocess_Options {
		file        = file,
		args        = args,
		args_size   = args_size,
		envvars     = envvars,
		envvals     = envvals,
		env_size    = env_size,
		stdin_pipe  = .Create,
		stdout_pipe = .Create,
		stderr_pipe = .Create,
	}
	return rz_subprocess_start_opt(&options)
}

// Kill the process, unless it has already ended. Its PID could belong to another
// process then.
@(export)
rz_subprocess_kill :: proc "c" (process: ^Subprocess) {
	pthread_mutex_lock(&processes_lock)
	defer pthread_mutex_unlock(&processes_lock)
	if !process.reaped {
		posix.kill(process.pid, .SIGKILL)
	}
}

// Wait for the end of the process, unless the last operation on it has timed out.
// Returns its exit code or the negated number of the signal which ended it, and
// -1 if it is still running or the result is not known.
@(export)
rz_subprocess_ret :: proc "c" (process: ^Subprocess) -> c.int {
	if process.timed_out {
		pthread_mutex_lock(&processes_lock)
		defer pthread_mutex_unlock(&processes_lock)
		return process.result
	}
	rz_th_sem_wait(process.ended)
	result := process.result
	rz_th_sem_post(process.ended)
	return result
}

// Close the files and free process. The process itself is not stopped if it is
// still running.
@(export)
rz_subprocess_free :: proc "c" (process: ^Subprocess) {
	if process == nil {
		return
	}
	pthread_mutex_lock(&processes_lock)
	defer pthread_mutex_unlock(&processes_lock)
	release_resources(process)
	if process.reaped {
		rz_pvector_remove_data(&processes, process)
		free(process)
	} else {
		process.detached = true
	}
}

// Create a pseudoterminal, optionally with attributes (struct termios) and a size
// (struct winsize). Its name is stored in slave_name if that is not nil.
@(export)
rz_subprocess_openpty :: proc "c" (slave_name: [^]u8, terminal, window: rawptr) -> ^Pty {
	pty := (^Pty)(calloc(1, size_of(Pty)))
	if pty == nil {
		return nil
	}
	placeholders := occupy_standard_files()
	result := rz_sys_openpty((^c.int)(&pty.master_fd), (^c.int)(&pty.slave_fd), slave_name, terminal, window)
	release_standard_files(placeholders)
	if result == -1 {
		posix.perror("openpty")
		free(pty)
		return nil
	}
	return pty
}

// Make the PTY the controlling terminal and the standard files of this process.
@(export)
rz_subprocess_login_tty :: proc "c" (pty: ^Pty) -> c.bool {
	if !precondition(pty != nil) {
		return false
	}
	if rz_sys_login_tty(c.int(pty.slave_fd)) == -1 {
		posix.perror("login_tty")
		return false
	}
	return true
}

// Close the files of a PTY which was not passed to rz_subprocess_start_opt().
@(export)
rz_subprocess_close_pty :: proc "c" (pty: ^Pty) {
	for fd in ([2]posix.FD{pty.master_fd, pty.slave_fd}) {
		if posix.close(fd) != .OK {
			posix.perror("close")
		}
	}
}

@(export)
rz_subprocess_pty_free :: proc "c" (pty: ^Pty) {
	if pty != nil {
		free(pty.name)
		free(pty)
	}
}
