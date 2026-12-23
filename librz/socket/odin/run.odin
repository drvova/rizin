// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_socket

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("rz_run was only ported for Linux")
}

// Suffix of shared libraries, as RZ_LIB_EXT.
@(private = "file")
LIBRARY_EXTENSION :: "so"

// Not in core:sys/posix, because it is not part of POSIX.
@(private = "file")
RLIMIT_NPROC :: 6

@(private = "file", default_calling_convention = "c")
foreign _ {
	chroot :: proc(path: cstring) -> c.int ---
	execv :: proc(path: cstring, arguments: [^]cstring) -> c.int ---
	kill :: proc(pid: posix.pid_t, signal: c.int) -> c.int ---
	setgroups :: proc(count: c.size_t, groups: rawptr) -> c.int ---
	setrlimit :: proc(resource: c.int, limit: ^posix.rlimit) -> c.int ---
	system :: proc(command: cstring) -> c.int ---
	rz_socket_new :: proc(is_ssl: c.bool) -> ^Socket ---
	rz_socket_free :: proc(s: ^Socket) -> c.int ---
	rz_socket_close_fd :: proc(s: ^Socket) -> c.int ---
	rz_socket_connect :: proc(s: ^Socket, host, port: cstring, proto: c.int, timeout: c.uint) -> c.bool ---
	rz_socket_listen :: proc(s: ^Socket, port, certificate: cstring) -> c.bool ---
	rz_socket_accept :: proc(s: ^Socket) -> ^Socket ---
}

@(private = "file")
set_limit :: proc "contextless" (resource: c.int, limit: posix.rlim_t) {
	value := posix.rlimit{limit, limit}
	setrlimit(resource, &value)
}

@(private = "file")
set_limits :: proc "contextless" (profile: ^Run_Profile) {
	set_limit(c.int(posix.Resource.CORE), profile.docore != 0 ? posix.RLIM_INFINITY : 0)
	if profile.maxfd != 0 {
		set_limit(c.int(posix.Resource.NOFILE), posix.rlim_t(i64(profile.maxfd)))
	}
	if profile.maxproc != 0 {
		set_limit(RLIMIT_NPROC, posix.rlim_t(i64(profile.maxproc)))
	}
	if profile.maxstack != 0 {
		set_limit(c.int(posix.Resource.STACK), posix.rlim_t(i64(profile.maxstack)))
	}
}

// Start a process which ends this one after the timeout.
@(private = "file")
start_timeout :: proc "contextless" (profile: ^Run_Profile) {
	target := posix.getpid()
	if util.rz_sys_fork() != 0 {
		return
	}
	posix.sleep(c.uint(profile.timeout))
	kill(target, profile.timeout_sig < 1 ? c.int(posix.Signal.SIGKILL) : profile.timeout_sig)
	util.rz_sys_exit(0, true)
}

@(private = "file")
redirect_to_connection :: proc "contextless" (s: ^Socket, terminal: bool) -> bool {
	if !terminal {
		redirect_streams_to_socket(s)
		return true
	}
	if !redirect_streams_to_terminal(s) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: socket redirection failed\n")
		return false
	}
	return true
}

@(private = "file")
connect :: proc "contextless" (profile: ^Run_Profile) -> bool {
	colon := libc.strchr(profile.connect, ':')
	if colon == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: Invalid format for connect. missing ':'\n")
		return false
	}
	s := rz_socket_new(false)
	colon[0] = 0
	if !rz_socket_connect(s, profile.connect, cstring(colon[1:]), c.int(posix.Protocol.TCP), 30) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot connect\n")
		rz_socket_free(s)
		return false
	}
	// The socket stays open for the program.
	if !redirect_to_connection(s, profile.pty != 0) {
		rz_socket_free(s)
		return false
	}
	return true
}

// Wait for a connection. With the directive fork, this returns in a new process
// for each of them, and never in the first one.
@(private = "file")
listen :: proc "contextless" (profile: ^Run_Profile) -> bool {
	server := rz_socket_new(false)
	defer rz_socket_free(server)
	if !rz_socket_listen(server, profile.listen, nil) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot listen\n")
		return false
	}
	for {
		client := rz_socket_accept(server)
		// Release the processes of the previous connections.
		for posix.waitpid(-1, nil, {.NOHANG}) > 0 {
		}
		if client == nil {
			continue
		}
		if profile.dofork != 0 && profile.dodebug == 0 {
			child := util.rz_sys_fork()
			if child == -1 {
				util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot fork\n")
				rz_socket_free(client)
				return false
			}
			if child != 0 {
				// The connection stays open in the child, so it must not be
				// shut down.
				rz_socket_close_fd(client)
				client.fd = -1
				rz_socket_free(client)
				continue
			}
		}
		rz_socket_close_fd(server)
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: connected\n")
		if !redirect_to_connection(client, profile.pty != 0) {
			rz_socket_free(client)
			return false
		}
		return true
	}
}

@(private = "file")
change_directory :: proc "contextless" (profile: ^Run_Profile) -> bool {
	if profile.chroot != nil {
		if posix.chdir(profile.chroot) != .OK {
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot chdir to chroot in %s\n", profile.chroot)
			return false
		}
		if chroot(".") == -1 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot chroot to %s\n", profile.chroot)
			return false
		}
		if posix.chdir("/") != .OK {
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot chdir to /\n")
			return false
		}
	}
	if profile.chgdir != nil && posix.chdir(profile.chgdir) != .OK {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot chdir after chroot to %s\n", profile.chgdir)
		return false
	}
	return true
}

// The groups come first, because they can't be changed without the privileges
// of the user.
@(private = "file")
change_user :: proc "contextless" (profile: ^Run_Profile) -> bool {
	if profile.setuid != nil && setgroups(0, nil) < 0 {
		return false
	}
	if profile.setgid != nil && posix.setgid(posix.gid_t(libc.atoi(profile.setgid))) != .OK {
		return false
	}
	if profile.setegid != nil && posix.setegid(posix.gid_t(libc.atoi(profile.setegid))) != .OK {
		return false
	}
	if profile.setuid != nil && posix.setuid(posix.uid_t(libc.atoi(profile.setuid))) != .OK {
		return false
	}
	if profile.seteuid != nil && posix.seteuid(posix.uid_t(libc.atoi(profile.seteuid))) != .OK {
		return false
	}
	return true
}

@(private = "file")
set_input :: proc "contextless" (profile: ^Run_Profile) -> bool {
	data, length := resolve_value(profile.input)
	defer util.free(data)
	if data == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: Invalid input\n")
	}
	return redirect_input_to_data(data[:length])
}

@(private = "file")
set_libraries :: proc "contextless" (profile: ^Run_Profile) {
	if profile.rzpreload != 0 {
		if profile.preload != nil {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "rz-run: only one library can be opened at a time\n")
			util.free(rawptr(profile.preload))
		}
		system_path := util.rz_path_new()
		directory := util.rz_path_libdir(system_path)
		util.rz_path_free(system_path)
		profile.preload = cstring(util.rz_file_path_join(cstring(directory), "librz." + LIBRARY_EXTENSION))
		util.free(directory)
	}
	if profile.libpath != nil {
		util.rz_sys_setenv("LD_LIBRARY_PATH", profile.libpath)
	}
	if profile.preload != nil {
		util.rz_sys_setenv("LD_PRELOAD", profile.preload)
	}
}

// Apply the profile to this process. Returns 0, or 1 on failure.
@(export)
rz_run_config_env :: proc "c" (profile: ^Run_Profile) -> c.int {
	return configure_process(profile) ? 0 : 1
}

@(private = "file")
configure_process :: proc "contextless" (profile: ^Run_Profile) -> bool {
	if profile.program == nil && profile.system == nil && profile.runlib == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: No program, system or runlib rule defined\n")
		return false
	}
	redirect_streams(profile.stdio, {.Input, .Output}) or_return
	redirect_streams(profile.stdin, {.Input}) or_return
	redirect_streams(profile.stdout, {.Output}) or_return
	redirect_streams(profile.stderr, {.Error}) or_return
	if profile.aslr != -1 {
		util.rz_sys_aslr(profile.aslr != 0)
	}
	set_limits(profile)
	if profile.connect != nil {
		connect(profile) or_return
	}
	if profile.listen != nil {
		listen(profile) or_return
	}
	if profile.rzsleep != 0 {
		util.rz_sys_sleep(profile.rzsleep)
	}
	change_directory(profile) or_return
	change_user(profile) or_return
	if profile.input != nil {
		set_input(profile) or_return
	}
	set_libraries(profile)
	// rz_run_start() starts it in the daemon, which is another process.
	is_daemon := profile.daemon && (profile.system != nil || profile.program != nil)
	if profile.timeout != 0 && !is_daemon {
		start_timeout(profile)
	}
	return true
}

@(private = "file")
write_pidfile :: proc "contextless" (profile: ^Run_Profile, pid: c.int) {
	if profile.pidfile == nil {
		return
	}
	text: [32]u8
	length := util.snprintf(raw_data(&text), len(text), "%d\n", pid)
	util.rz_file_dump(profile.pidfile, raw_data(&text), length, false)
}

// Continue in a new process of its own session. This one ends.
@(private = "file")
become_daemon :: proc "contextless" (profile: ^Run_Profile) {
	child := util.rz_sys_fork()
	if child == -1 {
		posix.perror("fork")
		util.rz_sys_exit(1, false)
	}
	if child != 0 {
		write_pidfile(profile, child)
		util.rz_sys_exit(0, false)
	}
	posix.setsid()
	if profile.timeout != 0 {
		start_timeout(profile)
	}
}

// Replace this process by the program.
@(private = "file")
execute_program :: proc "contextless" (profile: ^Run_Profile) -> ! {
	// All elements of args may be in use.
	arguments: [RUN_PROFILE_NARGS + 1]cstring = ---
	intrinsics.mem_copy_non_overlapping(&arguments, &profile.args, size_of(profile.args))
	arguments[RUN_PROFILE_NARGS] = nil
	util.rz_sys_exit(execv(profile.program, raw_data(&arguments)), false)
}

@(private = "file")
run_system :: proc "contextless" (profile: ^Run_Profile) -> ! {
	if profile.pid != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rz-run: PID: Cannot determine pid with 'system' directive. Use 'program'.\n",
		)
	}
	if profile.daemon {
		become_daemon(profile)
		posix.close(posix.STDIN_FILENO)
		posix.close(posix.STDOUT_FILENO)
		shell := util.rz_file_binsh()
		arguments := [?]cstring{"sh", "-c", profile.system, nil}
		util.rz_sys_exit(execv(cstring(shell), raw_data(&arguments)), false)
	}
	if profile.pidfile != nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "pidfile doesnt work with 'system'.\n")
	}
	status := system(profile.system)
	if status != -1 {
		signal := status & 0x7f
		status = signal == 0 ? posix.WEXITSTATUS(status) : 128 + signal
	}
	util.rz_sys_exit(status, false)
}

// Returns only on failure.
@(private = "file")
run_program :: proc "contextless" (profile: ^Run_Profile) {
	if !util.rz_file_exists(profile.program) {
		path := util.rz_file_path(profile.program)
		if path == nil || path[0] == 0 {
			util.free(path)
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: %s: file not found\n", profile.program)
			return
		}
		util.free(rawptr(profile.program))
		profile.program = cstring(path)
	}
	for fd in 3 ..< 1024 {
		posix.close(posix.FD(fd))
	}
	if profile.setgid != nil {
		group := posix.gid_t(libc.atoi(profile.setgid))
		if posix.getgid() != group && posix.setgid(group) != .OK {
			return
		}
	}
	pid := c.int(posix.getpid())
	if profile.pid != 0 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "rz-run: PID: %d\n", pid)
	}
	write_pidfile(profile, pid)
	if profile.nice != 0 {
		// -1 is also a valid result.
		posix.set_errno(.NONE)
		if posix.nice(profile.nice) == -1 && posix.get_errno() != .NONE {
			return
		}
	}
	if profile.daemon {
		become_daemon(profile)
	}
	execute_program(profile)
}

@(private = "file")
MAX_FUNCTION_ARGUMENTS :: 10

@(private = "file")
run_library :: proc "contextless" (profile: ^Run_Profile) -> bool {
	if profile.runlib_fcn == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: no function specified. Please set runlib.fcn\n")
		return false
	}
	library := util.rz_sys_dlopen(profile.runlib)
	if library == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: could not load the library '%s'\n", profile.runlib)
		return false
	}
	symbol := util.rz_sys_dlsym(library, profile.runlib_fcn)
	if symbol == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: could not find the function '%s'\n", profile.runlib_fcn)
		return false
	}
	if profile.argc < 0 || profile.argc > MAX_FUNCTION_ARGUMENTS {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: too many arguments.\n")
		return false
	}
	// The function ignores the arguments it does not have.
	a: [MAX_FUNCTION_ARGUMENTS]cstring
	for i in 0 ..< int(profile.argc) {
		a[i] = profile.args[i + 1]
	}
	function := (proc "c" (_, _, _, _, _, _, _, _, _, _: cstring))(symbol)
	function(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9])
	util.rz_sys_dlclose(library)
	return true
}

// Run what the profile specifies. A program or command does not return, it
// replaces or ends this process. Returns 0, or 1 on failure.
@(export)
rz_run_start :: proc "c" (profile: ^Run_Profile) -> c.int {
	if profile.execve != 0 {
		execute_program(profile)
	}
	if profile.system != nil {
		run_system(profile)
	}
	if profile.program != nil {
		run_program(profile)
		return 1
	}
	if profile.runlib != nil && !run_library(profile) {
		return 1
	}
	return 0
}
