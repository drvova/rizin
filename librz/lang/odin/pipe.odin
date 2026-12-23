// SPDX-FileCopyrightText: 2015-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Programs which send commands to Rizin through a pipe.
package rz_lang

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("Running programs was only ported for Linux")
}

@(private = "file")
READ_SIZE :: 8191

// How long the rest of a command that fills the buffer may take to arrive.
@(private = "file")
REST_TIMEOUT_MILLISECONDS :: 100

@(private = "file")
Pipe :: struct {
	read, write: c.int,
}

@(private = "file")
open_pipe :: proc "contextless" () -> (pipe: Pipe, ok: bool) {
	fds: [2]c.int
	// It does not keep the address.
	ok = util.rz_sys_pipe((^[2]c.int)(rawptr(&fds)), true) == 0
	return {fds[0], fds[1]}, ok
}

@(private = "file")
close_pipe :: proc "contextless" (pipe: Pipe) {
	util.rz_sys_pipe_close(pipe.read)
	util.rz_sys_pipe_close(pipe.write)
}

@(private = "file")
was_interrupted :: #force_inline proc "contextless" () -> bool {
	return posix.get_errno() == .EINTR
}

// Sets an environment variable to the number of a file and returns its previous
// value for restore_variable().
@(private = "file")
replace_variable :: proc "contextless" (name: cstring, fd: c.int) -> [^]u8 {
	number: [32]u8
	previous := util.rz_sys_getenv(name)
	util.snprintf(raw_data(&number), size_of(number), "%d", fd)
	util.rz_sys_setenv(name, cstring(raw_data(&number)))
	return previous
}

@(private = "file")
restore_variable :: proc "contextless" (name: cstring, previous: [^]u8) {
	util.rz_sys_setenv(name, cstring(previous))
	util.free(previous)
}

// Counterparts of the inline functions rz_interrupt_sleep_begin() and
// rz_interrupt_sleep_end().
@(private = "file")
begin_sleep :: proc "contextless" (interrupt: ^util.Interrupt) -> rawptr {
	if interrupt == nil || interrupt.sleep_begin == nil {
		return nil
	}
	return interrupt.sleep_begin(interrupt.user)
}

@(private = "file")
end_sleep :: proc "contextless" (interrupt: ^util.Interrupt, bed: rawptr) {
	if interrupt != nil && interrupt.sleep_end != nil {
		interrupt.sleep_end(interrupt.user, bed)
	}
}

@(private = "file")
wait_for_rest :: proc "contextless" (fd: posix.FD) -> bool {
	rest := [1]posix.pollfd{{fd = fd, events = {.IN}}}
	for {
		ready := posix.poll(raw_data(&rest), 1, REST_TIMEOUT_MILLISECONDS)
		if ready != -1 || !was_interrupted() {
			return ready == 1
		}
	}
}

// Read the next command. The clients do not agree on a terminator, so it is what
// they write at once. Returns false if the program ended or this was interrupted.
@(private = "file")
read_command :: proc "contextless" (interrupt: ^util.Interrupt, fd: posix.FD, command: ^util.String_Buffer) -> bool {
	buffer: [READ_SIZE]u8 = ---
	util.rz_strbuf_set(command, "")
	for {
		bed := begin_sleep(interrupt)
		size := posix.read(fd, raw_data(&buffer), size_of(buffer))
		is_signal := size < 0 && was_interrupted()
		end_sleep(interrupt, bed)
		if is_signal {
			// Other signals than the one that interrupts Rizin arrive too, such as
			// SIGWINCH.
			if util.rz_interrupt_is_breaked(interrupt) {
				return false
			}
			continue
		}
		if size < 1 {
			return util.rz_strbuf_length(command) > 0
		}
		util.rz_strbuf_append_n(command, raw_data(&buffer), c.size_t(size))
		if size < size_of(buffer) || buffer[size - 1] == 0 || !wait_for_rest(fd) {
			return true
		}
	}
}

// Send the reply with its terminator. The program may have ended without reading
// it.
@(private = "file")
write_reply :: proc "contextless" (interrupt: ^util.Interrupt, fd: posix.FD, reply: cstring) {
	// SIGPIPE is only suppressed in this thread, because its disposition belongs to
	// the application.
	sigpipe, previous, pending: posix.sigset_t
	posix.sigemptyset(&sigpipe)
	posix.sigaddset(&sigpipe, .SIGPIPE)
	posix.sigpending(&pending)
	was_pending := posix.sigismember(&pending, .SIGPIPE) == 1
	util.rz_signal_sigmask(posix.SIG_BLOCK, &sigpipe, &previous)
	rest := ([^]u8)(reply)[:len(reply) + 1]
	for len(rest) > 0 {
		written := posix.write(fd, raw_data(rest), len(rest))
		if written >= 0 {
			rest = rest[written:]
		} else if !was_interrupted() || bool(util.rz_interrupt_is_breaked(interrupt)) {
			break
		}
	}
	posix.sigpending(&pending)
	if !was_pending && posix.sigismember(&pending, .SIGPIPE) == 1 {
		signal: posix.Signal
		posix.sigwait(&sigpipe, &signal)
	}
	util.rz_signal_sigmask(posix.SIG_SETMASK, &previous, nil)
}

// Run the commands of the program until it ends. Returns false if this was
// interrupted.
@(private = "file")
serve_commands :: proc "contextless" (lang: ^Lang, commands, replies: posix.FD) -> bool {
	command: util.String_Buffer
	util.rz_strbuf_init(&command)
	defer util.rz_strbuf_fini(&command)
	util.rz_interrupt_break_push(lang.interrupt, nil, nil)
	defer util.rz_interrupt_break_pop(lang.interrupt)
	for !util.rz_interrupt_is_breaked(lang.interrupt) && read_command(lang.interrupt, commands, &command) {
		text := cstring(util.rz_strbuf_get(&command))
		if text == nil || len(text) == 0 {
			continue
		}
		reply := lang.cmd_str(lang.user, text)
		if reply == nil {
			libc.fprintf(libc.stderr, "rz_lang_pipe: NULL reply for (%s)\n", text)
		}
		write_reply(lang.interrupt, replies, reply if reply != nil else "")
		util.free(rawptr(reply))
	}
	return !util.rz_interrupt_is_breaked(lang.interrupt)
}

// Workaround to avoid that stdin stays closed if the program closed the terminal.
@(private = "file")
reopen_terminal :: proc "contextless" () {
	path := posix.ttyname(posix.STDIN_FILENO)
	if path == nil {
		return
	}
	fd := posix.open(path, {})
	if fd == -1 {
		libc.fprintf(libc.stderr, "Cannot open ttyname(0) %s\n", path)
		return
	}
	posix.dup2(fd, posix.STDIN_FILENO)
	posix.close(fd)
}

// Runs in the new process. Other processes would keep the pipes open, so the
// program only gets its own ends.
@(private = "file")
run_child :: proc "contextless" (code: cstring, input, output: Pipe) -> ! {
	util.rz_sys_pipe_close(input.write)
	util.rz_sys_pipe_close(output.read)
	posix.fcntl(posix.FD(input.read), .SETFD, c.int(0))
	posix.fcntl(posix.FD(output.write), .SETFD, c.int(0))
	if libc.system(code) == -1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"rz_sys_system(code) at %s:%d failed: %s\n",
			cstring(#file),
			c.int(#line),
			cstring(libc.strerror(libc.errno()^)),
		)
	}
	util.rz_sys_exit(0, true)
}

// Run a command of the shell that sends commands to Rizin, and answer them until
// it ends. The program finds the numbers of the files for the replies and for its
// commands in the environment variables RZ_PIPE_IN and RZ_PIPE_OUT. An interrupted
// program continues without them. Returns false if it could not be started.
run_program :: proc "contextless" (lang: ^Lang, code: cstring) -> bool {
	input, input_ok := open_pipe()
	if !input_ok {
		libc.fprintf(libc.stderr, "rz_lang_pipe: pipe failed on input\n")
		return false
	}
	output, output_ok := open_pipe()
	if !output_ok {
		libc.fprintf(libc.stderr, "rz_lang_pipe: pipe failed on output\n")
		close_pipe(input)
		return false
	}

	// The new process must not have a copy of buffered output.
	libc.fflush(libc.stdout)
	previous_in := replace_variable("RZ_PIPE_IN", input.read)
	previous_out := replace_variable("RZ_PIPE_OUT", output.write)
	child := util.rz_sys_fork()
	if child == 0 {
		run_child(code, input, output)
	}
	restore_variable("RZ_PIPE_IN", previous_in)
	restore_variable("RZ_PIPE_OUT", previous_out)
	if child == -1 {
		libc.perror("pipe run")
		close_pipe(input)
		close_pipe(output)
		return false
	}

	// Their numbers can belong to files that a command opens from now on.
	util.rz_sys_pipe_close(input.read)
	util.rz_sys_pipe_close(output.write)
	is_finished := serve_commands(lang, posix.FD(output.read), posix.FD(input.write))
	util.rz_sys_pipe_close(input.write)
	util.rz_sys_pipe_close(output.read)
	reopen_terminal()
	if !is_finished {
		// This process only waits for the program.
		posix.kill(posix.pid_t(child), .SIGKILL)
	}
	for posix.waitpid(posix.pid_t(child), nil, {}) == -1 && was_interrupted() {
	}
	return true
}

@(private = "file")
run :: proc "c" (lang: ^Lang, code: cstring, length: c.int) -> c.int {
	return c.int(run_program(lang, code))
}

@(private = "file")
run_file :: proc "c" (lang: ^Lang, file: cstring) -> c.int {
	return c.int(run_program(lang, file))
}

@(export)
rz_lang_plugin_pipe: Plugin = {
	name        = "pipe",
	extension   = "pipe",
	license     = "LGPL",
	description = "Use #!pipe node script.js",
	run         = run,
	run_file    = run_file,
}
