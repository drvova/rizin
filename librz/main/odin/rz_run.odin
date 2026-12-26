// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-run: runs a program in the environment which a profile describes.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import socket "rz:socket/odin"
import util "rz:util/odin"

@(rodata, private = "file")
OPTIONS := [?]cstring {
	"-h", "", "Show this help",
	"-l", "", "Show profile directives",
	"-t", "", "Output template profile",
	"-v", "", "Show version information",
	"-w", "", "Wait for incoming terminal process",
	"--", "program [args]", "Run program",
}

@(private = "file")
TEMPLATE_PROFILE :: `program=/bin/ls
arg1=/bin
# arg2=hello
# arg3="hello\nworld"
# arg4=:048490184058104849
# arg5=:!rz-gg -p n50 -d 10:0x8048123
# arg6=@arg.txt
# arg7=@300@ABCD # 300 chars filled with ABCD pattern
# system=rizin -
# daemon=false
# aslr=no
setenv=FOO=BAR
# unsetenv=FOO
# clearenv=true
# envfile=environ.txt
timeout=3
# timeoutsig=SIGTERM # or 15
# connect=localhost:8080
# listen=8080
# pty=false
# fork=true
# bits=32
# pid=0
# pidfile=/tmp/foo.pid
# #sleep=0
# #maxfd=0
# #execve=false
# #maxproc=0
# #maxstack=0
# #core=false
# #stdio=blah.txt
# #stderr=foo.txt
# stdout=foo.txt
# stdin=input.txt # or !program to redirect input from another program
# input=input.txt
# chdir=/
# chroot=/mnt/chroot
# libpath=$PWD:/tmp/lib
# rzpreload=yes
# preload=/lib/libfoo.so
# setuid=2000
# seteuid=2000
# setgid=2001
# setegid=2001
# nice=5
`

@(private = "file")
DIRECTIVES :: `arg[0-511]  Set value for argument N passed to the program
aslr        Enable or disable ASLR
bits        Set 32 or 64 bit (if the architecture supports it)
chdir       Change directory before executing the program
chroot      Run the program in chroot. requires some previous setup
connect     Connect stdin/stdout/stderr to a socket
core        Set no limit the core file size
daemon      Set to false by default, otherwise it will run the program in background, detached from the terminal
envfile     Set a file with lines like ` + "`var=value`" + ` to be used as env
fork        Used with the listen option, allow to spawn a different process for each connection. Ignored when debugging.
input       Set string to be passed to the program via stdin
libpath     Override path where the dynamic loader will look for shared libraries
listen      Bound stdin/stdout/stderr to a listening socket
maxfd       Set the maximum number of file descriptors
maxproc     Set the maximum number of processes
maxstack    Set the maximum size for the stack
nice        Set the niceness level of the process
pid         Set to true to print the PID of the process to stderr
pidfile     Print the PID of the process to the specified file
preload     Preload a library (not supported on Windows, only linux,osx,bsd)
program     Path to program to be executed
pty         Use a pty for connection over socket (with connect/listen)
runlib      Path to the library to be executed
runlib.fcn  Function name to call from runlib library
rzpreload   Preload with librz, kill -USR1 to get an rizin shell or -USR2 to spawn a webserver in a thread
setegid     Set effective process group id
setenv      Set value for given environment variable (setenv=FOO=BAR)
seteuid     Set effective process uid
setgid      Set process group id
setuid      Set process uid
sleep       Sleep for the given amount of seconds
stderr      Select file to replace stderr file descriptor
stdin       Select file to read data from stdin
stdio       Select io stream to redirect data from/to
            Redirect input/output to the process created by the specified command prefixed by '!' (stdio=!cmd)
stdout      Select file to replace stdout file descriptor
system      Execute the given command
timeout     Set a timeout
timeoutsig  Signal to use when killing the child because the timeout happens
unsetenv    Unset one environment variable
`

@(private = "file")
print_help :: proc "contextless" () {
	libc.printf(
		TITLE_COLOR + "Usage: " + TITLE_RESET + "rz-run [directives | script.rz] [-- program [args]]\n",
	)
	util.rz_print_colored_help(&OPTIONS[0], len(OPTIONS), false)
}

// Lends the terminal to a program started elsewhere, whose profile has its name in stdio.
// Never returns, a signal ends the process.
@(private = "file")
lend_terminal :: proc "contextless" () -> ! {
	ignore_signal :: proc "c" (signal: c.int) {}

	libc.system("tty")
	posix.dup2(posix.STDERR_FILENO, posix.STDOUT_FILENO)
	util.rz_sys_signal(c.int(posix.Signal.SIGINT), ignore_signal)
	for {
		posix.sleep(1)
	}
}

// The words after "--" are the program and its arguments, those before it directives.
// Returns nil if a directive is wrong.
@(private = "file")
profile_from_arguments :: proc "contextless" (words: []cstring) -> ^socket.Run_Profile {
	profile := socket.rz_run_new(nil)
	if profile == nil {
		log_tool_error("Failed to create new RzRunProfile\n")
		return nil
	}
	is_program := false
	argument: c.int = 0
	for word in words {
		switch {
		case word == "--":
			is_program = true
		case is_program:
			line :=
				util.rz_str_newf("program=%s", word) if argument == 0 else util.rz_str_newf("arg%d=%s", argument, word)
			socket.rz_run_parseline(profile, line)
			util.free(rawptr(line))
			argument += 1
		case !socket.rz_run_parseline(profile, word):
			socket.rz_run_free(profile)
			return nil
		}
	}
	return profile
}

@(private = "file")
is_profile_path :: proc "contextless" (word: cstring) -> bool {
	return !util.str_is_empty(word) && word != "--" && libc.strchr(word, '=') == nil
}

@(export)
rz_main_rz_run :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	if argc == 1 {
		print_help()
		return 1
	}
	first := argv[1]
	switch first {
	case "-h":
		print_help()
		return 1
	case "-v":
		return print_tool_version("rz-run")
	case "-t":
		libc.printf("%s", cstring(TEMPLATE_PROFILE))
		return 0
	case "-l":
		libc.printf(TITLE_COLOR + "Supported RzRun profile directives:\n" + TITLE_RESET + "%s", cstring(DIRECTIVES))
		return 0
	case "-w":
		lend_terminal()
	}

	profile: ^socket.Run_Profile
	if is_profile_path(first) {
		profile = socket.rz_run_new(first)
	} else {
		start := 2 if util.str_is_empty(first) else 1
		profile = profile_from_arguments(argv[start:argc])
	}
	if profile == nil {
		return 1
	}
	defer socket.rz_run_free(profile)
	if socket.rz_run_config_env(profile) != 0 {
		libc.printf("error while configuring the environment.\n")
		return 1
	}
	return socket.rz_run_start(profile)
}
