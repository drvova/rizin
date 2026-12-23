// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_socket

import "core:c"
import "core:c/libc"
import "core:strings"
import util "rz:util/odin"

RUN_PROFILE_NARGS :: 512

// Mirrors RzRunProfile. test_rz_run_layout checks the C side of the same
// layout. All strings are owned by the profile.
Run_Profile :: struct {
	args:        [RUN_PROFILE_NARGS]cstring,
	// Number of arg directives, not the length of args.
	argc:        c.int,
	daemon:      c.bool,
	system:      cstring,
	program:     cstring,
	runlib:      cstring,
	runlib_fcn:  cstring,
	stdio:       cstring,
	stdin:       cstring,
	stdout:      cstring,
	stderr:      cstring,
	chgdir:      cstring,
	chroot:      cstring,
	libpath:     cstring,
	preload:     cstring,
	bits:        c.int,
	pid:         c.int,
	pidfile:     cstring,
	rzpreload:   c.int,
	docore:      c.int,
	dofork:      c.int,
	dodebug:     c.int,
	// -1 keeps the setting of the system.
	aslr:        c.int,
	maxstack:    c.int,
	maxproc:     c.int,
	maxfd:       c.int,
	rzsleep:     c.int,
	execve:      c.int,
	setuid:      cstring,
	seteuid:     cstring,
	setgid:      cstring,
	setegid:     cstring,
	input:       cstring,
	connect:     cstring,
	listen:      cstring,
	pty:         c.int,
	timeout:     c.int,
	timeout_sig: c.int,
	nice:        c.int,
}

#assert(offset_of(Run_Profile, argc) == RUN_PROFILE_NARGS * size_of(rawptr))
#assert(offset_of(Run_Profile, daemon) == offset_of(Run_Profile, argc) + 4)
#assert(offset_of(Run_Profile, system) == offset_of(Run_Profile, argc) + 8)
#assert(offset_of(Run_Profile, bits) == offset_of(Run_Profile, system) + 12 * size_of(rawptr))
#assert(offset_of(Run_Profile, pidfile) == offset_of(Run_Profile, bits) + 8)
#assert(offset_of(Run_Profile, setuid) == offset_of(Run_Profile, rzpreload) + 40)
#assert(offset_of(Run_Profile, pty) == offset_of(Run_Profile, setuid) + 7 * size_of(rawptr))
#assert(size_of(Run_Profile) == offset_of(Run_Profile, pty) + 16)

@(private = "file")
Directive_Kind :: enum u8 {
	Text,
	Number,
	Switch,
}

@(private = "file")
Directive :: struct {
	name:   string,
	kind:   Directive_Kind,
	offset: uintptr,
}

// The directives whose value is only stored.
@(private = "file", rodata)
DIRECTIVES := [?]Directive {
	{"system", .Text, offset_of(Run_Profile, system)},
	{"runlib", .Text, offset_of(Run_Profile, runlib)},
	{"runlib.fcn", .Text, offset_of(Run_Profile, runlib_fcn)},
	{"aslr", .Switch, offset_of(Run_Profile, aslr)},
	{"pid", .Switch, offset_of(Run_Profile, pid)},
	{"pidfile", .Text, offset_of(Run_Profile, pidfile)},
	{"connect", .Text, offset_of(Run_Profile, connect)},
	{"listen", .Text, offset_of(Run_Profile, listen)},
	{"pty", .Switch, offset_of(Run_Profile, pty)},
	{"stdout", .Text, offset_of(Run_Profile, stdout)},
	{"stdin", .Text, offset_of(Run_Profile, stdin)},
	{"stderr", .Text, offset_of(Run_Profile, stderr)},
	{"input", .Text, offset_of(Run_Profile, input)},
	{"chdir", .Text, offset_of(Run_Profile, chgdir)},
	{"core", .Switch, offset_of(Run_Profile, docore)},
	{"fork", .Switch, offset_of(Run_Profile, dofork)},
	{"sleep", .Number, offset_of(Run_Profile, rzsleep)},
	{"maxstack", .Number, offset_of(Run_Profile, maxstack)},
	{"maxproc", .Number, offset_of(Run_Profile, maxproc)},
	{"maxfd", .Number, offset_of(Run_Profile, maxfd)},
	{"bits", .Number, offset_of(Run_Profile, bits)},
	{"chroot", .Text, offset_of(Run_Profile, chroot)},
	{"libpath", .Text, offset_of(Run_Profile, libpath)},
	{"preload", .Text, offset_of(Run_Profile, preload)},
	{"rzpreload", .Switch, offset_of(Run_Profile, rzpreload)},
	{"setuid", .Text, offset_of(Run_Profile, setuid)},
	{"seteuid", .Text, offset_of(Run_Profile, seteuid)},
	{"setgid", .Text, offset_of(Run_Profile, setgid)},
	{"setegid", .Text, offset_of(Run_Profile, setegid)},
	{"nice", .Number, offset_of(Run_Profile, nice)},
	{"timeout", .Number, offset_of(Run_Profile, timeout)},
}

// Load a profile from a file. Without a path the profile is empty.
@(export)
rz_run_new :: proc "c" (path: cstring) -> ^Run_Profile {
	profile := (^Run_Profile)(util.calloc(1, size_of(Run_Profile)))
	if profile == nil {
		return nil
	}
	rz_run_reset(profile)
	if path == nil || rz_run_parsefile(profile, path) {
		return profile
	}
	rz_run_free(profile)
	return nil
}

// Clear the profile without releasing its members.
@(export)
rz_run_reset :: proc "c" (profile: ^Run_Profile) {
	if !util.precondition(profile != nil) {
		return
	}
	profile^ = {}
	profile.aslr = -1
}

@(export)
rz_run_parse :: proc "c" (profile: ^Run_Profile, text: cstring) -> c.bool {
	if !util.precondition(profile != nil && text != nil) {
		return false
	}
	copy := ([^]u8)(util.rz_str_dup(text))
	if copy == nil {
		return false
	}
	defer util.free(copy)
	util.rz_str_replace_char(copy, '\r', 0)
	for line := copy; line != nil; {
		next := libc.strchr(cstring(line), '\n')
		if next != nil {
			next[0] = 0
			next = next[1:]
		}
		if !rz_run_parseline(profile, cstring(line)) {
			return false
		}
		line = next
	}
	return true
}

@(export)
rz_run_parsefile :: proc "c" (profile: ^Run_Profile, path: cstring) -> c.bool {
	if !util.precondition(profile != nil && path != nil) {
		return false
	}
	text := util.rz_file_slurp(path, nil)
	if text == nil {
		return false
	}
	defer util.free(text)
	return rz_run_parse(profile, cstring(text))
}

@(export)
rz_run_free :: proc "c" (profile: ^Run_Profile) {
	if profile == nil {
		return
	}
	for argument in profile.args {
		util.free(rawptr(argument))
	}
	util.free(rawptr(profile.program))
	util.free(rawptr(profile.stdio))
	for &directive in DIRECTIVES {
		if directive.kind == .Text {
			util.free(rawptr(text_member(profile, directive.offset)^))
		}
	}
	util.free(profile)
}

@(private = "file")
text_member :: #force_inline proc "contextless" (profile: ^Run_Profile, offset: uintptr) -> ^cstring {
	return (^cstring)(uintptr(profile) + offset)
}

@(private = "file")
set_text :: proc "contextless" (member: ^cstring, value: cstring) {
	util.free(rawptr(member^))
	member^ = util.rz_str_dup(value)
}

@(private = "file")
parse_bool :: proc "contextless" (value: cstring) -> bool {
	for word in ([?]cstring{"yes", "on", "true", "1"}) {
		if util.rz_str_casecmp(value, word) == 0 {
			return true
		}
	}
	return false
}

// Split `key=value` into new strings. A value `$NAME` is replaced by the
// environment variable, which must exist.
@(private = "file")
parse_key_value :: proc "contextless" (text: cstring) -> (key, value: cstring, ok: bool) {
	bytes := ([^]u8)(text)
	if bytes[0] == 0 || bytes[0] == '#' {
		return
	}
	equal := libc.strchr(text, '=')
	if equal == nil || equal[1] == 0 {
		return
	}
	key = util.rz_str_ndup(bytes, int(uintptr(equal) - uintptr(bytes)))
	if equal[1] == '$' {
		value = cstring(util.rz_sys_getenv(cstring(equal[2:])))
	} else {
		value = util.rz_str_dup(cstring(equal[1:]))
	}
	if key == nil || value == nil {
		util.free(rawptr(key))
		util.free(rawptr(value))
		return nil, nil, false
	}
	return key, value, true
}

// Add the variables of a file with lines like `var=value` to the environment.
@(private = "file")
load_environment :: proc "contextless" (path: cstring) -> bool {
	size: c.size_t
	content := util.rz_file_slurp(path, &size)
	if content == nil {
		return false
	}
	defer util.free(content)
	for start := 0; start < int(size); {
		end := start
		for end < int(size) && content[end] != '\n' {
			end += 1
		}
		line := content[start:]
		start = end + 1
		if end > 0 && line != content[end:] && content[end - 1] == '\r' {
			end -= 1
		}
		// rz_file_slurp() terminates the content, so this is within it
		content[end] = 0
		value := libc.strchr(cstring(line), '=')
		if value != nil {
			value[0] = 0
			util.rz_sys_setenv(cstring(line), cstring(value[1:]))
		}
	}
	return true
}

@(private = "file")
set_argument :: proc "contextless" (profile: ^Run_Profile, index: c.int, value: cstring) -> bool {
	if index < 0 || index >= RUN_PROFILE_NARGS {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: out of bounds args index: %d\n", index)
		return true
	}
	resolved, _ := resolve_value(value)
	if resolved == nil {
		return false
	}
	util.free(rawptr(profile.args[index]))
	profile.args[index] = cstring(resolved)
	profile.argc += 1
	return true
}

@(private = "file")
set_environment :: proc "contextless" (assignment: cstring) -> bool {
	name, value := parse_key_value(assignment) or_return
	defer util.free(rawptr(name))
	defer util.free(rawptr(value))
	resolved, _ := resolve_value(value)
	if resolved != nil {
		util.rz_sys_setenv(name, cstring(resolved))
		util.free(resolved)
	}
	return true
}

// Parse a directive. Unknown ones are ignored, false is returned if the value
// is missing or invalid.
@(export)
rz_run_parseline :: proc "c" (profile: ^Run_Profile, line: cstring) -> c.bool {
	if line == nil || ([^]u8)(line)[0] == 0 || ([^]u8)(line)[0] == '#' {
		return true
	}
	if line == "clearenv" {
		util.rz_sys_clearenv()
		return true
	}
	key, value := parse_key_value(line) or_return
	defer util.free(rawptr(key))
	defer util.free(rawptr(value))

	name := string(key)
	switch name {
	case "program":
		set_text(&profile.args[0], value)
		set_text(&profile.program, value)
		return true
	case "daemon":
		profile.daemon = parse_bool(value)
		return true
	case "stdio":
		if ([^]u8)(value)[0] == '!' {
			set_text(&profile.stdio, value)
		} else {
			set_text(&profile.stdout, value)
			set_text(&profile.stderr, value)
			set_text(&profile.stdin, value)
		}
		return true
	case "timeoutsig":
		profile.timeout_sig = util.rz_signal_from_string(value)
		return true
	case "envfile":
		if !load_environment(value) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot open '%s'\n", value)
			return false
		}
		return true
	case "clearenv":
		if parse_bool(value) {
			util.rz_sys_clearenv()
		}
		return true
	case "unsetenv":
		util.rz_sys_setenv(value, nil)
		return true
	case "setenv":
		return c.bool(set_environment(value))
	}
	for &directive in DIRECTIVES {
		if directive.name != name {
			continue
		}
		switch directive.kind {
		case .Text:
			set_text(text_member(profile, directive.offset), value)
		case .Number:
			(^c.int)(uintptr(profile) + directive.offset)^ = libc.atoi(value)
		case .Switch:
			(^c.int)(uintptr(profile) + directive.offset)^ = c.int(parse_bool(value))
		}
		return true
	}
	if util.rz_str_startswith(key, "arg") {
		return c.bool(set_argument(profile, libc.atoi(cstring(([^]u8)(key)[3:])), value))
	}
	return true
}

// Returns the trimmed output of the command, or nil.
@(private = "file")
run_command :: proc "contextless" (command: [^]u8) -> [^]u8 {
	output := util.rz_sys_cmd_str(cstring(command), nil, nil)
	if output == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot run command\n")
		return nil
	}
	return util.rz_str_trim_tail(output)
}

// Repeats the text after `@<count>@`.
@(private = "file")
resolve_repetition :: proc "contextless" (value: [^]u8, length: int) -> ([^]u8, int) {
	end: [^]u8
	count := int(libc.strtol(cstring(value[1:]), &end, 10))
	if count < 1 || end[0] != '@' {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: invalid @<num>@ in `%s`\n", cstring(value))
		return nil, 0
	}
	pattern := value[int(uintptr(end) - uintptr(value)) + 1:length]
	if len(pattern) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: invalid string after @<num>@ in `%s`\n", cstring(value))
		return nil, 0
	}
	result := ([^]u8)(util.malloc(c.size_t(count) + 1))
	if result == nil {
		return nil, 0
	}
	for i in 0 ..< count {
		result[i] = pattern[i % len(pattern)]
	}
	result[count] = 0
	return result, count
}

// Decodes the text after the colon, or the output of the command after `:!`.
@(private = "file")
resolve_hex :: proc "contextless" (value: [^]u8, length: int) -> ([^]u8, int) {
	digits := value[1:]
	size := length - 1
	output: [^]u8
	defer util.free(output)
	if digits[0] == '!' {
		if length <= 2 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: missing strin after `!` in `%s`\n", cstring(value))
			return nil, 0
		}
		output = run_command(value[2:])
		if output == nil {
			return nil, 0
		}
		digits = output
		size = len(cstring(output))
	}
	result: [^]u8
	count: c.int
	if size >= 2 && size % 2 == 0 {
		result = ([^]u8)(util.calloc(1, c.size_t(size)))
		if result == nil {
			return nil, 0
		}
		count = util.rz_hex_str2bin(digits, result)
	}
	if count < 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: invalid hexpair string `%s`\n", cstring(digits))
		util.free(result)
		return nil, 0
	}
	return result, int(count)
}

// Returns the new string which a value stands for, and its length, because it
// may contain zeros. The prefixes are documented in rz-run(1).
resolve_value :: proc "contextless" (source: cstring) -> ([^]u8, int) {
	text := ([^]u8)(source)
	size := len(source)
	if size < 1 {
		return nil, 0
	}
	quote := text[0]
	quoted := quote == '\'' || quote == '"'
	if quoted {
		if size < 2 || text[size - 1] != quote {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"rz-run: missing `%c` at the end of the value `%s`\n",
				c.int(quote),
				source,
			)
			return nil, 0
		}
		text = text[1:]
		size -= 2
	}
	value := ([^]u8)(util.rz_str_ndup(text, size))
	if value == nil {
		return nil, 0
	}
	if quoted && quote == '\'' {
		return value, size
	}

	length := int(util.rz_str_unescape(value))
	if length < 1 {
		return value, length
	}
	switch value[0] {
	case '@':
		defer util.free(value)
		return resolve_repetition(value, length)
	case ':':
		defer util.free(value)
		return resolve_hex(value, length)
	case '`':
		defer util.free(value)
		end := libc.strchr(cstring(value[1:]), '`')
		if end == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: missing `\n")
			return nil, 0
		}
		if end == value[1:] {
			return ([^]u8)(util.rz_str_dup("")), 0
		}
		end[0] = 0
		output := run_command(value[1:])
		return output, len(cstring(output))
	case '!':
		defer util.free(value)
		output := run_command(value[1:])
		return output, len(cstring(output))
	}
	return value, length
}

// Returns a profile which sets the same environment variables.
@(export)
rz_run_get_environ_profile :: proc "c" (environment: [^]cstring) -> [^]u8 {
	if environment == nil {
		return nil
	}
	buffer := util.rz_strbuf_new(nil)
	for i := 0; environment[i] != nil; i += 1 {
		variable := string(environment[i])
		equal := strings.index_byte(variable, '=')
		if equal < 0 {
			continue
		}
		value := cstring(([^]u8)(environment[i])[equal + 1:])
		if strings.index_byte(variable[equal:], '\n') < 0 && strings.index_byte(variable[equal:], '\r') < 0 {
			util.rz_strbuf_appendf(buffer, "setenv=%.*s='%s'\n", c.int(equal), environment[i], value)
			continue
		}
		// A profile has one directive per line.
		digits := util.rz_hex_bin2strdup(([^]u8)(value), c.int(len(value)))
		util.rz_strbuf_appendf(buffer, "setenv=%.*s=:%s\n", c.int(equal), environment[i], cstring(digits))
		util.free(digits)
	}
	return util.rz_strbuf_drain(buffer)
}
