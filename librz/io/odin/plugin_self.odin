// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The memory of this process, "self://".
package rz_io

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("the list of the maps of this process was only ported for Linux")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
	rz_io_desc_free :: proc(descriptor: ^Descriptor) ---
}

@(private = "file")
SCHEME :: "self://"

// The longest line of the list of maps. Longer paths are cut.
@(private = "file")
LINE_SIZE :: 1024

@(private = "file")
Section :: struct {
	// Owned
	name: cstring,
	from: u64,
	to:   u64,
	perm: c.int,
}

@(private = "file")
Self :: struct {
	sections: [^]Section,
	count:    int,
	capacity: int,
}

@(private = "file")
add_section :: proc "contextless" (self: ^Self, section: Section) -> bool {
	if self.count == self.capacity {
		capacity := max(self.capacity * 2, 64)
		sections := ([^]Section)(util.realloc(self.sections, c.size_t(capacity * size_of(Section))))
		if sections == nil {
			return false
		}
		self.sections = sections
		self.capacity = capacity
	}
	self.sections[self.count] = section
	self.count += 1
	return true
}

@(private = "file")
free_self :: proc "contextless" (self: ^Self) {
	for section in self.sections[:self.count] {
		util.free(rawptr(section.name))
	}
	util.free(self.sections)
	util.free(self)
}

// Cuts the first field from line, which can begin with spaces.
@(private = "file")
next_field :: proc "contextless" (line: ^string) -> string {
	start := 0
	for start < len(line) && line[start] == ' ' {
		start += 1
	}
	end := start
	for end < len(line) && line[end] != ' ' {
		end += 1
	}
	field := line[start:end]
	line^ = line[end:]
	return field
}

// Cuts a hexadecimal number from text.
@(private = "file")
next_address :: proc "contextless" (text: ^string) -> (addr: u64) {
	size := 0
	loop: for size < len(text) {
		char := text[size]
		switch char {
		case '0' ..= '9':
			addr = addr << 4 | u64(char - '0')
		case 'a' ..= 'f':
			addr = addr << 4 | u64(char - 'a' + 10)
		case:
			break loop
		}
		size += 1
	}
	text^ = text[size:]
	return
}

// Parses a line like "7f00-8000 r-xp 00000000 08:01 1234   /lib/libc.so".
@(private = "file")
parse_section :: proc "contextless" (line: string) -> (section: Section, ok: bool) {
	rest := line
	range := next_field(&rest)
	perms := next_field(&rest)
	if len(perms) == 0 {
		return {}, false
	}
	section.from = next_address(&range)
	if len(range) > 0 && range[0] == '-' {
		range = range[1:]
		section.to = next_address(&range)
	}
	for i in 0 ..< len(perms) {
		switch perms[i] {
		case 'r':
			section.perm |= PERM_R
		case 'w':
			section.perm |= PERM_W
		case 'x':
			section.perm |= PERM_X
		}
	}
	// Offset, device and inode
	for _ in 0 ..< 3 {
		next_field(&rest)
	}
	for len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	section.name = util.rz_str_ndup(raw_data(rest), len(rest))
	return section, true
}

@(private = "file")
read_sections :: proc "contextless" (self: ^Self) -> bool {
	file := util.rz_sys_fopen("/proc/self/maps", "r")
	if file == nil {
		return false
	}
	defer libc.fclose(file)
	line: [LINE_SIZE]u8 = ---
	for libc.fgets(raw_data(&line), size_of(line), file) != nil {
		text := string(cstring(raw_data(&line)))
		if len(text) > 0 && text[len(text) - 1] == '\n' {
			text = text[:len(text) - 1]
		} else {
			// The rest of a long path is not another line.
			for {
				char := libc.fgetc(file)
				if char == '\n' || char == libc.EOF {
					break
				}
			}
		}
		section := parse_section(text) or_continue
		if !add_section(self, section) {
			util.free(rawptr(section.name))
		}
	}
	return true
}

// Returns up to length bytes at the offset of io which have the permission.
@(private = "file")
memory_at_offset :: proc "contextless" (io: ^Io, self: ^Self, length: c.size_t, perm: c.int) -> (part: []u8, ok: bool) {
	if self == nil {
		return nil, false
	}
	for section in self.sections[:self.count] {
		if io.offset >= section.from && io.offset < section.to {
			if section.perm & perm == 0 {
				return nil, false
			}
			size := min(u64(length), section.to - io.offset, u64(max(c.int)))
			return ([^]u8)(uintptr(io.offset))[:int(size)], true
		}
	}
	return nil, false
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	part, _ := memory_at_offset(io, (^Self)(descriptor.data), length, PERM_R)
	copy(data[:len(part)], part)
	return c.int(len(part))
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor.perm & PERM_W == 0 {
		return -1
	}
	part, ok := memory_at_offset(io, (^Self)(descriptor.data), length, PERM_W)
	if !ok {
		return -1
	}
	copy(part, data[:len(part)])
	return c.int(len(part))
}

@(private = "file")
seek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	return seek_memory(io, offset, whence, max(u64))
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	self := (^Self)(util.calloc(1, size_of(Self)))
	if self == nil {
		return nil
	}
	descriptor := rz_io_desc_new(io, &rz_io_plugin_self, uri, perm, self)
	if descriptor == nil {
		free_self(self)
		return nil
	}
	io.va = 1
	if !read_sections(self) {
		free_self(self)
		rz_io_desc_free(descriptor)
		return nil
	}
	return descriptor
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor.data == nil {
		return -1
	}
	free_self((^Self)(descriptor.data))
	descriptor.data = nil
	return 0
}

@(private = "file")
MAX_ARGUMENTS :: 5

// Any function: the ones with fewer parameters ignore the other arguments.
@(private = "file")
Callable :: proc "c" (a, b, c, d, e: uint) -> uint

// Calls a function of this process, given by its name or address.
@(private = "file")
command_call :: proc "contextless" (command: cstring) {
	words := ([^]u8)(util.rz_str_dup(command))
	defer util.free(words)
	count := util.rz_str_word_set0(words)
	if count == 0 {
		libc.fprintf(libc.stderr, "Usage: R! call [fcnptr] [a0] [a1] ...\n")
		return
	}
	callable: Callable
	if name := util.rz_str_word_get0(cstring(words), 0); name != nil {
		library := util.rz_sys_dlopen(nil)
		callable = (Callable)(util.rz_sys_dlsym(library, name))
		if callable == nil {
			callable = (Callable)(rawptr(uintptr(util.rz_num_math_ut64(nil, name))))
		}
		util.rz_sys_dlclose(library)
	}
	result: uint
	if count < 1 || count - 1 > MAX_ARGUMENTS {
		libc.fprintf(libc.stderr, "Unsupported number of arguments in call\n")
	} else if callable == nil {
		libc.fprintf(libc.stderr, "No callback defined\n")
	} else {
		arguments: [MAX_ARGUMENTS]uint
		for i in 1 ..< count {
			arguments[i - 1] = uint(util.rz_num_math_ut64(nil, util.rz_str_word_get0(cstring(words), i)))
		}
		result = callable(expand_values(arguments))
	}
	libc.fprintf(libc.stderr, "RES %lld\n", i64(result))
}

// This may stop the process if nothing handles the signal.
@(private = "file")
handle_alarm :: proc "c" (signal: c.int) {
	posix.kill(posix.getpid(), .SIGUSR1)
}

@(private = "file")
command_alarm :: proc "contextless" (seconds: c.int) {
	if seconds < 0 {
		libc.fprintf(libc.stderr, "Invalid number of seconds\n")
		return
	}
	timer: posix.itimerval
	timer.it_value.tv_sec = posix.time_t(seconds)
	util.rz_sys_signal(c.int(posix.Signal.SIGALRM), handle_alarm)
	posix.setitimer(.REAL, &timer, nil)
}

// The symbol only exists in MAME.
@(private = "file")
command_mame :: proc "contextless" () {
	library := util.rz_sys_dlopen(nil)
	if util.rz_sys_dlsym(library, "_ZN12device_debug2goEj") != nil {
		libc.fprintf(libc.stderr, "TODO: No MAME IO implemented yet\n")
	} else {
		libc.fprintf(libc.stderr, "This process is not a MAME!")
	}
	util.rz_sys_dlclose(library)
}

@(private = "file")
system :: proc "c" (io: ^Io, descriptor: ^Descriptor, command: cstring) -> cstring {
	self := (^Self)(descriptor.data)
	switch {
	case self == nil:
	case command == "pid":
		return util.rz_str_newf("%d", c.int(posix.getpid()))
	case has_scheme(command, "pid"):
	case has_scheme(command, "kill"):
		posix.kill(posix.getpid(), .SIGKILL)
	case has_scheme(command, "call "):
		command_call(after_scheme(command, "call "))
	case has_scheme(command, "alarm "):
		command_alarm(libc.atoi(after_scheme(command, "alarm ")))
	case has_scheme(command, "dlsym "):
		symbol := after_scheme(command, "dlsym ")
		library := util.rz_sys_dlopen(nil)
		addr := uintptr(util.rz_sys_dlsym(library, symbol))
		libc.fprintf(libc.stderr, "(%s) 0x%08llx\n", symbol, u64(addr))
		util.rz_sys_dlclose(library)
	case command == "mameio":
		command_mame()
	case command == "maps":
		for section in self.sections[:self.count] {
			libc.fprintf(
				libc.stderr,
				"0x%08llx - 0x%08llx %s %s\n",
				section.from,
				section.to,
				util.rz_str_rwx_i(section.perm),
				section.name,
			)
		}
	case:
		libc.fprintf(
			libc.stderr,
			"Usage: R! <cmd> [args]\n" +
			" R! pid               show getpid()\n" +
			" R! maps              show map regions\n" +
			" R! kill              commit suicide\n" +
			" R! alarm [secs]      setup alarm signal to raise rizin prompt\n" +
			" R! dlsym [sym]       dlopen\n" +
			" R! call [sym] [...]  nativelly call a function\n" +
			" R! mameio            enter mame IO mode\n",
		)
	}
	return nil
}

when DEBUGGER {
	@(export)
	rz_io_plugin_self: Plugin = {
		name    = "self",
		desc    = "Read memory from self",
		uris    = "self://",
		license = "LGPL3",
		open    = open,
		close   = close,
		read    = read,
		check   = check,
		lseek   = seek,
		system  = system,
		write   = write,
	}
} else {
	@(export)
	rz_io_plugin_self: Plugin = {
		name = "self",
		desc = "read memory from myself using 'self://' (UNSUPPORTED)",
	}
}
