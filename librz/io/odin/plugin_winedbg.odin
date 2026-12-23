// SPDX-FileCopyrightText: 2017-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The memory of a 32-bit Windows program in the debugger of Wine,
// "winedbg://program.exe". Only one can be open.
package rz_io

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import socket "rz:socket/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

@(private = "file")
SCHEME :: "winedbg://"
@(private = "file")
PROMPT :: "Wine-dbg>"

@(private = "file")
START_TIMEOUT_SECONDS :: 1000
@(private = "file")
REPLY_TIMEOUT_SECONDS :: 1000000

// One word is read at a time, so more would take too long.
@(private = "file")
MAX_READ_SIZE :: 128 * 1024

// The registers in the order of PROFILE.
@(private = "file")
Registers :: struct {
	cs, ss, ds, es, fs, gs:             u16,
	eip, esp, ebp, eflags:              u32,
	eax, ebx, ecx, edx, esi, edi:       u32,
}

#assert(size_of(Registers) == 52)

@(private = "file")
PROFILE: cstring : "=PC\teip\n" +
	"=SP\tesp\n" +
	"=BP\tebp\n" +
	"=A0\teax\n" +
	"=A1\tebx\n" +
	"=A2\tecx\n" +
	"=A3\tedx\n" +
	"=A4\tesi\n" +
	"=A5\tedi\n" +
	"=SN\teax\n" +
	"seg\tcs\t.16\t0\t0\n" +
	"seg\tss\t.16\t2\t0\n" +
	"seg\tds\t.16\t4\t0\n" +
	"seg\tes\t.16\t6\t0\n" +
	"seg\tfs\t.16\t8\t0\n" +
	"seg\tgs\t.16\t10\t0\n" +
	"gpr\teip\t.32\t12\t0\n" +
	"gpr\tesp\t.32\t16\t0\n" +
	"gpr\tebp\t.32\t20\t0\n" +
	"gpr\teflags\t.32\t24\t0\n" +
	"gpr\teax\t.32\t28\t0\n" +
	"gpr\tebx\t.32\t32\t0\n" +
	"gpr\tecx\t.32\t36\t0\n" +
	"gpr\tedx\t.32\t40\t0\n" +
	"gpr\tesi\t.32\t44\t0\n" +
	"gpr\tedi\t.32\t48\t0\n" +
	"flg\tflags\t.16\t24\t0\n" +
	"flg\tcf\t.1\t.192\t0\n" +
	"flg\tpf\t.1\t.193\t0\n" +
	"flg\taf\t.1\t.194\t0\n" +
	"flg\tzf\t.1\t.195\t0\n" +
	"flg\tsf\t.1\t.196\t0\n" +
	"flg\ttf\t.1\t.197\t0\n" +
	"flg\tif\t.1\t.198\t0\n" +
	"flg\tdf\t.1\t.199\t0\n" +
	"flg\tof\t.1\t.200\t0\n" +
	"flg\tnt\t.1\t.201\t0\n" +
	"flg\trf\t.1\t.202\t0\n" +
	"flg\tvm\t.1\t.203\t0\n"

// The connection to the debugger, nil if none is open.
@(private = "file")
connection: ^socket.Socket

@(private = "file")
close_connection :: proc "contextless" () {
	socket.rz_socket_free(connection)
	connection = nil
}

// Sends command, unless it is nil, and returns all output before the next prompt.
// Returns nil if the debugger has ended.
@(private = "file")
run_command :: proc "contextless" (command: cstring) -> cstring {
	if command != nil {
		socket.rz_socket_printf(connection, "%s\n", command)
	}
	socket.rz_socket_block_time(connection, true, REPLY_TIMEOUT_SECONDS, 0)
	output: [^]u8
	buffer: [4096]u8 = ---
	for {
		size := socket.rz_socket_read(connection, raw_data(&buffer), len(buffer) - 1)
		if size < 1 {
			util.free(output)
			return nil
		}
		buffer[size] = 0
		output = util.rz_str_append(output, cstring(raw_data(&buffer)))
		// The prompt can be split between two reads.
		prompt := util.strstr(cstring(output), PROMPT) if output != nil else nil
		if prompt != nil {
			([^]u8)(prompt)[0] = 0
			return cstring(output)
		}
	}
}

// word is not changed if it can't be read.
@(private = "file")
read_word :: proc "contextless" (addr: u64, word: ^u32) -> bool {
	command: [32]u8
	util.snprintf(raw_data(&command), size_of(command), "x 0x%llx", addr)
	output := run_command(cstring(raw_data(&command)))
	defer util.free(rawptr(output))
	return output != nil && libc.sscanf(output, "%x", word) == 1
}

@(private = "file")
write_word :: proc "contextless" (addr: u64, word: u32) -> bool {
	command: [64]u8
	util.snprintf(raw_data(&command), size_of(command), "set *0x%llx = 0x%x", addr, word)
	output := run_command(cstring(raw_data(&command)))
	defer util.free(rawptr(output))
	return output != nil
}

// Bytes which can't be read are ff.
@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil || length > MAX_READ_SIZE {
		return -1
	}
	for done: c.size_t = 0; done < length; done += size_of(u32) {
		word := max(u32)
		read_word(io.offset + u64(done), &word)
		intrinsics.mem_copy_non_overlapping(data[done:], &word, int(min(length - done, size_of(word))))
	}
	return c.int(length)
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	for done: c.size_t = 0; done < length; done += size_of(u32) {
		addr := io.offset + u64(done)
		size := min(length - done, size_of(u32))
		// The debugger can only write whole words, so keep the bytes behind the end.
		word: u32
		ok := size == size_of(word) || read_word(addr, &word)
		intrinsics.mem_copy_non_overlapping(&word, data[done:], int(size))
		if !ok || !write_word(addr, word) {
			return c.int(done) if done > 0 else -1
		}
	}
	return c.int(length)
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	close_connection()
	descriptor.data = nil
	// rz_socket_spawn() starts the debugger with it.
	util.rz_sys_cmdf("pkill rz-run")
	return 0
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

// Returns the command which opens the file. Its path is a single argument in
// quotes, where a quote is written as '\''. Returns nil if it has one of the
// characters $, " and `, which are not allowed.
@(private = "file")
new_start_command :: proc "contextless" (path: cstring) -> cstring {
	command: util.String_Buffer
	util.rz_strbuf_init(&command)
	ok := bool(util.rz_strbuf_append(&command, "winedbg '"))
	bytes := ([^]u8)(path)
	for i := 0; ok && bytes[i] != 0; i += 1 {
		switch bytes[i] {
		case '"', '$', '`':
			ok = false
		case '\'':
			ok = bool(util.rz_strbuf_append(&command, "'\\''"))
		case:
			ok = bool(util.rz_strbuf_append_n(&command, bytes[i:], 1))
		}
	}
	if !ok || !util.rz_strbuf_append(&command, "'") {
		util.rz_strbuf_fini(&command)
		return nil
	}
	return cstring(util.rz_strbuf_drain_nofree(&command))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) || connection != nil {
		return nil
	}
	path := after_scheme(uri, SCHEME)
	if !util.rz_file_exists(path) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "winedbg: cannot find file '%s'\n", path)
		return nil
	}
	command := new_start_command(path)
	if command == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"winedbg: refusing to run unsafe command for file '%s'\n",
			path,
		)
		return nil
	}
	connection = socket.rz_socket_new(false)
	is_running := socket.rz_socket_spawn(connection, command, START_TIMEOUT_SECONDS)
	util.free(rawptr(command))
	if !is_running {
		close_connection()
		return nil
	}
	output := run_command(nil)
	if output != nil {
		util.free(rawptr(output))
		libc.fprintf(libc.stderr, "Wine-dbg is ready to go!\n")
		if descriptor := rz_io_desc_new(io, &rz_io_plugin_winedbg, uri, PERM_RWX, connection); descriptor != nil {
			return descriptor
		}
	} else {
		libc.fprintf(libc.stderr, "Can't find the Wine-dbg prompt\n")
	}
	close_connection()
	return nil
}

@(private = "file")
read_registers :: proc "contextless" () -> (registers: Registers) {
	output := run_command("info reg")
	if output == nil {
		return
	}
	defer util.free(rawptr(output))
	line := util.strstr(output, "EIP:")
	if line == nil {
		return
	}
	libc.sscanf(
		line,
		"EIP:%08x ESP:%08x EBP:%08x EFLAGS:%08x",
		&registers.eip,
		&registers.esp,
		&registers.ebp,
		&registers.eflags,
	)
	line = util.strstr(line, "EAX:")
	if line == nil {
		return
	}
	libc.sscanf(
		line,
		"EAX:%08x EBX:%08x ECX:%08x EDX:%08x",
		&registers.eax,
		&registers.ebx,
		&registers.ecx,
		&registers.edx,
	)
	line = util.strstr(line, "ESI:")
	if line != nil {
		libc.sscanf(line, "ESI:%08x EDI:%08x", &registers.esi, &registers.edi)
	}
	return
}

@(private = "file")
print_flags :: proc "contextless" (io: ^Io) {
	registers := read_registers()
	print :: proc "contextless" (io: ^Io, name: cstring, value: u32) {
		io.cb_printf(io.cb_printf_user, "f %s @ 0x%08x\n", name, value)
	}
	print(io, "eip", registers.eip)
	print(io, "esp", registers.esp)
	print(io, "ebp", registers.ebp)
	print(io, "eax", registers.eax)
	print(io, "ebx", registers.ebx)
	print(io, "ecx", registers.ecx)
	print(io, "edx", registers.edx)
	print(io, "esi", registers.esi)
	print(io, "edi", registers.edi)
	print(io, "eflags", registers.eflags)
	print(io, "cs", u32(registers.cs))
	print(io, "ss", u32(registers.ss))
	print(io, "ds", u32(registers.ds))
	print(io, "es", u32(registers.es))
	print(io, "fs", u32(registers.fs))
	print(io, "gs", u32(registers.gs))
}

// Runs a command whose output is not needed.
@(private = "file")
run_silently :: proc "contextless" (command: cstring) {
	util.free(rawptr(run_command(command)))
}

@(private = "file")
run_and_print :: proc "contextless" (io: ^Io, command: cstring) {
	output := run_command(command)
	io.cb_printf(io.cb_printf_user, "%s\n", output)
	util.free(rawptr(output))
}

// Returns a line with the addresses and permissions of each map, nil if there are
// none.
@(private = "file")
list_maps :: proc "contextless" () -> cstring {
	maps := ([^]u8)(run_command("info maps"))
	if maps == nil {
		return nil
	}
	defer util.free(maps)
	list: [^]u8
	line := maps
	for {
		next := split_text(line, '\n')
		if next == nil {
			return cstring(list)
		}
		from, to: u64
		perm: cstring = "r-x"
		if util.strstr(cstring(line), " commit ") != nil {
			if util.strstr(cstring(line), "RW") != nil {
				perm = "rw-"
			}
			libc.sscanf(cstring(line), "%08llx %08llx", &from, &to)
		}
		list = util.rz_str_appendf(list, "0x%08llx - 0x%08llx %s \n", from, to, perm)
		line = next
	}
}

@(private = "file")
system :: proc "c" (io: ^Io, descriptor: ^Descriptor, command: cstring) -> cstring {
	switch {
	case ([^]u8)(command)[0] == 0:
	case has_scheme(command, "?"):
		libc.fprintf(
			libc.stderr,
			"dr  : show registers\n" +
			"dr* : show registers as flags\n" +
			"drp : show reg profile\n" +
			"dr8 : show hexpairs with regstate\n" +
			"ds  : step into\n" +
			"dp  : show process info\n" +
			"dc  : continue\n" +
			"dm  : show maps\n" +
			"pid : show current process id\n",
		)
	case has_scheme(command, "dr8"):
		registers := read_registers()
		hex := ([^]u8)(util.calloc(2, size_of(registers) + 1))
		if hex != nil {
			util.rz_hex_bin2str(([^]u8)(&registers), size_of(registers), hex)
		}
		return cstring(hex)
	case has_scheme(command, "drp"):
		return util.rz_str_dup(PROFILE)
	case has_scheme(command, "dr*"):
		print_flags(io)
	case has_scheme(command, "dr"):
		run_and_print(io, "info reg")
	case has_scheme(command, "db "):
		addr := util.rz_num_get(nil, after_scheme(command, "db "))
		text: [64]u8
		util.snprintf(raw_data(&text), size_of(text), "break *0x%llx", addr if addr != 0 else io.offset)
		run_silently(cstring(raw_data(&text)))
	case has_scheme(command, "ds"):
		run_silently("stepi")
	case has_scheme(command, "dc"):
		run_silently("cont")
	case command == "dp":
		run_and_print(io, "info thread")
	case command == "dm":
		return list_maps()
	case has_scheme(command, "pid"):
		return util.rz_str_newf("%d", descriptor.fd)
	case:
		run_and_print(io, command)
	}
	return nil
}

@(export)
rz_io_plugin_winedbg: Plugin = {
	name    = "winedbg",
	desc    = "Wine-dbg io and debug.io plugin",
	uris    = "winedbg://",
	license = "MIT",
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = seek_process_memory,
	write   = write,
	system  = system,
	isdbg   = true,
}
