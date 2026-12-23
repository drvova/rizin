// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The memory of a process that is debugged by a gdbserver, "gdb://host:port/pid"
// or "gdb:///dev/ttyS0@speed:pid". The data of a descriptor is a ^Gdb, which the
// debug plugin uses too.
package rz_io

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---

	// From subprojects/rzgdb
	gdbr_init :: proc(gdb: ^Gdb, is_server: c.bool) -> c.int ---
	gdbr_set_interrupt :: proc(gdb: ^Gdb, interrupt: ^util.Interrupt) -> c.int ---
	gdbr_cleanup :: proc(gdb: ^Gdb) -> c.int ---
	gdbr_connect :: proc(gdb: ^Gdb, host: cstring, port: c.int) -> c.int ---
	gdbr_disconnect :: proc(gdb: ^Gdb) -> c.int ---
	gdbr_attach :: proc(gdb: ^Gdb, pid: c.int) -> c.int ---
	gdbr_detach :: proc(gdb: ^Gdb) -> c.int ---
	gdbr_detach_pid :: proc(gdb: ^Gdb, pid: c.int) -> c.int ---
	gdbr_lock_enter :: proc(gdb: ^Gdb) -> c.bool ---
	gdbr_lock_leave :: proc(gdb: ^Gdb) ---
	gdbr_invalidate_reg_cache :: proc() ---
	gdbr_read_memory :: proc(gdb: ^Gdb, addr: u64, data: [^]u8, length: c.int) -> c.int ---
	gdbr_write_memory :: proc(gdb: ^Gdb, addr: u64, data: [^]u8, length: u64) -> c.int ---
	gdbr_open_file :: proc(gdb: ^Gdb, path: cstring, flags, mode: c.int) -> c.int ---
	gdbr_pread_file :: proc(gdb: ^Gdb, data: [^]u8, length: u64, offset: u32) -> c.int ---
	gdbr_close_file :: proc(gdb: ^Gdb) -> c.int ---
	gdbr_send_qRcmd :: proc(gdb: ^Gdb, command: cstring, print: util.Printf_Callback, user: rawptr) -> c.int ---
	// Returns an owned path.
	gdbr_exec_file_read :: proc(gdb: ^Gdb, pid: c.int) -> cstring ---
	send_msg :: proc(gdb: ^Gdb, command: cstring) -> c.int ---
	read_packet :: proc(gdb: ^Gdb, is_vcont: c.bool) -> c.int ---
	handle_stop_reason :: proc(gdb: ^Gdb) -> c.int ---
}

@(private = "file")
SCHEME :: "gdb://"

@(private = "file")
MIN_DOWNLOAD_CHUNK :: 64
@(private = "file")
MAX_DOWNLOAD_CHUNK :: 65536

@(private = "file")
MIN_PACKET_SIZE :: 8
@(private = "file")
MIN_PAGE_SIZE :: 64

// O_RDONLY in the protocol
@(private = "file")
OPEN_READ_ONLY :: 0

@(private = "file")
free_connection :: proc "contextless" (gdb: ^Gdb) {
	gdbr_disconnect(gdb)
	gdbr_cleanup(gdb)
	util.free(gdb)
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

@(private = "file")
Address :: struct {
	// Points into the text of the address, like port and pid. Those are nil if they
	// are missing.
	host, port, pid: [^]u8,
}

// Splits text, a device begins with a slash. Returns false if the port of a host
// is missing.
@(private = "file")
split_address :: proc "contextless" (text: [^]u8) -> (address: Address, ok: bool) {
	address.host = text
	if text[0] == '/' {
		address.port = split_text(text, '@')
		address.pid = split_text(address.port if address.port != nil else text, ':')
		return address, true
	}
	address.port = split_text(text, ':')
	if address.port == nil {
		return address, false
	}
	address.pid = split_text(address.port, '/')
	return address, true
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	text: [128]u8
	copy_text(text[:], after_scheme(uri, SCHEME))
	address, ok := split_address(raw_data(&text))
	if !ok {
		libc.fprintf(
			libc.stderr,
			"Invalid debugger URI. Port missing?\nPlease use either\n" +
			" - gdb://host:port[/pid] for a network gdbserver.\n" +
			" - gdb:///dev/DEVICENAME[@speed][:pid] for a serial gdbserver.\n",
		)
		return nil
	}
	pid := libc.atoi(cstring(address.pid)) if address.pid != nil else -1
	port := libc.atoi(cstring(address.port)) if address.port != nil else -1

	gdb := (^Gdb)(util.malloc(size_of(Gdb)))
	if gdbr_init(gdb, false) < 0 {
		util.free(gdb)
		return nil
	}
	gdbr_set_interrupt(gdb, io.interrupt)
	descriptor: ^Descriptor
	if gdbr_connect(gdb, cstring(address.host), port) == 0 {
		if address.pid != nil {
			// The debug plugin does not set the process of the connection.
			gdb.pid = pid
			if gdbr_attach(gdb, pid) < 0 {
				libc.fprintf(libc.stderr, "gdbr: Failed to attach to PID %i\n", pid)
				free_connection(gdb)
				return nil
			}
		} else {
			pid = max(gdb.pid, -1)
		}
		descriptor = rz_io_desc_new(io, &rz_io_plugin_gdb, uri, PERM_RWX, gdb)
	}
	if descriptor == nil {
		libc.fprintf(libc.stderr, "gdb.io.open: Cannot connect to host.\n")
		free_connection(gdb)
		return nil
	}
	descriptor.name = gdbr_exec_file_read(gdb, pid)
	return descriptor
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if io == nil || descriptor == nil || data == nil || length < 1 {
		return -1
	}
	gdb := (^Gdb)(descriptor.data)
	util.memset(data, 0xff, length)
	if gdb == nil || gdb.data == nil || c.int(length) < 1 || io.offset == max(u64) {
		return -1
	}
	return gdbr_read_memory(gdb, io.offset, data, c.int(length))
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	gdb := (^Gdb)(descriptor.data)
	size := int(c.int(length))
	if gdb.data == nil || size < 1 || io.offset == max(u64) {
		return -1
	}
	packet := int(u32(gdb.read_max))
	for done := 0; done < size; done += packet {
		if gdbr_write_memory(gdb, io.offset + u64(done), data[done:], u64(min(size - done, packet))) < 0 {
			return c.int(done) if done > 0 else -1
		}
	}
	return c.int(size)
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	free_connection((^Gdb)(descriptor.data))
	descriptor.data = nil
	util.free(rawptr(descriptor.name))
	descriptor.name = nil
	// The debug plugin still refers to descriptor.data to notice the end of the
	// connection, so keep the descriptor.
	return -1
}

@(private = "file")
get_pid :: proc "c" (descriptor: ^Descriptor) -> c.int {
	gdb := (^Gdb)(descriptor.data)
	return gdb.pid if gdb != nil else -1
}

@(private = "file")
get_tid :: proc "c" (descriptor: ^Descriptor) -> c.int {
	gdb := (^Gdb)(descriptor.data)
	return gdb.tid if gdb != nil else -1
}

@(private = "file")
download :: proc "contextless" (gdb: ^Gdb, remote, local: cstring) -> bool {
	if !util.precondition(gdb != nil && remote != nil && local != nil) {
		return false
	}
	// Create the file or empty it.
	if !util.rz_file_dump(local, nil, 0, false) || gdbr_open_file(gdb, remote, OPEN_READ_ONLY, 0) < 0 {
		return false
	}
	defer gdbr_close_file(gdb)
	chunk := clamp(gdb.stub_features.packet_size / 2, MIN_DOWNLOAD_CHUNK, MAX_DOWNLOAD_CHUNK)
	buffer := ([^]u8)(util.malloc(c.size_t(chunk)))
	if buffer == nil {
		return false
	}
	defer util.free(buffer)
	offset: u32
	for {
		size := gdbr_pread_file(gdb, buffer, u64(chunk), offset)
		if size < 0 || (size > 0 && !util.rz_file_dump(local, buffer, size, true)) {
			return false
		}
		if u32(size) != chunk {
			return true
		}
		offset += chunk
	}
}

@(private = "file")
download_file :: proc "c" (io: ^Io, descriptor: ^Descriptor, remote, local: cstring) -> c.bool {
	if descriptor == nil || descriptor.data == nil {
		return false
	}
	return c.bool(download((^Gdb)(descriptor.data), remote, local))
}

@(private = "file")
HELP: cstring : "Usage: R! <cmd> [args]\n" +
	" R! pid             - show targeted pid\n" +
	" R! pkt s           - send packet 's'\n" +
	" R! rd              - show reverse debugging availability\n" +
	" R! dsb             - step backwards\n" +
	" R! dcb             - continue backwards\n" +
	" R! monitor cmd     - hex-encode monitor command and pass to target interpreter\n" +
	" R! detach [pid]    - detach from remote/detach specific pid\n" +
	" R! inv.reg         - invalidate reg cache\n" +
	" R! pktsz           - get max packet size used\n" +
	" R! pktsz bytes     - set max. packet size as 'bytes' bytes\n" +
	" R! exec_file [pid] - get file which was executed for current/specified pid\n" +
	" R! download_file remote local - download remote file to local path\n"

@(private = "file")
is_digit :: #force_inline proc "contextless" (char: u8) -> bool {
	return char >= '0' && char <= '9'
}

@(private = "file")
is_space :: #force_inline proc "contextless" (char: u8) -> bool {
	return char == ' ' || (char >= '\t' && char <= '\r')
}

@(private = "file")
parse_unsigned :: proc "contextless" (text: cstring) -> u32 {
	return u32(libc.strtoul(text, nil, 10))
}

// Returns the number if arguments are exactly one space and a number.
@(private = "file")
number_argument :: proc "contextless" (arguments: [^]u8) -> (number: c.int, ok: bool) {
	if !is_space(arguments[0]) || !is_digit(arguments[1]) {
		return 0, false
	}
	return libc.atoi(cstring(arguments)), true
}

@(private = "file")
command_download :: proc "contextless" (gdb: ^Gdb, command: cstring) -> cstring {
	count: c.int
	arguments := util.rz_str_argv(command, &count)
	defer util.rz_str_argv_free(arguments)
	ok := arguments != nil && count == 3 && download(gdb, arguments[1], arguments[2])
	return util.rz_str_dup("1" if ok else "0")
}

@(private = "file")
command_packet_size :: proc "contextless" (io: ^Io, gdb: ^Gdb, arguments: cstring) {
	text := util.rz_str_trim_head_ro(arguments)
	if !is_digit(([^]u8)(text)[0]) {
		io.cb_printf(io.cb_printf_user, "packet size: %u bytes\n", gdb.stub_features.packet_size)
	} else if size := parse_unsigned(text); size != 0 {
		gdb.stub_features.packet_size = max(size, MIN_PACKET_SIZE)
	}
}

@(private = "file")
command_detach :: proc "contextless" (gdb: ^Gdb, arguments: cstring) {
	pid: c.int
	if is_space(([^]u8)(arguments)[0]) && bool(gdb.stub_features.multiprocess) {
		pid = c.int(parse_unsigned(util.rz_str_trim_head_ro(arguments)))
	}
	result := gdbr_detach_pid(gdb, pid) if pid != 0 else gdbr_detach(gdb)
	libc.fprintf(libc.stderr, "%d\n", c.int(result >= 0))
}

// Sends packet and receives the reply to gdb.data. The caller holds the lock.
@(private = "file")
exchange :: proc "contextless" (gdb: ^Gdb, packet: cstring) -> bool {
	if send_msg(gdb, packet) < 0 {
		return false
	}
	read_packet(gdb, false)
	gdb.data[gdb.data_length] = 0
	return true
}

@(private = "file")
command_packet :: proc "contextless" (io: ^Io, gdb: ^Gdb, packet: cstring) {
	if bool(gdbr_lock_enter(gdb)) && exchange(gdb, packet) {
		io.cb_printf(io.cb_printf_user, "reply:\n%s\n", gdb.data)
		if !gdb.no_ack {
			libc.fprintf(libc.stderr, "[waiting for ack]\n")
		}
	}
	// It counts how often it was entered even if that fails.
	gdbr_lock_leave(gdb)
}

// Runs the process backwards.
@(private = "file")
command_reverse :: proc "contextless" (gdb: ^Gdb, packet: cstring) {
	if bool(gdbr_lock_enter(gdb)) && exchange(gdb, packet) {
		if !gdb.no_ack {
			libc.fprintf(libc.stderr, "[waiting for ack]\n")
		} else {
			handle_stop_reason(gdb)
			if !gdb.stop_reason.is_valid {
				libc.fprintf(
					libc.stderr,
					"Thread (%d) stopped for an invalid reason: %d\n",
					gdb.stop_reason.thread.tid,
					gdb.stop_reason.reason,
				)
			}
		}
		gdbr_invalidate_reg_cache()
	}
	gdbr_lock_leave(gdb)
}

@(private = "file")
command_reverse_support :: proc "contextless" (io: ^Io, gdb: ^Gdb) {
	json := util.pj_new()
	util.pj_o(json)
	util.pj_kb(json, "reverse-continue", gdb.stub_features.reverse_continue)
	util.pj_kb(json, "reverse-step", gdb.stub_features.reverse_step)
	util.pj_end(json)
	io.cb_printf(io.cb_printf_user, "%s\n", util.pj_string(json))
	util.pj_free(json)
}

@(private = "file")
command_exec_file :: proc "contextless" (io: ^Io, gdb: ^Gdb, arguments: cstring) -> cstring {
	pid: c.int
	if text := ([^]u8)(arguments); is_space(text[0]) {
		for is_space(text[0]) {
			text = text[1:]
		}
		pid = libc.atoi(cstring(text)) if is_digit(text[0]) else 0
	}
	path := gdbr_exec_file_read(gdb, pid)
	if path != nil {
		io.cb_printf(io.cb_printf_user, "%s\n", path)
	}
	return path
}

@(private = "file")
system :: proc "c" (io: ^Io, descriptor: ^Descriptor, command: cstring) -> cstring {
	if descriptor == nil || descriptor.data == nil {
		return nil
	}
	gdb := (^Gdb)(descriptor.data)
	text := ([^]u8)(command)
	switch {
	case text[0] == 0:
	case text[0] == '?', command == "help":
		libc.fprintf(libc.stderr, "%s", HELP)
	case has_scheme(command, "download_file"):
		return command_download(gdb, command)
	case has_scheme(command, "pktsz"):
		command_packet_size(io, gdb, after_scheme(command, "pktsz"))
	case has_scheme(command, "detach"):
		command_detach(gdb, after_scheme(command, "detach"))
	case has_scheme(command, "pkt "):
		command_packet(io, gdb, after_scheme(command, "pkt "))
	case has_scheme(command, "rd"):
		command_reverse_support(io, gdb)
	case has_scheme(command, "dsb"):
		if gdb.stub_features.reverse_step {
			command_reverse(gdb, "bs")
		} else {
			libc.fprintf(
				libc.stderr,
				"Stepping backwards is not supported in this gdbserver implementation\n",
			)
		}
	case has_scheme(command, "dcb"):
		if gdb.stub_features.reverse_continue {
			command_reverse(gdb, "bc")
		} else {
			libc.fprintf(
				libc.stderr,
				"Continue backwards is not supported in this gdbserver implementation\n",
			)
		}
	case has_scheme(command, "pid"):
		if text[len("pid")] == 0 {
			io.cb_printf(io.cb_printf_user, "%d\n", gdb.pid)
		}
		return util.rz_str_newf("%d", gdb.pid)
	case has_scheme(command, "monitor"):
		monitor_command: cstring = "help"
		if is_space(text[len("monitor")]) {
			monitor_command = cstring(text[len("monitor "):])
		}
		if gdbr_send_qRcmd(gdb, monitor_command, io.cb_printf, io.cb_printf_user) < 0 {
			libc.fprintf(libc.stderr, "remote error\n")
		}
	case has_scheme(command, "inv.reg"):
		gdbr_invalidate_reg_cache()
	case has_scheme(command, "exec_file"):
		return command_exec_file(io, gdb, after_scheme(command, "exec_file"))
	// The following commands are only for the debug plugin.
	case has_scheme(command, "retries"):
		if number, ok := number_argument(text[len("retries"):]); !ok {
			io.cb_printf(io.cb_printf_user, "num_retries: %d\n", gdb.num_retries)
		} else if number >= 1 {
			gdb.num_retries = number
		}
	case has_scheme(command, "page_size"):
		if number, ok := number_argument(text[len("page_size"):]); !ok {
			io.cb_printf(io.cb_printf_user, "page size: %d byte(s)\n", gdb.page_size)
		} else if number >= MIN_PAGE_SIZE {
			gdb.page_size = number
		}
	case command == "baddr":
		gdb.get_base = true
	case:
		libc.fprintf(libc.stderr, "Try: 'R! ?'\n")
	}
	return nil
}

@(export)
rz_io_plugin_gdb: Plugin = {
	name          = "gdb",
	license       = "LGPL3",
	desc          = "Attach to gdbserver instance",
	uris          = "gdb://",
	open          = open,
	close         = close,
	read          = read,
	write         = write,
	check         = check,
	lseek         = seek_process_memory,
	system        = system,
	getpid        = get_pid,
	gettid        = get_tid,
	download_file = download_file,
	isdbg         = true,
}
