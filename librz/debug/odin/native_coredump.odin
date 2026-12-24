#+build linux amd64
// SPDX-FileCopyrightText: 2016 Oscar Salvador <osalvador.vilardaga@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Writes a core dump of the process like the kernel does: the ELF header, the
// program headers, the notes and the content of the maps. /proc/<pid>/coredump_filter
// selects the maps.
package rz_debug

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	perror :: proc(prefix: cstring) ---
	rz_debug_map_sync :: proc(debug: ^Debug) -> c.bool ---
}

// The kinds of maps in /proc/<pid>/coredump_filter, see core(5).
@(private = "file")
Core_Filter_Flag :: enum {
	Anonymous_Private,
	Anonymous_Shared,
	File_Private,
	File_Shared,
	Elf_Headers,
	Huge_Private,
	Huge_Shared,
}
@(private = "file")
Core_Filter :: distinct bit_set[Core_Filter_Flag;u8]

// The default of the kernel, for old ones that have no such file.
@(private = "file")
DEFAULT_FILTER :: Core_Filter{.Anonymous_Private, .Anonymous_Shared, .Elf_Headers, .Huge_Private}

// The VmFlags in /proc/<pid>/smaps which matter for core dumps.
@(private = "file")
Vm_Flag :: enum {
	Shared,
	Io,
	Dont_Dump,
	Huge,
}
@(private = "file")
Vm_Flags :: distinct bit_set[Vm_Flag;u8]

// More than the registers of any CPU need
@(private = "file")
MAX_EXTENDED_STATE_SIZE :: 0x10000

// Mirrors PN_XNUM. The real number of program headers is in a section header
// if there are at least that many.
@(private = "file")
EXTENDED_COUNT :: 0xffff

@(private = "file")
Core_Process :: struct {
	info:   Core_Process_Info,
	filter: Core_Filter,
}

@(private = "file")
Core_Map :: struct {
	start, end:     u64,
	offset:         u64,
	perm:           u8,
	is_anonymous:   bool,
	is_kernel:      bool,
	is_file_backed: bool,
	is_shared:      bool,
	is_dumped:      bool,
	// Borrowed from Debug.maps, "" for maps without a name.
	name:           string,
}

// The part of a map in /proc/<pid>/smaps.
@(private = "file")
Smaps_Entry :: struct {
	has_anonymous_pages: bool,
	has_flags:           bool,
	flags:               Vm_Flags,
}

@(private = "file")
has_prefix :: #force_inline proc "contextless" (text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

@(private = "file")
has_suffix :: #force_inline proc "contextless" (text, suffix: string) -> bool {
	return len(text) >= len(suffix) && text[len(text) - len(suffix):] == suffix
}

@(private = "file")
round_up_to_4 :: #force_inline proc "contextless" (size: int) -> int {
	return (size + 3) &~ 3
}

// The arguments are separated by NULs. There is none at the end if the process
// has changed its title.
@(private = "file")
copy_arguments :: proc "contextless" (target: []u8, arguments: []u8) {
	length := len(arguments)
	if length > 0 && arguments[length - 1] == 0 {
		length -= 1
	}
	length = min(length, len(target) - 1)
	for i in 0 ..< length {
		target[i] = arguments[i] if arguments[i] != 0 else ' '
	}
}

// The states of processes in the order of their numbers, see fill_psinfo() in
// fs/binfmt_elf.c of the kernel. A stopped process that is traced has the state
// 't', which old kernels report as 'T'.
@(private = "file")
process_state_number :: proc "contextless" (state: u8) -> u8 {
	names := "RSDTZW"
	for name, i in transmute([]u8)names {
		if name == (state if state != 't' else 'T') {
			return u8(i)
		}
	}
	return 0
}

// Skips count fields of /proc/<pid>/stat.
@(private = "file")
skip_fields :: proc "contextless" (fields: ^string, count: int) {
	for _ in 0 ..< count {
		take_procfs_word(fields)
	}
}

@(private = "file")
take_field :: proc "contextless" (fields: ^string, $T: typeid) -> T {
	number, _ := take_procfs_number(fields, 10)
	return T(number)
}

@(private = "file")
read_core_process :: proc "contextless" (pid: c.int) -> (process: Core_Process, ok: bool) {
	info := &process.info
	stat := slurp_process_file(pid, "stat")
	defer util.free(raw_data(stat))
	if stat == nil {
		return
	}
	fields := stat_fields(string(stat))
	if state := take_procfs_word(&fields); len(state) > 0 {
		info.sname = state[0]
	}
	info.pid = pid
	info.ppid = take_field(&fields, c.int)
	info.pgrp = take_field(&fields, c.int)
	info.sid = take_field(&fields, c.int)
	// tty_nr and tpgid
	skip_fields(&fields, 2)
	info.flag = u64(take_field(&fields, u32))
	// From minflt to priority
	skip_fields(&fields, 9)
	info.nice = i8(take_field(&fields, i64))
	if take_field(&fields, i64) < 1 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "number of threads is < 1\n")
		return
	}
	info.zomb = 1 if info.sname == 'Z' else 0
	info.state = process_state_number(info.sname)

	status := slurp_process_file(pid, "status")
	defer util.free(raw_data(status))
	if status == nil {
		return
	}
	info.uid = u32(status_number(string(status), "Uid:"))
	info.gid = u32(status_number(string(status), "Gid:"))

	process.filter = DEFAULT_FILTER
	filter := slurp_process_file(pid, "coredump_filter")
	defer util.free(raw_data(filter))
	filter_text := string(filter)
	if flags, found := take_procfs_number(&filter_text, 16); found {
		process.filter = transmute(Core_Filter)u8(flags & 0xff)
	}

	arguments := slurp_process_file(pid, "cmdline")
	defer util.free(raw_data(arguments))
	if arguments == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "buffer NULL\n")
		return
	}
	name := util.rz_file_basename(cstring(raw_data(arguments)))
	libc.strncpy(raw_data(&info.fname), name, len(info.fname) - 1)
	copy_arguments(info.args[:], arguments)
	return process, true
}

@(private = "file")
parse_vm_flags :: proc "contextless" (value: string) -> (flags: Vm_Flags) {
	rest := value
	for name := take_procfs_word(&rest); name != ""; name = take_procfs_word(&rest) {
		switch name {
		case "sh":
			flags += {.Shared}
		case "io":
			flags += {.Io}
		case "dd":
			flags += {.Dont_Dump}
		case "ht":
			flags += {.Huge}
		}
	}
	return
}

// Finds the map in the rest of /proc/<pid>/smaps, from which it removes this
// entry and those before. The maps have to be requested in their order, the rest
// does not change if there is no such map.
@(private = "file")
find_smaps_entry :: proc "contextless" (smaps: ^string, start, end: u64) -> (entry: Smaps_Entry) {
	rest := smaps^
	is_found := false
	for line in next_procfs_line(&rest) {
		if len(line) == 0 {
			continue
		}
		// The names of the fields start with capital letters, addresses do not.
		if line[0] < 'A' || line[0] > 'Z' {
			if is_found {
				return
			}
			header := line
			first, has_start := take_procfs_number(&header, 16)
			if !has_start || first < start || len(header) == 0 {
				continue
			}
			if first > start {
				return
			}
			header = header[1:]
			last, _ := take_procfs_number(&header, 16)
			is_found = last == end
			if is_found {
				smaps^ = rest
			}
			continue
		}
		if !is_found {
			continue
		}
		smaps^ = rest
		if value, found := status_field(line, "Anonymous:"); found {
			entry.has_anonymous_pages = len(value) > 0 && value[0] != '0'
		}
		if value, found := status_field(line, "VmFlags:"); found {
			entry.has_flags = true
			entry.flags = parse_vm_flags(value)
			return
		}
	}
	return
}

@(private = "file")
is_kernel_name :: proc "contextless" (name: string) -> bool {
	switch name {
	case "[vdso]", "[vsyscall]", "[vvar]", "[heap]", "[vectors]":
		return true
	}
	return has_prefix(name, "[stack")
}

@(private = "file")
is_map_dumped :: proc "contextless" (core_map: Core_Map, smaps: Smaps_Entry, filter: Core_Filter) -> bool {
	if core_map.perm & (io.PERM_R | io.PERM_W) == 0 {
		return false
	}
	if core_map.is_file_backed && filter & {.File_Private, .File_Shared} != {} {
		return true
	}
	if smaps.flags & {.Dont_Dump, .Io} != {} {
		return false
	}
	if core_map.is_kernel {
		return true
	}
	if .Huge in smaps.flags && (.Huge_Shared in filter || .Huge_Private in filter && core_map.is_anonymous) {
		return true
	}
	// Old kernels have no VmFlags.
	if .Shared in smaps.flags if smaps.has_flags else core_map.is_shared {
		return filter & {.Anonymous_Shared, .Huge_Shared} != {}
	}
	return core_map.is_anonymous && filter & {.Anonymous_Private, .Huge_Private} != {}
}

// Returns the maps of the process and prints them. The caller has to free them.
@(private = "file")
read_core_maps :: proc "contextless" (debug: ^Debug, filter: Core_Filter) -> []Core_Map {
	content := slurp_process_file(debug.pid, "smaps")
	if content == nil {
		return nil
	}
	defer util.free(raw_data(content))
	if !rz_debug_map_sync(debug) || debug.maps == nil || debug.maps.length == 0 {
		return nil
	}
	count := int(debug.maps.length)
	data := ([^]Core_Map)(util.calloc(uint(count), size_of(Core_Map)))
	if data == nil {
		return nil
	}
	maps := data[:count]
	smaps := string(content)
	node := first_node(debug.maps)
	for &core_map in maps {
		source := next_value(&node, ^Debug_Map) or_break
		core_map = {
			start     = source.addr,
			end       = source.addr_end,
			offset    = source.offset,
			perm      = u8(source.perm),
			is_shared = bool(source.shared),
		}
		// The names of those without one, see native_maps()
		if name := string(source.name); !has_prefix(name, "unk") {
			core_map.name = name
		}
		entry := find_smaps_entry(&smaps, core_map.start, core_map.end)
		is_deleted := false
		if is_kernel_name(core_map.name) {
			core_map.is_kernel = true
			core_map.is_anonymous = true
		} else {
			is_deleted = !entry.has_anonymous_pages && has_suffix(core_map.name, "(deleted)")
			core_map.is_anonymous = entry.has_anonymous_pages || is_deleted
		}
		// Names like [vvar_vclock] and [anon:name] are not files.
		core_map.is_file_backed = core_map.name != "" && core_map.name[0] != '[' && !is_deleted
		core_map.is_dumped = is_map_dumped(core_map, entry, filter)
		cons.rz_cons_printf(
			debug.cons,
			"%08lx-%08lx - anonymous: %d, kernel_mapping: %d, file_backed: %d, dumpeable: %d\n",
			core_map.start,
			core_map.end,
			c.int(core_map.is_anonymous),
			c.int(core_map.is_kernel),
			c.int(core_map.is_file_backed),
			c.int(core_map.is_dumped),
		)
	}
	return maps
}

// Collects notes in a buffer. The first pass, where data is nil, only counts the
// size.
@(private = "file")
Note_Writer :: struct {
	data: [^]u8,
	size: int,
}

// Appends a note with uninitialized content, which the caller has to fill.
@(private = "file")
append_note :: proc "contextless" (writer: ^Note_Writer, type: u32, size: int, name: string = "CORE\x00") -> [^]u8 {
	start := writer.size
	content := start + size_of(Elf_Note_Header) + round_up_to_4(len(name))
	writer.size = content + round_up_to_4(size)
	if writer.data == nil {
		return nil
	}
	header := Elf_Note_Header{u32(len(name)), u32(size), type}
	intrinsics.mem_copy_non_overlapping(writer.data[start:], &header, size_of(header))
	intrinsics.mem_copy_non_overlapping(writer.data[start + size_of(header):], raw_data(name), len(name))
	return writer.data[content:]
}

@(private = "file")
append_note_value :: proc "contextless" (writer: ^Note_Writer, type: u32, value: ^$T) {
	if target := append_note(writer, type, size_of(T)); target != nil {
		intrinsics.mem_copy_non_overlapping(target, value, size_of(T))
	}
}

// The count, the page size, then the start, the end and the offset of each map,
// and the names at the end.
@(private = "file")
append_file_note :: proc "contextless" (writer: ^Note_Writer, maps: []Core_Map) {
	count, names_size := 0, 0
	for core_map in maps {
		if core_map.is_file_backed {
			count += 1
			names_size += len(core_map.name) + 1
		}
	}
	names_offset := (2 + 3 * count) * size_of(u64)
	target := append_note(writer, NT_FILE, names_offset + names_size)
	if target == nil {
		return
	}
	// The offsets are in bytes, that is, the size of a page is 1.
	header := [2]u64{u64(count), 1}
	intrinsics.mem_copy_non_overlapping(target, &header, size_of(header))
	ranges := target[size_of(header):]
	names := target[names_offset:]
	for core_map in maps {
		if !core_map.is_file_backed {
			continue
		}
		range := [3]u64{core_map.start, core_map.end, core_map.offset}
		intrinsics.mem_copy_non_overlapping(ranges, &range, size_of(range))
		ranges = ranges[size_of(range):]
		intrinsics.mem_copy_non_overlapping(names, raw_data(core_map.name), len(core_map.name))
		names = names[len(core_map.name) + 1:]
	}
}

@(private = "file")
ticks_to_time :: proc "contextless" (ticks: u64) -> posix.timeval {
	per_second := u64(posix.sysconf(._CLK_TCK))
	return {
		tv_sec = posix.time_t(ticks / per_second),
		tv_usec = posix.suseconds_t(ticks % per_second * 1_000_000 / per_second),
	}
}

@(private = "file")
read_signal_set :: proc "contextless" (status, name: string) -> (signals: u64, ok: bool) {
	value := status_field(status, name) or_return
	return take_procfs_number(&value, 16)
}

@(private = "file")
read_thread_status :: proc "contextless" (
	debug: ^Debug,
	process: ^Core_Process_Info,
	tid, signal: c.int,
) -> (
	thread: Core_Thread_Status,
	ok: bool,
) {
	path: [64]u8
	libc.snprintf(raw_data(&path), len(path), "task/%d/stat", tid)
	stat := slurp_process_file(process.pid, cstring(raw_data(&path)))
	defer util.free(raw_data(stat))
	if stat == nil {
		return
	}
	libc.snprintf(raw_data(&path), len(path), "task/%d/status", tid)
	status := slurp_process_file(process.pid, cstring(raw_data(&path)))
	defer util.free(raw_data(status))
	if status == nil {
		return
	}

	thread.signo = signal
	thread.cursig = i16(signal)
	thread.sigpend = read_signal_set(string(status), "SigPnd:") or_return
	thread.sighold = read_signal_set(string(status), "SigBlk:") or_return
	thread.pid = tid
	thread.ppid = process.ppid
	thread.pgrp = process.pgrp
	thread.sid = process.sid
	fields := stat_fields(string(stat))
	// From state to cmajflt
	skip_fields(&fields, 11)
	thread.utime = ticks_to_time(take_field(&fields, u64))
	thread.stime = ticks_to_time(take_field(&fields, u64))
	thread.cutime = ticks_to_time(take_field(&fields, u64))
	thread.cstime = ticks_to_time(take_field(&fields, u64))
	if native_ptrace(debug, PTRACE_GETREGS, tid, data = &thread.registers) < 0 {
		perror("PTRACE_GETREGS")
		return
	}
	return thread, true
}

@(private = "file")
append_thread_notes :: proc "contextless" (
	debug: ^Debug,
	writer: ^Note_Writer,
	process: ^Core_Process_Info,
	tid: c.int,
	extended_state_size: int,
) -> bool {
	signal: Signal_Info
	thread: Core_Thread_Status
	float_registers: User_Float_Registers
	if writer.data != nil {
		is_stopped: bool
		signal, is_stopped = native_signal_info(debug, tid)
		if !is_stopped || signal.signo == 0 {
			perror("PTRACE_GETSIGINFO")
			return false
		}
		thread = read_thread_status(debug, process, tid, signal.signo) or_return
		if native_ptrace(debug, PTRACE_GETFPREGS, tid, data = &float_registers) < 0 {
			perror("PTRACE_GETFPREGS")
			return false
		}
	}
	append_note_value(writer, NT_PRSTATUS, &thread)
	append_note_value(writer, NT_FPREGSET, &float_registers)
	append_note_value(writer, NT_SIGINFO, &signal)
	if extended_state_size == 0 {
		return true
	}
	target := append_note(writer, NT_X86_XSTATE, extended_state_size, "LINUX\x00")
	if target == nil {
		return true
	}
	state := Io_Vector{target, uint(extended_state_size)}
	return read_native_extended_state(debug, tid, &state)
}

@(private = "file")
append_notes :: proc "contextless" (
	debug: ^Debug,
	writer: ^Note_Writer,
	process: ^Core_Process_Info,
	threads: ^util.List,
	auxiliary_values: []u8,
	maps: []Core_Map,
	extended_state_size: int,
) -> bool {
	append_note_value(writer, NT_PRPSINFO, process)
	node := first_node(threads)
	for thread in next_value(&node, ^Debug_Process) {
		if thread.pid != 0 {
			append_thread_notes(debug, writer, process, thread.pid, extended_state_size) or_return
		}
	}
	if target := append_note(writer, NT_AUXV, len(auxiliary_values)); target != nil {
		intrinsics.mem_copy_non_overlapping(target, raw_data(auxiliary_values), len(auxiliary_values))
	}
	append_file_note(writer, maps)
	return true
}

// Returns 0 if the CPU has no extended state.
@(private = "file")
get_extended_state_size :: proc "contextless" (debug: ^Debug) -> int {
	data := util.malloc(MAX_EXTENDED_STATE_SIZE)
	if data == nil {
		return 0
	}
	defer util.free(data)
	state := Io_Vector{data, MAX_EXTENDED_STATE_SIZE}
	return int(state.length) if read_native_extended_state(debug, debug.pid, &state) else 0
}

// Returns the notes, or nil. The caller has to free them.
@(private = "file")
build_notes :: proc "contextless" (
	debug: ^Debug,
	process: ^Core_Process_Info,
	threads: ^util.List,
	auxiliary_values: []u8,
	maps: []Core_Map,
) -> []u8 {
	extended_state_size := get_extended_state_size(debug)
	writer: Note_Writer
	append_notes(debug, &writer, process, threads, auxiliary_values, maps, extended_state_size)
	size := writer.size
	writer = {
		data = ([^]u8)(util.calloc(1, uint(size))),
	}
	if writer.data == nil {
		return nil
	}
	if !append_notes(debug, &writer, process, threads, auxiliary_values, maps, extended_state_size) {
		util.free(writer.data)
		return nil
	}
	return writer.data[:size]
}

@(private = "file")
append_value :: proc "contextless" (destination: ^util.Buffer, value: ^$T) {
	util.rz_buf_append_bytes(destination, ([^]u8)(value), size_of(T))
}

// Maps that can't be read are zeros, because the program headers have the offsets
// of those behind them.
@(private = "file")
append_map_content :: proc "contextless" (debug: ^Debug, destination: ^util.Buffer, core_map: Core_Map) -> bool {
	size := core_map.end - core_map.start
	content := ([^]u8)(util.calloc(1, uint(size)))
	if content == nil {
		return false
	}
	defer util.free(content)
	if !debug.iob.read_at(debug.iob.io, core_map.start, content, uint(size)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Problems reading %zu bytes at %llx\n", size, core_map.start)
	}
	if !util.rz_buf_append_bytes(destination, content, size) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_buf_append_bytes - failed\n")
	}
	return true
}

@(private = "file")
append_core :: proc "contextless" (debug: ^Debug, destination: ^util.Buffer, maps: []Core_Map, notes: []u8) {
	dumped_count, dumped_size := 0, u64(0)
	for core_map in maps {
		if core_map.is_dumped {
			dumped_count += 1
			dumped_size += core_map.end - core_map.start
		}
	}
	header_count := dumped_count + 1
	offset := u64(size_of(Elf_Header) + header_count * size_of(Elf_Program_Header))
	header := Elf_Header {
		// ELFCLASS64, ELFDATA2LSB and EV_CURRENT
		ident = {0 = 0x7f, 1 = 'E', 2 = 'L', 3 = 'F', 4 = 2, 5 = 1, 6 = 1},
		// ET_CORE and EM_X86_64
		type = 4,
		machine = 62,
		version = 1,
		phoff = size_of(Elf_Header),
		ehsize = size_of(Elf_Header),
		phentsize = size_of(Elf_Program_Header),
		phnum = u16(min(header_count, EXTENDED_COUNT)),
	}
	if header.phnum == EXTENDED_COUNT {
		header.shoff = offset + u64(len(notes)) + dumped_size
		header.shentsize = size_of(Elf_Section_Header)
		header.shnum = 1
	}
	append_value(destination, &header)

	// PT_NOTE
	note_header := Elf_Program_Header {
		type   = 4,
		flags  = io.PERM_R,
		offset = offset,
		filesz = u64(len(notes)),
		align  = 1,
	}
	append_value(destination, &note_header)
	offset += note_header.filesz
	for core_map in maps {
		if !core_map.is_dumped {
			continue
		}
		// PT_LOAD
		map_header := Elf_Program_Header {
			type   = 1,
			flags  = u32(core_map.perm),
			offset = offset,
			vaddr  = core_map.start,
			filesz = core_map.end - core_map.start,
			memsz  = core_map.end - core_map.start,
			align  = 1,
		}
		append_value(destination, &map_header)
		offset += map_header.filesz
	}
	util.rz_buf_append_bytes(destination, raw_data(notes), u64(len(notes)))

	cons.rz_cons_printf(debug.cons, "dump_elf_map_content starting\n\n")
	is_complete := true
	for core_map in maps {
		if core_map.is_dumped && !append_map_content(debug, destination, core_map) {
			is_complete = false
			break
		}
	}
	if is_complete {
		cons.rz_cons_printf(debug.cons, "dump_elf_map_content - done\n")
	}
	if header.phnum == EXTENDED_COUNT {
		section_header := Elf_Section_Header {
			size = u64(header.shnum),
			info = u32(header_count),
		}
		append_value(destination, &section_header)
	}
}

// Appends the core dump to the buffer. Returns false without changing it if the
// process can't be inspected.
write_native_core :: proc "contextless" (debug: ^Debug, destination: ^util.Buffer) -> bool {
	process := read_core_process(debug.pid) or_return
	auxiliary_values := slurp_process_file(debug.pid, "auxv")
	defer util.free(raw_data(auxiliary_values))
	if len(auxiliary_values) < size_of(Elf_Auxiliary_Value) || debug.cur == nil {
		return false
	}
	// This attaches to threads that are new, and it replaces Debug.maps, which
	// have the names of the maps.
	threads := debug.cur.threads(debug, debug.pid)
	if threads == nil {
		return false
	}
	defer util.rz_list_free(threads)
	maps := read_core_maps(debug, process.filter)
	if maps == nil {
		return false
	}
	defer util.free(raw_data(maps))
	notes := build_notes(debug, &process.info, threads, auxiliary_values, maps)
	if notes == nil {
		return false
	}
	defer util.free(raw_data(notes))
	append_core(debug, destination, maps, notes)
	return true
}
