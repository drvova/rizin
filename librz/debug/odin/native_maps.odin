#+build linux amd64
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The memory maps of a process. The process itself has to change them, so this
// injects code which makes the system call.
package rz_debug

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import egg "rz:egg/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_debug_execute :: proc(debug: ^Debug, code: [^]u8, length, restore: c.int) -> u64 ---
	rz_debug_map_free :: proc(memory_map: ^Debug_Map) ---
	rz_debug_map_get :: proc(debug: ^Debug, addr: u64) -> ^Debug_Map ---
	rz_debug_map_new :: proc(name: cstring, begin, end: u64, perm, user: c.int) -> ^Debug_Map ---
	rz_debug_map_sync :: proc(debug: ^Debug) -> c.bool ---
}

// Mirrors MADV_HUGEPAGE.
@(private = "file")
ADVICE_HUGE_PAGE :: 14
@(private = "file")
HUGE_PAGE_SIZE :: 1 << 21

@(private = "file")
free_map :: proc "c" (memory_map: rawptr) {
	rz_debug_map_free((^Debug_Map)(memory_map))
}

// A line of /proc/<pid>/maps.
@(private = "file")
Map_Line :: struct {
	start, end:  u64,
	offset:      u64,
	permissions: string,
	// "" for anonymous memory
	name:        string,
}

// Lines look like
// 7fc8124c4000-7fc81278d000 r--p 00000000 fc:00 17043921     /usr/lib/locale/locale-archive
@(private = "file")
parse_map_line :: proc "contextless" (line: string) -> (parsed: Map_Line, ok: bool) {
	rest := line
	parsed.start = take_procfs_number(&rest, 16) or_return
	if len(rest) == 0 || rest[0] != '-' {
		return
	}
	rest = rest[1:]
	parsed.end = take_procfs_number(&rest, 16) or_return
	parsed.permissions = take_procfs_word(&rest)
	parsed.offset = take_procfs_number(&rest, 16) or_return
	_, _ = take_procfs_word(&rest), take_procfs_word(&rest)
	parsed.name = skip_procfs_spaces(rest)
	return parsed, true
}

// The text has to end with a NUL or a newline, which is replaced by a NUL.
@(private = "file")
terminate :: proc "contextless" (text: string) -> cstring {
	start := raw_data(text)
	start[len(text)] = 0
	return cstring(start)
}

@(private = "file")
new_map :: proc "contextless" (line: Map_Line, name: cstring) -> ^Debug_Map {
	perm: c.int
	is_shared := false
	for character in transmute([]u8)line.permissions {
		switch character {
		case 'r':
			perm |= io.PERM_R
		case 'w':
			perm |= io.PERM_W
		case 'x':
			perm |= io.PERM_X
		case 's':
			is_shared = true
		}
	}
	memory_map := rz_debug_map_new(name, line.start, line.end, perm, 0)
	if memory_map != nil {
		memory_map.offset = line.offset
		memory_map.shared = c.bool(is_shared)
		memory_map.file = util.rz_str_dup(name)
	}
	return memory_map
}

// Implements Debug_Plugin.map_get. Maps without a name are called unk0, unk1
// and so on.
native_maps :: proc "c" (debug: ^Debug) -> ^util.List {
	if debug.pid == -1 {
		return nil
	}
	content := slurp_process_file(debug.pid, "maps")
	if content == nil {
		message: [64]u8
		libc.snprintf(raw_data(&message), len(message), "Cannot open '/proc/%d/maps'", debug.pid)
		util.rz_sys_perror_str(cstring(raw_data(&message)))
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot create process map list.\n")
		return nil
	}
	defer util.free(raw_data(content))
	maps := util.rz_list_newf(free_map)
	if maps == nil {
		return nil
	}
	unnamed := c.int(0)
	rest := string(content)
	for line in next_procfs_line(&rest) {
		parsed, ok := parse_map_line(line)
		if !ok {
			util.rz_log(#procedure, #file, #line, .Error, nil, "linux_map_get: Unable to parse \"/proc/%d/maps\"\n", debug.pid)
			util.rz_log(#procedure, #file, #line, .Error, nil, "linux_map_get: problematic line: %s\n", terminate(line))
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot create process map list.\n")
			util.rz_list_free(maps)
			return nil
		}
		unnamed_text: [16]u8
		name := cstring(raw_data(&unnamed_text))
		if len(parsed.name) > 0 {
			name = terminate(parsed.name)
		} else {
			libc.snprintf(raw_data(&unnamed_text), len(unnamed_text), "unk%d", unnamed)
			unnamed += 1
		}
		if parsed.start == parsed.end || parsed.end == 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "linux_map_get: ignoring invalid map size: %s\n", terminate(line))
			continue
		}
		memory_map := new_map(parsed, name)
		if memory_map == nil {
			break
		}
		util.rz_list_append(maps, memory_map)
	}
	return maps
}

// Implements Debug_Plugin.modules_get: the first map of each file, if all maps
// of the file follow each other.
native_modules :: proc "c" (debug: ^Debug) -> ^util.List {
	maps := native_maps(debug)
	previous: cstring
	for node := first_node(maps); node != nil; {
		memory_map := (^Debug_Map)(node.val)
		current := node
		node = node.next
		file := memory_map.file
		if file != nil && ([^]u8)(file)[0] == '/' && (previous == nil || file != previous) {
			previous = file
		} else {
			util.rz_list_delete(maps, current)
		}
	}
	return maps
}

@(private = "file")
syscall_number :: proc "contextless" (debug: ^Debug, name: cstring) -> (number: c.int, ok: bool) {
	ok = bool(syscall.rz_syscall_get_num(rz_analysis_get_syscall(debug.analysis), name, &number))
	return
}

// Compiles the program and runs it in the process, which has its previous
// registers afterwards. compile_error is the message for a program that can't be
// compiled. use_gas is false for the assembler of the configuration.
@(private = "file")
inject :: proc "contextless" (debug: ^Debug, compile_error, program: cstring, use_gas: bool) -> (result: u64, ok: bool) {
	compiler := debug.egg
	egg.rz_egg_reset(compiler)
	egg.rz_egg_setup(compiler, debug.arch, 8 * debug.bits, 0, nil)
	egg.rz_egg_load(compiler, program, 0)
	if egg.rz_egg_compile(compiler) == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "%s\n", compile_error)
		return
	}
	is_assembled: c.bool
	if use_gas {
		choices := [?]egg.Assembler_Choice{{"x86", "x86.as"}, {"x64", "x86.as"}, {}}
		is_assembled = egg.rz_egg_assemble_asm(compiler, raw_data(&choices))
	} else {
		is_assembled = egg.rz_egg_assemble(compiler)
	}
	if !is_assembled {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_egg_assemble: invalid assembly\n")
		return
	}
	code := egg.rz_egg_get_bin(compiler)
	if code == nil {
		return
	}
	length: u64
	data := util.rz_buf_data(code, &length)
	reg.rz_reg_arena_push(debug.reg)
	result = rz_debug_execute(debug, data, c.int(length), 1)
	reg.rz_reg_arena_pop(debug.reg)
	return result, true
}

// Whether the kernel only uses huge pages where a process asks for them.
@(private = "file")
is_huge_page_mode_advice :: proc "contextless" () -> bool {
	paths := [?]cstring {
		"/sys/kernel/mm/transparent_hugepage/enabled",
		"/sys/kernel/mm/redhat_transparent_hugepage/enabled",
	}
	for path in paths {
		if mode := util.rz_file_slurp(path, nil); mode != nil {
			defer util.free(mode)
			return libc.strstr(cstring(mode), "[madvise]") != nil
		}
	}
	return false
}

@(private = "file")
use_huge_pages :: proc "contextless" (debug: ^Debug, addr: u64, size: c.int) -> bool {
	if size % HUGE_PAGE_SIZE != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "size not a power of huge pages size\n")
		return false
	}
	if !is_huge_page_mode_advice() {
		util.rz_log(#procedure, #file, #line, .Error, nil, "transparent huge page mode is not in madvise mode\n")
		return false
	}
	number := syscall_number(debug, "madvise") or_return
	program: [256]u8
	libc.snprintf(
		raw_data(&program),
		len(program),
		"sc_madvise@syscall(%d);\n" +
		"main@naked(0) { .rarg0 = sc_madvise(0x%08llx,%d, %d);break;\n" +
		"}\n",
		number,
		addr,
		size,
		c.int(ADVICE_HUGE_PAGE),
	)
	result, ok := inject(debug, "Cannot compile.", cstring(raw_data(&program)), true)
	return ok && result == 0
}

// Implements Debug_Plugin.map_alloc. The memory can be read, written and executed.
native_map_alloc :: proc "c" (debug: ^Debug, addr: u64, size: c.int, huge_pages: c.bool) -> ^Debug_Map {
	is_32_bit := debug.arch != nil && debug.arch == "x86" && debug.bits == BITS_32
	number, found := syscall_number(debug, "mmap2" if is_32_bit else "mmap")
	if !found {
		return nil
	}
	program: [256]u8
	libc.snprintf(
		raw_data(&program),
		len(program),
		"sc_mmap@syscall(%d);\n" +
		"main@naked(0) { .rarg0 = sc_mmap(0x%08llx,%d,%d,%d,%d,%d);break;\n" +
		"}\n",
		number,
		addr,
		size,
		transmute(c.int)posix.Prot_Flags{.READ, .WRITE, .EXEC},
		transmute(c.int)posix.Map_Flags{.ANONYMOUS, .PRIVATE},
		c.int(-1),
		c.int(0),
	)
	allocated, ok := inject(debug, "Cannot compile egg code for map allocation.", cstring(raw_data(&program)), true)
	if !ok || allocated == max(u64) {
		return nil
	}
	if huge_pages && !use_huge_pages(debug, allocated, size) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "map promotion to huge page failed\n")
	}
	rz_debug_map_sync(debug)
	return rz_debug_map_get(debug, allocated)
}

// Implements Debug_Plugin.map_dealloc. Returns 1 on success.
native_map_dealloc :: proc "c" (debug: ^Debug, addr: u64, size: c.int) -> c.int {
	number, found := syscall_number(debug, "munmap")
	if !found {
		return 0
	}
	program: [256]u8
	libc.snprintf(
		raw_data(&program),
		len(program),
		"sc_munmap@syscall(%d);\n" +
		"main@naked(0) { .rarg0 = sc_munmap(0x%08llx,%d);break;\n" +
		"}\n",
		number,
		addr,
		size,
	)
	result, ok := inject(debug, "Cannot compile egg code for map deallocation.", cstring(raw_data(&program)), true)
	return c.int(ok && result == 0)
}

// Implements Debug_Plugin.map_protect. Returns 1 if the system call was made,
// even if it has failed.
native_map_protect :: proc "c" (debug: ^Debug, addr: u64, size, perms: c.int) -> c.int {
	number, found := syscall_number(debug, "mprotect")
	if !found {
		return 0
	}
	protection: posix.Prot_Flags
	if perms & io.PERM_R != 0 {
		protection += {.READ}
	}
	if perms & io.PERM_W != 0 {
		protection += {.WRITE}
	}
	if perms & io.PERM_X != 0 {
		protection += {.EXEC}
	}
	program: [256]u8
	libc.snprintf(
		raw_data(&program),
		len(program),
		"sc@syscall(%d);\n" +
		"main@global(0) { sc(%p,%d,%d);\n" +
		":int3\n" +
		"}\n",
		number,
		rawptr(uintptr(addr)),
		size,
		transmute(c.int)protection,
	)
	_, ok := inject(debug, "Cannot compile egg code for mprotect.", cstring(raw_data(&program)), false)
	return c.int(ok)
}
