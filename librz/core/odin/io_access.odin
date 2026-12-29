// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Access of the core to the opened file or process.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Some plugins of rz_io do not support larger blocks.
@(private = "file")
DUMP_BLOCK_SIZE :: 4096

@(export)
rz_core_setup_debugger :: proc "c" (core: ^Core, backend: cstring, attach: c.bool) -> c.int {
	descriptor := io.rz_io_desc_get(core.io, core.file.fd) if core.file != nil else nil
	if descriptor == nil || descriptor.data == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: invalid debug io descriptor\n")
		return 0
	}

	config.rz_config_set_b(core.config, "cfg.debug", true)
	config.rz_config_set_b(core.config, "io.ff", true)
	config.rz_config_set(core.config, "dbg.backend", backend)
	// The plugin of the debugger handles invalid numbers
	pid := io.rz_io_desc_get_pid(descriptor)
	dbg := core.dbg
	dbg.main_pid = pid
	debug.rz_debug_select(dbg, pid, dbg.tid)
	if attach {
		debug.rz_debug_attach(dbg, pid)
		debug.rz_debug_select(dbg, dbg.pid, dbg.tid)
	}
	config.rz_config_set_bool(core.config, "dbg.swstep", dbg.cur != nil && dbg.cur.canstep == 0)
	command: [20]u8
	util.snprintf(&command[0], len(command), "pid %d", dbg.pid)
	util.free(rawptr(io.rz_io_system(core.io, cstring(&command[0]))))

	rz_core_reg_update_flags(core)
	entry := config.rz_config_get(core.config, "dbg.bep")
	if entry != nil && entry != "loader" {
		expression := cstring("entry0") if entry == "entry" else entry
		rz_core_debug_continue_until(core, util.rz_num_math_ut64(core.num, expression))
	}
	rz_core_seek_to_register(core, "PC", false)
	return 1
}

@(export)
rz_core_dump :: proc "c" (core: ^Core, path: cstring, addr, size: u64, append: c.int) -> c.bool {
	if append == 0 {
		util.rz_sys_truncate(path, 0)
	}
	file := util.rz_sys_fopen(path, "ab" if append != 0 else "wb")
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot open '%s' for writing\n", path)
		return false
	}
	block_size := min(u64(core.blocksize), DUMP_BLOCK_SIZE)
	buffer := ([^]u8)(util.malloc(c.size_t(block_size)))
	if buffer == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot alloc %d byte(s)\n",
			c.int(block_size),
		)
		libc.fclose(file)
		return false
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	for offset: u64 = 0; offset < size; offset += block_size {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		length := c.size_t(min(block_size, size - offset))
		io.rz_io_read_at_mapped(core.io, addr + offset, buffer, length)
		if libc.fwrite(buffer, length, 1, file) < 1 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot write to buffer\n")
			break
		}
	}
	util.rz_interrupt_break_pop(core.intr)
	libc.fclose(file)
	util.free(buffer)
	return true
}

// The bits and the architecture which are specific for the address. They are not changed if
// asm.bits and asm.arch apply. Both can be nil.
@(export)
rz_core_arch_bits_at :: proc "c" (core: ^Core, addr: u64, bits: ^c.int, name: ^cstring) {
	found_bits: c.int
	found_name: cstring
	object := binary.rz_bin_cur_object(core.bin)
	section := binary.rz_bin_get_section_at(object, addr, core.io.va != 0) if object != nil else nil
	if section != nil {
		if !core.fixedarch {
			found_name = section.arch
		}
		// Only if the set has a single size
		if !core.fixedbits &&
		   (section.bits == debug.BITS_16 || section.bits == debug.BITS_32 || section.bits == debug.BITS_64) {
			found_bits = section.bits * 8
		}
	}
	if bits != nil {
		if found_bits == 0 && !core.fixedbits {
			found_bits = arch.rz_analysis_hint_bits_at(core.analysis, addr, nil)
		}
		if found_bits != 0 {
			bits^ = found_bits
		}
	}
	if name != nil {
		if found_name == nil && !core.fixedarch {
			found_name = arch.rz_analysis_hint_arch_at(core.analysis, addr, nil)
		}
		if found_name != nil {
			name^ = found_name
		}
	}
}

@(export)
rz_core_seek_arch_bits :: proc "c" (core: ^Core, addr: u64) {
	bits: c.int
	name: cstring
	rz_core_arch_bits_at(core, addr, &bits, &name)
	if bits != 0 {
		config.rz_config_set_i(core.config, "asm.bits", u64(bits))
	}
	if name != nil {
		config.rz_config_set(core.config, "asm.arch", name)
	}
}

@(export)
rz_core_write_at :: proc "c" (core: ^Core, addr: u64, data: [^]u8, size: c.int) -> c.bool {
	if !util.precondition(core != nil && data != nil && addr != max(u64)) {
		return false
	}
	if size < 1 {
		return false
	}
	length := u64(size)
	ok := io.rz_io_write_at(core.io, addr, data, c.size_t(length))
	// Whether the written bytes affect core.block
	start, end := core.offset, core.offset + u64(core.blocksize)
	if addr >= start && addr <= end - 1 || addr + length > start && addr + length <= end {
		rz_core_block_read(core)
	}
	if config.rz_config_get_i(core.config, "cfg.wseek") != 0 {
		rz_core_seek_delta(core, i64(size), true)
	}
	return ok
}

// Inserts size zeros. If io.va is set, the address is translated by the map at the current
// offset.
@(export)
rz_core_extend_at :: proc "c" (core: ^Core, addr, size: u64) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	physical := addr
	if config.rz_config_get_i(core.config, "io.va") != 0 {
		area := io.rz_io_map_get(core.io, core.offset)
		if area != nil {
			physical = addr - area.interval.addr + area.delta
		}
	}
	ok := io.rz_io_extend_at(core.io, physical, size)
	rz_core_block_read(core)
	return ok
}

// Moves size bytes, or as many as the file has if that is 0, by the distance, which can be
// negative.
@(export)
rz_core_shift_block :: proc "c" (core: ^Core, addr, size: u64, distance: i64) -> c.bool {
	if core.io == nil || core.file == nil {
		return false
	}
	io.rz_io_use_fd(core.io, core.file.fd)
	file_size := io.rz_io_size(core.io)
	if file_size == max(u64) {
		file_size = 0
	}
	length := file_size if size == 0 || size == max(u64) else size
	if i64(length) < 1 {
		return false
	}
	buffer := ([^]u8)(util.calloc(c.size_t(length), 1))
	if buffer == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot allocate %d byte(s)\n",
			c.int(length),
		)
		return false
	}
	destination := addr + u64(distance)
	is_valid := destination <= file_size
	if is_valid {
		io.rz_io_read_at_mapped(core.io, addr, buffer, c.size_t(length))
		io.rz_io_write_at(core.io, destination, buffer, c.size_t(length))
	}
	rz_core_seek(core, addr, true)
	util.free(buffer)
	return c.bool(is_valid)
}

// Bytes which cannot be read have the fill byte of the IO, with and without `io.ff`.
@(export)
rz_core_block_read :: proc "c" (core: ^Core) -> c.int {
	if core == nil || core.block == nil {
		return -1
	}
	core.block_stale = false
	if core.io == nil {
		return 0
	}
	if core.io.ff == 0 {
		// The IO leaves them as they are, which would be the bytes of another block.
		libc.memset(core.block, c.int(core.io.overflow_byte), c.size_t(core.blocksize))
	}
	return c.int(io.rz_io_read_at_mapped(core.io, core.offset, core.block, c.size_t(core.blocksize)))
}

// The block with the bytes which the memory has during the current command. It is read again by
// its first use in a command, because the maps, the cache or a debugged process can have changed
// the memory since the last seek, and commands which do not use it must not wait for a slow IO.
@(private)
loaded_block :: proc "contextless" (core: ^Core) -> [^]u8 {
	if core.block_stale {
		rz_core_block_read(core)
	}
	return core.block
}

@(export)
rz_core_is_valid_offset :: proc "c" (core: ^Core, offset: u64) -> c.int {
	if !util.precondition(core != nil) {
		return -1
	}
	return c.int(io.rz_io_is_valid_offset(core.io, offset, 0))
}
