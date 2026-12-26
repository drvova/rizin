// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Creation of the ESIL and RzIL emulators with their registers and stack, and the emulation of
// ranges of code.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cmd/cmd.c
	rz_core_cmdf :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) -> c.int ---
}

// Mirrors RZ_REG_NAME_*.
@(private = "file")
ROLE_PC :: 0
@(private = "file")
ROLE_SP :: 1
@(private = "file")
ROLE_BP :: 3

// The key of the file descriptor of the stack in the database of the core.
@(private = "file")
STACK_FD_KEY :: "aeim.fd"
@(private = "file")
STACK_FLAG :: "aeim.stack"
@(private = "file")
STACK_ALIGNMENT :: 0x10000000
@(private = "file")
DEFAULT_STACK_SIZE :: 0xf0000
// The stack is filled in blocks of this size.
@(private = "file")
FILL_SIZE :: 4096 * 32

// Files 0, 1 and 2 are the standard input and output.
@(private = "file")
MAX_STANDARD_FD :: 2

@(private = "file")
EMULATION_BUFFER_SIZE :: 4096
@(private = "file")
MAX_INSTRUCTION_SIZE :: 32

@(private = "file")
create_esil :: proc "contextless" (core: ^Core) {
	esil := arch.rz_analysis_esil_new(arch.rz_analysis_get_esil_config(core.analysis))
	if esil == nil {
		return
	}
	arch.rz_analysis_esil_setup(esil, core.analysis, core)
	arch.rz_analysis_set_esil(core.analysis, esil)
}

@(export)
rz_core_analysis_esil_init :: proc "c" (core: ^Core) {
	if arch.rz_analysis_get_esil(core.analysis) == nil {
		create_esil(core)
	}
}

@(export)
rz_core_analysis_esil_reinit :: proc "c" (core: ^Core) {
	if !util.precondition(core != nil && core.analysis != nil) {
		return
	}
	esil := arch.rz_analysis_get_esil(core.analysis)
	arch.rz_analysis_set_esil(core.analysis, nil)
	arch.rz_analysis_esil_free(esil)
	create_esil(core)
	regs.rz_reg_set_value_by_role(arch.rz_analysis_get_reg(core.analysis), ROLE_PC, core.offset)
}

@(export)
rz_core_analysis_esil_deinit :: proc "c" (core: ^Core) {
	if !util.precondition(core != nil && core.analysis != nil) {
		return
	}
	esil := arch.rz_analysis_get_esil(core.analysis)
	arch.rz_analysis_set_esil(core.analysis, nil)
	if esil != nil {
		util.sdb_reset(esil.stats)
	}
	arch.rz_analysis_esil_free(esil)
}

// Fills the stack with the pattern of the configuration esil.fillstack.
@(private = "file")
fill_stack :: proc "contextless" (core: ^Core, esil_config: ^arch.Esil_Config) {
	size := esil_config.stack_size
	for offset := u64(0); offset < size; offset += FILL_SIZE {
		addr := esil_config.stack_addr + offset
		length := min(FILL_SIZE, size - offset)
		switch esil_config.fillstack {
		case 'd':
			// De Bruijn sequence
			pattern := util.rz_debruijn_pattern(c.int(length), 0, nil)
			if pattern == nil {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Error,
					nil,
					"core: cannot generate pattern of length %lld\n",
					i64(length),
				)
				continue
			}
			if !rz_core_write_at(core, addr, pattern, c.int(length)) {
				util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot write at %llx\n", addr)
			}
			util.free(pattern)
		case 's':
			rz_core_cmdf(core, "woe 1 0xff 1 4 @ 0x%llx!0x%llx", addr, length)
		case 'r':
			rz_core_cmdf(core, "woR %llu @ 0x%llx!0x%llx", length, addr, length)
		case 'z':
			rz_core_cmdf(core, "wb 00 @ 0x%llx!0x%llx", addr, length)
		case:
			return
		}
	}
}

@(private = "file")
Stack_Region :: struct {
	// Owned
	name: cstring,
	addr: u64,
	size: u32,
}

// Values which are the maximum of their type are replaced by the configuration, or by free memory if
// that address is mapped.
@(private = "file")
stack_region :: proc "contextless" (
	core: ^Core,
	name: cstring,
	addr: u64,
	size: u32,
) -> (
	region: Stack_Region,
) {
	region.addr = addr
	region.size = size
	if size == max(u32) {
		region.size = u32(config.rz_config_get_i(core.config, "esil.stack.size"))
	}
	if addr == max(u64) {
		region.addr = config.rz_config_get_i(core.config, "esil.stack.addr")
		if region.addr == max(u64) || io.rz_io_map_get(core.io, region.addr) != nil {
			configured_size := u32(config.rz_config_get_i(core.config, "esil.stack.size"))
			region.addr = io.rz_io_map_next_available(
				core.io,
				core.offset,
				u64(configured_size),
				STACK_ALIGNMENT,
			)
		}
	}
	if region.size < 1 {
		region.size = DEFAULT_STACK_SIZE
	}
	if util.str_is_empty(name) {
		region.name = util.rz_str_newf("mem.0x%llx_0x%x", region.addr, region.size)
	} else {
		region.name = util.rz_str_newf("mem.%s", name)
	}
	return
}

// Creates the stack. A name, address and size are chosen for nil, max(u64) and max(u32).
@(export)
rz_core_analysis_esil_init_mem :: proc "c" (core: ^Core, name: cstring, addr: u64, size: u32) {
	if !util.precondition(core != nil && core.analysis != nil) {
		return
	}
	offset := core.offset
	rz_core_analysis_esil_init(core)
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot initialize esil\n")
		return
	}
	if name == nil && addr == max(u64) && size == max(u32) {
		previous := util.sdb_const_get(core.sdb, STACK_FD_KEY)
		if previous != nil {
			io.rz_io_fd_close(core.io, c.int(util.sdb_atoi(previous)))
		}
	}
	region := stack_region(core, name, addr, size)
	text: [32]u8
	util.snprintf(&text[0], len(text), "malloc://%u", region.size)
	esil.stack_fd = io.rz_io_fd_open(core.io, cstring(&text[0]), io.PERM_RW, 0)
	mapped := io.rz_io_map_add(core.io, esil.stack_fd, io.PERM_RW, 0, region.addr, u64(region.size))
	if mapped == nil {
		io.rz_io_fd_close(core.io, esil.stack_fd)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot create map for the stack, fd %d got closed again\n",
			esil.stack_fd,
		)
		util.free(rawptr(region.name))
		esil.stack_fd = 0
		return
	}
	io.rz_io_map_set_name(mapped, region.name)
	util.free(rawptr(region.name))
	util.snprintf(&text[0], len(text), "%d", esil.stack_fd)
	util.sdb_set(core.sdb, STACK_FD_KEY, cstring(&text[0]))
	config.rz_config_set_b(core.config, "io.va", true)

	// There is free space in both directions
	reg := arch.rz_analysis_get_reg(core.analysis)
	middle := region.addr + u64(region.size / 2)
	regs.rz_reg_set_value_by_role(reg, ROLE_SP, middle)
	regs.rz_reg_set_value_by_role(reg, ROLE_BP, middle)
	regs.rz_reg_set_value_by_role(reg, ROLE_PC, offset)
	rz_core_reg_update_flags(core)
	esil_config := arch.rz_analysis_get_esil_config(core.analysis)
	esil_config.stack_addr = region.addr
	esil_config.stack_size = u64(region.size)
	fill_stack(core, esil_config)
	rz_core_seek(core, offset, false)
}

// Fills the stack again, or creates it if there is none.
@(export)
rz_core_analysis_esil_init_mem_p :: proc "c" (core: ^Core) {
	rz_core_analysis_esil_init(core)
	item := flag.rz_flag_get(core.flags, STACK_FLAG)
	if item == nil {
		rz_core_analysis_esil_init_mem(core, nil, max(u64), max(u32))
		return
	}
	esil_config := arch.rz_analysis_get_esil_config(core.analysis)
	esil_config.stack_addr = item.offset
	esil_config.stack_size = u64(u32(item.size))
	fill_stack(core, esil_config)
}

// Removes the stack. The arguments are the ones of rz_core_analysis_esil_init_mem.
@(export)
rz_core_analysis_esil_init_mem_del :: proc "c" (core: ^Core, name: cstring, addr: u64, size: u32) {
	if !util.precondition(core != nil && core.analysis != nil) {
		return
	}
	rz_core_analysis_esil_init(core)
	esil := arch.rz_analysis_get_esil(core.analysis)
	region := stack_region(core, name, addr, size)
	if esil != nil && esil.stack_fd > MAX_STANDARD_FD {
		// This removes the maps as well
		io.rz_io_fd_close(core.io, esil.stack_fd)
		esil.stack_fd = 0
	} else {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot deinitialize %s\n", region.name)
	}
	flag.rz_flag_unset_name(core.flags, region.name)
	flag.rz_flag_unset_name(core.flags, STACK_FLAG)
	util.sdb_unset(core.sdb, STACK_FD_KEY)
	util.free(rawptr(region.name))
}

@(export)
rz_core_analysis_esil_init_regs :: proc "c" (core: ^Core) {
	if util.precondition(core != nil) {
		rz_core_analysis_set_reg(core, "PC", core.offset)
	}
}

// The name can also be one of a role. Returns -1 if there is no such register.
@(export)
rz_core_analysis_set_reg :: proc "c" (core: ^Core, name: cstring, value: u64) -> c.int {
	reg := arch.rz_analysis_get_reg(core.analysis)
	item := regs.rz_reg_get(reg, name, c.int(regs.Register_Type.Any))
	if item == nil {
		role := regs.rz_reg_get_name_idx(name)
		if role != -1 {
			item = regs.rz_reg_get_by_role(reg, role)
		}
	}
	if item == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: unknown register '%s'\n", name)
		return -1
	}
	regs.rz_reg_set_value(reg, item, value)
	rz_core_reg_update_flags(core)
	return 0
}

// Resets the RzIL VM and its registers. The program counter gets the current offset.
@(export)
rz_core_analysis_il_reinit :: proc "c" (core: ^Core) {
	if !util.precondition(core != nil) {
		return
	}
	if !arch.rz_analysis_il_vm_setup(core.analysis) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "IL VM setup failed\n")
	}
	vm := arch.rz_analysis_get_il_vm(core.analysis)
	if vm == nil {
		return
	}
	reg := arch.rz_analysis_get_reg(core.analysis)
	regs.rz_reg_set_value_by_role(reg, ROLE_PC, core.offset)
	rz_core_reg_update_flags(core)
	arch.rz_analysis_il_vm_sync_from_reg(vm, reg)
}

// Emulates up to count instructions from addr (the program counter for max(u64)), but stops at
// until_addr. Calls are skipped and the stack pointer is restored.
@(export)
rz_core_analysis_esil_emulate :: proc "c" (core: ^Core, addr, until_addr: u64, count: c.int) {
	reg := arch.rz_analysis_get_reg(core.analysis)
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: cmd_espc: creating new esil instance\n")
		esil = arch.rz_analysis_esil_new(arch.rz_analysis_get_esil_config(core.analysis))
		if esil == nil {
			return
		}
		arch.rz_analysis_set_esil(core.analysis, esil)
	}
	buffer_size := max(EMULATION_BUFFER_SIZE, int(core.blocksize))
	buffer := ([^]u8)(util.malloc(c.size_t(buffer_size)))
	if buffer == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot allocate %d byte(s)\n",
			c.int(buffer_size),
		)
		return
	}
	at := addr
	if at == max(u64) {
		at = regs.rz_reg_getv(reg, regs.rz_reg_get_name(reg, ROLE_PC))
	}
	arch.rz_analysis_esil_setup(esil, core.analysis, core)
	stack_pointer := regs.rz_reg_getv(reg, "SP")
	offset := core.offset
	position := 0
	for _ in 0 ..< count {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		if position >= buffer_size - MAX_INSTRUCTION_SIZE {
			position = 0
		}
		if position == 0 {
			io.rz_io_read_at_mapped(core.io, at, buffer, c.size_t(buffer_size))
		}
		if at == until_addr {
			break
		}
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		size := arch.rz_analysis_op(
			core.analysis,
			&op,
			at,
			buffer[position:],
			u64(buffer_size - position),
			arch.OP_MASK_BASIC | arch.OP_MASK_HINT | arch.OP_MASK_ESIL | arch.OP_MASK_DISASM,
		)
		if size < 1 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: failed esil analysis at 0x%08llx\n",
				at,
			)
			arch.rz_analysis_op_fini(&op)
			break
		}
		if op.type != arch.OP_TYPE_CALL {
			regs.rz_reg_setv(reg, "PC", op.addr + u64(op.size))
			text := cstring(util.rz_strbuf_get(&op.esil))
			if !util.str_is_empty(text) {
				arch.rz_analysis_esil_parse(esil, text)
			}
		}
		position += int(size)
		at += u64(size)
		arch.rz_analysis_op_fini(&op)
	}
	rz_core_seek(core, offset, true)
	regs.rz_reg_setv(reg, "SP", stack_pointer)
	util.free(buffer)
}

@(export)
rz_core_analysis_esil_emulate_bb :: proc "c" (core: ^Core) {
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, core.offset)
	if block == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot find basic block for 0x%08llx\n",
			core.offset,
		)
		return
	}
	rz_core_analysis_esil_emulate(core, block.addr, max(u64), block.ninstr)
}
