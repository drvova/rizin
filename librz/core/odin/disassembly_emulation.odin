// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The emulation of a listing with ESIL, for the options asm.emu and emu.*. Its hooks print
// comments about the registers which an instruction changes.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private)
Disassembly_Emulation :: struct {
	// The registers before the listing, which are restored after it
	pc:             u64,
	registers:      [^]u8,
	registers_size: c.int,
	// Whether the instruction changed a register
	has_effect:     bool,
	// How often each register was written, for the option emu.ssa
	versions:       ^util.Sdb,
	stack_fd:       c.int,
	// The last value of a register, for a shortcut in the visual mode
	pointer:        u64,
}

// The temporary stack for the option emu.stack.
@(private = "file")
STACK_SIZE :: 32 * 1024

@(private)
begin_emulated_stack :: proc "contextless" (ds: ^Disassembly) {
	core := ds.core
	ds.emulation.stack_fd = -1
	esil := arch.rz_analysis_get_esil(core.analysis)
	if !ds.settings.emulate_stack || esil == nil {
		return
	}
	addr := regs.rz_reg_getv(arch.rz_analysis_get_reg(core.analysis), "SP") - STACK_SIZE / 2
	esil.esilinterstate.emustack_min = addr
	esil.esilinterstate.emustack_max = addr + STACK_SIZE
	fd := io.rz_io_fd_open(core.io, "malloc://32K", io.PERM_RW, 0)
	mapped := io.rz_io_map_add(core.io, fd, io.PERM_RW, 0, addr, STACK_SIZE)
	if mapped == nil {
		io.rz_io_fd_close(core.io, fd)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot create map for tha stack, fd %d got closed again\n",
			fd,
		)
		return
	}
	ds.emulation.stack_fd = fd
	io.rz_io_map_set_name(mapped, "fake.stack")
}

@(private)
end_emulated_stack :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.emulate_stack {
		return
	}
	report_error("core: free fake stack\n")
	if ds.emulation.stack_fd != -1 {
		io.rz_io_fd_close(ds.core.io, ds.emulation.stack_fd)
	}
}

// Emulates from the flag before the seek up to the seek, for the option emu.pre.
@(private = "file")
emulate_before_seek :: proc "contextless" (ds: ^Disassembly, esil: ^arch.Esil) {
	LONGEST :: 1024 * 1024
	core := ds.core
	if !ds.settings.emulate_before {
		return
	}
	item := flag.rz_flag_get_at(core.flags, core.offset, true)
	if item == nil {
		return
	}
	size := c.int(core.offset - item.offset)
	if size < 0 || size > LONGEST {
		return
	}
	hook := esil.cb.hook_reg_write
	esil.cb.hook_reg_write = nil
	defer esil.cb.hook_reg_write = hook
	for position: c.int = 0; position < size; position += 1 {
		addr := item.offset + u64(position)
		op := rz_core_analysis_op(core, addr, arch.OP_MASK_ESIL | arch.OP_MASK_HINT)
		if op == nil {
			continue
		}
		arch.rz_analysis_esil_set_pc(esil, addr)
		arch.rz_analysis_esil_parse(esil, esil_of(op))
		position += max(op.size - 1, 0)
		arch.rz_analysis_op_free(op)
	}
}

@(private = "file")
create_esil :: proc "contextless" (core: ^Core) -> ^arch.Esil {
	options := arch.rz_analysis_get_esil_config(core.analysis)
	allows_no_null := options.no_null
	options.no_null = true
	esil := arch.rz_analysis_esil_new(options)
	if esil == nil {
		return nil
	}
	arch.rz_analysis_esil_setup(esil, core.analysis, core)
	arch.rz_analysis_set_esil(core.analysis, esil)
	options.no_null = allows_no_null
	return esil
}

// Remembers the registers. Pair with end_emulation(), which restores them.
@(private)
begin_emulation :: proc "contextless" (ds: ^Disassembly) {
	core := ds.core
	registers := arch.rz_analysis_get_reg(core.analysis)
	pc := regs.rz_reg_get_name(registers, debug.ROLE_PC)
	if pc == nil {
		return
	}
	state := &ds.emulation
	state.pc = regs.rz_reg_getv(registers, pc)
	if state.pc == 0 || state.pc == max(u64) {
		state.pc = core.offset
	}
	if !ds.settings.emulation {
		return
	}
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil {
		esil = create_esil(core)
		if esil == nil {
			return
		}
	}
	esil.user = ds
	previous := arch.rz_analysis_get_last_disasm_reg(core.analysis, nil)
	arch.rz_analysis_set_last_disasm_reg(core.analysis, nil, 0)
	util.free(previous)
	gp := arch.rz_analysis_get_gp(core.analysis)
	if gp != 0 {
		regs.rz_reg_setv(registers, "gp", gp)
	}
	util.free(state.registers)
	state.registers = regs.rz_reg_arena_peek(registers)
	set := regs.rz_reg_regset_get(registers, REGISTER_TYPE_GPR)
	if state.registers != nil && set != nil {
		state.registers_size = set.arena.size
	}
	emulate_before_seek(ds, esil)
}

// Does nothing if the emulation has ended already.
@(private)
end_emulation :: proc "contextless" (ds: ^Disassembly) {
	core := ds.core
	state := &ds.emulation
	if ds.settings.emulation && state.registers != nil {
		registers := arch.rz_analysis_get_reg(core.analysis)
		last := save_registers(registers)
		arch.rz_analysis_set_last_disasm_reg(core.analysis, last.values, last.size)
		set := regs.rz_reg_regset_get(registers, REGISTER_TYPE_GPR)
		if set != nil {
			if state.registers_size == set.arena.size {
				regs.rz_reg_arena_poke(registers, state.registers)
			}
			regs.rz_reg_setv(registers, regs.rz_reg_get_name(registers, debug.ROLE_PC), state.pc)
		} else {
			report_error("core: ESIL: fail to get regset\n")
		}
		util.free(state.registers)
		state.registers = nil
		if set == nil {
			return
		}
	}
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil != nil {
		// ds does not live any longer
		esil.user = nil
	}
}

@(private = "file")
start_emulation_comment :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.comments {
		return
	}
	if ds.settings.comments_right {
		align_comment(ds)
	} else {
		print_comment_margin(ds)
	}
}

@(private = "file")
end_emulation_comment :: proc "contextless" (ds: ^Disassembly) {
	if ds.settings.comments {
		end_comment(ds)
	}
}

@(private = "file")
Memory_Write_Hook :: proc "c" (esil: ^arch.Esil, addr: u64, data: [^]u8, length: c.int) -> c.int

@(private = "file")
allow_write :: proc "c" (esil: ^arch.Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	return 0
}

@(private = "file")
forbid_write :: proc "c" (esil: ^arch.Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	return 1
}

@(private = "file")
forbid_stack_write :: proc "c" (esil: ^arch.Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	state := esil.esilinterstate
	return c.int(state.emustack_min <= addr && addr < state.emustack_max)
}

@(private = "file")
is_constant :: proc "contextless" (name: cstring) -> bool {
	first := ([^]u8)(name)[0]
	return '0' <= first && first <= '9'
}

// Prints a register with the number of its version, like "<rax_1".
@(private = "file")
print_version :: proc "contextless" (ds: ^Disassembly, prefix, name: cstring) {
	start_emulation_comment(ds)
	if is_constant(name) {
		cons.rz_cons_printf(ds.core.cons, "%s%s", prefix, name)
		return
	}
	version: c.int = 0
	if ds.emulation.versions != nil {
		version = c.int(util.sdb_num_get(ds.emulation.versions, name))
	}
	cons.rz_cons_printf(ds.core.cons, "%s%s_%d", prefix, name, version)
}

@(private = "file")
register_read :: proc "c" (esil: ^arch.Esil, name: cstring, value: ^u64, size: ^c.int) -> c.int {
	ds := (^Disassembly)(esil.user)
	if ds != nil && ds.settings.emulated_ssa && !is_constant(name) {
		print_version(ds, "<", name)
	}
	return 0
}

// Reads the text at an address, or at the pointer there. Tells where the pointer leads. Returns
// the description of the pointer, which is released with free().
@(private = "file")
read_text :: proc "contextless" (ds: ^Disassembly, addr: u64, data: []u8) -> cstring {
	LONGEST_CSTRING :: 0x1000
	core := ds.core
	last := uint(len(data) - 1)
	io.rz_io_read_at_mapped(core.io, addr, raw_data(data), last)
	data[last] = 0
	is_big_endian := bool(arch.rz_asm_is_big_endian_set(core.rasm))
	first := read_integer(&data[0], is_big_endian, 64)
	second := read_integer(&data[8], is_big_endian, 64)
	third := read_integer(&data[16], is_big_endian, 64)
	// The bytes are two pointers if the address has 32 bits
	mask := max(u64) if addr >> 32 != 0 else u64(max(u32))
	format: cstring
	pointer: u64
	switch {
	case first == 0 && second < LONGEST_CSTRING:
		format, pointer = "(cstr 0x%08llx) ", third
	case bool(io.rz_io_is_valid_offset(core.io, first & mask, 0)):
		format, pointer = "(pstr 0x%08llx) ", first
	case:
		return nil
	}
	ds.shown_string = pointer
	io.rz_io_read_at_mapped(core.io, pointer & mask, raw_data(data), last)
	return util.rz_str_newf(format, pointer & mask)
}

// Whether the value of a register can be a string for the instruction.
@(private = "file")
can_use_string :: proc "contextless" (ds: ^Disassembly) -> bool {
	switch ds.analysis_op.type {
	case arch.OP_TYPE_JMP,
	     arch.OP_TYPE_UJMP,
	     arch.OP_TYPE_RJMP,
	     arch.OP_TYPE_IJMP,
	     arch.OP_TYPE_IRJMP,
	     arch.OP_TYPE_CJMP,
	     arch.OP_TYPE_MJMP,
	     arch.OP_TYPE_UCJMP,
	     arch.OP_TYPE_TRAP,
	     arch.OP_TYPE_RET:
		return false
	}
	return !is_page_address(ds)
}

// Appends the string to which a register points.
@(private = "file")
append_string :: proc "contextless" (
	ds: ^Disassembly,
	text: ^util.String_Buffer,
	data: []u8,
	pointer: cstring,
) -> bool {
	escaped, prefix := escape_string(ds, data)
	if escaped == nil {
		return false
	}
	is_inverted := ds.settings.colors && ds.settings.emulated_inverted
	util.rz_strbuf_appendf(
		text,
		"%s%s%s\"%s\"%s",
		prefix,
		text_or_empty(pointer),
		cstring(cons.ANSI_INVERT) if is_inverted else cstring(""),
		escaped,
		cstring(cons.ANSI_INVERT_RESET) if is_inverted else cstring(""),
	)
	util.free(rawptr(escaped))
	return true
}

// Describes what the new value of a register points to.
@(private = "file")
describe_value :: proc "contextless" (ds: ^Disassembly, value: u64, text: ^util.String_Buffer) {
	core := ds.core
	data: [64]u8
	pointer := read_text(ds, value, data[:])
	defer util.free(rawptr(pointer))
	ds.emulation.pointer = value
	has_string := false
	content := cstring(&data[0])
	if data[0] != 0 &&
	   !binary.rz_bin_strpurge(core.bin, content, value) &&
	   util.rz_str_is_printable_incl_newlines(content) &&
	   (ds.shown_string == max(u64) || value != ds.shown_string) {
		if can_use_string(ds) {
			has_string = append_string(ds, text, data[:len(data) - 1], pointer)
		}
	} else {
		word := u32(read_integer(&data[0], bool(arch.rz_asm_is_big_endian_set(core.rasm)), 32))
		if word != 0 && word != max(u32) && !ds.settings.emulated_strings {
			util.rz_strbuf_appendf(text, "-> 0x%x", word)
		}
	}
	if (ds.shown_flag != max(u64) && value == ds.shown_flag) || (has_string && !ds.settings.emulated_flags) {
		return
	}
	item := flag.rz_flag_get_i(core.flags, value)
	if item != nil && !operands_contain(ds, item.name) {
		separator: cstring = " " if util.rz_strbuf_length(text) > 0 else ""
		util.rz_strbuf_appendf(text, "%s%s", separator, item.name)
	}
}

// Prints the new value of a register, or only the string for the option emu.str.
@(private = "file")
print_register_value :: proc "contextless" (ds: ^Disassembly, name: cstring, value: u64) {
	console := ds.core.cons
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	defer util.rz_strbuf_fini(&buffer)
	if value != 0 {
		describe_value(ds, value, &buffer)
	}
	text := text_or_empty(cstring(util.rz_strbuf_get(&buffer)))
	if ds.settings.emulated_strings {
		if util.str_is_empty(text) {
			return
		}
		ds.emulation.pointer = value
		start_emulation_comment(ds)
		if ds.settings.emulated_offsets && ([^]u8)(text)[0] == '"' {
			cons.rz_cons_printf(console, "; 0x%llx %s", value, text)
		} else {
			cons.rz_cons_printf(console, "; %s", text)
		}
	} else {
		start_emulation_comment(ds)
		cons.rz_cons_printf(console, "; %s=0x%llx", name, value)
		if !util.str_is_empty(text) {
			cons.rz_cons_printf(console, " %s", text)
		}
	}
	end_emulation_comment(ds)
}

@(private = "file")
register_write :: proc "c" (esil: ^arch.Esil, name: cstring, value: ^u64) -> c.int {
	ds := (^Disassembly)(esil.user)
	if ds == nil || (!ds.settings.emulated_leas && ds.analysis_op.type == arch.OP_TYPE_LEA) {
		// Strings are loaded with adrp and add on arm64, where the result of the first is no string
		return 0
	}
	state := &ds.emulation
	state.has_effect = true
	if ds.settings.emulated_ssa {
		if state.versions == nil {
			state.versions = util.sdb_new0()
		}
		util.sdb_num_inc(state.versions, name, 1)
		print_version(ds, ">", name)
	} else if ds.settings.pointers {
		print_register_value(ds, name, value^)
	}
	return 0
}

// Whether the option emu.skip allows to emulate an address with its metadata.
@(private = "file")
can_emulate :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	skipped := config.rz_config_get(core.config, "emu.skip")
	metadata := arch.rz_meta_get_all_at(core.analysis, addr)
	if metadata == nil {
		return true
	}
	defer util.rz_pvector_free(metadata)
	for node in pointers_of(metadata, ^util.Interval_Node) {
		letter := arch.rz_meta_type_as_char((^arch.Analysis_Meta_Item)(node.data).type)
		if libc.strchr(skipped, c.int(letter)) != nil {
			return false
		}
	}
	return true
}

// The register gp on MIPS is the same in the whole program for the option analysis.gpfixed.
@(private = "file")
fix_global_pointer :: proc "contextless" (core: ^Core) {
	architecture := config.rz_config_get(core.config, "asm.arch")
	if architecture != nil &&
	   libc.strstr(architecture, "mips") != nil &&
	   config.rz_config_get_b(core.config, "analysis.gpfixed") {
		gp := u64(config.rz_config_get_i(core.config, "analysis.gp"))
		regs.rz_reg_setv(arch.rz_analysis_get_reg(core.analysis), "gp", gp)
	}
}

// Emulates the current instruction, whose hooks print comments. Changes the registers.
@(private = "file")
emulate_instruction :: proc "contextless" (ds: ^Disassembly, esil: ^arch.Esil, addr: u64) {
	registers := arch.rz_analysis_get_reg(ds.core.analysis)
	pc := regs.rz_reg_get_name(registers, debug.ROLE_PC)
	if pc != nil {
		regs.rz_reg_setv(registers, pc, addr + u64(ds.analysis_op.size))
		esil.cb.hook_reg_write = register_write
		esil.cb.hook_reg_read = register_read
	}
	hook: Memory_Write_Hook = forbid_write
	switch {
	case ds.settings.emulate_stack:
		hook = forbid_stack_write
	case ds.settings.emulate_writes:
		hook = allow_write
	}
	esil.cb.hook_mem_write = hook
	ds.emulation.has_effect = false
	text := esil_of(&ds.analysis_op)
	if !util.str_is_empty(text) {
		fix_global_pointer(ds.core)
		arch.rz_analysis_esil_set_pc(esil, addr)
		arch.rz_analysis_esil_parse(esil, text)
	}
	arch.rz_analysis_esil_stack_free(esil)
}

// Prints a comment about the current instruction after its emulation.
@(private = "file")
print_effect :: proc "contextless" (ds: ^Disassembly, esil: ^arch.Esil, addr: u64) {
	core := ds.core
	op := &ds.analysis_op
	switch op.type {
	case arch.OP_TYPE_SWI:
		text := rz_core_syscall_as_string(core, i64(op.val), addr)
		if text != nil {
			start_emulation_comment(ds)
			cons.rz_cons_printf(core.cons, "; %s", text)
			end_emulation_comment(ds)
			util.free(rawptr(text))
		}
	case arch.OP_TYPE_CJMP:
		start_emulation_comment(ds)
		print_text(core, "; likely" if ds.emulation.has_effect else "; unlikely")
		end_emulation_comment(ds)
	case arch.OP_TYPE_JMP:
		if arch.rz_analysis_get_function_at(core.analysis, op.jump) != nil ||
		   flag.rz_flag_get_at(core.flags, op.jump, false) != nil {
			print_emulated_call(ds, esil)
		}
	case arch.OP_TYPE_UCALL,
	     arch.OP_TYPE_ICALL,
	     arch.OP_TYPE_RCALL,
	     arch.OP_TYPE_IRCALL,
	     arch.OP_TYPE_CALL:
		print_emulated_call(ds, esil)
	}
	print_color_reset(ds)
}

// Emulates the current instruction for the option asm.emu and prints comments about it.
@(private)
print_emulation :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.emulation {
		return
	}
	core := ds.core
	addr := rz_core_pava(core, ds.at)
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil {
		begin_emulation(ds)
		esil = arch.rz_analysis_get_esil(core.analysis)
	}
	if esil == nil || !can_emulate(core, addr) {
		return
	}
	hold := config.rz_config_hold_new(core.config)
	if hold == nil {
		return
	}
	defer config.rz_config_hold_free(hold)
	defer config.rz_config_hold_restore(hold)
	hook := esil.cb.hook_mem_write
	defer esil.cb.hook_mem_write = hook

	print_text(core, color_of(ds, palette_of(ds).comment))
	emulate_instruction(ds, esil, addr)
	config.rz_config_hold_var(hold, cstring("io.cache"), cstring(nil))
	config.rz_config_set(core.config, "io.cache", "true")
	if ds.settings.comments {
		print_effect(ds, esil, addr)
	}
}

// The address of the function which the instruction calls.
@(private = "file")
called_address :: proc "contextless" (ds: ^Disassembly, esil: ^arch.Esil) -> u64 {
	is_unset :: proc "contextless" (addr: u64) -> bool {
		return addr == 0 || addr == max(u64)
	}
	op := &ds.analysis_op
	if op.type != arch.OP_TYPE_RCALL && op.jump != max(u64) {
		return op.jump
	}
	addr := u64(op.ptr)
	if is_unset(addr) {
		arch.rz_analysis_esil_reg_read(esil, "$jt", &addr, nil)
	}
	if is_unset(addr) {
		registers := arch.rz_analysis_get_reg(ds.core.analysis)
		addr = regs.rz_reg_getv(registers, regs.rz_reg_get_name(registers, debug.ROLE_PC))
	}
	return addr
}

// Prints the type and the name of a function on a new line. Returns whether arguments follow.
@(private = "file")
print_typed_name :: proc "contextless" (ds: ^Disassembly, name: cstring) -> bool {
	core := ds.core
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	if ds.settings.comments_right && cons.rz_cons_get_buffer(core.cons) != nil {
		end_line(ds)
		continue_line(ds)
	}
	start_emulation_comment(ds)
	print_text(core, color_of(ds, palette_of(ds).comment))
	start_comment(ds, is_aligned = false)
	print_signature_start(ds, typedb, name)
	if types.rz_type_func_args_count(typedb, name) != 0 {
		return true
	}
	start_comment(ds, is_aligned = false)
	print_text(core, "void)")
	end_comment(ds)
	return false
}

// The value of asm.types to print more about the arguments
@(private = "file")
VERBOSE_TYPES :: 2

// Prints the value of an argument with its format.
@(private = "file")
print_argument_value :: proc "contextless" (ds: ^Disassembly, argument: ^arch.Analysis_Func_Arg, is_on_stack: bool) {
	PRINT_MUSTSEE :: 1
	PRINT_QUIET :: 1 << 8
	core := ds.core
	if is_on_stack && ds.settings.call_types >= VERBOSE_TYPES {
		type := types.rz_type_as_string(arch.rz_analysis_get_type_db(core.analysis), argument.orig_c_type)
		cons.rz_cons_printf(core.cons, "%s", type)
		util.free(rawptr(type))
	}
	addr := argument.src
	if addr != 0 && addr != u64(max(u32)) && addr != max(u64) {
		pointer: cstring = "*" if is_on_stack else ""
		format := util.rz_str_newf("%s%s %s", pointer, argument.fmt, argument.name)
		mode: c.int = PRINT_MUSTSEE if ds.settings.call_types == VERBOSE_TYPES else PRINT_MUSTSEE | PRINT_QUIET
		text := rz_core_print_format(core, format, mode, addr)
		util.rz_str_trim(text)
		print_text(core, cstring(text))
		util.free(rawptr(format))
		util.free(text)
	} else {
		print_text(core, "-1")
	}
	cons.rz_cons_chop(core.cons)
}

// Prints why the value of an argument is unknown.
@(private = "file")
print_unknown_argument :: proc "contextless" (ds: ^Disassembly, argument: ^arch.Analysis_Func_Arg) {
	start_comment(ds, is_aligned = false)
	if ds.settings.call_types < VERBOSE_TYPES {
		print_text(ds.core, "?")
	} else if argument.size == 0 {
		print_text(ds.core, "_format")
	} else {
		typedb := arch.rz_analysis_get_type_db(ds.core.analysis)
		type := types.rz_type_as_string(typedb, argument.c_type)
		cons.rz_cons_printf(ds.core.cons, "%s : unk_format", text_or_empty(type))
		util.free(rawptr(type))
	}
}

@(private = "file")
print_typed_arguments :: proc "contextless" (ds: ^Disassembly, arguments: ^util.List) {
	typedb := arch.rz_analysis_get_type_db(ds.core.analysis)
	is_on_stack := false
	node := arguments.head
	for argument in next_list_value(&node, ^arch.Analysis_Func_Arg) {
		is_on_stack ||= argument.cc_source != nil && has_prefix(argument.cc_source, "stack")
		if argument.size == 0 && ds.settings.call_types == VERBOSE_TYPES {
			type := types.rz_type_as_string(typedb, argument.c_type)
			start_comment(ds, is_aligned = false)
			cons.rz_cons_printf(ds.core.cons, "%s: unk_size", text_or_empty(type))
			util.free(rawptr(type))
		}
		if util.str_is_empty(argument.fmt) {
			print_unknown_argument(ds, argument)
		} else {
			print_argument_value(ds, argument, is_on_stack)
		}
		start_comment(ds, is_aligned = false)
		print_text(ds.core, ", " if node != nil else ")")
	}
	start_comment(ds, is_aligned = false)
	end_comment(ds)
}

// Prints the values of the registers with the arguments of a function whose type is unknown.
@(private = "file")
print_untyped_arguments :: proc "contextless" (
	ds: ^Disassembly,
	function: ^arch.Analysis_Function,
	name: cstring,
	addr: u64,
) {
	UNKNOWN_COUNT :: 4
	core := ds.core
	count: c.int = UNKNOWN_COUNT
	if function != nil {
		count = c.int(arch.rz_analysis_arg_count(function))
	}
	if count <= 0 {
		return
	}
	start_emulation_comment(ds)
	print_text(core, color_of(ds, palette_of(ds).comment))
	start_comment(ds, is_aligned = false)
	if name != nil {
		cons.rz_cons_printf(core.cons, "; %s(", name)
	} else {
		cons.rz_cons_printf(core.cons, "; 0x%llx(", addr)
	}
	convention := arch.rz_analysis_syscc_default(core.analysis)
	for i in 0 ..< count {
		value := rz_core_arg_get(core, convention, i)
		start_comment(ds, is_aligned = false)
		cons.rz_cons_printf(core.cons, "%s0x%llx", cstring("") if i == 0 else cstring(", "), value)
	}
	start_comment(ds, is_aligned = false)
	print_text(core, ")")
	end_comment(ds)
}

// Prints the call of a function with the current values of its arguments.
@(private = "file")
print_emulated_call :: proc "contextless" (ds: ^Disassembly, esil: ^arch.Esil) {
	core := ds.core
	addr := called_address(ds, esil)
	function := arch.rz_analysis_get_function_at(core.analysis, addr)
	name: cstring
	if function != nil {
		name = function.name
	} else {
		item := flag.rz_flag_get_i(core.flags, addr)
		name = item.name if item != nil else nil
	}
	if name != nil {
		typed_name := arch.rz_analysis_function_name_resolve(core.analysis, name)
		defer util.free(rawptr(typed_name))
		if typed_name != nil && (ds.settings.call_types < 1 || !print_typed_name(ds, typed_name)) {
			return
		}
	}
	// The arguments are read as if the return address was not on the stack
	registers := arch.rz_analysis_get_reg(core.analysis)
	sp := regs.rz_reg_get_name(registers, debug.ROLE_SP)
	stack := regs.rz_reg_getv(registers, sp)
	regs.rz_reg_setv(registers, sp, stack + (8 if arch.rz_asm_is_bits(core.rasm, 64) else 4))
	arguments := rz_core_get_func_args(core, name)
	defer util.rz_list_free(arguments)
	if !list_is_empty(arguments) {
		// The function returns, so the return address stays removed
		print_typed_arguments(ds, arguments)
		return
	}
	print_untyped_arguments(ds, function, name, addr)
	regs.rz_reg_setv(registers, sp, stack)
}

// The values of all general purpose registers. Printing or analyzing code selects its architecture,
// and then the register profile can have another size.
@(private)
Saved_Registers :: struct {
	// To be released with free(), nil without registers
	values: [^]u8,
	size:   c.int,
}

@(private)
save_registers :: proc "contextless" (reg: ^regs.Reg) -> Saved_Registers {
	return {regs.rz_reg_arena_peek(reg), register_values_size(reg)}
}

@(private = "file")
register_values_size :: proc "contextless" (reg: ^regs.Reg) -> c.int {
	set := regs.rz_reg_regset_get(reg, REGISTER_TYPE_GPR)
	return set.arena.size if set != nil && set.arena != nil else 0
}

// Drops the values and returns false if the register profile has another size now.
@(private)
restore_saved_registers :: proc "contextless" (reg: ^regs.Reg, saved: Saved_Registers) -> bool {
	if saved.values == nil || register_values_size(reg) != saved.size {
		return false
	}
	regs.rz_reg_arena_poke(reg, saved.values)
	return true
}

// Sets the registers and the global pointer on entry of the block, before its disassembly with
// emulation. These are the ones of pass_registers(), which the block loses, otherwise the initial ones.
@(private)
restore_block_registers :: proc "contextless" (
	analysis: ^arch.Analysis,
	block: ^arch.Analysis_Block,
	initial: Saved_Registers,
) {
	reg := arch.rz_analysis_get_reg(analysis)
	if block.parent_reg_arena == nil {
		restore_saved_registers(reg, initial)
		return
	}
	is_restored := restore_saved_registers(reg, {block.parent_reg_arena, block.parent_reg_arena_size})
	util.free(block.parent_reg_arena)
	block.parent_reg_arena = nil
	if is_restored {
		if gp := regs.rz_reg_getv(reg, "gp"); gp != 0 {
			arch.rz_analysis_set_gp(analysis, gp)
		}
	}
}

// Hands the registers after the last disassembly with emulation, which was that of the block, to a
// later block of the function, if no other block did.
@(private)
pass_registers :: proc "contextless" (
	analysis: ^arch.Analysis,
	function: ^arch.Analysis_Function,
	block: ^arch.Analysis_Block,
	target: u64,
) {
	if target == max(u64) || target <= block.addr {
		return
	}
	next := arch.rz_analysis_get_block_at(block.analysis, target)
	if next == nil || next.parent_reg_arena != nil || !util.rz_list_contains(next.fcns, function) {
		return
	}
	size: c.int
	if values := arch.rz_analysis_get_last_disasm_reg(analysis, &size); values != nil {
		next.parent_reg_arena = ([^]u8)(util.rz_mem_dup(values, size))
		next.parent_reg_arena_size = size
	}
}
