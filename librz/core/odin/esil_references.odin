// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Search for references by emulating code with ESIL (aae).
package rz_core

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// Mirrors RZ_REG_NAME_*.
@(private = "file")
ROLE_PC :: 0
@(private = "file")
ROLE_SP :: 1
@(private = "file")
ROLE_SN :: 23

@(private = "file")
FLAGS_SPACE_SYSCALLS :: "syscalls"

// Larger ranges are not analyzed.
@(private = "file")
MAX_SCAN_SIZE :: 0x7ffffff

// Lower addresses are more likely numbers.
@(private = "file")
MIN_ADDRESS :: 0x100

// How far to go after an instruction without a size, and after data.
@(private = "file")
SKIPPED_SIZE :: 4

// Size of the prefix of the pointed data which has to be readable.
@(private = "file")
PROBE_SIZE :: 128

@(private = "file")
interrupt_analysis :: proc "c" (user: rawptr) {
	core := (^Core)(user)
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil != nil {
		esil.esilinterstate.analysis_stop = true
	}
	libc.fprintf(libc.stderr, "^C\n")
}

@(private = "file")
is_probable_address :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	if addr < MIN_ADDRESS || addr == u64(max(u32)) || addr == max(u64) {
		return false
	}
	return bool(io.rz_io_is_valid_offset(core.io, addr, 0))
}

// The state which the hooks need, esil.user points to it.
@(private = "file")
Hook_State :: struct {
	op:            ^arch.Analysis_Op,
	// Can be nil
	function:      ^arch.Analysis_Function,
	stack_name:    cstring,
	initial_stack: u64,
	shadow_store:  arch.Stack_Addr,
}

@(private = "file")
accessed_register :: proc "contextless" (op: ^arch.Analysis_Op, access: c.int) -> cstring {
	value := op.dst if access == arch.VAR_ACCESS_TYPE_WRITE else op.src[0]
	return value.reg.name if value != nil && value.reg != nil else nil
}

@(private = "file")
accessed_displacement :: proc "contextless" (op: ^arch.Analysis_Op, access: c.int) -> i64 {
	value := op.dst if access == arch.VAR_ACCESS_TYPE_WRITE else op.src[0]
	if access != arch.VAR_ACCESS_TYPE_WRITE {
		second := op.src[1]
		if second != nil && (second.imm != 0 || second.delta != 0) {
			value = second
		}
	}
	return value.imm + value.delta if value != nil else 0
}

// Adds the access to the variable at the address, which is created if needed.
@(private = "file")
track_stack_access :: proc "contextless" (esil: ^arch.Esil, addr: u64, access, length: c.int) {
	state := (^Hook_State)(esil.user)
	name := accessed_register(state.op, access)
	if state.function == nil || name == nil {
		return
	}
	reg := arch.rz_analysis_get_reg((^arch.Analysis)(esil.panalysis))
	if addr < regs.rz_reg_getv(reg, state.stack_name) || addr >= state.initial_stack {
		return
	}
	offset := i64(addr - state.initial_stack) + state.shadow_store
	storage := arch.Analysis_Var_Storage {
		type = .Stack,
	}
	storage.stack_off = offset
	variable := arch.rz_analysis_function_get_var_at(state.function, &storage)
	if variable == nil && offset >= -i64(state.function.maxstack) {
		// The shadow space is marked with an s to avoid conflicts
		prefix: cstring = "s" if offset > 0 else ""
		text := util.rz_str_newf("var_%s%llxh", prefix, abs(offset))
		variable = arch.rz_analysis_function_set_var(state.function, &storage, nil, length, text)
		util.free(rawptr(text))
	}
	if variable != nil {
		displacement := accessed_displacement(state.op, access)
		arch.rz_analysis_var_set_access(variable, name, state.op.addr, access, displacement)
	}
}

@(private = "file")
on_memory_write :: proc "c" (esil: ^arch.Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	track_stack_access(esil, addr, arch.VAR_ACCESS_TYPE_WRITE, length)
	return 1
}

@(private = "file")
load :: proc "contextless" (data: [^]u8, $Little, $Big: typeid, is_big_endian: bool) -> u64 {
	if is_big_endian {
		return u64(intrinsics.unaligned_load((^Big)(data)))
	}
	return u64(intrinsics.unaligned_load((^Little)(data)))
}

// Adds references to the read address and to the address which is stored there.
@(private = "file")
on_memory_read :: proc "c" (esil: ^arch.Esil, addr: u64, data: [^]u8, length: c.int) -> c.int {
	core := (^Core)(esil.pcore)
	state := esil.esilinterstate
	if addr != max(u64) {
		state.last_read = addr
	}
	track_stack_access(esil, addr, arch.VAR_ACCESS_TYPE_READ, length)
	if !is_probable_address(core, addr) ||
	   !io.rz_io_read_at_mapped(core.io, addr, data, c.size_t(length)) {
		return 0
	}
	is_big_endian := bool(arch.rz_asm_is_big_endian_set(core.rasm))
	target: u64
	switch length {
	case 2:
		target = load(data, u16le, u16be, is_big_endian)
	case 4:
		target = load(data, u32le, u32be, is_big_endian)
	case 8:
		target = load(data, u64le, u64be, is_big_endian)
	}
	if length == 2 || length == 4 || length == 8 {
		state.last_data = target
		probe: [PROBE_SIZE]u8 = ---
		if is_probable_address(core, target) &&
		   io.rz_io_read_at_mapped(core.io, target, &probe[0], len(probe)) {
			arch.rz_analysis_xrefs_set(core.analysis, esil.address, target, .Data)
			rz_core_add_string_ref(core, esil.address, target)
			state.last_data = max(u64)
		}
	}
	arch.rz_analysis_xrefs_set(core.analysis, esil.address, addr, .Data)
	return 0
}

@(private = "file")
on_register_write :: proc "c" (esil: ^arch.Esil, name: cstring, value: ^u64) -> c.int {
	if esil == nil {
		return 0
	}
	analysis := (^arch.Analysis)(esil.panalysis)
	core := (^Core)(esil.pcore)
	op := (^Hook_State)(esil.user).op
	addr := value^
	width := arch.rz_analysis_guessed_mem_access_width(analysis)
	track_stack_access(esil, addr, arch.VAR_ACCESS_TYPE_PTR, c.int(width))

	bits := arch.rz_asm_get_bits(core.rasm)
	if bits > 32 || !arch.rz_asm_is_arch(core.rasm, "arm") {
		return 0
	}
	// The lowest bit of the target of bx and blx selects the instruction set
	is_exchange := op != nil && (op.type == arch.OP_TYPE_RCALL || op.type == arch.OP_TYPE_RJMP)
	if is_exchange && arch.rz_analysis_get_options(analysis).armthumb && name == "pc" {
		if addr & 1 == 0 {
			arch.rz_analysis_hint_set_bits(analysis, addr, 32)
		} else {
			pc := regs.rz_reg_getv(arch.rz_analysis_get_reg(analysis), "pc")
			if pc != u64(max(u32)) &&
			   pc != max(u64) &&
			   io.rz_io_is_valid_offset(core.io, addr, io.PERM_X) {
				arch.rz_analysis_hint_set_bits(analysis, addr - 1, 16)
			}
		}
	}
	if bits == 32 && addr & 1 == 0 && io.rz_io_is_valid_offset(core.io, addr, 0) {
		rz_core_add_string_ref(core, esil.address, addr)
	}
	return 0
}

// Handles functions like `mov ebx, [esp]; ret`, which return their own return address. ESIL does not
// always keep the values on the stack, therefore the expression gets the address as a number.
@(private = "file")
emulate_program_counter_getter :: proc "contextless" (core: ^Core, esil: ^arch.Esil) {
	addr := esil.cur
	function := arch.rz_analysis_get_fcn_in(core.analysis, addr, 0)
	if function == nil {
		return
	}
	size := arch.rz_analysis_function_linear_size(function)
	if size == 0 {
		return
	}
	data := ([^]u8)(util.malloc(c.size_t(size) + 2))
	if data == nil {
		return
	}
	io.rz_io_read_at_mapped(core.io, addr, data, c.size_t(size) + 1)
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	copied := esil^
	if emulate_move_from_stack(core, &copied, &op, addr, data[:size]) {
		position := u64(op.size)
		arch.rz_analysis_op_fini(&op)
		arch.rz_analysis_op_init(&op)
		if emulate_return(core, &copied, &op, addr + position, data[:size], position) {
			esil^ = copied
		}
	}
	arch.rz_analysis_op_fini(&op)
	util.free(data)
}

@(private = "file")
emulate_move_from_stack :: proc "contextless" (
	core: ^Core,
	esil: ^arch.Esil,
	op: ^arch.Analysis_Op,
	addr: u64,
	data: []u8,
) -> bool {
	size := arch.rz_analysis_op(
		core.analysis,
		op,
		addr,
		raw_data(data),
		u64(len(data)),
		arch.OP_MASK_ESIL,
	)
	if size <= 0 || op.size <= 0 || (op.type != arch.OP_TYPE_MOV && op.type != arch.OP_TYPE_CMOV) {
		return false
	}
	arch.rz_asm_set_pc(core.rasm, addr)
	stack_name := string(regs.rz_reg_get_name(arch.rz_analysis_get_reg(core.analysis), ROLE_SP))
	expression := string(cstring(util.rz_strbuf_get(&op.esil)))
	if stack_name == "" || len(expression) < len(stack_name) + len(",[4]") {
		return false
	}
	loaded := expression[len(stack_name):]
	if expression[:len(stack_name)] != stack_name || loaded[:2] != ",[" {
		return false
	}
	// Behind the load is what happens to the value, like ",ebx,="
	text := util.rz_str_newf("%llu%s", esil.old, cstring(raw_data(loaded[len(",[4]"):])))
	if text == nil {
		return false
	}
	util.rz_str_trim(([^]u8)(text))
	arch.rz_analysis_esil_set_pc(esil, addr)
	arch.rz_analysis_esil_parse(esil, text)
	arch.rz_analysis_esil_stack_free(esil)
	util.free(rawptr(text))
	return true
}

@(private = "file")
emulate_return :: proc "contextless" (
	core: ^Core,
	esil: ^arch.Esil,
	op: ^arch.Analysis_Op,
	addr: u64,
	data: []u8,
	position: u64,
) -> bool {
	size := arch.rz_analysis_op(
		core.analysis,
		op,
		addr,
		([^]u8)(raw_data(data))[position:],
		u64(len(data)) - position,
		arch.OP_MASK_ESIL,
	)
	if size <= 0 || op.size <= 0 || (op.type != arch.OP_TYPE_RET && op.type != arch.OP_TYPE_CRET) {
		return false
	}
	arch.rz_asm_set_pc(core.rasm, addr)
	arch.rz_analysis_esil_set_pc(esil, addr)
	expression := cstring(util.rz_strbuf_get(&op.esil))
	if util.str_is_empty(expression) {
		return false
	}
	arch.rz_analysis_esil_parse(esil, expression)
	arch.rz_analysis_esil_stack_free(esil)
	return true
}

// Goes through a range of addresses, or through the blocks of a function in depth. Every block after
// the first one of a path has its own copy of the registers.
@(private = "file")
Code_Iterator :: struct {
	core:        ^Core,
	start, end:  u64,
	// Can be nil
	function:    ^arch.Analysis_Function,
	block:       ^arch.Analysis_Block,
	// Blocks which were not visited yet, and the current path. Both are lists of ^Analysis_Block.
	unvisited:   ^util.List,
	path:        ^util.List,
	// The current case of each switch on the path, as nodes of the lists of Analysis_Case_Op.
	switch_path: ^util.List,
}

@(private = "file")
finish_iterator :: proc "contextless" (iterator: ^Code_Iterator) {
	if iterator.path != nil {
		reg := arch.rz_analysis_get_reg(iterator.core.analysis)
		for _ in 1 ..< iterator.path.length {
			regs.rz_reg_arena_pop(reg)
		}
	}
	util.rz_list_free(iterator.path)
	util.rz_list_free(iterator.switch_path)
	util.rz_list_free(iterator.unvisited)
}

@(private = "file")
start_function :: proc "contextless" (iterator: ^Code_Iterator) -> bool {
	iterator.path = util.rz_list_new()
	iterator.switch_path = util.rz_list_new()
	iterator.unvisited = util.rz_list_new()
	blocks := &iterator.function.bbs.v
	for block in ([^]rawptr)(blocks.a)[:blocks.len] {
		util.rz_list_append(iterator.unvisited, block)
	}
	analysis := iterator.core.analysis
	iterator.block = arch.rz_analysis_get_block_at(analysis, iterator.function.addr)
	if iterator.block == nil {
		// A function made by hand does not need a block at its address
		iterator.block = arch.rz_analysis_get_block_at(analysis, iterator.start)
	}
	if iterator.block == nil {
		return false
	}
	util.rz_list_push(iterator.path, iterator.block)
	return true
}

@(private = "file")
find_unvisited :: proc "contextless" (iterator: ^Code_Iterator, addr: u64) -> ^util.List_Node {
	for node := iterator.unvisited.head; node != nil; node = node.next {
		if (^arch.Analysis_Block)(node.val).addr == addr {
			return node
		}
	}
	return nil
}

@(private = "file")
last_switch_case :: proc "contextless" (iterator: ^Code_Iterator) -> ^util.List_Node {
	tail := iterator.switch_path.tail
	return (^util.List_Node)(tail.val) if tail != nil else nil
}

// Leaves blocks of the path until one of them has a way which was not visited.
@(private = "file")
go_back :: proc "contextless" (iterator: ^Code_Iterator) -> ^util.List_Node {
	reg := arch.rz_analysis_get_reg(iterator.core.analysis)
	current_case := last_switch_case(iterator)
	for iterator.path.length > 0 {
		next: ^util.List_Node
		regs.rz_reg_arena_pop(reg)
		block := (^arch.Analysis_Block)(util.rz_list_pop(iterator.path))
		if block.fail != max(u64) {
			next = find_unvisited(iterator, block.fail)
			if next != nil {
				regs.rz_reg_arena_push(reg)
				util.rz_list_push(iterator.path, block)
			}
		}
		if next == nil && current_case != nil && current_case.next != nil {
			if (^arch.Analysis_Case_Op)(current_case.val).jump == block.addr {
				current_case = current_case.next
				util.rz_list_pop(iterator.switch_path)
				util.rz_list_push(iterator.switch_path, current_case)
				next = find_unvisited(iterator, (^arch.Analysis_Case_Op)(current_case.val).jump)
			}
		}
		if current_case != nil && current_case.next == nil {
			util.rz_list_pop(iterator.switch_path)
			current_case = last_switch_case(iterator)
		}
		if next != nil {
			return next
		}
	}
	return nil
}

// Changes position, which is relative to the start, to the one of the next code. Returns false at the
// end.
@(private = "file")
advance :: proc "contextless" (iterator: ^Code_Iterator, position: ^u64) -> bool {
	position^ += 1
	addr := iterator.start + position^
	if iterator.function == nil {
		return addr < iterator.end
	}
	if iterator.block == nil && !start_function(iterator) {
		return false
	}
	block := iterator.block
	if addr < block.addr + block.size {
		return true
	}
	regs.rz_reg_arena_push(arch.rz_analysis_get_reg(iterator.core.analysis))
	next: ^util.List_Node
	if block.switch_op != nil {
		first := block.switch_op.cases.head
		if first != nil {
			next = find_unvisited(iterator, (^arch.Analysis_Case_Op)(first.val).jump)
		}
		if next != nil {
			util.rz_list_push(iterator.switch_path, first)
		}
	} else {
		next = find_unvisited(iterator, block.jump)
		if next == nil && block.fail != max(u64) {
			next = find_unvisited(iterator, block.fail)
		}
	}
	if next == nil {
		next = go_back(iterator)
	}
	if next == nil {
		return false
	}
	iterator.block = (^arch.Analysis_Block)(next.val)
	util.rz_list_push(iterator.path, iterator.block)
	util.rz_list_delete(iterator.unvisited, next)
	position^ = iterator.block.addr - iterator.start
	return true
}

@(private = "file")
Architecture :: enum {
	Other,
	Thumb,
	Arm32,
	Arm64,
	Mips,
}

@(private = "file")
Reference_Search :: struct {
	core:          ^Core,
	reg:           ^regs.Reg,
	esil:          ^arch.Esil,
	op:            ^arch.Analysis_Op,
	start:         u64,
	data:          []u8,
	pc_name:       cstring,
	// Register of the system call number, or nil
	number_name:   cstring,
	architecture:  Architecture,
	is_arm:        bool,
	find_strings:  bool,
	is_lazy:       bool,
	// Only used for MIPS
	set_global:    bool,
	global:        u64,
}

@(private = "file")
is_data :: proc "contextless" (core: ^Core, addr: u64) -> bool {
	items := arch.rz_meta_get_all_in(core.analysis, addr, .Any)
	if items == nil {
		return false
	}
	found := false
	for node in ([^]^util.Interval_Node)(items.v.a)[:items.v.len] {
		#partial switch (^arch.Analysis_Meta_Item)(node.data).type {
		case .Data, .String, .Format:
			found = true
		}
	}
	util.rz_pvector_free(items)
	return found
}

// Whether the configuration emu.lazy skips the type.
@(private = "file")
is_skipped_if_lazy :: proc "contextless" (type: u32) -> bool {
	if type & arch.OP_TYPE_REP != 0 {
		return true
	}
	switch type & arch.OP_TYPE_MASK {
	case arch.OP_TYPE_JMP,
	     arch.OP_TYPE_CJMP,
	     arch.OP_TYPE_CALL,
	     arch.OP_TYPE_RET,
	     arch.OP_TYPE_ILL,
	     arch.OP_TYPE_NOP,
	     arch.OP_TYPE_UJMP,
	     arch.OP_TYPE_IO,
	     arch.OP_TYPE_LEAVE,
	     arch.OP_TYPE_CRYPTO,
	     arch.OP_TYPE_CPL,
	     arch.OP_TYPE_SYNC,
	     arch.OP_TYPE_SWI,
	     arch.OP_TYPE_CMP,
	     arch.OP_TYPE_ACMP,
	     arch.OP_TYPE_NULL,
	     arch.OP_TYPE_CSWI,
	     arch.OP_TYPE_TRAP,
	     arch.OP_TYPE_PUSH,
	     arch.OP_TYPE_POP:
		return true
	}
	return false
}

@(private = "file")
add_system_call_flag :: proc "contextless" (search: ^Reference_Search, addr: u64) {
	core := search.core
	util.rz_spaces_set(&core.flags.spaces, FLAGS_SPACE_SYSCALLS)
	number := c.int(search.op.val)
	if search.architecture != .Thumb {
		number = c.int(regs.rz_reg_getv(search.reg, search.number_name))
	}
	name: [256]u8
	item := syscall.rz_syscall_get(arch.rz_analysis_get_syscall(core.analysis), number, -1)
	if item != nil {
		util.snprintf(&name[0], len(name), "syscall.%s", item.name)
	} else {
		util.snprintf(&name[0], len(name), "syscall.%d", number)
	}
	flag.rz_flag_set_next(core.flags, cstring(&name[0]), addr, 1)
	syscall.rz_syscall_item_free(item)
	util.rz_spaces_set(&core.flags.spaces, nil)
}

@(private = "file")
add_reference :: proc "contextless" (search: ^Reference_Search, from, to: u64, type: arch.Xref_Type) {
	arch.rz_analysis_xrefs_set(search.core.analysis, from, to, type)
}

@(private = "file")
add_string_reference :: proc "contextless" (search: ^Reference_Search, to: u64) {
	if search.find_strings {
		rz_core_add_string_ref(search.core, search.op.addr, to)
	}
}

// MIPS loads addresses with lui and addiu.
@(private = "file")
add_mips_sum :: proc "contextless" (search: ^Reference_Search, addr: u64) {
	core := search.core
	target := search.esil.cur
	first, second := search.op.src[0], search.op.src[1]
	if first == nil || first.reg == nil || first.reg.name == nil || second == nil {
		return
	}
	if first.reg.name == "sp" || first.reg.name == "zero" {
		return
	}
	if target <= 0xffff ||
	   target & 0xffff != u64(second.imm) & 0xffff ||
	   !is_probable_address(core, target) {
		return
	}
	add_reference(search, addr, target, .Data)
	add_string_reference(search, target)
	text: cstring
	if item := rz_core_flag_get_by_spaces(core.flags, target); item != nil {
		arch.rz_meta_set_string(core.analysis, .Comment, addr, item.name)
	} else if rz_core_get_string_at(core, target, &text, nil, nil, true) {
		comment := util.rz_str_newf("esilref: '%s'", text)
		// The comment is used as a format string elsewhere
		util.rz_str_replace_char(([^]u8)(comment), '%', '&')
		arch.rz_meta_set_string(core.analysis, .Comment, addr, comment)
		util.free(rawptr(text))
		util.free(rawptr(comment))
	}
}

// Adds what the emulated instruction refers to.
@(private = "file")
add_references :: proc "contextless" (search: ^Reference_Search, addr: u64) {
	core, esil, op := search.core, search.esil, search.op
	switch op.type {
	case arch.OP_TYPE_LEA:
		if search.architecture == .Arm64 {
			add_reference(search, addr, esil.cur, .String)
		}
		target := esil.cur
		permission: c.int = arch.rz_analysis_get_options(core.analysis).noncode == 0 ? 1 : 0
		if op.ptr != 0 && io.rz_io_is_valid_offset(core.io, u64(op.ptr), permission) {
			target = u64(op.ptr)
		}
		add_reference(search, addr, target, .String)
		add_string_reference(search, u64(op.ptr))
	case arch.OP_TYPE_ADD:
		if search.is_arm {
			add_reference(search, addr, esil.cur, .Data)
			add_string_reference(search, esil.cur)
		} else if search.architecture == .Mips && arch.rz_asm_is_bits(core.rasm, 32) {
			add_mips_sum(search, addr)
		}
	case arch.OP_TYPE_LOAD:
		state := esil.esilinterstate
		for target in ([2]u64{state.last_read, state.last_data}) {
			if is_probable_address(core, target) {
				add_reference(search, addr, target, .Data)
				add_string_reference(search, target)
			}
		}
	case arch.OP_TYPE_JMP:
		if is_probable_address(core, op.jump) {
			add_reference(search, addr, op.jump, .Code)
		}
	case arch.OP_TYPE_CALL:
		if is_probable_address(core, op.jump) {
			add_reference(search, addr, op.jump, .Call)
		}
		esil.old = addr + u64(op.size)
		emulate_program_counter_getter(core, esil)
	case arch.OP_TYPE_UJMP,
	     arch.OP_TYPE_RJMP,
	     arch.OP_TYPE_UCALL,
	     arch.OP_TYPE_ICALL,
	     arch.OP_TYPE_RCALL,
	     arch.OP_TYPE_IRCALL,
	     arch.OP_TYPE_MJMP:
		target := esil.jump_target
		if target == 0 || target == max(u64) {
			target = regs.rz_reg_getv(search.reg, search.pc_name)
		}
		if is_probable_address(core, target) {
			is_call := op.type & arch.OP_TYPE_MASK == arch.OP_TYPE_UCALL
			add_reference(search, addr, target, .Call if is_call else .Code)
			rz_core_analysis_fcn(core, target, max(u64), c.int(arch.Xref_Type.Null), 1)
		}
	}
}

// Emulates the instruction at the position. Returns its address and the position of its last byte, or
// of the last byte which can be skipped.
@(private = "file")
emulate_at :: proc "contextless" (search: ^Reference_Search, position: u64) -> (addr, last: u64) {
	core, op := search.core, search.op
	addr = search.start + position
	if is_data(core, addr) {
		return addr, position + SKIPPED_SIZE
	}
	rz_core_seek_arch_bits(core, addr)
	alignment := i32(arch.rz_analysis_get_pc_align(core.analysis))
	if alignment > 1 {
		addr -= addr % u64(alignment)
	}
	arch.rz_asm_set_pc(core.rasm, addr)
	if position >= u64(len(search.data)) {
		return addr, position
	}
	arch.rz_analysis_op_fini(op)
	arch.rz_analysis_op_init(op)
	arch.rz_analysis_op(
		core.analysis,
		op,
		addr,
		raw_data(search.data[position:]),
		u64(len(search.data)) - position,
		arch.OP_MASK_ESIL | arch.OP_MASK_VAL | arch.OP_MASK_HINT,
	)
	if op.type == arch.OP_TYPE_ILL || op.type == arch.OP_TYPE_UNK {
		return addr, position
	}
	if op.size < 1 {
		return addr, position + SKIPPED_SIZE - 1
	}
	last = position + u64(op.size) - 1
	if search.is_lazy && is_skipped_if_lazy(op.type) {
		return
	}
	if search.number_name != nil && op.type == arch.OP_TYPE_SWI {
		add_system_call_flag(search, addr)
	}
	expression := cstring(util.rz_strbuf_get(&op.esil))
	if util.str_is_empty(expression) {
		return
	}
	arch.rz_analysis_esil_set_pc(search.esil, addr)
	regs.rz_reg_setv(search.reg, search.pc_name, addr + u64(op.size))
	if search.set_global {
		regs.rz_reg_setv(search.reg, "gp", search.global)
	}
	arch.rz_analysis_esil_parse(search.esil, expression)
	add_references(search, addr)
	arch.rz_analysis_esil_stack_free(search.esil)
	return
}

@(private = "file")
run_search :: proc "contextless" (search: ^Reference_Search, function: ^arch.Analysis_Function) {
	core := search.core
	size := u64(len(search.data))
	iterator := Code_Iterator {
		core     = core,
		start    = search.start,
		end      = search.start + size,
		function = function,
	}
	position: u64
	for !search.esil.esilinterstate.analysis_stop && !util.rz_interrupt_is_breaked(core.intr) {
		if !io.rz_io_is_valid_offset(core.io, search.start + position, 0) {
			break
		}
		addr, last := emulate_at(search, position)
		if arch.rz_analysis_get_block_at(core.analysis, addr) == nil {
			// Do not jump over the start of a block
			for next := position + 1; next <= last; next += 1 {
				if arch.rz_analysis_get_block_at(core.analysis, search.start + next) != nil {
					last = next - 1
					break
				}
			}
		}
		position = last
		if position > size || !advance(&iterator, &position) {
			break
		}
	}
	finish_iterator(&iterator)
}

// Emulates the range, or the blocks of the function if it is not nil, and adds the references,
// strings, variables and functions which are found.
@(export)
rz_core_analysis_esil :: proc "c" (
	core: ^Core,
	addr, size: u64,
	function: ^arch.Analysis_Function,
) {
	if addr + size <= addr {
		return
	}
	if size > MAX_SCAN_SIZE {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"core: not going to analyze 0x%08llx bytes.\n",
			size,
		)
		return
	}
	data := ([^]u8)(util.malloc(c.size_t(size) + 2))
	if data == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot allocate %llu\n", size + 2)
		return
	}
	reg := arch.rz_analysis_get_reg(core.analysis)
	io.rz_io_read_at_mapped(core.io, addr, data, c.size_t(size) + 1)
	regs.rz_reg_arena_push(reg)

	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil {
		rz_core_analysis_esil_reinit(core)
		esil = arch.rz_analysis_get_esil(core.analysis)
		if esil == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: esil has not been initialized\n")
			util.free(data)
			regs.rz_reg_arena_pop(reg)
			return
		}
		rz_core_analysis_esil_init_mem(core, nil, max(u64), max(u32))
	}
	esil.esilinterstate.last_read = max(u64)
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	stack_name := regs.rz_reg_get_name(reg, ROLE_SP)
	state := Hook_State {
		op            = &op,
		function      = function,
		stack_name    = stack_name,
		initial_stack = regs.rz_reg_getv(reg, stack_name),
	}
	if function != nil && function.cc != nil {
		state.shadow_store = arch.rz_analysis_cc_shadow_store(core.analysis, function.cc)
	}
	esil.user = &state
	esil.cb.hook_reg_write = on_register_write
	esil.cb.hook_mem_read = on_memory_read
	esil.cb.hook_mem_write = on_memory_write
	if state.shadow_store != 0 {
		regs.rz_reg_setv(reg, stack_name, state.initial_stack - u64(state.shadow_store))
	}

	search := Reference_Search {
		core         = core,
		reg          = reg,
		esil         = esil,
		op           = &op,
		start        = addr,
		data         = data[:size],
		pc_name      = regs.rz_reg_get_name(reg, ROLE_PC),
		number_name  = regs.rz_reg_get_name(reg, ROLE_SN),
		is_arm       = bool(arch.rz_asm_is_arch(core.rasm, "arm")),
		find_strings = config.rz_config_get_i(core.config, "analysis.strings") != 0,
		is_lazy      = config.rz_config_get_i(core.config, "emu.lazy") != 0,
		global       = config.rz_config_get_i(core.config, "analysis.gp"),
	}
	if search.is_arm {
		switch arch.rz_asm_get_bits(core.rasm) {
		case 64:
			search.architecture = .Arm64
		case 32:
			search.architecture = .Arm32
		case 16:
			search.architecture = .Thumb
		}
	} else if arch.rz_asm_is_arch(core.rasm, "mips") {
		search.architecture = .Mips
		search.set_global = config.rz_config_get_i(core.config, "analysis.gpfixed") != 0
	}
	if util.str_is_empty(search.pc_name) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot find program counter register in the current profile.\n",
		)
	} else {
		esil.esilinterstate.analysis_stop = false
		util.rz_interrupt_break_push(core.intr, interrupt_analysis, core)
		run_search(&search, function)
		util.rz_interrupt_break_pop(core.intr)
	}
	arch.rz_analysis_op_fini(&op)
	esil.cb.hook_mem_read = nil
	esil.cb.hook_mem_write = nil
	esil.cb.hook_reg_write = nil
	esil.user = nil
	util.free(data)
	regs.rz_reg_arena_pop(reg)
}

@(export)
rz_core_analysis_esil_references_all_functions :: proc "c" (core: ^Core) {
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.head if functions != nil else nil; node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		from := arch.rz_analysis_function_min_addr(function)
		to := arch.rz_analysis_function_max_addr(function)
		rz_core_analysis_esil(core, from, to - from, function)
	}
}

// Searches in the executable maps of the configured range.
@(export)
rz_core_analysis_esil_default :: proc "c" (core: ^Core) {
	list := rz_core_get_boundaries_select(core, "analysis.from", "analysis.to", "analysis.in")
	if list == nil {
		return
	}
	if config.rz_config_get(core.config, "analysis.in") == "range" {
		from := config.rz_config_get_i(core.config, "analysis.from")
		to := config.rz_config_get_i(core.config, "analysis.to")
		if to > from {
			rz_core_analysis_esil(core, from, to - from, nil)
		} else {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: analysis.from > analysis.to\n")
		}
	} else {
		for node := list.head; node != nil; node = node.next {
			mapped := (^io.Map)(node.val)
			if mapped.perm & io.PERM_X != 0 {
				rz_core_analysis_esil(core, mapped.interval.addr, mapped.interval.size, nil)
			}
		}
	}
	util.rz_list_free(list)
}
