// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Cuts blocks after calls to functions which do not return, and finds out which callers do not
// return because of that.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
Relocation_Pass :: struct {
	core:            ^Core,
	// Names, of cstring
	known_functions: ^util.List,
	// Addresses of the arch.Analysis_Function which may not return
	candidates:      ^util.Integer_Set,
}

// Whether no block of the function can return or leave it for an unknown place.
@(private = "file")
never_returns :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) -> bool {
	for item in util.pointers(fcn.bbs) {
		block := (^arch.Analysis_Block)(item)
		op := block_exit_op(core, block)
		if op == nil {
			return false
		}
		can_return := false
		switch op.type & arch.OP_TYPE_MASK {
		case arch.OP_TYPE_ILL, arch.OP_TYPE_RET:
			can_return = true
		case arch.OP_TYPE_UJMP,
		     arch.OP_TYPE_RJMP,
		     arch.OP_TYPE_IJMP,
		     arch.OP_TYPE_IRJMP,
		     arch.OP_TYPE_MJMP:
			can_return = block.switch_op == nil
		case arch.OP_TYPE_JMP:
			can_return = !arch.rz_analysis_function_contains(fcn, op.jump)
		}
		arch.rz_analysis_op_free(op)
		if can_return {
			return false
		}
	}
	return true
}

// Returns a reference to the block with an instruction at exactly the address, or nil.
@(private = "file")
block_with_instruction :: proc "contextless" (core: ^Core, addr: u64) -> ^arch.Analysis_Block {
	blocks := arch.rz_analysis_get_blocks_in(core.analysis, addr)
	if blocks == nil {
		return nil
	}
	defer util.rz_list_free(blocks)
	for node := blocks.head; node != nil; node = node.next {
		block := (^arch.Analysis_Block)(node.val)
		if arch.rz_analysis_block_op_starts_at(block, addr) {
			arch.rz_analysis_block_ref(block)
			return block
		}
	}
	return nil
}

// The address after the call and its delay slots, which still run.
@(private = "file")
end_of_call :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op) -> u64 {
	end := op.addr + u64(op.size)
	for _ in 0 ..< op.delay {
		slot := rz_core_op_analysis(core, end, arch.OP_MASK_BASIC)
		size := slot.size if slot != nil else 0
		arch.rz_analysis_op_free(slot)
		if size < 1 {
			break
		}
		end += u64(size)
	}
	return end
}

// Cuts the block after a call to a relocated function which does not return. Takes the reference
// to the block and returns the one to the block which remains.
@(private = "file")
cut_after_relocation :: proc "contextless" (
	pass: ^Relocation_Pass,
	block: ^arch.Analysis_Block,
	relocation: ^binary.Bin_Reloc,
	op: ^arch.Analysis_Op,
) -> ^arch.Analysis_Block {
	name: cstring
	addr: u64
	if relocation.import_ != nil {
		name, addr = relocation.import_.name, relocation.vaddr
	} else if relocation.symbol != nil {
		name, addr = relocation.symbol.name, relocation.symbol.vaddr
	}
	if name == nil || pass.known_functions == nil {
		return block
	}
	for node := pass.known_functions.head; node != nil; node = node.next {
		if name != cstring(node.val) {
			continue
		}
		arch.rz_analysis_noreturn_add(pass.core.analysis, nil, addr)
		// Before the block can be merged into another one
		for user := block.fcns.head; user != nil; user = user.next {
			util.rz_set_u_add(pass.candidates, u64(uintptr(user.val)))
		}
		return arch.rz_analysis_block_chop_noreturn(block, end_of_call(pass.core, op))
	}
	return block
}

@(private = "file")
check_relocated_reference :: proc "c" (user: rawptr, addr: u64, value: rawptr) -> c.bool {
	pass := (^Relocation_Pass)(user)
	core := pass.core
	xref := (^arch.Xref)(value)
	if xref.type != .Call && xref.type != .Code {
		return true
	}
	code: [32]u8
	if !io.rz_io_read_at_mapped(core.io, addr, &code[0], len(code)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"analysis: Fail to load %d bytes of data at 0x%08llx\n",
			c.int(len(code)),
			addr,
		)
		return true
	}
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	if arch.rz_analysis_op(core.analysis, &op, addr, &code[0], len(code), 0) <= 0 {
		return true
	}
	// A relocation only overrides a part of the instruction
	relocation := rz_core_getreloc(core, addr, op.size)
	if relocation == nil {
		return true
	}
	if block := block_with_instruction(core, addr); block != nil {
		arch.rz_analysis_block_unref(cut_after_relocation(pass, block, relocation, &op))
	}
	return true
}

@(private = "file")
check_relocated_references :: proc "c" (user: rawptr, _: u64, references: rawptr) -> c.bool {
	util.ht_up_foreach((^util.HtUP)(references), check_relocated_reference, user)
	return true
}

// Returns whether it was marked.
@(private = "file")
mark_if_never_returns :: proc "contextless" (core: ^Core, fcn: ^arch.Analysis_Function) -> bool {
	if fcn.addr == 0 || !never_returns(core, fcn) {
		return false
	}
	fcn.is_noreturn = true
	arch.rz_analysis_noreturn_add(core.analysis, nil, fcn.addr)
	return true
}

@(private = "file")
check_candidate :: proc "c" (user: rawptr, fcn: u64, _: rawptr) -> c.bool {
	mark_if_never_returns((^Core)(user), (^arch.Analysis_Function)(uintptr(fcn)))
	return true
}

// Handles calls to imports and symbols whose names tell that they do not return.
@(export)
rz_core_analysis_propagate_noreturn_relocs :: proc "c" (core: ^Core, _: u64) {
	// Decoding can change asm.bits
	bits := arch.rz_asm_get_bits(core.rasm)
	pass := Relocation_Pass {
		core            = core,
		known_functions = arch.rz_analysis_noreturn_functions(core.analysis),
		candidates      = util.rz_set_u_new(),
	}
	util.ht_up_foreach(
		arch.rz_analysis_get_xrefs_to(core.analysis),
		check_relocated_references,
		&pass,
	)
	util.rz_list_free(pass.known_functions)
	arch.rz_asm_set_bits(core.rasm, bits)
	arch.rz_analysis_set_bits(core.analysis, bits)
	util.ht_up_foreach(pass.candidates, check_candidate, core)
	util.rz_set_u_free(pass.candidates)
}

@(private = "file")
push_address :: proc "contextless" (list: ^util.List, addr: u64) {
	value := (^u64)(util.malloc(size_of(u64)))
	if value != nil {
		value^ = addr
		util.rz_list_append(list, value)
	}
}

// Handles a call to a function which does not return. Only looks at the requested function if
// it is not nil.
@(private = "file")
cut_after_call :: proc "contextless" (
	core: ^Core,
	call: u64,
	requested: ^arch.Analysis_Function,
	queue: ^util.List,
	done: ^util.HtUU,
) {
	op := rz_core_op_analysis(core, call, arch.OP_MASK_HINT)
	if op == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot analyze opcode at 0x%08llx\n",
			call,
		)
		return
	}
	end := end_of_call(core, op)
	arch.rz_analysis_op_free(op)
	block := block_with_instruction(core, call)
	if block == nil {
		return
	}
	functions := util.rz_list_clone(block.fcns)
	defer util.rz_list_free(functions)
	if requested == nil {
		// Can free the block
		block = arch.rz_analysis_block_chop_noreturn(block, end)
	}
	defer if block != nil {
		arch.rz_analysis_block_unref(block)
	}
	if requested != nil && !util.rz_list_contains(block.fcns, requested) {
		return
	}
	for node := functions.head if functions != nil else nil; node != nil; node = node.next {
		fcn := (^arch.Analysis_Function)(node.val)
		if util.ht_uu_find(done, fcn.addr, nil) == 0 && mark_if_never_returns(core, fcn) {
			push_address(queue, fcn.addr)
			util.ht_uu_insert(done, fcn.addr, 1)
		}
	}
}

@(private = "file")
queue_known_functions :: proc "contextless" (core: ^Core, queue: ^util.List) {
	functions := arch.rz_analysis_function_list(core.analysis)
	for node := functions.head; node != nil; node = node.next {
		fcn := (^arch.Analysis_Function)(node.val)
		// A function which was found after its callers lacks the mark its name gives
		if !fcn.is_noreturn && arch.rz_analysis_noreturn_at(core.analysis, fcn.addr) {
			fcn.is_noreturn = true
		}
		if fcn.is_noreturn {
			push_address(queue, fcn.addr)
		}
	}
}

// Finds the functions which do not return because of what they call, and cuts blocks after calls
// to them. An address other than max(u64) limits this to the function there.
@(export)
rz_core_analysis_propagate_noreturn :: proc "c" (core: ^Core, addr: u64) {
	requested: ^arch.Analysis_Function
	if addr != max(u64) {
		requested = arch.rz_analysis_get_function_at(core.analysis, addr)
		if requested == nil {
			return
		}
	}
	queue := util.rz_list_newf(util.free)
	done := util.ht_uu_new()
	defer util.rz_list_free(queue)
	defer util.ht_uu_free(done)
	rz_core_analysis_propagate_noreturn_relocs(core, addr)
	queue_known_functions(core, queue)
	for !list_is_empty(queue) {
		item := (^u64)(util.rz_list_pop(queue))
		target := item^
		util.free(item)
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		xrefs := arch.rz_analysis_xrefs_get_to(core.analysis, target)
		for node := xrefs.head if xrefs != nil else nil; node != nil; node = node.next {
			if xref := xref_of(node); xref.type == .Call {
				cut_after_call(core, xref.from, requested, queue, done)
			}
		}
		util.rz_list_free(xrefs)
	}
}
