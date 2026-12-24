// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Decoding of instructions, and the ownership of the result.
package rz_arch

import "base:intrinsics"
import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_hint_get :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Hint ---
	rz_analysis_hint_free :: proc "c" (hint: ^Analysis_Hint) ---
	rz_analysis_get_fcn_in :: proc "c" (analysis: ^Analysis, addr: u64, type: c.int) -> ^Analysis_Function ---
}

@(export)
rz_analysis_op_new :: proc "c" () -> ^Analysis_Op {
	op := (^Analysis_Op)(util.malloc(size_of(Analysis_Op)))
	rz_analysis_op_init(op)
	return op
}

@(export)
rz_analysis_op_list_new :: proc "c" () -> ^util.List {
	return util.rz_list_newf(rz_analysis_op_free)
}

@(export)
rz_analysis_op_init :: proc "c" (op: ^Analysis_Op) {
	if op == nil {
		return
	}
	intrinsics.mem_zero(op, size_of(Analysis_Op))
	op.addr = max(u64)
	op.jump = max(u64)
	op.fail = max(u64)
	op.ptr = -1
	op.val = max(u64)
	op.disp = max(u64)
	op.mmios = max(u64)
	op.stackptr = OP_INVALID_STACKPTR
}

// Free everything which the instruction owns, but not op itself.
@(export)
rz_analysis_op_fini :: proc "c" (op: ^Analysis_Op) -> c.bool {
	if op == nil {
		return false
	}
	for &value in op.src {
		if value != nil {
			util.free(value)
			value = nil
		}
	}
	if op.dst != nil {
		util.free(op.dst)
		op.dst = nil
	}
	if op.access != nil {
		util.rz_list_free(op.access)
		op.access = nil
	}
	if op.opex != nil {
		util.rz_structured_data_free(op.opex)
		op.opex = nil
	}
	util.rz_strbuf_fini(&op.esil)
	if op.switch_op != nil {
		rz_analysis_switch_op_free(op.switch_op)
		op.switch_op = nil
	}
	if op.mnemonic != nil {
		util.free(rawptr(op.mnemonic))
		op.mnemonic = nil
	}
	if op.il_op != nil {
		il.rz_il_op_effect_free(op.il_op)
		op.il_op = nil
	}
	return true
}

@(export)
rz_analysis_op_free :: proc "c" (data: rawptr) {
	op := (^Analysis_Op)(data)
	if op != nil {
		rz_analysis_op_fini(op)
		util.free(op)
	}
}

// What is known about an instruction without a plugin which can decode it.
@(private = "file")
guess_op :: proc "contextless" (op: ^Analysis_Op, data: []u8) {
	for value in data {
		if value != 0xff {
			op.type = OP_TYPE_MOV
			op.cycles = 1
			return
		}
	}
	op.type = OP_TYPE_ILL
}

// Decode the instruction at the start of data into op, which does not need to be
// initialized. mask is a set of OP_MASK_*.
//
// Returns the size of the instruction in bytes, or -1 if it is invalid. With
// OP_MASK_INPUT_SIZE, a number below -1 is the negated size of the input which is
// needed to decode the instruction.
@(export)
rz_analysis_op :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	addr: u64,
	data: [^]u8,
	size: u64,
	mask: c.uint,
) -> c.int {
	if !util.precondition(analysis != nil && op != nil && size > 0) {
		return -1
	}
	rz_analysis_op_init(op)
	length := c.int(min(size, 2))
	if size > 0 && analysis.cur != nil && analysis.cur.op != nil {
		// The bits can depend on the address, because of ARM and Thumb. The core may
		// select another plugin here.
		if analysis.coreb.archbits != nil {
			analysis.coreb.archbits(analysis.coreb.core, addr)
		}
		if analysis.pcalign > 1 && addr % u64(analysis.pcalign) != 0 {
			op.type = OP_TYPE_ILL
			op.addr = addr
			op.size = 1
			return -1
		}
		length = analysis.cur.op(analysis, op, addr, data, c.int(size), mask)
		if length < 1 {
			op.type = OP_TYPE_ILL
		}
		op.addr = addr
		op.nopcode = max(op.nopcode, 1)
	} else {
		guess_op(op, data[:min(size, 4)])
	}
	when BUILD_DEBUG {
		if op.mnemonic == nil && mask & OP_MASK_DISASM != 0 {
			util.rz_log(
				"rz_analysis_op",
				#file,
				#line,
				.Debug,
				nil,
				"Warning: unhandled RZ_ANALYSIS_OP_MASK_DISASM in rz_analysis_op\n",
			)
		}
	}
	if mask & OP_MASK_HINT != 0 {
		hint := rz_analysis_hint_get(analysis, addr)
		if hint != nil {
			rz_analysis_op_hint(op, hint)
			rz_analysis_hint_free(hint)
		}
	}
	return length
}

// Overwrite members of op with the given hints. Returns the number of hints applied.
@(export)
rz_analysis_op_hint :: proc "c" (op: ^Analysis_Op, hint: ^Analysis_Hint) -> c.int {
	if hint == nil {
		return 0
	}
	changes: c.int
	if hint.val != max(u64) {
		op.val = hint.val
		changes += 1
	}
	if hint.type != 0 {
		op.type = hint.type
		changes += 1
	}
	if hint.jump != max(u64) {
		op.jump = hint.jump
		changes += 1
	}
	if hint.fail != max(u64) {
		op.fail = hint.fail
		changes += 1
	}
	if hint.opcode != nil {
		util.free(rawptr(op.mnemonic))
		op.mnemonic = util.rz_str_dup(hint.opcode)
		changes += 1
	}
	if hint.esil != nil {
		util.rz_strbuf_set(&op.esil, hint.esil)
		changes += 1
	}
	if hint.size != 0 {
		op.size = c.int(hint.size)
		changes += 1
	}
	return changes
}

@(private = "file")
copy_value :: proc "contextless" (value: ^Analysis_Value) -> ^Analysis_Value {
	return rz_analysis_value_copy(value) if value != nil else nil
}

// Returns a copy to release with rz_analysis_op_free(), or nil on failure. Its
// opex and il_op are nil, because these types cannot be copied.
@(export)
rz_analysis_op_copy :: proc "c" (op: ^Analysis_Op) -> ^Analysis_Op {
	copy := (^Analysis_Op)(util.malloc(size_of(Analysis_Op)))
	if copy == nil {
		return nil
	}
	copy^ = op^
	if op.mnemonic != nil {
		copy.mnemonic = util.rz_str_dup(op.mnemonic)
		if copy.mnemonic == nil {
			util.free(copy)
			return nil
		}
	}
	for value, i in op.src {
		copy.src[i] = copy_value(value)
	}
	copy.dst = copy_value(op.dst)
	copy.switch_op = switch_op_copy(op.switch_op) if op.switch_op != nil else nil
	copy.opex = nil
	copy.il_op = nil
	if op.access != nil {
		copy.access = util.rz_list_newf(util.free)
		for node := op.access.head; node != nil; node = node.next {
			util.rz_list_append(copy.access, rz_analysis_value_copy((^Analysis_Value)(node.val)))
		}
	}
	util.rz_strbuf_init(&copy.esil)
	util.rz_strbuf_copy(&copy.esil, &op.esil)
	return copy
}

// Decode an instruction given as hexadecimal text. Returns an instruction to
// release with rz_analysis_op_free(), or nil if there is no memory.
@(export)
rz_analysis_op_hexstr :: proc "c" (analysis: ^Analysis, addr: u64, text: cstring) -> ^Analysis_Op {
	op := rz_analysis_op_new()
	if op == nil {
		return nil
	}
	data := ([^]u8)(util.calloc(1, util.strlen(text) + 1))
	if data == nil {
		util.free(op)
		return nil
	}
	defer util.free(data)
	// The size is negative for an odd number of digits, whose last byte is filled with a zero.
	size := util.rz_hex_str2bin(([^]u8)(text), data)
	rz_analysis_op(analysis, op, addr, data, u64(abs(size)), OP_MASK_BASIC)
	return op
}

// Returns a mask of size bytes, which the caller frees, or nil. The operands of
// instructions which refer to an address are 0, and everything else is 0xff.
@(export)
rz_analysis_mask :: proc "c" (analysis: ^Analysis, size: u32, data: [^]u8, addr: u64) -> [^]u8 {
	if data == nil {
		return nil
	}
	if analysis.cur != nil && analysis.cur.analysis_mask != nil {
		return analysis.cur.analysis_mask(analysis, c.int(size), data, addr)
	}
	mask := ([^]u8)(util.malloc(c.size_t(size)))
	if mask == nil {
		return nil
	}
	util.memset(mask, 0xff, c.size_t(size))
	position := addr
	for offset: u32 = 0; offset < size; {
		op: Analysis_Op = ---
		length := rz_analysis_op(analysis, &op, position, data[offset:], u64(size - offset), OP_MASK_BASIC)
		if length > 0 {
			end := min(u32(length), size - offset)
			if (op.ptr != -1 || op.jump != max(u64)) && op.nopcode != 0 && u32(op.nopcode) <= end {
				intrinsics.mem_zero(mask[offset + u32(op.nopcode):], int(end - u32(op.nopcode)))
			}
		}
		rz_analysis_op_fini(&op)
		if length < 1 {
			break
		}
		offset += u32(length)
		position += u64(length)
	}
	return mask
}

// Mark the block of a function which contains addr as executed.
@(export)
rz_analysis_trace_bb :: proc "c" (analysis: ^Analysis, addr: u64) {
	fcn := rz_analysis_get_fcn_in(analysis, addr, FCN_TYPE_NULL)
	if fcn == nil {
		return
	}
	for element in util.pointers(fcn.bbs) {
		block := (^Analysis_Block)(element)
		if is_block_containing(block, addr) {
			block.traced = true
			return
		}
	}
}

// Whether op ends a basic block.
@(export)
rz_analysis_op_is_eob :: proc "c" (op: ^Analysis_Op) -> c.bool {
	if op.eob {
		return true
	}
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_JMP, OP_TYPE_UJMP, OP_TYPE_CJMP, OP_TYPE_RET, OP_TYPE_TRAP:
		return true
	}
	return false
}

@(export)
rz_analysis_op_is_call :: proc "c" (op: ^Analysis_Op) -> c.bool {
	if !util.precondition(op != nil) {
		return false
	}
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_CALL, OP_TYPE_UCALL, OP_TYPE_CCALL, OP_TYPE_UCCALL:
		return true
	}
	return false
}

// Whether the instruction after one of this type may not be executed next.
@(export)
rz_analysis_op_nonlinear :: proc "c" (type: c.int) -> c.bool {
	switch u32(type) & OP_TYPE_MASK {
	case OP_TYPE_CALL,
	     OP_TYPE_UCALL,
	     OP_TYPE_UCCALL,
	     OP_TYPE_JMP,
	     OP_TYPE_UJMP,
	     OP_TYPE_CJMP,
	     OP_TYPE_UCJMP,
	     OP_TYPE_TRAP,
	     OP_TYPE_ILL,
	     OP_TYPE_UNK,
	     OP_TYPE_SWI,
	     OP_TYPE_RET:
		return true
	}
	return false
}

// Whether an instruction of this type may access memory.
@(export)
rz_analysis_op_ismemref :: proc "c" (type: c.int) -> c.bool {
	switch u32(type) & OP_TYPE_MASK {
	case OP_TYPE_LOAD, OP_TYPE_MOV, OP_TYPE_STORE, OP_TYPE_LEA, OP_TYPE_CMP, OP_TYPE_POP, OP_TYPE_PUSH:
		return true
	}
	return false
}

// Returns the 33 of `rax + 33` for an instruction at addr which writes the register
// called name, or any register if it is nil. Returns 0 for other instructions.
@(export)
rz_analysis_op_reg_delta :: proc "c" (analysis: ^Analysis, addr: u64, name: cstring) -> c.int {
	code: [32]u8
	analysis.iob.read_at(analysis.iob.io, addr, &code[0], len(code))
	op: Analysis_Op = ---
	defer rz_analysis_op_fini(&op)
	if rz_analysis_op(analysis, &op, addr, &code[0], len(code), OP_MASK_ALL) < 1 ||
	   op.dst == nil ||
	   op.dst.reg == nil ||
	   op.dst.reg.name == nil ||
	   op.src[0] == nil {
		return 0
	}
	if name != nil && util.strcmp(op.dst.reg.name, name) != 0 {
		return 0
	}
	return c.int(op.src[0].delta)
}
