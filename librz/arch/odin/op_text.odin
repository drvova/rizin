// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_find_most_relevant_block_in :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Block ---
	rz_analysis_get_fcn_in :: proc "c" (analysis: ^Analysis, addr: u64, type: c.int) -> ^Analysis_Function ---
}

// Longer descriptions are cut.
@(private = "file")
Op_Text :: [128]u8

@(export)
rz_analysis_op_to_esil_string :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op) -> cstring {
	return cstring(util.rz_strbuf_get(&op.esil))
}

// Returns a string which the caller frees, "?" if there is no value.
@(private = "file")
operand_text :: proc "contextless" (value: ^Analysis_Value) -> cstring {
	text := rz_analysis_value_to_string(value)
	return text if text != nil else util.rz_str_dup("?")
}

// The condition of the block which contains op as a string to free, or unknown.
@(private = "file")
condition_text :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, unknown: cstring) -> cstring {
	block := rz_analysis_find_most_relevant_block_in(analysis, op.addr)
	if block == nil || block.cond == nil {
		return util.rz_str_dup(unknown)
	}
	return rz_analysis_cond_to_string(block.cond)
}

@(private = "file")
binary_operator :: proc "contextless" (type: u32) -> cstring {
	switch type {
	case OP_TYPE_ADD:
		return "+"
	case OP_TYPE_SUB:
		return "-"
	case OP_TYPE_MUL:
		return "*"
	case OP_TYPE_DIV:
		return "/"
	case OP_TYPE_AND:
		return "&"
	case OP_TYPE_OR:
		return "|"
	case OP_TYPE_XOR, OP_TYPE_XCHG:
		return "^"
	case OP_TYPE_MOD:
		return "%"
	}
	return nil
}

// Describe op as an expression, like `eax += 4`. Returns a string which the caller
// frees, or nil for types without a description.
@(export)
rz_analysis_op_to_string :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op) -> cstring {
	destination := operand_text(op.dst)
	left := operand_text(op.src[0])
	right := operand_text(op.src[1])
	defer {
		util.free(rawptr(destination))
		util.free(rawptr(left))
		util.free(rawptr(right))
	}
	// Older plugins use dst for indirect targets, read-only targets use src[0]. See
	// https://github.com/rizinorg/rizin/issues/6845.
	target := destination if op.dst != nil else left

	buffer: Op_Text = ---
	text := &buffer[0]
	type := op.type & OP_TYPE_MASK
	switch type {
	case OP_TYPE_MOV, OP_TYPE_LOAD, OP_TYPE_STORE:
		util.snprintf(text, size_of(buffer), "%s = %s", destination, left)
	case OP_TYPE_CJMP:
		condition := condition_text(analysis, op, "?")
		util.snprintf(text, size_of(buffer), "if (%s) goto 0x%llx", condition, op.jump)
		util.free(rawptr(condition))
	case OP_TYPE_JMP:
		util.snprintf(text, size_of(buffer), "goto 0x%llx", op.jump)
	case OP_TYPE_UJMP:
		util.snprintf(text, size_of(buffer), "goto %s", target)
	case OP_TYPE_PUSH, OP_TYPE_UPUSH:
		util.snprintf(text, size_of(buffer), "push %s", left)
	case OP_TYPE_POP:
		util.snprintf(text, size_of(buffer), "pop %s", destination)
	case OP_TYPE_UCALL:
		util.snprintf(text, size_of(buffer), "%s()", target)
	case OP_TYPE_CALL:
		fcn := rz_analysis_get_fcn_in(analysis, op.jump, FCN_TYPE_NULL)
		if fcn != nil {
			util.snprintf(text, size_of(buffer), "%s()", fcn.name)
		} else {
			util.snprintf(text, size_of(buffer), "0x%llx()", op.jump)
		}
	case OP_TYPE_CCALL:
		fcn := rz_analysis_get_fcn_in(analysis, op.jump, FCN_TYPE_NULL)
		condition := condition_text(analysis, op, "unk")
		if fcn != nil {
			util.snprintf(text, size_of(buffer), "if (%s) %s()", condition, fcn.name)
		} else {
			util.snprintf(text, size_of(buffer), "if (%s) 0x%llx()", condition, op.jump)
		}
		util.free(rawptr(condition))
	case OP_TYPE_CRET:
		condition := condition_text(analysis, op, "unk")
		util.snprintf(text, size_of(buffer), "if (%s) ret", condition)
		util.free(rawptr(condition))
	case OP_TYPE_ADD,
	     OP_TYPE_SUB,
	     OP_TYPE_MUL,
	     OP_TYPE_DIV,
	     OP_TYPE_AND,
	     OP_TYPE_OR,
	     OP_TYPE_XOR,
	     OP_TYPE_MOD,
	     OP_TYPE_XCHG:
		operator := binary_operator(type)
		if util.strcmp(left, right) != 0 {
			util.snprintf(text, size_of(buffer), "%s = %s %s %s", destination, left, operator, right)
		} else if type == OP_TYPE_XCHG {
			util.snprintf(
				text,
				size_of(buffer),
				"tmp = %s; %s = %s; %s = tmp",
				destination,
				destination,
				left,
				left,
			)
		} else {
			util.snprintf(text, size_of(buffer), "%s %s= %s", destination, operator, left)
		}
	case OP_TYPE_LEA:
		util.snprintf(text, size_of(buffer), "%s -> %s", destination, left)
	case OP_TYPE_CMP:
		return util.rz_str_dup(";")
	case OP_TYPE_NOP:
		return util.rz_str_dup("nop")
	case OP_TYPE_RET:
		return util.rz_str_dup("ret")
	case OP_TYPE_LEAVE:
		return util.rz_str_dup("leave")
	case OP_TYPE_ROL, OP_TYPE_ROR, OP_TYPE_SWITCH, OP_TYPE_CASE:
		when BUILD_DEBUG {
			util.rz_log(
				"rz_analysis_op_to_string",
				#file,
				#line,
				.Debug,
				nil,
				"Command not implemented.\n",
			)
		}
		return nil
	case:
		return nil
	}
	return util.rz_str_dup(cstring(text))
}
