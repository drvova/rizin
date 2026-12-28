// SPDX-FileCopyrightText: 2016-2020 c0riolis
// SPDX-FileCopyrightText: 2016-2020 x0urc3
// SPDX-FileCopyrightText: 2020 FXTi <zjxiang1998@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the instructions of Python.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import util "rz:util/odin"

// References can nest a small constant deeply. This also limits the recursion.
@(private = "file")
MAX_CONSTANT_TEXT :: 0x4000

@(rodata, private = "file")
comparisons := [?]cstring{"<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not", "exception match", "BAD"}

// The other comparisons have their own instructions since 3.9.
@(private = "file")
RICH_COMPARISONS :: 6

@(rodata, private = "file")
conversions := [4]cstring{"", "!s", "!r", "!a"}

@(rodata, private = "file")
function_flags := [?]cstring{"default", "keyword-only", "annotation", "closure"}

pyc_disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := (^Pyc_State)(a.plugin_data)
	if !pyc_select_version(state, a.cpu) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"disassembler: pyc: unsupported pyc opcode cpu/version (asm.cpu=%s).\n",
			a.cpu,
		)
		return -1
	}
	op.size = 0
	code := pyc_find_code(a.binb.bin, a.pc)
	if code == nil || length < 1 {
		return 0
	}
	instruction := &state.instructions[data[0]]
	has_argument := pyc_has_argument(state, data[0])
	size: c.int = 1
	if a.bits == 16 {
		size = 3 if has_argument else 1
	} else if a.bits == 8 || has_argument {
		size = 2
	}
	if instruction.operation == .Unknown {
		util.rz_strbuf_setf(&op.buf_asm, "<%u>", c.uint(data[0]))
	} else {
		util.rz_strbuf_set(&op.buf_asm, pyc_operations[instruction.operation].name)
	}
	if length < size {
		return 0
	}
	if has_argument {
		argument := u32(data[1])
		if size == 3 {
			argument |= u32(data[2]) << 8
		}
		argument |= pyc_extended_argument(state, a.binb.bin, code, a.pc, a.bits)
		print_argument(&op.buf_asm, instruction, argument, code)
	}
	op.size = size
	return size
}

// Fills the column of the name.
@(private = "file")
align :: proc "contextless" (text: ^util.String_Buffer) {
	for length := util.rz_strbuf_length(text); length < 21; length += 1 {
		util.rz_strbuf_append(text, " ")
	}
	util.rz_strbuf_append(text, " ")
}

@(private = "file")
print_text :: proc "contextless" (text: ^util.String_Buffer, argument: cstring) {
	if argument != nil {
		align(text)
		util.rz_strbuf_append(text, argument)
	}
}

@(private = "file")
print_number :: proc "contextless" (text: ^util.String_Buffer, argument: u32) {
	align(text)
	util.rz_strbuf_appendf(text, "%u", argument)
}

// Prints nothing if the argument refers to something which does not exist.
@(private = "file")
print_argument :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Pyc_Instruction, argument: u32, code: ^binary.Pyc_Code_Object) {
	switch instruction.argument {
	case .None:
	case .Number:
		print_number(text, argument)
	case .Constant:
		constant := (^binary.Pyc_Object)(util.rz_list_get_n((^util.List)(code.consts.data), argument))
		if constant != nil {
			print_constant(text, constant)
		}
	case .Name:
		print_text(text, name_at(code.names, argument))
	case .Name_And_Flag:
		print_text(text, name_at(code.names, argument >> 1))
	case .Name_And_Flags:
		print_text(text, name_at(code.names, argument >> 2))
	case .Local:
		print_text(text, local_name(code, argument))
	case .Local_Pair:
		first, second := local_name(code, argument >> 4), local_name(code, argument & 0xf)
		if first != nil && second != nil {
			print_text(text, first)
			util.rz_strbuf_append(text, ", ")
			util.rz_strbuf_append(text, second)
		}
	case .Cell:
		if name := cell_name(code, argument); name != nil {
			print_text(text, name)
		} else {
			print_number(text, argument)
		}
	case .Compare:
		if argument < len(comparisons) {
			print_text(text, comparisons[argument])
		} else {
			print_number(text, argument)
		}
	case .Compare_312:
		if index := argument >> 4; index < RICH_COMPARISONS {
			print_text(text, comparisons[index])
		}
	case .Compare_313:
		if index := argument >> 5; index < RICH_COMPARISONS {
			is_bool := argument & 0x10 != 0
			print_text(text, "bool(" if is_bool else "")
			util.rz_strbuf_append(text, comparisons[index])
			util.rz_strbuf_append(text, ")" if is_bool else "")
		}
	case .Extended_8:
		print_number(text, argument << 8)
	case .Extended_16:
		print_number(text, argument << 16)
	case .Call_Counts:
		align(text)
		util.rz_strbuf_appendf(text, "%u positional, %u named", argument & 0xff, argument >> 8 & 0xff)
	case .Total_Count:
		align(text)
		util.rz_strbuf_appendf(text, "%u total positional and keyword args", argument)
	case .Keyword_Flag:
		print_text(text, "keyword args" if argument & 1 != 0 else "")
	case .Function_Counts:
		align(text)
		util.rz_strbuf_appendf(
			text,
			"%u positional, %u name and default, %u annotations",
			argument & 0xff,
			argument >> 8 & 0xff,
			argument >> 16 & 0x7fff,
		)
	case .Function_Flags:
		is_first := true
		for flag, i in function_flags {
			if argument & (1 << uint(i)) != 0 {
				if is_first {
					align(text)
				} else {
					util.rz_strbuf_append(text, ", ")
				}
				util.rz_strbuf_append(text, flag)
				is_first = false
			}
		}
	case .Conversion:
		print_text(text, conversions[argument & 3])
	}
}

// Returns nil if there is no such name.
@(private = "file")
name_at :: proc "contextless" (names: ^binary.Pyc_Object, index: u32) -> cstring {
	name := (^binary.Pyc_Object)(util.rz_list_get_n((^util.List)(names.data), index))
	return cstring(name.data) if name != nil && binary.pyc_is_string(name.type) else nil
}

// One list has the names of all variables since 3.11.
@(private = "file")
local_name :: proc "contextless" (code: ^binary.Pyc_Code_Object, index: u32) -> cstring {
	return name_at(code.localsplusnames if code.localsplusnames != nil else code.varnames, index)
}

// Returns the name of a cell variable or of a free one, which are counted together.
@(private = "file")
cell_name :: proc "contextless" (code: ^binary.Pyc_Code_Object, index: u32) -> cstring {
	if code.localsplusnames != nil {
		return name_at(code.localsplusnames, index)
	}
	cells := (^util.List)(code.cellvars.data).length
	return name_at(code.cellvars, index) if index < cells else name_at(code.freevars, index - cells)
}

@(private = "file")
print_constant :: proc "contextless" (text: ^util.String_Buffer, constant: ^binary.Pyc_Object) {
	align(text)
	#partial switch constant.type {
	case .String, .Interned, .String_Ref:
		util.rz_strbuf_append(text, "'")
		util.rz_strbuf_append(text, cstring(constant.data))
		util.rz_strbuf_append(text, "'")
	case:
		append_constant(text, constant, util.rz_strbuf_length(text) + MAX_CONSTANT_TEXT)
	}
}

// Leaves out further elements when the text is longer than the limit.
@(private = "file")
append_constant :: proc "contextless" (text: ^util.String_Buffer, constant: ^binary.Pyc_Object, limit: c.size_t) {
	if binary.pyc_is_code(constant.type) {
		code := (^binary.Pyc_Code_Object)(constant.data)
		util.rz_strbuf_appendf(text, "CodeObject(%s) from %s", cstring(code.name.data), cstring(code.filename.data))
	} else if binary.pyc_is_list(constant.type) {
		util.rz_strbuf_append(text, "(")
		for node := (^util.List)(constant.data).head; node != nil; node = node.next {
			if util.rz_strbuf_length(text) > limit {
				util.rz_strbuf_append(text, "...")
				break
			}
			append_constant(text, (^binary.Pyc_Object)(node.val), limit)
			if node.next != nil {
				util.rz_strbuf_append(text, ",")
			}
		}
		util.rz_strbuf_append(text, ")")
	} else {
		util.rz_strbuf_append(text, cstring(constant.data))
	}
}
