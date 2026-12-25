// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(export)
rz_analysis_value_new :: proc "c" () -> ^Analysis_Value {
	return (^Analysis_Value)(util.calloc(1, size_of(Analysis_Value)))
}

// The registers are borrowed by both values.
@(export)
rz_analysis_value_copy :: proc "c" (value: ^Analysis_Value) -> ^Analysis_Value {
	if !util.precondition(value != nil) {
		return nil
	}
	copy := (^Analysis_Value)(util.malloc(size_of(Analysis_Value)))
	if copy != nil {
		copy^ = value^
	}
	return copy
}

// base + delta * mul + reg + regdelta, which is the address of a memory reference.
@(export)
rz_analysis_value_to_ut64 :: proc "c" (analysis: ^Analysis, value: ^Analysis_Value) -> u64 {
	if value == nil {
		return 0
	}
	number := value.base + u64(value.delta) * (value.mul if value.mul != 0 else 1)
	if value.reg != nil {
		number += regs.rz_reg_get_value(analysis.reg, value.reg)
	}
	if value.regdelta != nil {
		number += regs.rz_reg_get_value(analysis.reg, value.regdelta)
	}
	when BUILD_DEBUG {
		switch value.memref {
		case 1, 2, 4, 8:
			util.rz_log(
				"rz_analysis_value_to_ut64",
				#file,
				#line,
				.Debug,
				nil,
				"memref for to_ut64 not supported\n",
			)
		}
	}
	return number
}

// Write number to the memory or register which value stands for. Always returns 0.
@(export)
rz_analysis_value_set_ut64 :: proc "c" (analysis: ^Analysis, value: ^Analysis_Value, number: u64) -> c.int {
	if value.memref == 0 {
		if value.reg != nil {
			regs.rz_reg_set_value(analysis.reg, value.reg, number)
		}
		return 0
	}
	if analysis.iob.io == nil {
		util.rz_log(
			"rz_analysis_value_set_ut64",
			#file,
			#line,
			.Error,
			nil,
			"No IO binded to rz_analysis\n",
		)
		return 0
	}
	data: [8]u8
	addr := rz_analysis_value_to_ut64(analysis, value)
	if util.rz_mem_set_num(&data[0], value.memref, number) == 0 {
		util.rz_log(
			"rz_analysis_value_set_ut64",
			#file,
			#line,
			.Error,
			nil,
			"Cannot write a number of %d bytes\n",
			value.memref,
		)
		return 0
	}
	analysis.iob.write_at(analysis.iob.io, addr, &data[0], c.size_t(value.memref))
	return 0
}

// Returns a string which the caller frees, or nil if there is no value.
@(export)
rz_analysis_value_to_string :: proc "c" (value: ^Analysis_Value) -> cstring {
	if value == nil {
		return nil
	}
	if value.base == 0 && value.reg == nil && value.regdelta == nil {
		return util.rz_str_dup("-1") if value.imm == -1 else util.rz_str_newf("0x%llx", value.imm)
	}
	text := ([^]u8)(util.rz_str_dup(""))
	if value.memref != 0 {
		switch value.memref {
		case 1:
			text = util.rz_str_append(text, "(char)")
		case 2:
			text = util.rz_str_append(text, "(short)")
		case 4:
			text = util.rz_str_append(text, "(word)")
		case 8:
			text = util.rz_str_append(text, "(dword)")
		}
		text = util.rz_str_append(text, "[")
	}
	if value.mul != 0 {
		text = util.rz_str_appendf(text, "%lld*", value.mul)
	}
	if value.reg != nil {
		// Like all formats, this shows a register without a name as "(null)".
		text = util.rz_str_appendf(text, "%s", value.reg.name)
	}
	if value.regdelta != nil {
		text = util.rz_str_appendf(text, "%s%s", cstring("+") if value.reg != nil else "", value.regdelta.name)
	}
	if value.base != 0 {
		has_register := value.reg != nil || value.regdelta != nil
		text = util.rz_str_appendf(text, "%s0x%llx", cstring("+") if has_register else "", value.base)
	}
	if value.delta > 0 {
		text = util.rz_str_appendf(text, "+0x%llx", value.delta)
	} else if value.delta < 0 {
		text = util.rz_str_appendf(text, "-0x%llx", -u64(value.delta))
	}
	if value.memref != 0 {
		text = util.rz_str_append(text, "]")
	}
	return cstring(text)
}
