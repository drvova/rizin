// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The result of assembling or disassembling several instructions.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(export)
rz_asm_code_new :: proc "c" () -> ^Asm_Code {
	return (^Asm_Code)(util.calloc(1, size_of(Asm_Code)))
}

// Returns nil, so that a caller can return the result.
@(export)
rz_asm_code_free :: proc "c" (code: ^Asm_Code) -> rawptr {
	if code != nil {
		util.rz_list_free(code.equs)
		util.free(code.bytes)
		util.free(rawptr(code.assembly))
		util.free(code)
	}
	return nil
}

@(export)
rz_asm_equ_item_free :: proc "c" (equ: ^Asm_Equ) {
	if equ != nil {
		util.free(rawptr(equ.key))
		util.free(rawptr(equ.value))
		util.free(equ)
	}
}

// Replace key by value in the lines which are assembled later.
@(export)
rz_asm_code_set_equ :: proc "c" (code: ^Asm_Code, key, value: cstring) -> c.bool {
	if !util.precondition(code != nil && key != nil && value != nil) {
		return false
	}
	if code.equs == nil {
		code.equs = util.rz_list_newf(util.List_Free(rawptr(rz_asm_equ_item_free)))
	} else {
		for node := code.equs.head; node != nil; node = node.next {
			equ := (^Asm_Equ)(node.val)
			if equ.key == key {
				util.free(rawptr(equ.value))
				equ.value = util.rz_str_dup(value)
				return true
			}
		}
	}
	equ := (^Asm_Equ)(util.calloc(1, size_of(Asm_Equ)))
	if equ != nil {
		equ.key = util.rz_str_dup(key)
		equ.value = util.rz_str_dup(value)
	}
	util.rz_list_append(code.equs, equ)
	return true
}

// Replace all keys in text, which must be on the heap and may be allocated again.
@(export)
rz_asm_code_equ_replace :: proc "c" (code: ^Asm_Code, text: cstring) -> cstring {
	if !util.precondition(code != nil && text != nil) {
		return nil
	}
	result := ([^]u8)(text)
	if code.equs != nil {
		for node := code.equs.head; node != nil; node = node.next {
			equ := (^Asm_Equ)(node.val)
			result = util.rz_str_replace(result, equ.key, equ.value, 1)
		}
	}
	return cstring(result)
}

@(export)
rz_asm_code_get_hex :: proc "c" (code: ^Asm_Code) -> cstring {
	if !util.precondition(code != nil) {
		return nil
	}
	text := ([^]u8)(util.calloc(c.size_t(code.len) + 1, 2))
	if text != nil {
		util.rz_hex_bin2str(code.bytes, code.len, text)
	}
	return cstring(text)
}
