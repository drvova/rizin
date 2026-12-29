// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The result of assembling or disassembling several instructions.
package rz_arch

import "base:intrinsics"
import "core:c"
import "core:c/libc"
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

@(private = "file")
is_word_character :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'A' ..= 'Z', 'a' ..= 'z', '_':
		return true
	}
	return false
}

// Replace key in text, except for the places where it is a part of a longer name or
// number.
@(private = "file")
replace_name :: proc "contextless" (text: [^]u8, key, value: cstring) -> [^]u8 {
	text := text
	key_size, value_size := len(key), len(value)
	if key_size == 0 {
		return text
	}
	name := ([^]u8)(key)
	from := 0
	for {
		found := libc.strstr(cstring(text[from:]), key)
		if found == nil {
			return text
		}
		at := int(uintptr(found) - uintptr(text))
		behind := at + key_size
		starts_inside := at > 0 && is_word_character(text[at - 1]) && is_word_character(name[0])
		ends_inside := is_word_character(text[behind]) && is_word_character(name[key_size - 1])
		if starts_inside || ends_inside {
			from = at + 1
			continue
		}
		behind_size := len(cstring(text[behind:])) + 1
		if value_size > key_size {
			longer := ([^]u8)(util.realloc(text, c.size_t(at + value_size + behind_size)))
			if longer == nil {
				return text
			}
			text = longer
		}
		intrinsics.mem_copy(text[at + value_size:], text[behind:], behind_size)
		intrinsics.mem_copy_non_overlapping(text[at:], rawptr(value), value_size)
		from = at + value_size
	}
}

// Replace the names of all labels and constants in text, which must be on the heap and
// may be allocated again.
@(export)
rz_asm_code_equ_replace :: proc "c" (code: ^Asm_Code, text: cstring) -> cstring {
	if !util.precondition(code != nil && text != nil) {
		return nil
	}
	result := ([^]u8)(text)
	if code.equs != nil {
		for node := code.equs.head; node != nil; node = node.next {
			equ := (^Asm_Equ)(node.val)
			result = replace_name(result, equ.key, equ.value)
		}
	}
	return cstring(result)
}

@(private = "file")
is_word :: proc "contextless" (text: [^]u8) -> bool {
	for index := 0;; index += 1 {
		if text[index] == 0 {
			return index > 0
		}
		if !is_word_character(text[index]) {
			return false
		}
	}
}

// The names of labels and constants in code, which many lines are searched for.
Equ_Index :: struct {
	code:    ^Asm_Code,
	// ^Asm_Equ, the same as in the list of the code, which owns them.
	equs:    util.Pointer_Vector,
	// The position of each name in equs.
	numbers: ^util.HtSU,
	// The positions of the names which are no single word, as int.
	others:  util.Vector,
}

// code must have no names yet.
equ_index_init :: proc "contextless" (index: ^Equ_Index, code: ^Asm_Code) -> bool {
	index.code = code
	util.rz_pvector_init(&index.equs, nil)
	util.rz_vector_init(&index.others, size_of(int), nil, nil)
	index.numbers = util.ht_su_new(.Duplicate)
	return index.numbers != nil
}

equ_index_fini :: proc "contextless" (index: ^Equ_Index) {
	util.rz_pvector_fini(&index.equs)
	util.rz_vector_fini(&index.others)
	util.ht_su_free(index.numbers)
}

// Same as rz_asm_code_set_equ(), without a search through all names.
equ_index_set :: proc "contextless" (index: ^Equ_Index, key, value: cstring) -> bool {
	found: c.bool
	number := int(util.ht_su_find(index.numbers, key, &found))
	if found {
		equ := ([^]^Asm_Equ)(index.equs.v.a)[number]
		duplicate := util.rz_str_dup(value)
		if duplicate == nil {
			return false
		}
		util.free(rawptr(equ.value))
		equ.value = duplicate
		return true
	}
	if index.code.equs == nil {
		index.code.equs = util.rz_list_newf(util.List_Free(rawptr(rz_asm_equ_item_free)))
		if index.code.equs == nil {
			return false
		}
	}
	equ := (^Asm_Equ)(util.calloc(1, size_of(Asm_Equ)))
	if equ == nil {
		return false
	}
	equ.key = util.rz_str_dup(key)
	equ.value = util.rz_str_dup(value)
	if equ.key == nil || equ.value == nil || util.rz_list_append(index.code.equs, equ) == nil {
		rz_asm_equ_item_free(equ)
		return false
	}
	number = int(index.equs.v.len)
	if util.rz_vector_push(&index.equs.v, &equ) == nil {
		return false
	}
	if !is_word(([^]u8)(key)) && util.rz_vector_push(&index.others, &number) == nil {
		return false
	}
	return bool(util.ht_su_insert(index.numbers, key, u64(number)))
}

// Returns the number of the first name in text which is not below from, or -1.
@(private = "file")
first_name :: proc "contextless" (index: ^Equ_Index, text: [^]u8, from: int) -> int {
	first := -1
	for word := text; word[0] != 0; {
		if !is_word_character(word[0]) {
			word = word[1:]
			continue
		}
		end := word
		for is_word_character(end[0]) {
			end = end[1:]
		}
		behind := end[0]
		end[0] = 0
		found: c.bool
		number := int(util.ht_su_find(index.numbers, cstring(word), &found))
		end[0] = behind
		if found && number >= from && (first < 0 || number < first) {
			first = number
		}
		word = end
	}
	for other in ([^]int)(index.others.a)[:index.others.len] {
		if first >= 0 && other >= first {
			break
		}
		equ := ([^]^Asm_Equ)(index.equs.v.a)[other]
		if other >= from && libc.strstr(cstring(text), equ.key) != nil {
			return other
		}
	}
	return first
}

// Same as rz_asm_code_equ_replace(), but only visits the names which are in text.
equ_index_replace :: proc "contextless" (index: ^Equ_Index, text: [^]u8) -> [^]u8 {
	text := text
	for number := first_name(index, text, 0); number >= 0; number = first_name(index, text, number + 1) {
		equ := ([^]^Asm_Equ)(index.equs.v.a)[number]
		text = replace_name(text, equ.key, equ.value)
	}
	return text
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
