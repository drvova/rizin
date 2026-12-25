// SPDX-FileCopyrightText: 2011-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2011-2021 Oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Calling conventions. They are stored in Analysis.sdb_cc: the value of the name
// is "cc", and the properties have keys like "cc.name.ret":
//
// ret: the location of the return value
// arg0, arg1, ...: the registers of the arguments
// argn: the location of all other arguments, like "stack"
// maxargs: the number of arguments in registers
// self, error: the registers of these special values
package rz_arch

import "core:c"
import "core:c/libc"
import types "rz:type/odin"
import util "rz:util/odin"

// A key which is usually short enough for the buffer.
@(private = "file")
Key :: struct {
	buffer: [128]u8,
	// Of longer keys.
	heap:   cstring,
}

// Writes "cc.name.property", with the index at its end if it is not negative.
// Returns nil if there is no memory. The key must be released with key_fini().
@(private = "file")
key_init :: proc "contextless" (key: ^Key, name: cstring, property: string, index: c.int = -1) -> cstring {
	PREFIX :: "cc."
	// The decimal digits of the largest index
	digits: [10]u8
	first := len(digits)
	if index >= 0 {
		for rest := index;; rest /= 10 {
			first -= 1
			digits[first] = '0' + u8(rest % 10)
			if rest < 10 {
				break
			}
		}
	}
	parts := [?]string{PREFIX, string(name), ".", property, string(digits[first:])}
	length := 0
	for part in parts {
		length += len(part)
	}
	key.heap = nil
	output := raw_data(&key.buffer)
	if length >= len(key.buffer) {
		output = ([^]u8)(util.malloc(c.size_t(length) + 1))
		if output == nil {
			return nil
		}
		key.heap = cstring(output)
	}
	position := 0
	for part in parts {
		copy(output[position:][:len(part)], part)
		position += len(part)
	}
	output[length] = 0
	return cstring(output)
}

@(private = "file")
key_fini :: #force_inline proc "contextless" (key: ^Key) {
	if key.heap != nil {
		util.free(rawptr(key.heap))
	}
}

// The value belongs to the database.
@(private = "file")
get_property :: proc "contextless" (analysis: ^Analysis, name: cstring, property: string, index: c.int = -1) -> cstring {
	key: Key = ---
	text := key_init(&key, name, property, index)
	if text == nil {
		return nil
	}
	defer key_fini(&key)
	return util.sdb_const_get(analysis.sdb_cc, text)
}

// Removes the property if value is nil.
@(private = "file")
set_property :: proc "contextless" (
	analysis: ^Analysis,
	name: cstring,
	property: string,
	value: cstring,
	index: c.int = -1,
) {
	key: Key = ---
	text := key_init(&key, name, property, index)
	if text == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "analysis: Cannot allocate key for sdb_set\n")
		return
	}
	defer key_fini(&key)
	if value != nil {
		util.sdb_set(analysis.sdb_cc, text, value)
	} else {
		util.sdb_unset(analysis.sdb_cc, text)
	}
}

@(export)
rz_analysis_cc_del :: proc "c" (analysis: ^Analysis, name: cstring) {
	if !util.precondition(analysis != nil && name != nil) {
		return
	}
	util.sdb_unset(analysis.sdb_cc, name)
	// The order decides in which one the remaining keys are iterated
	set_property(analysis, name, "ret", nil)
	set_property(analysis, name, "maxargs", nil)
	set_property(analysis, name, "argn", nil)
	for i in c.int(0) ..< CC_MAXARG {
		set_property(analysis, name, "arg", nil, i)
	}
	set_property(analysis, name, "self", nil)
	set_property(analysis, name, "error", nil)
}

// Ends text at the first character. Returns what follows it, or nil if text does
// not have it.
@(private = "file")
split_at :: proc "contextless" (text: [^]u8, character: u8) -> [^]u8 {
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == character {
			text[i] = 0
			return text[i + 1:]
		}
	}
	return nil
}

// Defines a calling convention with an expression of the form
// "ret name(arg0, arg1, stack)". The optional entry "stack" is the location of
// all arguments without a register. Returns false if it is not of this form.
@(export)
rz_analysis_cc_set :: proc "c" (analysis: ^Analysis, expression: cstring) -> c.bool {
	if !util.precondition(analysis != nil && expression != nil) {
		return false
	}
	ret := ([^]u8)(util.rz_str_dup(expression))
	defer util.free(ret)
	if ret == nil {
		return false
	}
	args := split_at(ret, '(')
	if args == nil || split_at(args, ')') == nil {
		return false
	}
	util.rz_str_trim(args)
	util.rz_str_trim(ret)
	name := split_at(ret, ' ')
	if name == nil {
		return false
	}
	util.rz_str_trim(name)
	util.sdb_set(analysis.sdb_cc, cstring(name), "cc")
	set_property(analysis, cstring(name), "ret", cstring(ret))

	list := util.rz_str_split_list(args, ",", 0) if args[0] != 0 else nil
	defer util.rz_list_free(list)
	count: c.int
	for node := list.head if list != nil else nil; node != nil; node = node.next {
		arg := cstring(node.val)
		if util.strcmp(arg, "stack") == 0 {
			set_property(analysis, cstring(name), "argn", arg)
		} else {
			set_property(analysis, cstring(name), "arg", arg, count)
			count += 1
		}
	}
	if count > rz_analysis_cc_max_arg(analysis, cstring(name)) {
		text: [16]u8
		util.snprintf(raw_data(&text), len(text), "%d", count)
		set_property(analysis, cstring(name), "maxargs", cstring(raw_data(&text)))
	}
	return true
}

// Returns the calling convention as an expression, or nil if there is none with
// this name.
@(export)
rz_analysis_cc_get :: proc "c" (analysis: ^Analysis, name: cstring) -> cstring {
	if !util.precondition(analysis != nil && name != nil) {
		return nil
	}
	if util.rz_str_cmp(util.sdb_const_get(analysis.sdb_cc, name), "cc", -1) != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"analysis: '%s' is not a valid calling convention name\n",
			name,
		)
		return nil
	}
	ret := get_property(analysis, name, "ret")
	if ret == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"analysis: Cannot find return key in calling convention named '%s'\n",
			name,
		)
		return nil
	}
	buffer := util.rz_strbuf_new(nil)
	util.rz_strbuf_append(buffer, ret)
	util.rz_strbuf_append(buffer, " ")
	if self := rz_analysis_cc_self(analysis, name); self != nil {
		util.rz_strbuf_append(buffer, self)
		util.rz_strbuf_append(buffer, ".")
	}
	util.rz_strbuf_append(buffer, name)
	util.rz_strbuf_append(buffer, " (")
	is_first := true
	for i in c.int(0) ..< CC_MAXARG {
		arg := get_property(analysis, name, "arg", i)
		if arg == nil {
			break
		}
		if !is_first {
			util.rz_strbuf_append(buffer, ", ")
		}
		util.rz_strbuf_append(buffer, arg)
		is_first = false
	}
	if arg := get_property(analysis, name, "argn"); arg != nil {
		if !is_first {
			util.rz_strbuf_append(buffer, ", ")
		}
		util.rz_strbuf_append(buffer, arg)
	}
	util.rz_strbuf_append(buffer, ")")
	if error := rz_analysis_cc_error(analysis, name); error != nil {
		util.rz_strbuf_append(buffer, " ")
		util.rz_strbuf_append(buffer, error)
	}
	util.rz_strbuf_append(buffer, ";")
	return cstring(util.rz_strbuf_drain(buffer))
}

@(export)
rz_analysis_cc_exist :: proc "c" (analysis: ^Analysis, convention: cstring) -> c.bool {
	if !util.precondition(analysis != nil && convention != nil) {
		return false
	}
	value := util.sdb_const_get(analysis.sdb_cc, convention)
	return value != nil && util.strcmp(value, "cc") == 0
}

// Returns a string of the pool of analysis, or nil if there is no such property.
@(private = "file")
get_pooled :: proc "contextless" (analysis: ^Analysis, name: cstring, property: string) -> cstring {
	value := get_property(analysis, name, property)
	return util.rz_str_constpool_get(&analysis.constpool, value) if value != nil else nil
}

// Returns the register of the argument, or the location of arguments without one.
@(export)
rz_analysis_cc_arg :: proc "c" (analysis: ^Analysis, convention: cstring, index: c.int) -> cstring {
	if !util.precondition(analysis != nil) || !util.precondition(index >= 0) {
		return nil
	}
	if convention == nil {
		return nil
	}
	if arg := get_property(analysis, convention, "arg", index); arg != nil {
		return util.rz_str_constpool_get(&analysis.constpool, arg)
	}
	return get_pooled(analysis, convention, "argn")
}

@(export)
rz_analysis_cc_self :: proc "c" (analysis: ^Analysis, convention: cstring) -> cstring {
	if !util.precondition(analysis != nil && convention != nil) {
		return nil
	}
	return get_pooled(analysis, convention, "self")
}

@(export)
rz_analysis_cc_set_self :: proc "c" (analysis: ^Analysis, convention, self: cstring) {
	if !util.precondition(analysis != nil && convention != nil && self != nil) {
		return
	}
	if rz_analysis_cc_exist(analysis, convention) {
		set_property(analysis, convention, "self", self)
	}
}

@(export)
rz_analysis_cc_error :: proc "c" (analysis: ^Analysis, convention: cstring) -> cstring {
	if !util.precondition(analysis != nil && convention != nil) {
		return nil
	}
	return get_pooled(analysis, convention, "error")
}

@(export)
rz_analysis_cc_set_error :: proc "c" (analysis: ^Analysis, convention, error: cstring) {
	if rz_analysis_cc_exist(analysis, convention) {
		set_property(analysis, convention, "error", error)
	}
}

// Returns the number of arguments in registers.
@(export)
rz_analysis_cc_max_arg :: proc "c" (analysis: ^Analysis, convention: cstring) -> c.int {
	if !util.precondition(analysis != nil && analysis.sdb_cc != nil && convention != nil) {
		return 0
	}
	value := get_property(analysis, convention, "maxargs")
	count := libc.atoi(value) if value != nil else 0
	return count if count >= 0 && count <= CC_MAXARG else 0
}

// The string belongs to the database.
@(export)
rz_analysis_cc_ret :: proc "c" (analysis: ^Analysis, convention: cstring) -> cstring {
	if !util.precondition(analysis != nil && convention != nil) {
		return nil
	}
	return get_property(analysis, convention, "ret")
}

// Returns the size of the space before the stack frame of the callee, which it can
// use to save the registers of its arguments.
@(export)
rz_analysis_cc_shadow_store :: proc "c" (analysis: ^Analysis, convention: cstring) -> Stack_Addr {
	if !util.precondition(analysis != nil && convention != nil) {
		return 0
	}
	// Only the one of Microsoft for x64 has it. This is not a part of the
	// definitions in the database.
	return 0x28 if util.strcmp(convention, "ms") == 0 else 0
}

@(export)
rz_analysis_cc_default :: proc "c" (analysis: ^Analysis) -> cstring {
	if !util.precondition(analysis != nil) {
		return nil
	}
	return util.sdb_const_get(analysis.sdb_cc, "default.cc")
}

@(export)
rz_analysis_set_cc_default :: proc "c" (analysis: ^Analysis, convention: cstring) {
	if !util.precondition(analysis != nil && convention != nil) {
		return
	}
	util.sdb_set(analysis.sdb_cc, "default.cc", convention)
}

@(export)
rz_analysis_syscc_default :: proc "c" (analysis: ^Analysis) -> cstring {
	if !util.precondition(analysis != nil) {
		return nil
	}
	return util.sdb_const_get(analysis.sdb_cc, "default.syscc")
}

@(export)
rz_analysis_set_syscc_default :: proc "c" (analysis: ^Analysis, convention: cstring) {
	if !util.precondition(analysis != nil && convention != nil) {
		return
	}
	util.sdb_set(analysis.sdb_cc, "default.syscc", convention)
}

// Returns the calling convention of a function in the database of types, or the
// default one.
@(export)
rz_analysis_cc_func :: proc "c" (analysis: ^Analysis, name: cstring) -> cstring {
	if !util.precondition(analysis != nil && name != nil) {
		return nil
	}
	convention := types.rz_type_func_cc(analysis.typedb, name)
	return convention if convention != nil else rz_analysis_cc_default(analysis)
}

// Returns a sorted list of the names of all calling conventions.
@(export)
rz_analysis_calling_conventions :: proc "c" (analysis: ^Analysis) -> ^util.List {
	names := util.rz_list_newf(util.free)
	pairs := util.sdb_get_items_filter(analysis.sdb_cc, proc "c" (_: rawptr, pair: ^util.SdbKv) -> c.bool {
			return pair.lengths.value == 2 && util.strcmp(pair.value, "cc") == 0
		}, nil, true)
	if pairs == nil {
		return names
	}
	for element in util.pointers(pairs) {
		util.rz_list_append(names, rawptr(util.rz_str_dup((^util.SdbKv)(element).key)))
	}
	util.rz_pvector_free(pairs)
	return names
}
