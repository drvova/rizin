// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions which never return. They are marked in the database of the types or in
// sdb_noret, there by address (addr.<hexadecimal>.noreturn) or name (func.<name>.noreturn).
package rz_arch

import "core:c"
import "core:c/libc"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_get_function_at :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Function ---
	rz_analysis_get_fcn_in :: proc "c" (analysis: ^Analysis, addr: u64, type: c.int) -> ^Analysis_Function ---
	rz_analysis_function_name_guess :: proc "c" (typedb: ^types.Type_DB, name: cstring) -> cstring ---
}

@(private = "file")
PREFIX_LENGTH :: len("func.")

@(private = "file")
AFFIXES_LENGTH :: len("func.") + len(".noreturn")

@(private = "file")
RELOC_PREFIX :: "reloc."

@(private = "file")
Address_Key :: [len("addr.") + 16 + len(".noreturn") + 1]u8

@(private = "file")
address_key :: proc "contextless" (buffer: ^Address_Key, addr: u64) -> cstring {
	util.snprintf(&buffer[0], size_of(buffer^), "addr.%llx.noreturn", addr)
	return cstring(&buffer[0])
}

@(private = "file")
name_key :: proc "contextless" (name: cstring) -> cstring {
	return util.rz_str_newf("func.%s.noreturn", name)
}

@(private = "file")
mark_name :: proc "contextless" (analysis: ^Analysis, name: cstring) {
	key := name_key(name)
	if key != nil {
		util.sdb_bool_set(analysis.sdb_noret, key, true)
		util.free(rawptr(key))
	}
}

// Without a name, the one of the function or flag at addr is marked. The address
// max(u64) stands for no address.
@(export)
rz_analysis_noreturn_add :: proc "c" (analysis: ^Analysis, name: cstring, addr: u64) -> c.bool {
	if addr != max(u64) {
		buffer: Address_Key = ---
		if util.sdb_bool_set(analysis.sdb_noret, address_key(&buffer, addr), true) {
			fcn := rz_analysis_get_function_at(analysis, addr)
			if fcn != nil {
				fcn.is_noreturn = true
			}
			return true
		}
	}
	known_name := name
	if util.str_is_empty(name) {
		fcn := rz_analysis_get_fcn_in(analysis, addr, FCN_TYPE_ANY)
		item := analysis.flb.get_at(analysis.flb.flag, addr, false)
		if fcn != nil {
			known_name = fcn.name
			fcn.is_noreturn = true
		} else if item != nil {
			known_name = item.name
		} else {
			util.rz_log(
				"rz_analysis_noreturn_add",
				#file,
				#line,
				.Error,
				nil,
				"Cannot find function and flag at address 0x%llx\n",
				addr,
			)
			return false
		}
	}
	if types.rz_type_func_exist(analysis.typedb, known_name) {
		mark_name(analysis, known_name)
		return true
	}
	guess := rz_analysis_function_name_guess(analysis.typedb, known_name)
	if guess != nil {
		mark_name(analysis, guess)
		util.free(rawptr(guess))
	} else if addr == max(u64) && name != nil {
		mark_name(analysis, name)
	} else {
		util.rz_log(
			"rz_analysis_noreturn_add",
			#file,
			#line,
			.Error,
			nil,
			"Cannot find prototype for: %s\n",
			known_name,
		)
	}
	return true
}

// Remove the marks of the address and the function given by expression. Otherwise,
// the expression is a name.
@(export)
rz_analysis_noreturn_drop :: proc "c" (analysis: ^Analysis, expression: cstring) {
	name := util.rz_str_trim_head_ro(expression)
	addr :=
		analysis.coreb.numGet(analysis.coreb.core, name) if analysis.coreb.core != nil else util.rz_num_math_ut64(nil, name)
	if addr != 0 {
		buffer: Address_Key = ---
		util.sdb_unset(analysis.sdb_noret, address_key(&buffer, addr))
		fcn := rz_analysis_get_fcn_in(analysis, addr, FCN_TYPE_ANY)
		if fcn == nil {
			return
		}
		name = fcn.name
	}
	key := name_key(name)
	if key != nil {
		util.sdb_unset(analysis.sdb_noret, key)
		util.free(rawptr(key))
	}
}

@(private = "file")
is_marked_name :: proc "contextless" (analysis: ^Analysis, name: cstring) -> bool {
	if types.rz_type_func_is_noreturn(analysis.typedb, name) {
		return true
	}
	key := name_key(name)
	if key == nil {
		return false
	}
	defer util.free(rawptr(key))
	return bool(util.sdb_bool_get(analysis.sdb_noret, key))
}

// Prefixes of relocations and of names given by Rizin are ignored.
@(private = "file")
is_noreturn_name :: proc "contextless" (analysis: ^Analysis, full_name: cstring) -> bool {
	name := full_name
	for {
		if is_marked_name(analysis, name) {
			return true
		}
		guess := rz_analysis_function_name_guess(analysis.typedb, name)
		if guess != nil {
			is_noreturn := is_marked_name(analysis, guess)
			util.free(rawptr(guess))
			if is_noreturn {
				return true
			}
		}
		if !util.rz_str_startswith(name, RELOC_PREFIX) {
			return false
		}
		name = cstring(([^]u8)(name)[len(RELOC_PREFIX):])
	}
}

@(export)
rz_analysis_noreturn_at_addr :: proc "c" (analysis: ^Analysis, addr: u64) -> c.bool {
	buffer: Address_Key = ---
	return util.sdb_bool_get(analysis.sdb_noret, address_key(&buffer, addr))
}

// Returns the destination of the jump or call at addr, or max(u64) if there is
// another instruction or the destination is not known.
@(private = "file")
follow_branch :: proc "contextless" (analysis: ^Analysis, addr: u64) -> u64 {
	code: [16]u8
	if !analysis.iob.read_at(analysis.iob.io, addr, &code[0], len(code)) {
		util.rz_log(
			"noreturn_follow",
			#file,
			#line,
			.Error,
			nil,
			"Cannot read buffer at 0x%llx\n",
			addr,
		)
		return max(u64)
	}
	op: Analysis_Op = ---
	defer rz_analysis_op_fini(&op)
	if rz_analysis_op(analysis, &op, addr, &code[0], len(code), OP_MASK_BASIC | OP_MASK_VAL) < 1 {
		return max(u64)
	}
	destination := max(u64)
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_JMP:
		destination = op.jump if op.jump != max(u64) else u64(op.ptr)
	case OP_TYPE_UCALL:
		destination = u64(op.ptr)
	case OP_TYPE_CCALL, OP_TYPE_CALL:
		destination = op.jump
	}
	return destination if destination != addr else max(u64)
}

@(private = "file")
is_noreturn_address :: proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	if rz_analysis_noreturn_at_addr(analysis, addr) {
		return true
	}
	fcn := rz_analysis_get_function_at(analysis, addr)
	if fcn != nil && is_noreturn_name(analysis, fcn.name) {
		return true
	}
	item := analysis.cb.flag_get(analysis.flb.flag, addr)
	return item != nil && is_noreturn_name(analysis, item.realname if item.realname != nil else item.name)
}

// Whether a function which does not return is at addr. With analysis.rnr, the jumps
// and calls at addr and at their destinations are followed until such a function
// is found or they repeat.
@(export)
rz_analysis_noreturn_at :: proc "c" (analysis: ^Analysis, addr: u64) -> c.bool {
	// Brent's algorithm: a loop comes back to the address kept after a power of two steps.
	kept := addr
	steps, limit: u64 = 0, 1
	for current := addr; current != 0 && current != max(u64); {
		if is_noreturn_address(analysis, current) {
			return true
		}
		if !analysis.recursive_noreturn {
			return false
		}
		current = follow_branch(analysis, current)
		if current == kept {
			return false
		}
		steps += 1
		if steps == limit {
			kept = current
			steps = 0
			limit *= 2
		}
	}
	return false
}

@(private = "file")
is_noreturn_pair :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	SUFFIX :: ".noreturn"
	key, value := pair.key, pair.value
	length := pair.lengths.key
	return(
		pair.lengths.value == 4 &&
		util.strcmp(value, "true") == 0 &&
		length > len(SUFFIX) &&
		util.strcmp(cstring(([^]u8)(key)[length - len(SUFFIX):]), SUFFIX) == 0 \
	)
}

// Returns a list of names, or addresses in hexadecimal, which the caller frees.
@(export)
rz_analysis_noreturn_functions :: proc "c" (analysis: ^Analysis) -> ^util.List {
	if !util.precondition(analysis != nil) {
		return nil
	}
	names := types.rz_type_noreturn_function_names(analysis.typedb)
	pairs := util.sdb_get_items_filter(analysis.sdb_noret, is_noreturn_pair, nil, false)
	if pairs == nil {
		return names
	}
	for element in util.pointers(pairs) {
		pair := (^util.SdbKv)(element)
		length := int(pair.lengths.key)
		if length <= AFFIXES_LENGTH {
			continue
		}
		name := ([^]u8)(pair.key)[PREFIX_LENGTH:]
		name_length := length - AFFIXES_LENGTH
		if libc.strncmp(pair.key, "func.", PREFIX_LENGTH) == 0 {
			util.rz_list_append(names, rawptr(util.rz_str_ndup(name, name_length)))
		} else if name_length <= 16 && libc.strncmp(pair.key, "addr.", PREFIX_LENGTH) == 0 {
			util.rz_list_append(names, rawptr(util.rz_str_newf("0x%.*s", c.int(name_length), cstring(name))))
		}
	}
	util.rz_pvector_free(pairs)
	return names
}
