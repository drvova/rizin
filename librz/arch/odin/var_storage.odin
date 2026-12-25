// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The places where variables are stored.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(rodata, private = "file")
storage_type_names := [Analysis_Var_Storage_Type]cstring {
	.Stack        = "stack",
	.Reg          = "reg",
	.Composite    = "composite",
	.Eval_Pending = "eval_pending",
}

@(private = "file")
order :: #force_inline proc "contextless" (a, b: $T) -> c.int {
	return c.int(a > b) - c.int(a < b)
}

var_storage_stack :: #force_inline proc "contextless" (offset: Stack_Addr) -> (storage: Analysis_Var_Storage) {
	storage.type = .Stack
	storage.stack_off = offset
	return
}

var_storage_reg :: #force_inline proc "contextless" (reg: cstring) -> (storage: Analysis_Var_Storage) {
	storage.type = .Reg
	storage.reg = reg
	return
}

// The pieces of a composite, none if there is no vector.
var_storage_pieces :: #force_inline proc "contextless" (composite: ^util.Vector) -> []Analysis_Var_Storage_Piece {
	return ([^]Analysis_Var_Storage_Piece)(composite.a)[:composite.len] if composite != nil else nil
}

@(private = "file")
compare_composites :: proc "contextless" (a, b: ^util.Vector) -> c.int {
	pieces_a, pieces_b := var_storage_pieces(a), var_storage_pieces(b)
	for i in 0 ..< min(len(pieces_a), len(pieces_b)) {
		piece_a, piece_b := &pieces_a[i], &pieces_b[i]
		if result := order(piece_a.offset_in_bits, piece_b.offset_in_bits); result != 0 {
			return result
		}
		if result := order(piece_a.size_in_bits, piece_b.size_in_bits); result != 0 {
			return result
		}
		if result := rz_analysis_var_storage_cmp(piece_a.storage, piece_b.storage); result != 0 {
			return result
		}
	}
	return order(len(pieces_a), len(pieces_b))
}

// Returns 0 if equal, a negative number if a < b and a positive one if a > b. A
// pending storage is not equal to anything, not even to itself.
@(export)
rz_analysis_var_storage_cmp :: proc "c" (a, b: ^Analysis_Var_Storage) -> c.int {
	if !util.precondition(a != nil && b != nil) {
		return 0
	}
	if a.type != b.type {
		return c.int(b.type) - c.int(a.type)
	}
	switch a.type {
	case .Reg:
		return util.strcmp(a.reg, b.reg)
	case .Stack:
		return order(a.stack_off, b.stack_off)
	case .Composite:
		return compare_composites(a.composite, b.composite)
	case .Eval_Pending:
		return -1
	}
	util.warn_if_reached()
	return -1
}

@(export)
rz_analysis_var_storage_equals :: proc "c" (a, b: ^Analysis_Var_Storage) -> c.bool {
	if !util.precondition(a != nil && b != nil) {
		return false
	}
	return rz_analysis_var_storage_cmp(a, b) == 0
}

// Returns nil if the type is not valid.
@(export)
rz_analysis_var_storage_type_to_string :: proc "c" (type: Analysis_Var_Storage_Type) -> cstring {
	return storage_type_names[type] if type <= max(Analysis_Var_Storage_Type) else nil
}

@(export)
rz_analysis_var_storage_type_from_string :: proc "c" (text: cstring, type: ^Analysis_Var_Storage_Type) -> c.bool {
	if !util.precondition(text != nil && type != nil) {
		return false
	}
	for candidate in Analysis_Var_Storage_Type {
		if util.strcmp(text, storage_type_names[candidate]) == 0 {
			type^ = candidate
			return true
		}
	}
	return false
}

// Whether the variable is stored at different places in the course of the function.
var_is_loclist :: proc "contextless" (var: ^Analysis_Var) -> bool {
	return(
		var != nil &&
		var.origin.kind == .Dwarf &&
		var.origin.dw_var != nil &&
		var.origin.dw_var.location != nil &&
		var.origin.dw_var.location.kind == .Loclist \
	)
}

// Appends a readable description of storage, which is the one of var or a part of it.
@(export)
rz_analysis_var_storage_dump :: proc "c" (
	analysis: ^Analysis,
	buffer: ^util.String_Buffer,
	var: ^Analysis_Var,
	storage: ^Analysis_Var_Storage,
) {
	if !util.precondition(analysis != nil && buffer != nil && storage != nil) {
		return
	}
	switch storage.type {
	case .Reg:
		util.rz_strbuf_append(buffer, storage.reg)
	case .Stack:
		offset := storage.stack_off
		util.rz_strbuf_appendf(
			buffer,
			"stack %c 0x%llx",
			c.int('+' if offset >= 0 else '-'),
			c.ulonglong(offset if offset >= 0 else -offset),
		)
	case .Composite:
		util.rz_strbuf_append(buffer, "COMPOSITE")
	case .Eval_Pending:
		util.rz_strbuf_append(buffer, "LOCLIST" if var_is_loclist(var) else "...")
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_analysis_var_storage_to_string :: proc "c" (
	analysis: ^Analysis,
	var: ^Analysis_Var,
	storage: ^Analysis_Var_Storage,
) -> cstring {
	if !util.precondition(analysis != nil && storage != nil) {
		return nil
	}
	buffer := util.rz_strbuf_new(nil)
	rz_analysis_var_storage_dump(analysis, buffer, var, storage)
	return cstring(util.rz_strbuf_drain(buffer))
}

@(private = "file")
dump_composite :: proc "contextless" (j: ^util.Pj, var: ^Analysis_Var, composite: ^util.Vector) {
	util.pj_a(j)
	for &piece in var_storage_pieces(composite) {
		util.pj_o(j)
		util.pj_kn(j, "offset_in_bits", u64(piece.offset_in_bits))
		util.pj_kn(j, "size_in_bits", u64(piece.size_in_bits))
		rz_analysis_var_storage_dump_pj(j, var, piece.storage)
		util.pj_end(j)
	}
	util.pj_end(j)
}

@(export)
rz_analysis_var_storage_dump_pj :: proc "c" (j: ^util.Pj, var: ^Analysis_Var, storage: ^Analysis_Var_Storage) {
	if !util.precondition(j != nil && var != nil && storage != nil) {
		return
	}
	name := rz_analysis_var_storage_type_to_string(storage.type)
	util.pj_k(j, "storage")
	util.pj_o(j)
	util.pj_ks(j, "type", name if name != nil else "(null)")
	if name != nil {
		util.pj_k(j, name)
		switch storage.type {
		case .Stack:
			util.pj_N(j, storage.stack_off)
		case .Reg:
			util.pj_s(j, storage.reg)
		case .Composite:
			dump_composite(j, var, storage.composite)
		case .Eval_Pending:
			if var.origin.kind == .Dwarf && var.origin.dw_var != nil {
				util.pj_n(j, var.origin.dw_var.offset)
			} else {
				// A variable loaded from a project has no DIE.
				util.pj_null(j)
			}
		}
	}
	util.pj_end(j)
}

// Ensures that the names of registers in storage come from the pool of analysis.
@(export)
rz_analysis_var_storage_poolify :: proc "c" (analysis: ^Analysis, storage: ^Analysis_Var_Storage) {
	if !util.precondition(analysis != nil && storage != nil) {
		return
	}
	#partial switch storage.type {
	case .Reg:
		storage.reg = util.rz_str_constpool_get(&analysis.constpool, storage.reg)
	case .Composite:
		for &piece in var_storage_pieces(storage.composite) {
			rz_analysis_var_storage_poolify(analysis, piece.storage)
		}
	}
}

@(export)
rz_analysis_var_storage_init_composite :: proc "c" (storage: ^Analysis_Var_Storage) {
	if !util.precondition(storage != nil) {
		return
	}
	storage.type = .Composite
	storage.composite = util.rz_vector_new(size_of(Analysis_Var_Storage_Piece), proc "c" (piece, _: rawptr) {
			rz_analysis_var_storage_piece_fini((^Analysis_Var_Storage_Piece)(piece))
		}, nil)
}

@(export)
rz_analysis_var_storage_piece_fini :: proc "c" (piece: ^Analysis_Var_Storage_Piece) {
	if piece != nil {
		rz_analysis_var_storage_free(piece.storage)
	}
}

@(export)
rz_analysis_var_storage_fini :: proc "c" (storage: ^Analysis_Var_Storage) {
	if storage != nil && storage.type == .Composite {
		util.rz_vector_free(storage.composite)
		storage.composite = nil
	}
}

@(export)
rz_analysis_var_storage_free :: proc "c" (storage: ^Analysis_Var_Storage) {
	if storage != nil {
		rz_analysis_var_storage_fini(storage)
		util.free(storage)
	}
}

// Without a number, or if it is not at the place of the sign in "stack+8", the
// offset is 0.
@(private = "file")
parse_stack :: proc "contextless" (location: cstring) -> Analysis_Var_Storage {
	is_offset := util.rz_str_ansi_len(location) > 5 && ([^]u8)(location)[5] == '+'
	return var_storage_stack(
		Stack_Addr(util.rz_num_math_ut64(nil, cstring(([^]u8)(location)[5:]))) if is_offset else 0,
	)
}

@(private = "file")
parse_reg :: proc "contextless" (analysis: ^Analysis, name: cstring) -> (storage: Analysis_Var_Storage, bits: u32) {
	if item := regs.rz_reg_get(analysis.reg, name, -1); item != nil {
		return var_storage_reg(item.name), u32(item.size)
	}
	return var_storage_reg(util.rz_str_constpool_get(&analysis.constpool, name)), u32(analysis.bits)
}

@(private = "file")
parse_single :: proc "contextless" (analysis: ^Analysis, location: cstring) -> (storage: Analysis_Var_Storage, bits: u32) {
	if util.rz_str_startswith(location, "stack") {
		return parse_stack(location), u32(analysis.bits)
	}
	return parse_reg(analysis, location)
}

// Parses the location of a return value in a calling convention: a register,
// "stack+8", or a list of them which are the parts of the value.
var_storage_parse :: proc "contextless" (analysis: ^Analysis, location: cstring) -> (storage: Analysis_Var_Storage) {
	if util.rz_str_strchr(location, ",") == nil {
		storage, _ = parse_single(analysis, location)
		return
	}
	rz_analysis_var_storage_init_composite(&storage)
	text := util.rz_str_dup(location)
	defer util.free(rawptr(text))
	tokens := util.rz_str_split_list(([^]u8)(text), ",", 0)
	defer util.rz_list_free(tokens)
	if storage.composite == nil || tokens == nil {
		return
	}
	offset: u32
	for node := tokens.head; node != nil; node = node.next {
		piece := Analysis_Var_Storage_Piece {
			offset_in_bits = offset,
			storage        = (^Analysis_Var_Storage)(util.calloc(1, size_of(Analysis_Var_Storage))),
		}
		if piece.storage == nil {
			break
		}
		piece.storage^, piece.size_in_bits = parse_single(analysis, cstring(node.val))
		offset += piece.size_in_bits
		util.rz_vector_push(storage.composite, &piece)
	}
	return
}
