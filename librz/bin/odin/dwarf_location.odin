// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

@(export)
rz_bin_dwarf_location_fini :: proc "c" (location: ^Dwarf_Location) {
	if location == nil {
		return
	}
	#partial switch location.kind {
	case .Evaluation_Waiting:
		rz_bin_dwarf_evaluation_free(location.eval_waiting.eval)
		RzBinDwarfEvaluationResult_free(location.eval_waiting.result)
	case .Composite:
		util.rz_vector_free(location.composite)
	}
}

@(export)
rz_bin_dwarf_location_free :: proc "c" (location: ^Dwarf_Location) {
	if location == nil {
		return
	}
	rz_bin_dwarf_location_fini(location)
	util.free(location)
}

// Returns a new location, which has copies of what the original owns. One that
// waits for its evaluation can not be cloned.
@(export)
rz_bin_dwarf_location_clone :: proc "c" (location: ^Dwarf_Location) -> ^Dwarf_Location {
	if !util.precondition(location != nil && location.kind != .Evaluation_Waiting) {
		return nil
	}
	clone := (^Dwarf_Location)(util.malloc(size_of(Dwarf_Location)))
	if clone == nil {
		return nil
	}
	clone^ = location^
	if clone.kind == .Composite {
		clone.composite = util.rz_vector_clonef(location.composite, dwarf_copy_piece)
	}
	return clone
}

// Overwrites the destination with a copy of the location.
dwarf_location_copy :: proc "contextless" (destination, source: ^Dwarf_Location) {
	destination^ = source^
	#partial switch source.kind {
	case .Evaluation_Waiting:
		evaluation := (^Dwarf_Evaluation)(util.calloc(1, size_of(Dwarf_Evaluation)))
		result := (^Dwarf_Evaluation_Result)(util.calloc(1, size_of(Dwarf_Evaluation_Result)))
		destination.eval_waiting = {evaluation, result}
		if evaluation == nil || result == nil {
			util.free(evaluation)
			util.free(result)
			destination.eval_waiting = {}
			destination.kind = .Empty
			break
		}
		dwarf_evaluation_copy(evaluation, source.eval_waiting.eval)
		result^ = source.eval_waiting.result^
	case .Composite:
		destination.composite = util.rz_vector_clonef(source.composite, dwarf_copy_piece)
	case .Loclist:
		util.warn_if_reached()
	}
}

@(export)
rz_bin_dwarf_loclist_dump :: proc "c" (
	list: ^Dwarf_Location_List,
	sb: ^util.String_Buffer,
	options: ^Dwarf_Dump_Options,
) {
	if !util.precondition(options != nil && list != nil && sb != nil) {
		return
	}
	entries := elements(&list.entries, Dwarf_Location_List_Entry)
	if len(entries) == 0 {
		util.rz_strbuf_append(sb, "loclist: [ ]")
		return
	}
	indent := text_or_empty(options.loclist_indent)
	util.rz_strbuf_append(sb, "loclist: [")
	if options.loclist_breaklines {
		util.rz_strbuf_append(sb, "\n")
	}
	for entry, i in entries {
		if i > 0 {
			util.rz_strbuf_append(sb, text_or_empty(options.loclist_sep))
		}
		util.rz_strbuf_appendf(
			sb,
			"%s(0x%llx, %lld):",
			indent,
			entry.range.begin,
			entry.range.end - entry.range.begin,
		)
		if entry.location != nil {
			util.rz_strbuf_append(sb, " ")
			rz_bin_dwarf_location_dump(entry.location, sb, options)
		} else if entry.expression != nil && entry.expression.length > 0 {
			util.rz_strbuf_append(sb, " <decoding error>")
		}
	}
	if options.loclist_breaklines {
		util.rz_strbuf_append(sb, "\n")
	}
	util.rz_strbuf_append(sb, indent)
	util.rz_strbuf_append(sb, "]")
}

// composite has elements of type Dwarf_Piece.
@(export)
rz_bin_dwarf_location_composite_dump :: proc "c" (
	composite: ^util.Vector,
	sb: ^util.String_Buffer,
	options: ^Dwarf_Dump_Options,
) {
	if !util.precondition(options != nil && composite != nil && sb != nil) {
		return
	}
	indent := text_or_empty(options.composite_indent)
	util.rz_strbuf_append(sb, "composite: [")
	if options.compose_breaklines {
		util.rz_strbuf_append(sb, "\n")
	}
	for piece, i in vector_elements(composite, Dwarf_Piece) {
		if i > 0 {
			util.rz_strbuf_append(sb, text_or_empty(options.composite_sep))
		}
		util.rz_strbuf_append(sb, indent)
		util.rz_strbuf_appendf(sb, "(.%llu, %llu): ", piece.bit_offset, piece.size_in_bits)
		if piece.location != nil {
			rz_bin_dwarf_location_dump(piece.location, sb, options)
		} else {
			util.rz_strbuf_append(sb, "<err:null-location>")
		}
	}
	if options.compose_breaklines {
		util.rz_strbuf_append(sb, "\n")
	}
	util.rz_strbuf_append(sb, indent)
	util.rz_strbuf_append(sb, "]")
}

@(private = "file")
dump_register :: proc "contextless" (sb: ^util.String_Buffer, options: ^Dwarf_Dump_Options, register: u64) {
	if options.dwarf_register_mapping != nil {
		util.rz_strbuf_append(sb, options.dwarf_register_mapping(u32(register)))
	} else {
		util.rz_strbuf_appendf(sb, "reg%lld", register)
	}
}

@(export)
rz_bin_dwarf_location_dump :: proc "c" (
	location: ^Dwarf_Location,
	sb: ^util.String_Buffer,
	options: ^Dwarf_Dump_Options,
) {
	if !util.precondition(location != nil && sb != nil && options != nil) {
		return
	}
	switch location.kind {
	case .Empty:
		util.rz_strbuf_append(sb, "empty")
	case .Decode_Error:
		util.rz_strbuf_append(sb, "<decoding error>")
	case .Register:
		dump_register(sb, options, location.register_number)
	case .Register_Offset:
		dump_register(sb, options, location.register_number)
		util.rz_strbuf_appendf(sb, "%+lld", location.offset)
	case .Address:
		util.rz_strbuf_appendf(sb, "address 0x%llx", location.address)
	case .Value:
		util.rz_strbuf_append(sb, "stack")
		value_dump(&location.value, sb, options)
	case .Bytes:
		rz_bin_dwarf_block_dump(&location.bytes, sb)
	case .Implicit_Pointer:
		util.rz_strbuf_appendf(sb, "implicit_pointer 0x%llx", location.implicit_pointer)
	case .Composite:
		rz_bin_dwarf_location_composite_dump(location.composite, sb, options)
	case .Evaluation_Waiting:
		util.rz_strbuf_append(sb, "<evaluation waiting>")
	case .Cfa_Offset:
		util.rz_strbuf_appendf(sb, "CFA%+lld", location.offset)
	case .Fb_Offset:
		util.rz_strbuf_appendf(sb, "FB%+lld", location.offset)
	case .Loclist:
		rz_bin_dwarf_loclist_dump(location.loclist, sb, options)
	case:
		util.rz_strbuf_appendf(sb, "<unknown location kind: %d>", location.kind)
	}
}

// The caller frees the result.
@(export)
rz_bin_dwarf_location_to_string :: proc "c" (location: ^Dwarf_Location, options: ^Dwarf_Dump_Options) -> [^]u8 {
	if !util.precondition(location != nil && options != nil) {
		return nil
	}
	sb: util.String_Buffer
	util.rz_strbuf_init(&sb)
	rz_bin_dwarf_location_dump(location, &sb, options)
	return util.rz_strbuf_drain_nofree(&sb)
}
