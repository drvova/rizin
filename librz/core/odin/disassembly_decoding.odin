// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Decodes the instruction at the current address of a listing.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The last metadata which starts at the current address and hides the instruction.
@(private = "file")
metadata_at :: proc "contextless" (ds: ^Disassembly) -> (item: ^arch.Analysis_Meta_Item, size: u64) {
	metadata := arch.rz_meta_get_all_at(ds.core.analysis, ds.at)
	if metadata == nil {
		return
	}
	defer util.rz_pvector_free(metadata)
	for node in pointers_of(metadata, ^util.Interval_Node) {
		found := (^arch.Analysis_Meta_Item)(node.data)
		if is_shown_metadata(found.type) {
			item, size = found, node.end - node.start + 1
		}
	}
	return
}

// Replaces the instruction by its metadata as text, for the option asm.meta=false.
@(private = "file")
decode_metadata :: proc "contextless" (
	ds: ^Disassembly,
	bytes: []u8,
	item: ^arch.Analysis_Meta_Item,
	size: u64,
) {
	LONGEST :: 16
	console := ds.core.cons
	#partial switch item.type {
	case .Data:
		if item.str != nil {
			cons.rz_cons_printf(console, ".data: %s\n", item.str)
		}
	case .Format:
		cons.rz_cons_printf(console, ".format : %s\n", item.str)
	case .Magic:
		cons.rz_cons_printf(console, ".magic : %s\n", item.str)
	}
	op := &ds.asm_op
	op.size = c.int(min(size, LONGEST, u64(len(bytes))))
	arch.rz_asm_op_set_hexbuf(op, raw_data(bytes), op.size)
	tail: cstring = "..." if size > LONGEST else ""
	if item.type == .String {
		arch.rz_asm_op_setf_asm(op, ".string \"%s%s\"", item.str, tail)
	} else {
		digits := arch.rz_asm_op_get_hex(op)
		arch.rz_asm_op_setf_asm(op, ".hex %s%s", digits, tail)
		util.free(rawptr(digits))
	}
	ds.length = c.int(size)
}

// Whether the instruction is the same as the previous one, for the option asm.nodup.
@(private = "file")
is_repeated :: proc "contextless" (ds: ^Disassembly, is_valid: bool) -> bool {
	console := ds.core.cons
	previous := &ds.repeated
	name := arch.rz_asm_op_get_asm(&ds.asm_op)
	if previous.name != nil && util.strcmp(previous.name, name if is_valid else "invalid") == 0 {
		if !previous.skipping {
			previous.skipping = true
			print_text(ds.core, "...")
		}
		previous.count += 1
		return true
	}
	if previous.skipping {
		cons.rz_cons_printf(console, "dup (%d)\n", previous.count)
	}
	util.free(rawptr(previous.name))
	previous^ = {name = util.rz_str_dup(name)}
	return false
}

// Decodes the instruction into ds.asm_op and sets the length of the line. Returns less than 1
// for the size if it is invalid. A repeated instruction is not shown.
@(private)
decode_instruction :: proc "contextless" (ds: ^Disassembly, bytes: []u8) -> (size: c.int, is_shown: bool) {
	core := ds.core
	op := &ds.asm_op
	hint := ds.hint
	metadata, metadata_size := metadata_at(ds)
	hinted_size: c.int = 0
	if hint != nil {
		if hint.bits != 0 && !arch.rz_analysis_get_options(core.analysis).ignbithints {
			config.rz_config_set_i(core.config, "asm.bits", u64(hint.bits))
		}
		hinted_size = c.int(hint.size)
		if hint.size != 0 {
			ds.length = hinted_size
		}
		if hint.opcode != nil {
			copy_operand_text(ds, hint.opcode)
		}
	}
	arch.rz_asm_op_fini(op)
	size = arch.rz_asm_disassemble(core.rasm, op, raw_data(bytes), c.int(len(bytes)))
	fix_jump_text(ds)
	op.size = max(op.size, 1)
	if !ds.settings.metadata && metadata != nil && metadata_size > 0 && metadata.type != .Hide {
		decode_metadata(ds, bytes, metadata, metadata_size)
		return ds.length, true
	}
	if ds.settings.skip_repeated && is_repeated(ds, size >= 1) {
		return size, false
	}

	if hint != nil && hint.size != 0 {
		op.size = hinted_size
	} else {
		op.size = 1 if size < 1 else arch.rz_asm_op_get_size(op)
	}
	ds.length = op.size
	assembly := arch.rz_asm_op_get_asm(op)
	if ds.settings.pseudo {
		set_operand_text(ds, pseudo_code(core, assembly))
	}
	if ds.settings.uppercase || ds.settings.capitalize {
		util.rz_str_case(([^]u8)(assembly), true)
	}
	if metadata != nil && metadata_size != max(u64) {
		ds.length = c.int(metadata_size)
	}
	return size if size >= 1 else -1, true
}
