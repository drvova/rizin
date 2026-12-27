// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The shortcuts like [1] with which the visual mode jumps to an address.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Prints the shortcut for an address. Its position depends on the option asm.hint.pos.
@(private)
print_shortcut :: proc "contextless" (ds: ^Disassembly, addr: u64) {
	core := ds.core
	shortcut := rz_core_add_asmqjmp(core, addr)
	defer util.free(rawptr(shortcut))
	separator: cstring = ""
	switch {
	case ds.settings.hint_position > 0:
		align_comment(ds)
		separator = ";"
	case ds.settings.hint_position == -1:
		separator = " "
	case ds.settings.hint_position != 0:
		separator = ";"
	}
	print_text(core, color_of(ds, palette_of(ds).comment))
	cons.rz_cons_printf(
		core.cons,
		"%s[%s%s]",
		separator,
		cstring("o") if shortcut != nil && core.is_asmqjmps_letter else cstring(""),
		shortcut if shortcut != nil else "?",
	)
	if ds.settings.colors {
		print_text(core, cons.ANSI_RESET if core.print.resetbg else cons.ANSI_RESET_NOBG)
	}
}

// Reads a pointer with the size of the current architecture.
@(private = "file")
read_pointer :: proc "contextless" (ds: ^Disassembly, addr: u64, is_big_endian: bool) -> u64 {
	data: [8]u8
	io.rz_io_read_at_mapped(ds.core.io, addr, &data[0], len(data))
	return read_integer(&data[0], is_big_endian, 64 if arch.rz_asm_is_bits(ds.core.rasm, 64) else 32)
}

// Prints a shortcut for what the metadata at the current address contains, as if that was a
// pointer.
@(private = "file")
print_metadata_shortcut :: proc "contextless" (ds: ^Disassembly) -> bool {
	size: u64
	if arch.rz_meta_get_at(ds.core.analysis, ds.at, .Any, &size) == nil {
		return false
	}
	assembler := ds.core.rasm
	bits := arch.rz_asm_get_bits(assembler)
	arch.rz_asm_set_bits(assembler, c.int(size * 8))
	defer arch.rz_asm_set_bits(assembler, bits)
	print_shortcut(ds, read_pointer(ds, ds.at, false))
	return true
}

@(private = "file")
is_unset :: proc "contextless" (addr: u64) -> bool {
	return addr == max(u64) || addr == u64(max(u32))
}

// The address to which the instruction leads, if its shortcut is enabled. For other instructions
// it can come from a hint.
@(private = "file")
instruction_shortcut :: proc "contextless" (ds: ^Disassembly) -> (target: u64, ok, is_hint: bool) {
	SMALLEST_POINTER :: 256
	settings := &ds.settings
	op := &ds.analysis_op
	pointer := u64(op.ptr)
	is_big_endian := arch.rz_asm_get_endianness(ds.core.rasm) != 0
	switch op.type {
	case arch.OP_TYPE_UJMP,
	     arch.OP_TYPE_UJMP | arch.OP_TYPE_IND,
	     arch.OP_TYPE_UJMP | arch.OP_TYPE_IND | arch.OP_TYPE_COND,
	     arch.OP_TYPE_UJMP | arch.OP_TYPE_IND | arch.OP_TYPE_REG:
		if settings.hint_pointers && !is_unset(pointer) {
			return read_pointer(ds, pointer, false), true, false
		}
	case arch.OP_TYPE_MOV, arch.OP_TYPE_LEA, arch.OP_TYPE_LOAD:
		if settings.hint_pointers && !is_unset(pointer) && pointer > SMALLEST_POINTER {
			return pointer, true, false
		}
	case arch.OP_TYPE_UCALL,
	     arch.OP_TYPE_UCALL | arch.OP_TYPE_REG | arch.OP_TYPE_IND,
	     arch.OP_TYPE_UCALL | arch.OP_TYPE_IND:
		switch {
		case !settings.hint_calls:
			return
		case op.jump != max(u64):
			return op.jump, true, false
		case settings.hint_indirect_calls:
			return read_pointer(ds, pointer, is_big_endian), true, false
		}
		return pointer, true, false
	case arch.OP_TYPE_RJMP, arch.OP_TYPE_RCALL:
		if !is_unset(op.jump) {
			op.jump = read_pointer(ds, op.jump, is_big_endian)
			return op.jump, true, false
		}
	case arch.OP_TYPE_JMP, arch.OP_TYPE_CJMP:
		return op.jump, settings.hint_jumps, false
	case arch.OP_TYPE_CALL, arch.OP_TYPE_COND | arch.OP_TYPE_CALL:
		return op.jump, settings.hint_calls, false
	case:
		hint := arch.rz_analysis_hint_get(ds.core.analysis, ds.at)
		if hint != nil {
			target = hint.jump
			arch.rz_analysis_hint_free(hint)
			return target, target != max(u64), true
		}
	}
	return
}

// Prints the shortcuts of the current line in the visual mode, or spaces instead of them. Returns
// whether there are some.
@(private)
print_shortcuts :: proc "contextless" (ds: ^Disassembly) -> bool {
	core := ds.core
	if !core.vmode || !ds.settings.hints {
		return false
	}
	is_shown := false
	// The shortcuts of an instruction itself are followed by the text without a space
	is_padded := true
	pointer := ds.emulation.pointer
	if ds.settings.hint_emulation && pointer != 0 && io.rz_io_is_valid_offset(core.io, pointer, 0) {
		print_shortcut(ds, pointer)
		ds.emulation.pointer = 0
		is_shown = true
	} else {
		if ds.settings.hint_pointers && print_metadata_shortcut(ds) {
			is_shown, is_padded = true, false
		}
		if target, ok, is_hint := instruction_shortcut(ds); ok {
			print_shortcut(ds, target)
			is_shown = true
			is_padded &&= is_hint
		}
	}
	switch {
	case !is_shown && ds.settings.hint_position >= 0:
		print_text(core, "   ")
	case is_shown && is_padded && ds.settings.hint_position > 0:
		print_text(core, "  ")
	}
	return is_shown
}
