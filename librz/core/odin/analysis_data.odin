// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Guesses what data is and prints it.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
}

@(private = "file")
Data_Printer :: struct {
	core:      ^Core,
	// 0 for the size of the architecture
	word_size: u32,
	// Bytes which are available for each item
	window:    u32,
	// nil without colors
	palette:   ^cons.Printable_Palette,
	// nil for text
	pj:        ^util.Pj,
}

@(private = "file")
data_type_name :: proc "contextless" (type: arch.Analysis_Data_Info_Type) -> cstring {
	#partial switch type {
	case .Unknown:
		return "unknown"
	case .String:
		return "string"
	case .Pointer:
		return "pointer"
	case .Number:
		return "number"
	case .Invalid:
		return "invalid"
	case .Header:
		return "header"
	case .Sequence:
		return "sequence"
	case .Pattern:
		return "pattern"
	}
	return "null"
}

@(private = "file")
add_data_json :: proc "contextless" (pj: ^util.Pj, data: ^arch.Analysis_Data) {
	type := arch.Analysis_Data_Info_Type(data.type)
	util.pj_kn(pj, "addr", data.addr)
	util.pj_ks(pj, "type", data_type_name(type))
	util.pj_kn(pj, "size", u64(data.len))
	// Only strings keep more than the first 8 bytes
	kept := data.len if type == .String else min(data.len, 8)
	digits := util.rz_hex_bin2strdup(data.buf, kept)
	util.pj_ks(pj, "bytes", text_or_empty(cstring(digits)))
	util.free(digits)
	#partial switch type {
	case .String:
		util.pj_ks(pj, "string", text_or_empty(data.str))
	case .Number:
		util.pj_kn(pj, "value", util.rz_mem_get_num(data.buf, data.len))
	case .Pointer:
		util.pj_kn(pj, "value", data.ptr)
	}
}

@(private = "file")
word_size_at :: proc "contextless" (printer: ^Data_Printer, addr: u64) -> u32 {
	rz_core_seek_arch_bits(printer.core, addr)
	size := printer.word_size
	if size == 0 {
		size = u32(arch.rz_asm_get_bits(printer.core.rasm)) / 8
	}
	// Moving by 0 would analyze the same address again
	return max(size, 1)
}

// Prints the item at the start of the data, then the ones to which its pointers lead. Returns
// the number of bytes to the next item.
@(private = "file")
print_data_item :: proc "contextless" (
	printer: ^Data_Printer,
	addr: u64,
	bytes: []u8,
	word_size: u32,
	depth: u32,
	is_nested: bool,
) -> u32 {
	core := printer.core
	data := arch.rz_analysis_data(
		core.analysis,
		addr,
		raw_data(bytes),
		len(bytes),
		c.int(printer.word_size),
	)
	if data == nil {
		return word_size
	}
	defer arch.rz_analysis_data_free(data)
	if printer.pj != nil {
		if is_nested {
			util.pj_k(printer.pj, "ref")
		}
		util.pj_o(printer.pj)
		add_data_json(printer.pj, data)
	} else {
		text := arch.rz_analysis_data_to_string(data, printer.palette)
		if !util.str_is_empty(text) {
			prefix: cstring = "`- " if is_nested else ""
			cons.rz_cons_printf(core.cons, "%s%s\n", prefix, text)
		}
		util.free(rawptr(text))
	}
	length := word_size
	#partial switch arch.Analysis_Data_Info_Type(data.type) {
	case .Pointer:
		if depth > 0 {
			print_data_at(printer, data.ptr, depth - 1)
		}
	case .String:
		length = u32(data.len)
	case:
		if data.len > 3 {
			length = u32(data.len)
		}
	}
	if printer.pj != nil {
		util.pj_end(printer.pj)
	}
	return length
}

@(private = "file")
print_data_at :: proc "contextless" (printer: ^Data_Printer, addr: u64, depth: u32) {
	word_size := word_size_at(printer, addr)
	buffer := ([^]u8)(util.malloc(c.size_t(printer.window)))
	if buffer == nil {
		return
	}
	defer util.free(buffer)
	io.rz_io_read_at_mapped(printer.core.io, addr, buffer, c.size_t(printer.window))
	print_data_item(printer, addr, buffer[:printer.window], word_size, depth, true)
}

@(private = "file")
print_data :: proc "contextless" (
	core: ^Core,
	addr: u64,
	count, depth, word_size: u32,
	pj: ^util.Pj,
) {
	printer := Data_Printer {
		core      = core,
		word_size = word_size,
		window    = core.blocksize,
		pj        = pj,
	}
	if pj == nil && config.rz_config_get_i(core.config, "scr.color") != 0 {
		printer.palette = &core.cons.current.pal
	}
	buffer := ([^]u8)(util.malloc(c.size_t(printer.window)))
	if buffer == nil {
		return
	}
	defer util.free(buffer)
	window := buffer[:printer.window]
	word := word_size_at(&printer, addr)
	base, at := addr, addr
	io.rz_io_read_at_mapped(core.io, base, buffer, len(window))
	for _ in 0 ..< count {
		// Leaves each item at least half of the window, for its strings
		if at - base > u64(printer.window / 2) {
			base = at
			io.rz_io_read_at_mapped(core.io, base, buffer, len(window))
		}
		at += u64(print_data_item(&printer, at, window[at - base:], word, depth, false))
	}
}

// Prints what the data at the address seems to be. A word size of 0 is the one of the
// architecture.
@(export)
rz_core_analysis_data :: proc "c" (core: ^Core, addr: u64, count, depth, wordsize: u32) {
	if util.precondition(core != nil) {
		print_data(core, addr, count, depth, wordsize, nil)
	}
}

// Like rz_core_analysis_data(). In JSON, "ref" of an item holds the one to which it points.
@(export)
rz_core_analysis_data_print :: proc "c" (
	core: ^Core,
	addr: u64,
	count, depth, wordsize: u32,
	state: ^Command_Output,
) {
	if !util.precondition(core != nil && state != nil) {
		return
	}
	rz_cmd_state_output_array_start(state)
	pj := state.d.pj if state.mode == .Json else nil
	print_data(core, addr, count, depth, wordsize, pj)
	rz_cmd_state_output_array_end(state)
}
