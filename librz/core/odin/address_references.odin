// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// What is known about an address or a value: relocations, comments, and the chain of references
// which pxr, ai and others print.
package rz_core

import "base:intrinsics"
import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The relocation which overlaps the area.
@(export)
rz_core_getreloc :: proc "c" (core: ^Core, addr: u64, size: c.int) -> ^binary.Bin_Reloc {
	if size < 1 || addr == max(u64) {
		return nil
	}
	relocs := current_relocs(core)
	return binary.rz_bin_reloc_storage_get_reloc_in(relocs, addr, u64(size)) if relocs != nil else nil
}

// The relocation whose target is the address.
@(export)
rz_core_get_reloc_to :: proc "c" (core: ^Core, addr: u64) -> ^binary.Bin_Reloc {
	if !util.precondition(core != nil) {
		return nil
	}
	relocs := current_relocs(core)
	return binary.rz_bin_reloc_storage_get_reloc_to(relocs, addr) if relocs != nil else nil
}

@(private = "file")
current_relocs :: proc "contextless" (core: ^Core) -> ^binary.Bin_Reloc_Storage {
	file := binary.rz_bin_cur(core.bin)
	return file.o.relocs if file != nil && file.o != nil else nil
}

// The type of a variable at the address and its comment. Owned, nil if there are none.
@(export)
rz_core_analysis_get_comments :: proc "c" (core: ^Core, addr: u64) -> cstring {
	if core == nil {
		return nil
	}
	type := arch.rz_meta_get_string(core.analysis, .Vartype, addr)
	comment := arch.rz_meta_get_string(core.analysis, .Comment, addr)
	if type != nil && comment != nil {
		return util.rz_str_newf("%s %s", type, comment)
	}
	return util.rz_str_dup(type if type != nil else comment)
}

// The color for the type of memory at the address, nil if colors are disabled.
@(export)
rz_core_analysis_optype_colorfor :: proc "c" (core: ^Core, addr: u64, is_verbose: c.bool) -> cstring {
	if .Color not_in core.print.flags || config.rz_config_get_i(core.config, "scr.color") == 0 {
		return nil
	}
	type := rz_core_analysis_address(core, addr)
	palette := &core.cons.current.pal
	switch {
	case type & arch.ADDR_TYPE_EXEC != 0:
		return palette.ai_exec
	case type & arch.ADDR_TYPE_WRITE != 0:
		return palette.ai_write
	case type & arch.ADDR_TYPE_READ != 0:
		return palette.ai_read
	case type & arch.ADDR_TYPE_SEQUENCE != 0:
		return palette.ai_seq
	case type & arch.ADDR_TYPE_ASCII != 0:
		return palette.ai_ascii
	}
	return nil
}

// Describes a value, see rz_core_analysis_hasrefs_to_depth(), or returns the name of its flag if
// mode is 0. Owned, can be nil.
@(export)
rz_core_analysis_hasrefs :: proc "c" (core: ^Core, value: u64, mode: c.int) -> cstring {
	if mode == 0 {
		item := flag.rz_flag_get_i(core.flags, value)
		return util.rz_str_dup(item.name) if item != nil else nil
	}
	if mode != c.int(Output_Mode.Json) {
		return rz_core_analysis_hasrefs_to_depth(core, value, nil, 1)
	}
	pj := util.pj_new()
	util.free(rawptr(rz_core_analysis_hasrefs_to_depth(core, value, pj, 1)))
	return cstring(util.pj_drain(pj))
}

// A description of the parts which are known about one value, as text or as JSON if pj is set.
@(private = "file")
Description :: struct {
	core:       ^Core,
	value:      u64,
	bits:       c.int,
	big_endian: bool,
	// arch.ADDR_TYPE_*
	type:       u64,
	pj:         ^util.Pj,
	text:       ^util.String_Buffer,
}

@(private = "file")
add_text :: proc "contextless" (d: ^Description, key, text: cstring) {
	if d.pj != nil {
		util.pj_ks(d.pj, key, text)
	} else {
		util.rz_strbuf_appendf(d.text, "%s ", text)
	}
}

// Small numbers are shown in decimal, with a sign.
@(private = "file")
add_number :: proc "contextless" (d: ^Description) {
	number, limit: i64
	switch d.bits {
	case 16:
		number, limit = i64(i16(d.value)), 0xff
	case 32:
		number, limit = i64(i32(d.value)), 0xffff
	case 64:
		number, limit = i64(d.value), 0xffff_ffff_ff
	case:
		return
	}
	if number > -limit && number < limit {
		text := util.rz_str_newf("%lld", number)
		add_text(d, "value", text)
		util.free(rawptr(text))
	}
}

@(private = "file")
add_places :: proc "contextless" (d: ^Description) {
	if d.value == 0 {
		return
	}
	if mapped := debug.rz_debug_map_get(d.core.dbg, d.value); mapped != nil && !util.str_is_empty(mapped.name) {
		add_text(d, "map", mapped.name)
	}
	object := binary.rz_bin_cur_object(d.core.bin)
	section := binary.rz_bin_get_section_at(object, d.value, true) if object != nil else nil
	// The words "stack" and "heap" follow for them.
	is_dynamic := d.type & (arch.ADDR_TYPE_HEAP | arch.ADDR_TYPE_STACK) != 0
	if !is_dynamic && section != nil && !util.str_is_empty(section.name) {
		add_text(d, "section", section.name)
	}
}

@(private = "file")
add_flags :: proc "contextless" (d: ^Description) {
	if d.value == 0 {
		return
	}
	if d.pj == nil {
		if names := cstring(flag.rz_flag_get_liststr(d.core.flags, d.value)); names != nil {
			util.rz_strbuf_appendf(d.text, "%s ", names)
			util.free(rawptr(names))
		}
		return
	}
	items := flag.rz_flag_get_list(d.core.flags, d.value)
	if items == nil || items.length == 0 {
		return
	}
	util.pj_ka(d.pj, "flags")
	for node := items.head; node != nil; node = node.next {
		util.pj_s(d.pj, (^flag.Flag_Item)(node.val).name)
	}
	util.pj_end(d.pj)
}

@(private = "file")
Attribute :: struct {
	type: u64,
	name: cstring,
}

// The stack is only mentioned if it is not the heap.
@(private = "file", rodata)
KINDS := [?]Attribute {
	{arch.ADDR_TYPE_HEAP, "heap"},
	{arch.ADDR_TYPE_STACK, "stack"},
	{arch.ADDR_TYPE_PROGRAM, "program"},
	{arch.ADDR_TYPE_LIBRARY, "library"},
	{arch.ADDR_TYPE_ASCII, "ascii"},
	{arch.ADDR_TYPE_SEQUENCE, "sequence"},
}

@(private = "file", rodata)
PERMISSIONS := [?]Attribute{{arch.ADDR_TYPE_READ, "R"}, {arch.ADDR_TYPE_WRITE, "W"}, {arch.ADDR_TYPE_EXEC, "X"}}

@(private = "file")
add_attributes :: proc "contextless" (d: ^Description) {
	if d.type == 0 {
		return
	}
	color := rz_core_analysis_optype_colorfor(d.core, d.value, true)
	reset := cstring("") if util.str_is_empty(color) else cstring(util.COLOR_RESET_ALL)
	color = text_or_empty(color)
	if d.pj != nil {
		util.pj_ka(d.pj, "attr")
	}
	for &kind in KINDS {
		is_shadowed := kind.type == arch.ADDR_TYPE_STACK && d.type & arch.ADDR_TYPE_HEAP != 0
		if d.type & kind.type == 0 || is_shadowed {
			continue
		}
		if d.pj != nil {
			util.pj_s(d.pj, kind.name)
			continue
		}
		util.rz_strbuf_appendf(d.text, "%s%s%s ", color, kind.name, reset)
		if kind.type == arch.ADDR_TYPE_ASCII {
			util.rz_strbuf_appendf(d.text, "('%c') ", c.int(i8(d.value)))
		}
	}
	for &permission in PERMISSIONS {
		if d.type & permission.type == 0 {
			continue
		}
		if d.pj != nil {
			util.pj_s(d.pj, permission.name)
		} else {
			util.rz_strbuf_appendf(d.text, "%s%s%s ", color, permission.name, reset)
		}
	}
	if d.pj != nil {
		util.pj_end(d.pj)
		return
	}
	if d.type & arch.ADDR_TYPE_EXEC != 0 {
		add_instruction(d)
	} else if d.type & arch.ADDR_TYPE_READ != 0 {
		if target, ok := read_value(d); ok {
			util.rz_strbuf_appendf(d.text, "0x%llx ", target)
		}
	}
}

// The instruction at the value and the name of the library which contains it.
@(private = "file")
add_instruction :: proc "contextless" (d: ^Description) {
	core := d.core
	op: arch.Asm_Op
	data: [32]u8
	io.rz_io_read_at_mapped(core.io, d.value, raw_data(&data), len(data))
	arch.rz_asm_set_pc(core.rasm, d.value)
	arch.rz_asm_disassemble(core.rasm, &op, raw_data(&data), len(data))
	util.rz_strbuf_appendf(d.text, "'%s' ", arch.rz_asm_op_get_asm(&op))
	arch.rz_asm_op_fini(&op)
	for node := core.dbg.maps.head if core.dbg.maps != nil else nil; node != nil; node = node.next {
		mapped := (^debug.Debug_Map)(node.val)
		if d.value >= mapped.addr && d.value < mapped.addr_end {
			slash := util.rz_str_lchr(mapped.name, '/')
			name := cstring(([^]u8)(slash)[1:]) if slash != nil else mapped.name
			util.rz_strbuf_appendf(d.text, "'%s' ", name)
			break
		}
	}
}

// The value in memory at the address which the value is.
@(private = "file")
read_value :: proc "contextless" (d: ^Description) -> (target: u64, ok: bool) {
	data: [8]u8
	if !io.rz_io_read_at_mapped(d.core.io, d.value, raw_data(&data), len(data)) {
		return 0, false
	}
	switch d.bits {
	case 8:
		target = u64(data[0])
	case 16:
		target = u64(load(u16be, u16le, &data, d.big_endian))
	case 32:
		target = u64(load(u32be, u32le, &data, d.big_endian))
	case 64:
		target = load(u64be, u64le, &data, d.big_endian)
	case:
		target = max(u64)
	}
	return target, true
}

@(private = "file")
load :: proc "contextless" ($Big, $Little: typeid, data: ^[8]u8, big_endian: bool) -> u64 {
	if big_endian {
		return u64(intrinsics.unaligned_load((^Big)(data)))
	}
	return u64(intrinsics.unaligned_load((^Little)(data)))
}

// Mirrors RZ_BIN_STRING_SEARCH_MIN_STRING.
@(private = "file")
STRING_MINIMUM :: 4

@(private = "file")
add_string :: proc "contextless" (d: ^Description) {
	core := d.core
	color := cstring("")
	if config.rz_config_get_i(core.config, "scr.color") != 0 {
		color = core.cons.current.pal.ai_ascii
	}
	data: [128]u8
	if !io.rz_io_read_at_mapped(core.io, d.value, raw_data(&data), len(data)) {
		return
	}
	options := util.Scan_Options {
		max_str_length    = len(data),
		min_str_length    = STRING_MINIMUM,
		prefer_big_endian = c.bool(d.big_endian),
	}
	encoding := core.bin.str_search_cfg.string_encoding
	detected: ^util.Detected_String
	if !util.rz_scan_strings_single_at_start_raw(raw_data(&data), len(data), &options, encoding, &detected) {
		return
	}
	if d.pj != nil {
		util.pj_ks(d.pj, "string", cstring(detected.text))
	} else {
		reset := cstring("") if util.str_is_empty(color) else cstring(util.COLOR_RESET_ALL)
		util.rz_strbuf_appendf(d.text, "%s%s%s ", color, cstring(detected.text), reset)
	}
	util.rz_detected_string_free(detected)
}

// The description of the value which the readable memory contains
@(private = "file")
add_reference :: proc "contextless" (d: ^Description, depth: c.int) {
	if d.type & arch.ADDR_TYPE_READ == 0 || d.type & arch.ADDR_TYPE_EXEC != 0 {
		return
	}
	target, ok := read_value(d)
	if !ok || target == d.value {
		return
	}
	if d.pj != nil {
		util.pj_k(d.pj, "ref")
	}
	text := rz_core_analysis_hasrefs_to_depth(d.core, target, d.pj, depth - 1)
	if d.pj == nil && !util.str_is_empty(text) {
		util.rz_strbuf_appendf(d.text, " -> %s", text)
	}
	util.free(rawptr(text))
}

// Describes the value, as if it was an address, and what it points to, up to the depth. Adds an
// object to pj if it is set. Returns an owned text, or nil if there is nothing to describe.
@(export)
rz_core_analysis_hasrefs_to_depth :: proc "c" (core: ^Core, value: u64, pj: ^util.Pj, depth: c.int) -> cstring {
	if !util.precondition(core != nil) {
		return nil
	}
	if pj != nil {
		util.pj_o(pj)
		util.pj_kn(pj, "addr", value)
	}
	defer if pj != nil {
		util.pj_end(pj)
	}
	if depth < 1 || value == max(u64) {
		return nil
	}
	d := Description {
		core       = core,
		value      = value,
		bits       = arch.rz_asm_get_bits(core.rasm),
		big_endian = bool(config.rz_config_get_b(core.config, "cfg.bigendian")),
		type       = rz_core_analysis_address(core, value),
		pj         = pj,
		text       = util.rz_strbuf_new(nil),
	}
	add_number(&d)
	add_places(&d)
	add_flags(&d)
	if function := arch.rz_analysis_get_fcn_in(core.analysis, value, 0); function != nil {
		add_text(&d, "fcn", function.name)
	}
	add_attributes(&d)
	add_string(&d)
	add_reference(&d, depth)
	text := util.rz_strbuf_drain(d.text)
	util.rz_str_trim_tail(text)
	return cstring(text)
}
