// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Strings which the code refers to.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// What rz_core_get_string_at() found. The text is owned.
@(private = "file")
Found_String :: struct {
	text:     cstring,
	size:     c.size_t,
	encoding: util.String_Encoding,
}

// Looks for a string which starts exactly at the address.
@(private = "file")
scan_string_at :: proc "contextless" (core: ^Core, address: u64) -> (found: Found_String, ok: bool) {
	strings := util.rz_list_newf(proc "c" (data: rawptr) {
		util.rz_detected_string_free((^util.Detected_String)(data))
	})
	if strings == nil {
		return
	}
	defer util.rz_list_free(strings)
	settings := &core.bin.str_search_cfg
	buffer: [512]u8
	options := util.Scan_Options {
		max_str_length    = len(buffer),
		min_str_length    = settings.min_length,
		prefer_big_endian = arch.rz_asm_is_big_endian_set(core.rasm),
		check_ascii_freq  = settings.check_ascii_freq,
		user_unprintable  = settings.user_unprintable,
	}
	io.rz_io_pread_at(core.io, address, &buffer[0], len(buffer))
	count := util.rz_scan_strings_raw(
		&buffer[0],
		strings,
		&options,
		0,
		len(buffer),
		settings.string_encoding,
	)
	detected := (^util.Detected_String)(list_first(strings))
	if count < 1 || detected == nil || detected.address != 0 {
		return
	}
	found = {cstring(detected.text), c.size_t(detected.size), detected.encoding}
	detected.text = nil
	return found, true
}

@(private = "file")
physical_or_same :: proc "contextless" (core: ^Core, address: u64) -> u64 {
	if core.io.va == 0 {
		return address
	}
	physical := io.rz_io_v2p(core.io, address)
	return physical if physical != max(u64) else address
}

// Reads the pointer of a string structure. A structure with an empty header has the length
// before the pointer.
@(private = "file")
read_string_pointer :: proc "contextless" (core: ^Core, address: u64) -> u64 {
	data: [32]u8
	if !io.rz_io_read_at_mapped(core.io, address, &data[0], len(data)) {
		return max(u64)
	}
	return read_integer(
		&data[0],
		arch.rz_analysis_is_big_endian_set(core.analysis),
		int(arch.rz_analysis_get_bits(core.analysis)),
	)
}

// The number of bytes of the first characters of a text in UTF-8, the unit of the length
// of a known string.
@(private = "file")
bytes_of_characters :: proc "contextless" (text: cstring, characters: uint) -> (bytes: int) {
	remaining := characters
	for char in util.str_slice(text) {
		if is_start := char & 0xc0 != 0x80; is_start {
			if remaining == 0 {
				break
			}
			remaining -= 1
		}
		bytes += 1
	}
	return
}

@(private = "file")
find_string :: proc "contextless" (
	core: ^Core,
	address: u64,
	can_search: bool,
) -> (
	found: Found_String,
	ok: bool,
) {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return
	}
	mapping := io.rz_io_map_get(core.io, address)
	if mapping != nil && mapping.perm & io.PERM_X != 0 && mapping.perm & io.PERM_R == 0 {
		return
	}
	start := physical_or_same(core, address)
	known := binary.rz_bin_object_get_string_at(object, start, false)
	if known == nil {
		pointer := physical_or_same(core, read_string_pointer(core, start))
		known = binary.rz_bin_object_get_string_at(object, pointer, false)
		if known == nil {
			if !can_search {
				return
			}
			if found, ok = scan_string_at(core, start); ok {
				return
			}
			return scan_string_at(core, pointer)
		}
	}
	text := util.rz_str_ndup(
		([^]u8)(known.string),
		bytes_of_characters(known.string, uint(known.length)),
	)
	return {text, c.size_t(known.size), known.type}, true
}

// Finds the string at the address, or the one of a structure or pointer there. All results
// are optional.
@(export)
rz_core_get_string_at :: proc "c" (
	core: ^Core,
	address: u64,
	string: ^cstring,
	length: ^c.size_t,
	encoding: ^util.String_Encoding,
	can_search: c.bool,
) -> c.bool {
	found, ok := find_string(core, address, can_search)
	if !ok {
		return false
	}
	if string != nil {
		string^ = found.text
	} else {
		util.free(rawptr(found.text))
	}
	if length != nil {
		length^ = found.size
	}
	if encoding != nil {
		encoding^ = found.encoding
	}
	return true
}

// Prints the flags of all strings which the function refers to.
@(export)
rz_core_analysis_function_strings_print :: proc "c" (
	core: ^Core,
	fcn: ^arch.Analysis_Function,
	pj: ^util.Pj,
) {
	if !util.precondition(core != nil && fcn != nil) {
		return
	}
	xrefs := arch.rz_analysis_function_get_xrefs_from(fcn)
	defer util.rz_list_free(xrefs)
	for node := xrefs.head if xrefs != nil else nil; node != nil; node = node.next {
		xref := xref_of(node)
		item := flag.rz_flag_get_by_spaces(
			core.flags,
			xref.to,
			cstring(FLAG_SPACE_STRINGS),
			rawptr(nil),
		)
		if item == nil || !flag_is_in_space(item, FLAG_SPACE_STRINGS) {
			continue
		}
		if pj == nil {
			cons.rz_cons_printf(core.cons, "0x%08llx 0x%08llx %s\n", xref.from, xref.to, item.name)
			continue
		}
		util.pj_o(pj)
		util.pj_kn(pj, "addr", xref.from)
		util.pj_kn(pj, "ref", xref.to)
		util.pj_ks(pj, "flag", item.name)
		util.pj_end(pj)
	}
}
