// SPDX-FileCopyrightText: 2011-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_egg

import "core:c"
import util "rz:util/odin"

// Raw bytes in the assembly and changes of the machine code: padding, plugins and
// patches.

@(private = "file")
RAW_PREFIX :: ".hex "

// Number of bytes whose hexadecimal digits and a NUL have a length that fits into
// an int.
@(private = "file")
RAW_LENGTH_MAX :: (int(max(c.int)) - 1) / 2

// Mirrors struct egg_patch_t of egg.c.
Patch :: struct {
	bytes:  ^util.Buffer,
	// Negative to append the bytes.
	offset: c.int,
}

@(private = "file")
Place :: enum {
	Start,
	End,
}

free_patch :: proc "c" (data: rawptr) {
	patch := (^Patch)(data)
	util.rz_buf_free(patch.bytes)
	util.free(patch)
}

@(private = "file")
add_bytes :: proc "contextless" (buffer: ^util.Buffer, data: [^]u8, length: int, place: Place) -> bool {
	if place == .Start {
		return bool(util.rz_buf_prepend_bytes(buffer, data, u64(length)))
	}
	return bool(util.rz_buf_append_bytes(buffer, data, u64(length)))
}

@(private = "file")
add_raw_assembly :: proc "contextless" (egg: ^Egg, data: [^]u8, length: c.int, place: Place) -> bool {
	length := int(length)
	if length < 0 || length > RAW_LENGTH_MAX {
		return false
	}
	size := len(RAW_PREFIX) + 2 * length + 1
	// The NUL of the digits is replaced by the newline.
	line := ([^]u8)(util.malloc(c.size_t(size)))
	if line == nil {
		return false
	}
	defer util.free(line)
	copy(line[:size], RAW_PREFIX)
	util.rz_hex_bin2str(data, c.int(length), line[len(RAW_PREFIX):])
	line[size - 1] = '\n'
	add_bytes(egg.buf, line, size, place)
	return true
}

@(private = "file")
add_raw :: proc "contextless" (egg: ^Egg, data: [^]u8, length: c.int, place: Place) -> bool {
	return add_raw_assembly(egg, data, length, place) && add_bytes(egg.bin, data, int(length), place)
}

// Appends a line with the bytes to the assembly.
@(export)
rz_egg_raw :: proc "c" (egg: ^Egg, data: [^]u8, length: c.int) -> c.int {
	return c.int(add_raw_assembly(egg, data, length, .End))
}

// Returns nil if there is no plugin of this type with the name.
@(private = "file")
find_plugin :: proc "contextless" (egg: ^Egg, name: cstring, type: c.int) -> ^Plugin {
	plugin := (^Plugin)(util.ht_sp_find(egg.plugins, name, nil))
	return plugin if plugin != nil && plugin.type == type else nil
}

@(export)
rz_egg_shellcode :: proc "c" (egg: ^Egg, name: cstring) -> c.int {
	if !util.precondition(egg != nil && name != nil) {
		return 0
	}
	plugin := find_plugin(egg, name, PLUGIN_SHELLCODE)
	if plugin == nil {
		return 0
	}
	code := plugin.build(egg)
	if code == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: %s Shellcode has failed\n", plugin.name)
		return 0
	}
	size: u64
	data := util.rz_buf_data(code, (^u64)(rawptr(&size)))
	rz_egg_raw(egg, data, c.int(size))
	util.rz_buf_free(code)
	return 1
}

// Replaces the machine code by the result of an encoder.
@(export)
rz_egg_encode :: proc "c" (egg: ^Egg, name: cstring) -> c.int {
	if !util.precondition(egg != nil && name != nil) {
		return 0
	}
	plugin := find_plugin(egg, name, PLUGIN_ENCODER)
	if plugin == nil {
		return 0
	}
	encoded := plugin.build(egg)
	if encoded == nil {
		return 0
	}
	util.rz_buf_free(egg.bin)
	egg.bin = encoded
	return 1
}

@(private = "file")
padding_byte :: proc "contextless" (kind: u8) -> (value: u8, ok: bool) {
	switch kind {
	case 's', 'S':
		return 0, true
	case 'n', 'N':
		return 0x90, true
	case 'a', 'A':
		return 'A', true
	case 't', 'T':
		return 0xcc, true
	}
	return 0, false
}

@(private = "file")
add_padding :: proc "contextless" (egg: ^Egg, kind, value: u8, length: int) -> bool {
	bytes := util.malloc(c.size_t(length))
	if bytes == nil {
		return false
	}
	defer util.free(bytes)
	util.memset(bytes, c.int(value), c.size_t(length))
	place := Place.Start if kind >= 'a' && kind <= 'z' else .End
	return add_raw(egg, ([^]u8)(bytes), c.int(length), place)
}

// Adds padding to the machine code and the assembly. padding looks like
// ([snatSNAT][0-9]+)*, lower case prepends and upper case appends. Returns 0 if it
// is not valid or too long, but the parts before that are added.
@(export)
rz_egg_padding :: proc "c" (egg: ^Egg, padding: cstring) -> c.int {
	text := ([^]u8)(padding)
	for text[0] != 0 {
		kind := text[0]
		text = text[1:]
		length := strtol(cstring(text), nil, 10)
		if length < 1 || int(length) > RAW_LENGTH_MAX {
			util.rz_log(#procedure, #file, #line, .Error, nil, "egg: invalid padding length at %ld\n", length)
			return 0
		}
		for text[0] >= '0' && text[0] <= '9' {
			text = text[1:]
		}
		value, ok := padding_byte(kind)
		if !ok {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Invalid padding format (%c)\nValid ones are:\n" +
				"	s S : NULL byte\n" +
				"	n N : nop\n" +
				"	a A : 0x41\n" +
				"	t T : trap (0xcc)\n",
				c.int(i8(kind)),
			)
			return 0
		}
		if !add_padding(egg, kind, value, int(length)) {
			return 0
		}
	}
	return 1
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	strtol :: proc(text: cstring, end: ^[^]u8, base: c.int) -> c.long ---
}

@(export)
rz_egg_pattern :: proc "c" (egg: ^Egg, size: c.int) -> c.bool {
	pattern := util.rz_debruijn_pattern(size, 0, nil)
	if pattern == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: invalid debruijn pattern length.\n")
		return false
	}
	defer util.free(pattern)
	return c.bool(add_raw(egg, pattern, c.int(util.strlen(cstring(pattern))), .Start))
}

// Remembers bytes which rz_egg_finalize() writes over the machine code at offset,
// or appends if offset is negative.
@(export)
rz_egg_patch :: proc "c" (egg: ^Egg, offset: c.int, data: [^]u8, length: c.int) -> c.int {
	patch := (^Patch)(util.malloc(size_of(Patch)))
	if patch == nil {
		return 0
	}
	patch.offset = offset
	patch.bytes = util.rz_buf_new_with_bytes(data, u64(length))
	if patch.bytes == nil {
		free_patch(patch)
		return 0
	}
	util.rz_list_append(egg.patches, patch)
	return 1
}

// The bytes are zero if bits is not a multiple of 8 or is between 32 and 64.
@(export)
rz_egg_patch_num :: proc "c" (egg: ^Egg, offset: c.int, number: u64, bits: u32) -> c.bool {
	if !util.precondition(egg != nil && bits <= 64) {
		return false
	}
	data: [8]u8
	count := bits / 8
	switch bits {
	case 8, 16, 24, 32, 64:
		for i in 0 ..< count {
			position := count - 1 - i if egg.endian != 0 else i
			data[position] = u8(number >> (8 * i))
		}
	}
	// The bytes are copied.
	return rz_egg_patch(egg, offset, ([^]u8)(rawptr(&data)), c.int(count)) != 0
}

@(export)
rz_egg_finalize :: proc "c" (egg: ^Egg) {
	if egg.bin == nil {
		egg.bin = util.rz_buf_new_with_bytes(nil, 0)
	}
	for node := egg.patches.head; node != nil; node = node.next {
		patch := (^Patch)(node.val)
		if patch.offset >= 0 && u64(patch.offset) >= util.rz_buf_size(egg.bin) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "egg: cannot patch outside\n")
			return
		}
		size: u64
		data := util.rz_buf_data(patch.bytes, (^u64)(rawptr(&size)))
		if patch.offset < 0 {
			add_raw(egg, data, c.int(size), .End)
			continue
		}
		written := util.rz_buf_write_at(egg.bin, u64(patch.offset), data, size)
		if written < 0 || u64(written) < size {
			util.rz_log(#procedure, #file, #line, .Error, nil, "egg: error during patch\n")
			return
		}
	}
}
