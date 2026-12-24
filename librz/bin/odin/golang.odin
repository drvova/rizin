// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Go binaries contain the version of the compiler and since Go 1.12 the modules
// and settings of the build, which `go version -m` prints. The header of 32
// bytes is aligned to 16 bytes:
//
//     0   "\xff Go buildinf:"
//     14  size of a pointer
//     15  1 for big endian, or 2 if the strings are inline
//     16  virtual addresses of the structures of both strings, which consist of
//         the address and the length of the text
//
// Inline strings, used since Go 1.18, follow behind the header. Each of them has
// its length as a varint in front of the text.
//
// The settings are one line of text for each module and setting, enclosed in
// two sentinels of 16 bytes. This is the start of the lines:
//
//     path	command-line-arguments
//     build	-compiler=gc
//     build	CGO_ENABLED=1
//
// See src/debug/buildinfo/buildinfo.go and
// src/cmd/go/internal/modload/build.go in https://github.com/golang/go.

@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_object_get_sections :: proc(object: ^Bin_Object) -> ^util.Pointer_Vector ---
	rz_bin_object_v2p :: proc(object: ^Bin_Object, vaddr: u64) -> u64 ---
}

@(private = "file")
HEADER_SIZE :: 32
@(private = "file")
HEADER_ALIGNMENT :: 16
@(private = "file")
POINTER_SIZE_OFFSET :: 14
@(private = "file")
FLAGS_OFFSET :: 15
@(private = "file")
POINTERS_OFFSET :: 16
@(private = "file")
FLAG_INLINE_STRINGS :: 2

@(private = "file")
MAX_VARINT_LENGTH :: 10
// Upper bound of the length of a string which is not inline, and of the size of
// both inline strings.
@(private = "file")
MAX_STRING_SIZE :: 0x1000

@(rodata, private = "file")
MAGIC := [14]u8{0xff, ' ', 'G', 'o', ' ', 'b', 'u', 'i', 'l', 'd', 'i', 'n', 'f', ':'}

// The sentinel in front of the settings. The one behind them has another value,
// but the same size, and follows after a newline.
@(rodata, private = "file")
SETTINGS_START := [16]u8 {
	0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02,
	0x41, 0xe1, 0xc1, 0x07, 0xe6, 0xd6, 0x18, 0xe6,
}

@(private = "file")
Build_Info :: struct {
	// Both are nil if they are missing. There are no settings without a version.
	version:  cstring,
	settings: cstring,
}

// Returns the length 0 if the value is truncated or has more than 64 bits.
@(private = "file")
read_varint :: proc "contextless" (data: []u8) -> (value: u64, length: int) {
	for byte, i in data[:min(len(data), MAX_VARINT_LENGTH)] {
		if byte < 0x80 {
			if i == MAX_VARINT_LENGTH - 1 && byte > 1 {
				return 0, 0
			}
			return value | u64(byte) << uint(7 * i), i + 1
		}
		value |= u64(byte & 0x7f) << uint(7 * i)
	}
	return 0, 0
}

// Returns a copy without sentinels, and the number of bytes to the next string.
// The copy is nil if the string is empty or truncated. The next string is only
// correct if this one has no sentinels.
@(private = "file")
read_inline_string :: proc "contextless" (data: []u8) -> (text: cstring, next: int) {
	length, start := read_varint(data)
	rest := data[start:]
	if length == 0 || length > u64(len(rest)) {
		return nil, 0
	}
	content := rest[:length]
	if len(content) > 2 * len(SETTINGS_START) &&
	   util.memcmp(raw_data(content), &SETTINGS_START, len(SETTINGS_START)) == 0 {
		content = content[len(SETTINGS_START):len(content) - len(SETTINGS_START) - 1]
	}
	copied := ([^]u8)(util.malloc(len(content) + 1))
	if copied == nil {
		return nil, 0
	}
	copy(copied[:len(content)], content)
	copied[len(content)] = 0
	return cstring(copied), start + len(content)
}

@(private = "file")
read_at_vaddr :: proc "contextless" (file: ^Bin_File, vaddr: u64, output: []u8) -> bool {
	paddr := rz_bin_object_v2p(file.o, vaddr)
	if paddr == max(u64) {
		return false
	}
	return util.rz_buf_read_at(file.buf, paddr, raw_data(output), u64(len(output))) == i64(len(output))
}

// Reads two values of 4 or 8 bytes each.
@(private = "file")
read_pair :: proc "contextless" (bytes: []u8, big_endian: bool) -> (values: [2]u64) {
	size := len(bytes) / 2
	for &value, i in values {
		for j in 0 ..< size {
			value = value << 8 | u64(bytes[i * size + (j if big_endian else size - 1 - j)])
		}
	}
	return values
}

// Returns a copy of the text of the structure at the address, or nil.
@(private = "file")
read_string_at :: proc "contextless" (file: ^Bin_File, vaddr: u64, pointer_size: int, big_endian: bool) -> cstring {
	structure: [16]u8
	if !read_at_vaddr(file, vaddr, structure[:2 * pointer_size]) {
		return nil
	}
	pair := read_pair(structure[:2 * pointer_size], big_endian)
	address, size := pair[0], pair[1]
	if size == 0 || size > MAX_STRING_SIZE {
		return nil
	}
	text := ([^]u8)(util.malloc(c.size_t(size) + 1))
	if text == nil {
		return nil
	}
	if !read_at_vaddr(file, address, text[:size]) {
		util.free(text)
		return nil
	}
	text[size] = 0
	return cstring(text)
}

@(private = "file")
read_inline_strings :: proc "contextless" (file: ^Bin_File, paddr: u64) -> (info: Build_Info) {
	data := ([^]u8)(util.calloc(1, MAX_STRING_SIZE))
	if data == nil {
		return
	}
	defer util.free(data)
	size := util.rz_buf_read_at(file.buf, paddr + HEADER_SIZE, data, MAX_STRING_SIZE)
	if size < 1 {
		log_unreadable_header(paddr)
		return
	}
	next: int
	info.version, next = read_inline_string(data[:size])
	if next == 0 {
		log_error("goinfo: Cannot read build info version\n", #procedure)
		return
	}
	info.settings, _ = read_inline_string(data[next:size])
	return
}

@(private = "file")
log_unreadable_header :: proc "contextless" (paddr: u64) {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"goinfo: Cannot read build info header at 0x%08llx (phy)\n",
		paddr,
	)
}

// Replaces the settings with a single line in a shorter form.
@(private = "file")
format_settings :: proc "contextless" (settings: cstring) -> cstring {
	text := ([^]u8)(settings)
	for i := 0; text[i] != 0; i += 1 {
		if text[i] < ' ' {
			text[i] = ' '
		}
	}
	text = util.rz_str_replace(text, " build ", " ", 1)
	return cstring(util.rz_str_replace(text, "path command-line-arguments ", "cmd ", 0))
}

@(private = "file")
read_build_info :: proc "contextless" (file: ^Bin_File, paddr: u64) -> (info: Build_Info) {
	header: [HEADER_SIZE]u8
	if util.rz_buf_read_at(file.buf, paddr, raw_data(&header), size_of(header)) != size_of(header) {
		log_unreadable_header(paddr)
		return
	}
	pointer_size := int(header[POINTER_SIZE_OFFSET])
	if pointer_size != 4 && pointer_size != 8 {
		return
	}
	flags := header[FLAGS_OFFSET]
	if flags & FLAG_INLINE_STRINGS != 0 {
		info = read_inline_strings(file, paddr)
	} else {
		big_endian := flags != 0
		addresses := read_pair(header[POINTERS_OFFSET:][:2 * pointer_size], big_endian)
		info.version = read_string_at(file, addresses[0], pointer_size, big_endian)
		info.settings = read_string_at(file, addresses[1], pointer_size, big_endian)
	}
	if info.version == nil {
		util.free(rawptr(info.settings))
		info.settings = nil
	}
	if info.settings != nil {
		info.settings = format_settings(info.settings)
	}
	return
}

@(private = "file")
Header_Scan :: struct {
	file:   ^Bin_File,
	// Offset of the next chunk.
	offset: u64,
	info:   Build_Info,
}

// Returns 0, which ends the scan, if there is a header with a version.
@(private = "file")
scan_chunk :: proc "c" (data: [^]u8, size: u64, user: rawptr) -> u64 {
	scan := (^Header_Scan)(user)
	for position := u64(0); size - position >= HEADER_ALIGNMENT; position += HEADER_ALIGNMENT {
		// The first byte rules out most positions without a call.
		if data[position] == MAGIC[0] && util.memcmp(data[position:], &MAGIC, len(MAGIC)) == 0 {
			scan.info = read_build_info(scan.file, scan.offset + position)
			if scan.info.version != nil {
				return 0
			}
		}
	}
	scan.offset += size
	return size
}

@(private = "file")
find_build_info :: proc "contextless" (file: ^Bin_File, section: ^Bin_Section) -> Build_Info {
	scan := Header_Scan {
		file   = file,
		offset = section.paddr,
	}
	util.rz_buf_fwd_scan(file.buf, section.paddr, section.size, scan_chunk, &scan)
	return scan.info
}

@(private = "file")
contains :: proc "contextless" (text, part: cstring) -> bool {
	return util.strstr(text, part) != nil
}

// Returns the version of the Go compiler and the settings of the build, or nil
// if the file is not made by it.
@(export)
rz_bin_file_golang_compiler :: proc "c" (file: ^Bin_File) -> cstring {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	is_pe: bool
	switch plugin := file.o.plugin.name; string(plugin) {
	case "pe", "pe64":
		is_pe = true
	case "elf", "elf64", "mach0", "mach064":
	case:
		util.rz_log(#procedure, #file, #line, .Info, nil, "goinfo: unsupported bin format '%s'\n", plugin)
		return nil
	}
	sections := rz_bin_object_get_sections(file.o)
	if sections == nil {
		return nil
	}
	defer util.rz_pvector_free(sections)

	info: Build_Info
	for section in elements(sections, Bin_Section) {
		if section.name == nil {
			continue
		}
		if is_pe {
			// The information has no section of its own in PE files.
			if contains(section.name, "data") && section.size > HEADER_ALIGNMENT {
				info = find_build_info(file, section)
			}
		} else if contains(section.name, "go_buildinfo") || contains(section.name, "go.buildinfo") {
			info = read_build_info(file, section.paddr)
		}
		if info.version != nil {
			break
		}
	}
	if info.version == nil || info.settings == nil {
		return info.version
	}
	defer util.free(rawptr(info.version))
	defer util.free(rawptr(info.settings))
	return util.rz_str_newf("%s (%s)", info.version, info.settings)
}
