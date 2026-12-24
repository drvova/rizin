// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2015-2018 shengdi <github@sheng.my>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Loader for the ROMs of the Sega Master System and the Game Gear.
// See https://www.smspower.org/Development/ROMHeader and
// https://www.smspower.org/Development/SDSCHeader

@(private = "file")
MAGIC :: [8]u8{'T', 'M', 'R', ' ', 'S', 'E', 'G', 'A'}
@(private = "file")
HOMEBREW_MAGIC :: [4]u8{'S', 'D', 'S', 'C'}

@(private = "file")
Header :: struct {
	magic:          [8]u8,
	reserved:       [2]u8,
	checksum:       u16le,
	// Decimal digits, the last one in the upper half of the next byte.
	product_code:   [2]u8,
	using _:        bit_field u8 {
		version:           u8 | 4,
		product_code_high: u8 | 4,
	},
	using _:        bit_field u8 {
		size_code:   u8 | 4,
		region_code: u8 | 4,
	},
}
#assert(size_of(Header) == 16)

// Homebrew has this in front of the header. The numbers are binary-coded decimals.
@(private = "file")
Homebrew_Header :: struct {
	magic:       [4]u8,
	major:       u8,
	minor:       u8,
	day:         u8,
	month:       u8,
	year:        u8,
	century:     u8,
	// Offsets of texts, 0 or 0xffff if there is none.
	author:      u16le,
	name:        u16le,
	description: u16le,
}
#assert(size_of(Homebrew_Header) == 16)

@(private = "file")
Rom :: struct {
	offset:       u64,
	using header: Header,
	// The magic is only valid for homebrew.
	homebrew:     Homebrew_Header,
	// The texts are nil if there is none.
	author:       cstring,
	name:         cstring,
	description:  cstring,
}

@(private = "file")
System :: struct {
	name:   cstring,
	region: cstring,
}

@(private = "file")
system_of :: proc "contextless" (rom: ^Rom) -> System {
	switch rom.region_code {
	case 3:
		return {"Sega Master System", "Japan"}
	case 4:
		return {"Sega Master System", "Export"}
	case 5:
		return {"Game Gear", "Japan"}
	case 6:
		return {"Game Gear", "Export"}
	case 7:
		return {"Game Gear", "International"}
	}
	return {nil, "Unknown"}
}

@(private = "file")
find_header :: proc "contextless" (buffer: ^util.Buffer) -> (offset: u64, ok: bool) {
	for candidate in ([?]u64{0x1ff0, 0x3ff0, 0x7ff0}) {
		magic: [8]u8
		buffer_read(buffer, candidate, &magic) or_return
		if magic == MAGIC {
			return candidate, true
		}
	}
	return
}

@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	_, ok := find_header(buffer)
	return ok
}

// The two digits of a binary-coded decimal, which can also be above 9.
@(private = "file")
decode_decimal :: proc "contextless" (value: u8) -> u32 {
	return u32(value >> 4) * 10 + u32(value & 0xf)
}

@(private = "file")
read_text :: proc "contextless" (buffer: ^util.Buffer, offset: u16le) -> cstring {
	if offset == 0 || offset == 0xffff {
		return nil
	}
	text: [256]u8
	count := util.rz_buf_read_at(buffer, u64(offset), &text[0], len(text))
	if count < 1 {
		return nil
	}
	return console_text(text[:min(int(count), len(text) - 1)])
}

@(private = "file")
load :: proc "contextless" (rom: ^Rom, buffer: ^util.Buffer) -> bool {
	rom.offset = find_header(buffer) or_return
	buffer_read(buffer, rom.offset, &rom.header) or_return
	buffer_read(buffer, rom.offset - size_of(Homebrew_Header), &rom.homebrew) or_return
	if rom.homebrew.magic == HOMEBREW_MAGIC {
		rom.author = read_text(buffer, rom.homebrew.author)
		rom.name = read_text(buffer, rom.homebrew.name)
		rom.description = read_text(buffer, rom.homebrew.description)
	}
	return true
}

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	rom := new_zeroed(Rom)
	if rom == nil {
		return false
	}
	if !load(rom, buffer) {
		util.free(rom)
		return false
	}
	object.bin_obj = rom
	return true
}

@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {
	rom := console_object(file, Rom)
	if rom != nil {
		util.free(rawptr(rom.author))
		util.free(rawptr(rom.name))
		util.free(rawptr(rom.description))
		util.free(rom)
	}
}

@(private = "file")
size_in_kilobytes :: proc "contextless" (rom: ^Rom) -> u64 {
	switch rom.size_code {
	case 0xa:
		return 8
	case 0xb:
		return 16
	case 0xc:
		return 32
	case 0xd:
		return 48
	case 0xe:
		return 64
	case 0xf:
		return 128
	case 0x0:
		return 256
	case 0x1:
		return 512
	case 0x2:
		return 1024
	}
	return 0
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	rom := console_object(file, Rom)
	if !util.precondition(rom != nil) {
		return nil
	}
	root, fields := console_new_structure("sms_rom")
	if root == nil {
		return nil
	}
	product_code := util.rz_str_newf(
		"%06u",
		c.uint(
			u32(rom.product_code_high) * 10000 +
			decode_decimal(rom.product_code[1]) * 100 +
			decode_decimal(rom.product_code[0]),
		),
	)
	system := system_of(rom)
	console_add_hex(fields, "offset", rom.offset)
	console_add_number(fields, "reserved0", rom.reserved[0])
	console_add_number(fields, "reserved1", rom.reserved[1])
	console_add_hex(fields, "checksum", rom.checksum)
	console_add_owned_string(fields, "product_code", product_code)
	console_add_number(fields, "version", rom.version)
	console_add_string(fields, "console", system.name)
	console_add_string(fields, "region", system.region)
	console_add_number(fields, "size_kb", size_in_kilobytes(rom))
	if rom.homebrew.magic != HOMEBREW_MAGIC {
		return root
	}

	homebrew := &rom.homebrew
	version := util.rz_str_newf(
		"%02u.%02u\n",
		c.uint(decode_decimal(homebrew.major)),
		c.uint(decode_decimal(homebrew.minor)),
	)
	date := util.rz_str_newf(
		"%04u-%02u-%02u\n",
		c.uint(decode_decimal(homebrew.century) * 100 + decode_decimal(homebrew.year)),
		c.uint(decode_decimal(homebrew.month)),
		c.uint(decode_decimal(homebrew.day)),
	)
	sdsc := util.rz_structured_data_map_add_map(fields, "sdsc")
	console_add_hex(sdsc, "offset", rom.offset - size_of(Homebrew_Header))
	console_add_owned_string(sdsc, "version", version)
	console_add_owned_string(sdsc, "date", date)
	console_add_string(sdsc, "author", rom.author)
	console_add_string(sdsc, "name", rom.name)
	console_add_string(sdsc, "description", rom.description)
	return root
}

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	if file == nil || file.buf == nil {
		return nil
	}
	name := system_of(console_object(file, Rom)).name
	result := console_new_file_info(file, {"ROM", nil, "sms", "z80", 8})
	if result != nil {
		result.machine = util.rz_str_newf("SEGA %s", name if name != nil else "MasterSystem/GameGear")
	}
	return result
}

@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	options: Bin_String_Search_Options
	rz_bin_string_search_opt_init(&options)
	options.min_length = 10
	return rz_bin_file_strings(file, &options)
}

@(export)
rz_bin_plugin_sms: Bin_Plugin = {
	name          = "sms",
	desc          = "SEGA MasterSystem / GameGear ROM",
	license       = "LGPL3",
	author        = "shengdi",
	load_buffer   = load_buffer,
	check_buffer  = check_buffer,
	destroy       = destroy,
	bin_structure = structure,
	info          = info,
	strings       = strings,
	strfilter     = 'U',
}
