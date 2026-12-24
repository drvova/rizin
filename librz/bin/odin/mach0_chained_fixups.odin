// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021-2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Modern files, in particular those for arm64e, store additional information in
// their pointers, and each pointer has the distance to the next one. This is
// described by LC_DYLD_CHAINED_FIXUPS or, in older files, by the opcode Threaded
// of the binds. This file finds the pointers and their real values.

// The pages of the chains which are described by the opcodes.
@(private = "file")
THREADED_PAGE_SIZE :: 0x1000
// The top byte of a rebased pointer.
@(private = "file")
HIGH8_SHIFT :: 56
// Integers that are part of a chain of 32 bit pointers are stored with a bias.
// See OutputFile::chain32bitPointers of ld64.
@(private = "file")
NON_POINTER_BIAS :: 0x04000000
@(private = "file")
UNSUPPORTED_POINTER :: max(u64)

// Mirrors dyld_chained_fixups_header.
@(private = "file")
Fixups_Header :: struct {
	fixups_version: u32,
	starts_offset:  u32,
	imports_offset: u32,
	symbols_offset: u32,
	imports_count:  u32,
	imports_format: u32,
	symbols_format: u32,
}

mach0_has_chained_fixups :: #force_inline proc "contextless" (object: ^Mach0_Object($W)) -> bool {
	return object.chained_fixups.starts != nil
}

mach0_free_chained_starts :: proc "contextless" (fixups: ^Mach0_Chained_Fixups) {
	if fixups.starts == nil {
		return
	}
	for starts in fixups.starts[:fixups.starts_count] {
		if starts != nil {
			util.free(starts.page_start)
			util.free(starts.chain_starts)
			util.free(starts)
		}
	}
	util.free(fixups.starts)
	fixups.starts = nil
	fixups.starts_count = 0
}

@(private = "file")
import_size :: proc "contextless" (format: Mach0_Import_Format) -> uint {
	#partial switch format {
	case .Import:
		return size_of(Mach0_Chained_Import_Bits)
	case .Addend:
		return size_of(Mach0_Chained_Import_Addend)
	case .Addend64:
		return size_of(Mach0_Chained_Import_Addend64)
	}
	return 0
}

@(private = "file")
parse_imports :: proc "contextless" (
	buffer: ^util.Buffer,
	offset: u32,
	header: ^Fixups_Header,
	fixups: ^Mach0_Chained_Fixups,
) {
	format := Mach0_Import_Format(header.imports_format)
	size := import_size(format)
	if size == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"mach0: unsupported Mach-O chained import format: %d\n",
			header.imports_format,
		)
		return
	}
	if header.imports_count == 0 {
		return
	}
	fixups.imports_format = format
	util.rz_vector_init(&fixups.imports, size, nil, nil)
	start := u64(offset) + u64(header.imports_offset)
	total := u64(header.imports_count) * u64(size)
	if start + total > util.rz_buf_size(buffer) {
		return
	}
	if util.rz_vector_reserve(&fixups.imports, uint(header.imports_count)) == nil {
		return
	}
	// The elements have the same layout as in the file.
	fixups.imports.len = uint(
		mach0_read_pieces(buffer, start, ([^]u8)(fixups.imports.a), u64(size), u64(header.imports_count)),
	)
}

// Copies the names of the imports, which are from start to end.
@(private = "file")
parse_names :: proc "contextless" (buffer: ^util.Buffer, start, end: u64, fixups: ^Mach0_Chained_Fixups) {
	if start >= end {
		return
	}
	size := end - start
	names := ([^]u8)(util.calloc(uint(size) + 1, 1))
	if names == nil {
		return
	}
	if !mach0_read_bytes(buffer, start, names, size) {
		util.free(names)
		return
	}
	fixups.symbols = names
	fixups.symbols_size = size
}

// Reads the starts of the chains of a segment.
@(private = "file")
parse_starts :: proc "contextless" (source: Mach0_Source, offset: u64, starts: ^Mach0_Chained_Starts) -> bool {
	cursor := offset
	mach0_read(
		source,
		&cursor,
		starts,
		Mach0_Run{4, 1},
		Mach0_Run{2, 2},
		Mach0_Run{8, 1},
		Mach0_Run{4, 1},
		Mach0_Run{2, 1},
	) or_return
	if starts.page_count > 0 {
		count := u64(starts.page_count)
		starts.page_start = ([^]u16)(util.calloc(uint(starts.page_count), size_of(u16)))
		if starts.page_start == nil ||
		   mach0_read_pieces(source.buffer, cursor, ([^]u8)(starts.page_start), size_of(u16), count) != count {
			return false
		}
		cursor += count * size_of(u16)
	}
	// The rest are the starts for pages that have more than one.
	parsed := cursor - offset
	if u64(starts.size) > parsed {
		count := min((u64(starts.size) - parsed) / size_of(u16), u64(max(u16)))
		if count == 0 {
			return true
		}
		chain_starts := ([^]u16)(util.calloc(uint(count), size_of(u16)))
		if chain_starts != nil &&
		   mach0_read_pieces(source.buffer, cursor, ([^]u8)(chain_starts), size_of(u16), count) == count {
			starts.chain_starts = chain_starts
			starts.chain_starts_count = u16(count)
		} else {
			util.free(chain_starts)
		}
	}
	return true
}

@(private = "file")
parse_all_starts :: proc "contextless" (
	source: Mach0_Source,
	offset: u64,
	segment_count: u32,
	fixups: ^Mach0_Chained_Fixups,
) -> bool {
	cursor := offset + size_of(u32)
	for i in 0 ..< min(segment_count, fixups.starts_count) {
		starts_offset: u32
		position := cursor
		if !mach0_read_words(source, &cursor, &starts_offset) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"mach0: failed to read segment offset at: %llx\n",
				position,
			)
			return false
		}
		if starts_offset == 0 {
			continue
		}
		starts := (^Mach0_Chained_Starts)(util.calloc(1, size_of(Mach0_Chained_Starts)))
		if starts == nil {
			return false
		}
		fixups.starts[i] = starts
		parse_starts(source, offset + u64(starts_offset), starts) or_return
	}
	return true
}

// Parses the data of LC_DYLD_CHAINED_FIXUPS. Only the first command is used.
// Returns whether the object has chained fixups.
mach0_parse_chained_fixups :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
	offset, size: u32,
) -> bool {
	fixups := &object.chained_fixups
	if fixups.starts != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"mach0: multiple LC_DYLD_CHAINED_FIXUPS commands, ignoring the one at 0x%x\n",
			offset,
		)
		return true
	}
	header: Fixups_Header
	if size < size_of(header) {
		return false
	}
	// These data are always little endian.
	source := Mach0_Source{buffer, false}
	cursor := u64(offset)
	mach0_read_words(source, &cursor, &header) or_return
	if header.fixups_version > 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"mach0: unsupported fixups version: %u\n",
			header.fixups_version,
		)
		return false
	}
	if header.starts_offset > size {
		return false
	}
	starts_offset := u64(offset) + u64(header.starts_offset)
	cursor = starts_offset
	starts_count: u32
	mach0_read_words(source, &cursor, &starts_count) or_return
	if starts_count > (size - header.starts_offset) / size_of(u32) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"mach0: invalid chained fixups starts count %u\n",
			starts_count,
		)
		return false
	}
	fixups.starts = ([^]^Mach0_Chained_Starts)(util.calloc(uint(starts_count), size_of(rawptr)))
	if fixups.starts == nil {
		return false
	}
	fixups.starts_count = starts_count
	if !parse_all_starts(source, starts_offset, u32(object.nsegs), fixups) {
		// Otherwise the object would have chained fixups.
		mach0_free_chained_starts(fixups)
		return false
	}

	parse_imports(buffer, offset, &header, fixups)
	if header.symbols_format != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"mach0: unsupported Mach-O chained symbols format: %d\n",
			header.symbols_format,
		)
		fixups.symbols_base_paddr = max(u64)
		return true
	}
	fixups.symbols_base_paddr = u64(offset) + u64(header.symbols_offset)
	parse_names(buffer, fixups.symbols_base_paddr, min(u64(offset) + u64(size), object.size), fixups)
	return true
}

mach0_chained_import_count :: #force_inline proc "contextless" (object: ^Mach0_Object($W)) -> uint {
	return object.chained_fixups.imports.len
}

// Ordinals above the first special one are negative.
@(private = "file")
library_ordinal :: #force_inline proc "contextless" (ordinal, first_special: u32) -> i32 {
	return i32(i8(ordinal)) if ordinal > first_special else i32(ordinal)
}

// The name in the result is owned by the object.
mach0_get_chained_import :: proc "contextless" (
	object: ^Mach0_Object($W),
	ordinal: u32,
) -> (
	result: Mach0_Chained_Import,
	ok: bool,
) {
	SPECIAL_ORDINAL :: 0xf0
	SPECIAL_ORDINAL_64 :: 0xfff0
	imports := &object.chained_fixups.imports
	if uint(ordinal) >= imports.len {
		return
	}
	switch object.chained_fixups.imports_format {
	case .Threaded:
		entry := vector_elements(imports, Mach0_Chained_Import_Threaded)[ordinal]
		result.lib_ordinal = entry.lib_ord
		result.name = entry.sym_name
		result.addend = entry.addend
	case .Import:
		entry := vector_elements(imports, Mach0_Chained_Import_Bits)[ordinal]
		result.lib_ordinal = library_ordinal(entry.lib_ordinal, SPECIAL_ORDINAL)
		result.weak_import = c.bool(entry.weak_import)
		result.name_offset = entry.name_offset
	case .Addend:
		entry := vector_elements(imports, Mach0_Chained_Import_Addend)[ordinal]
		result.lib_ordinal = library_ordinal(entry.bits.lib_ordinal, SPECIAL_ORDINAL)
		result.weak_import = c.bool(entry.bits.weak_import)
		result.name_offset = entry.bits.name_offset
		result.addend = i64(entry.addend)
	case .Addend64:
		entry := vector_elements(imports, Mach0_Chained_Import_Addend64)[ordinal]
		result.lib_ordinal = library_ordinal(entry.bits.lib_ordinal, SPECIAL_ORDINAL_64)
		result.weak_import = c.bool(entry.bits.weak_import)
		result.name_offset = entry.bits.name_offset
		result.addend = entry.addend
	case .Invalid:
		fallthrough
	case:
		util.warn_if_reached()
		return
	}
	return result, true
}

// The name at the offset in the names of the imports. It is empty if the offset
// is wrong. ok is false if the file has no names.
@(private = "file")
find_name :: proc "contextless" (fixups: ^Mach0_Chained_Fixups, offset: u32) -> (name: string, ok: bool) {
	if fixups.symbols_base_paddr == max(u64) {
		return
	}
	if fixups.symbols == nil || u64(offset) >= fixups.symbols_size {
		return "", true
	}
	text := fixups.symbols[offset:]
	limit := int(min(fixups.symbols_size - u64(offset), MACH0_STRING_LENGTH))
	length := 0
	for length < limit && text[length] != 0 {
		length += 1
	}
	return string(text[:length]), true
}

mach0_read_chained_symbol :: proc "contextless" (object: ^Mach0_Object($W), offset: u32) -> cstring {
	name, ok := find_name(&object.chained_fixups, offset)
	if !ok {
		return nil
	}
	if len(name) == 0 {
		return util.rz_str_dup("")
	}
	return util.rz_str_ndup(raw_data(name), len(name))
}

// Returns a copy of the name of the import, nil if it has none.
mach0_chained_import_name :: proc "contextless" (
	object: ^Mach0_Object($W),
	entry: ^Mach0_Chained_Import,
) -> cstring {
	if entry.name != nil {
		return util.rz_str_dup(entry.name)
	}
	return mach0_read_chained_symbol(object, entry.name_offset)
}

@(private = "file")
release_threaded_import :: proc "c" (element, user: rawptr) {
	util.free(rawptr((^Mach0_Chained_Import_Threaded)(element).sym_name))
}

@(private = "file")
Threaded_Context :: struct {
	fixups: ^Mach0_Chained_Fixups,
	// The Mach0_Object, whose type depends on the file.
	object: rawptr,
	found:  bool,
}

@(private = "file")
threaded_table_size :: proc "c" (size: u64, user: rawptr) {
	threaded := (^Threaded_Context)(user)
	threaded.found = true
	imports := &threaded.fixups.imports
	util.rz_vector_fini(imports)
	threaded.fixups.imports_format = .Threaded
	util.rz_vector_init(imports, size_of(Mach0_Chained_Import_Threaded), release_threaded_import, nil)
	elements := util.rz_vector_insert_range(imports, 0, nil, uint(size))
	if elements != nil {
		util.memset(elements, 0, uint(size) * size_of(Mach0_Chained_Import_Threaded))
	}
}

@(private = "file")
threaded_bind :: proc "c" (
	paddr, vaddr: u64,
	addend: i64,
	reloc_type: u8,
	library_ordinal, symbol_ordinal: c.int,
	symbol_name: cstring,
	user: rawptr,
) {
	if symbol_ordinal < 0 || symbol_name == nil {
		return
	}
	fixups := (^Threaded_Context)(user).fixups
	if fixups.imports_format != .Threaded {
		log_error(
			"mach0: missing BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB before bind\n",
			#procedure,
		)
		return
	}
	if uint(symbol_ordinal) >= fixups.imports.len {
		log_error(
			"mach0: imports overflow BIND_SUBOPCODE_THREADED_SET_BIND_ORDINAL_TABLE_SIZE_ULEB value\n",
			#procedure,
		)
		return
	}
	entry := &vector_elements(&fixups.imports, Mach0_Chained_Import_Threaded)[symbol_ordinal]
	util.free(rawptr(entry.sym_name))
	entry.sym_name = util.rz_str_dup(symbol_name)
	entry.lib_ord = library_ordinal
	entry.addend = addend
}

// Creates the starts for a segment of this size without any chain.
@(private = "file")
new_threaded_starts :: proc "contextless" (segment_size: u64) -> ^Mach0_Chained_Starts {
	starts := (^Mach0_Chained_Starts)(util.calloc(1, size_of(Mach0_Chained_Starts)))
	if starts == nil {
		return nil
	}
	starts.pointer_format = .Arm64e
	starts.page_size = THREADED_PAGE_SIZE
	pages := segment_size / THREADED_PAGE_SIZE + (1 if segment_size % THREADED_PAGE_SIZE != 0 else 0)
	count := uint(min(pages, u64(max(u16))))
	if count > 0 {
		starts.page_start = ([^]u16)(util.malloc(count * size_of(u16)))
		if starts.page_start != nil {
			starts.page_count = u16(count)
			util.memset(starts.page_start, 0xff, count * size_of(u16))
			#assert(MACH0_CHAINED_START_NONE == 0xffff)
		}
	}
	return starts
}

// Creates the chained fixups from the binds with the opcode Threaded.
mach0_reconstruct_threaded_fixups :: proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) {
	apply :: proc "c" (segment: c.int, segment_offset: u64, user: rawptr) {
		threaded := (^Threaded_Context)(user)
		segments := mach0_segments((^Mach0_Object(W))(threaded.object))
		fixups := threaded.fixups
		if segment < 0 || int(segment) >= len(segments) || u32(segment) >= fixups.starts_count {
			return
		}
		starts := fixups.starts[segment]
		if starts == nil {
			starts = new_threaded_starts(u64(segments[segment].vmsize))
			if starts == nil {
				return
			}
			fixups.starts[segment] = starts
		}
		page := segment_offset / THREADED_PAGE_SIZE
		if page < u64(starts.page_count) {
			starts.page_start[page] = u16(segment_offset % THREADED_PAGE_SIZE)
		}
	}

	fixups := &object.chained_fixups
	mach0_free_chained_starts(fixups)
	if object.nsegs <= 0 || object.segs == nil {
		return
	}
	fixups.starts = ([^]^Mach0_Chained_Starts)(util.calloc(uint(object.nsegs), size_of(rawptr)))
	if fixups.starts == nil {
		return
	}
	fixups.starts_count = u32(object.nsegs)
	fixups.symbols_base_paddr = max(u64)
	threaded := Threaded_Context {
		fixups = fixups,
		object = object,
	}
	mach0_visit_binds(object, buffer, threaded_table_size, threaded_bind, apply, &threaded)
	if !threaded.found {
		mach0_free_chained_starts(fixups)
	}
}

@(private = "file")
sign_extend_19 :: #force_inline proc "contextless" (value: u64) -> u64 {
	SIGN :: 1 << 18
	return (value ~ SIGN) - SIGN
}

@(private = "file")
decode_arm64e :: proc "contextless" (
	base: u64,
	format: Mach0_Pointer_Format,
	raw: u64,
	fixup: ^Mach0_Chained_Fixup,
) -> (
	next: u64,
) {
	rebase := transmute(Mach0_Arm64e_Rebase)raw
	if rebase.bind {
		// All formats of a bind differ only in the size of the ordinal.
		bind := transmute(Mach0_Arm64e_Bind)raw
		fixup.is_bind = true
		fixup.bind_ordinal = bind.ordinal
		if format == .Arm64e_Userland24 {
			fixup.bind_ordinal = (transmute(Mach0_Arm64e_Bind24)raw).ordinal
		}
		if !bind.auth {
			fixup.addend = sign_extend_19(bind.addend)
		}
		return bind.next
	}
	if rebase.auth {
		fixup.result = base + (transmute(Mach0_Arm64e_Auth_Rebase)raw).target
		return rebase.next
	}
	fixup.result = rebase.high8 << HIGH8_SHIFT | rebase.target
	if format != .Arm64e && format != .Arm64e_Firmware {
		fixup.result += base
	}
	return rebase.next
}

// Decodes a pointer of the segment into the fixup. Returns the distance to the
// next pointer in bytes, 0 for the last one, or UNSUPPORTED_POINTER.
@(private = "file")
decode_pointer :: proc "contextless" (
	base: u64,
	starts: ^Mach0_Chained_Starts,
	raw: u64,
	fixup: ^Mach0_Chained_Fixup,
) -> (
	distance: u64,
) {
	format := starts.pointer_format
	switch format {
	case .Arm64e, .Arm64e_Userland, .Arm64e_Userland24:
		return decode_arm64e(base, format, raw, fixup) * 8

	case .Arm64e_Kernel, .Arm64e_Firmware:
		return decode_arm64e(base, format, raw, fixup) * 4

	case .Ptr_64, .Ptr_64_Offset:
		rebase := transmute(Mach0_Ptr_64_Rebase)raw
		if rebase.bind {
			bind := transmute(Mach0_Ptr_64_Bind)raw
			fixup.is_bind = true
			fixup.bind_ordinal = bind.ordinal
			fixup.addend = bind.addend
		} else {
			fixup.result = rebase.high8 << HIGH8_SHIFT | rebase.target
			if format == .Ptr_64_Offset {
				fixup.result += base
			}
		}
		return rebase.next * 4

	case .Kernel_Cache_64, .Kernel_Cache_X86_64:
		// The target is relative to a cache of the level, of which only this file
		// is known.
		rebase := transmute(Mach0_Kernel_Cache_Rebase)raw
		fixup.result = base + rebase.target
		return rebase.next * (4 if format == .Kernel_Cache_64 else 1)

	case .Arm64e_Shared_Cache:
		rebase := transmute(Mach0_Shared_Cache_Rebase)raw
		fixup.result = base + rebase.runtime_offset
		if !rebase.auth {
			fixup.result = base + (rebase.high8 << HIGH8_SHIFT | rebase.runtime_offset)
		}
		return rebase.next * 8

	case .Ptr_32:
		rebase := transmute(Mach0_Ptr_32_Rebase)u32(raw)
		if rebase.bind {
			bind := transmute(Mach0_Ptr_32_Bind)u32(raw)
			fixup.is_bind = true
			fixup.bind_ordinal = bind.ordinal
			fixup.addend = u64(bind.addend)
		} else {
			target := rebase.target
			if target > starts.max_valid_pointer {
				target -= (NON_POINTER_BIAS + starts.max_valid_pointer) / 2
			}
			fixup.result = u64(target)
		}
		return u64(rebase.next) * 4

	case .Ptr_32_Cache:
		rebase := transmute(Mach0_Ptr_32_Cache_Rebase)u32(raw)
		fixup.result = base + u64(rebase.target)
		return u64(rebase.next) * 4

	case .Ptr_32_Firmware:
		rebase := transmute(Mach0_Ptr_32_Firmware_Rebase)u32(raw)
		fixup.result = u64(rebase.target)
		return u64(rebase.next) * 4
	}
	return UNSUPPORTED_POINTER
}

// A part of the buffer. Reading each pointer from the buffer is slow.
@(private = "file")
Window :: struct {
	bytes:  [4096]u8,
	offset: u64,
	length: u64,
}

@(private = "file")
read_pointer :: #force_inline proc "contextless" (
	buffer: ^util.Buffer,
	window: ^Window,
	offset: u64,
	size: u32,
) -> (
	raw: u64,
	ok: bool,
) {
	if offset < window.offset || offset - window.offset + u64(size) > window.length {
		length := util.rz_buf_read_at(buffer, offset, raw_data(window.bytes[:]), len(window.bytes))
		window.offset = offset
		window.length = u64(max(length, 0))
		if window.length < u64(size) {
			// The end of the buffer, or it cannot read that much at once.
			window.length = 0
			value: [8]u8
			mach0_read_bytes(buffer, offset, raw_data(value[:]), u64(size)) or_return
			return transmute(u64)value, true
		}
	}
	bytes := raw_data(window.bytes[offset - window.offset:])
	if size == 4 {
		return u64(intrinsics.unaligned_load((^u32)(bytes))), true
	}
	return intrinsics.unaligned_load((^u64)(bytes)), true
}

@(private = "file")
Walk :: struct {
	buffer:  ^util.Buffer,
	fixups:  ^util.Vector,
	base:    u64,
	// The size of the file.
	size:    u64,
	// A bit for each offset in the file, set for the pointers in fixups.
	visited: [^]u8,
	window:  Window,
}

// Hot path. Adds the pointers of the chain which starts at the offset. It ends
// at a pointer that was already visited: malformed starts can share a chain, and
// the number of pointers would be the product of both. Returns false if the
// format of the pointers is not supported.
@(private = "file")
walk_chain :: proc "contextless" (walk: ^Walk, starts: ^Mach0_Chained_Starts, start, end: u64) -> bool {
	size := u32(8)
	#partial switch starts.pointer_format {
	case .Ptr_32, .Ptr_32_Cache, .Ptr_32_Firmware:
		size = 4
	}
	limit := min(walk.size, end)
	for cursor := start; cursor < limit; {
		bit := u8(1) << (cursor % 8)
		if walk.visited[cursor / 8] & bit != 0 {
			break
		}
		walk.visited[cursor / 8] |= bit
		raw, ok := read_pointer(walk.buffer, &walk.window, cursor, size)
		if !ok {
			break
		}
		fixup := Mach0_Chained_Fixup {
			paddr  = cursor,
			size   = size,
			result = raw,
		}
		distance := decode_pointer(walk.base, starts, raw, &fixup)
		if distance == UNSUPPORTED_POINTER {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"mach0: unsupported Mach-O pointer format: %u at paddr 0x%llx\n",
				u32(starts.pointer_format),
				cursor,
			)
			return false
		}
		if cursor <= walk.size - u64(size) {
			util.rz_vector_push(walk.fixups, &fixup)
		}
		if distance == 0 {
			break
		}
		cursor += distance
	}
	return true
}

// Adds the pointers of the page at the offset in the file.
@(private = "file")
walk_page :: proc "contextless" (
	walk: ^Walk,
	starts: ^Mach0_Chained_Starts,
	page_start: u16,
	offset, end: u64,
) -> bool {
	if page_start == MACH0_CHAINED_START_NONE {
		return true
	}
	if page_start & MACH0_CHAINED_START_MULTI == 0 {
		return walk_chain(walk, starts, offset + u64(page_start), end)
	}
	first := page_start &~ MACH0_CHAINED_START_MULTI
	for i in first ..< starts.chain_starts_count {
		start := starts.chain_starts[i]
		walk_chain(walk, starts, offset + u64(start &~ MACH0_CHAINED_START_LAST), end) or_return
		if start & MACH0_CHAINED_START_LAST != 0 {
			break
		}
	}
	return true
}

// Fills the vector with all chained pointers of the file.
mach0_parse_chained_pointers :: proc "contextless" (object: ^Mach0_Object($W), buffer: ^util.Buffer) {
	fixups := &object.chained_fixups
	if fixups.starts == nil {
		return
	}
	walk := (^Walk)(util.calloc(1, size_of(Walk)))
	if walk == nil {
		return
	}
	walk.buffer = buffer
	walk.fixups = &fixups.fixups
	walk.base = object.baddr
	walk.size = object.size
	walk.visited = ([^]u8)(util.calloc(uint(object.size / 8) + 1, 1))
	count := min(fixups.starts_count, u32(object.nsegs)) if walk.visited != nil else 0
	for starts, i in fixups.starts[:count] {
		if starts == nil || starts.page_size == 0 || starts.page_start == nil {
			continue
		}
		start := u64(object.segs[i].fileoff)
		end, overflow := intrinsics.overflow_add(start, u64(object.segs[i].filesize))
		if overflow {
			end = max(u64)
		}
		if start > object.size {
			continue
		}
		page_size := u64(starts.page_size)
		page_count := min((min(object.size, end) - start) / page_size + 1, u64(starts.page_count))
		for page_start, page in starts.page_start[:page_count] {
			if !walk_page(walk, starts, page_start, start + u64(page) * page_size, end) {
				break
			}
		}
	}
	util.free(walk.visited)
	util.free(walk)
}

mach0_segment_has_chained_fixups :: proc "contextless" (object: ^Mach0_Object($W), index: uint) -> bool {
	fixups := &object.chained_fixups
	return(
		index < uint(object.nsegs) &&
		index < uint(fixups.starts_count) &&
		fixups.starts != nil &&
		fixups.starts[index] != nil \
	)
}

// Writes the values of the pointers to the buffer. The binds are patched as
// relocations.
mach0_patch_chained_fixups :: proc "contextless" (object: ^Mach0_Object($W), output: ^util.Buffer) {
	for &fixup in vector_elements(&object.chained_fixups.fixups, Mach0_Chained_Fixup) {
		if !fixup.is_bind {
			value := transmute([8]u8)fixup.result
			util.rz_buf_write_at(output, fixup.paddr, raw_data(value[:]), u64(fixup.size))
		}
	}
}
