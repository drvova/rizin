// SPDX-FileCopyrightText: 2022-2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Strings of Go have no NUL byte at their end, so they are only found with their sizes,
// which are next to the pointers in the data or in the code.
package rz_core

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:mem"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
MAX_STRING_SIZE :: 0x4000
@(private = "file")
MAX_TABLE_SIZE :: 0x10000
@(private = "file")
FLAG_PREFIX :: "str."

@(private = "file")
String_Search :: struct {
	core:         ^Core,
	architecture: ^Go_Architecture,
	// The instructions are big endian
	big_endian:   bool,
	// Number of strings which were found
	found:        u32,
	text:         [MAX_STRING_SIZE + 1]u8,
	flag_name:    [len(FLAG_PREFIX) + MAX_STRING_SIZE + 1]u8,
}

@(private = "file")
Go_String :: struct {
	addr, size: u64,
	// Address of the instruction which refers to the string
	from:       u64,
}

// Whether the memory was read completely, or the rest was filled.
@(private = "file")
is_complete :: proc "contextless" (core: ^Core, count: c.int, size: u64) -> bool {
	return count >= 0 && (core.io.ff != 0 || u64(count) == size)
}

@(private = "file")
read_word :: proc "contextless" (data: [^]u8, big_endian: bool, bits: u32) -> u64 {
	switch bits {
	case 8:
		return u64(data[0])
	case 16:
		value := intrinsics.unaligned_load((^u16le)(data))
		return u64(intrinsics.byte_swap(u16(value))) if big_endian else u64(value)
	case 32:
		value := read_u32_le(data)
		return u64(intrinsics.byte_swap(value)) if big_endian else u64(value)
	case 64:
		return read_u64(data, big_endian)
	}
	return max(u64)
}

@(private = "file")
add_string :: proc "contextless" (core: ^Core, text: cstring, addr: u64, size: u32) -> bool {
	file := binary.rz_bin_cur(core.bin)
	if file == nil || file.o == nil || file.o.strings == nil {
		return false
	}
	known := binary.rz_bin_object_get_string_at(file.o, addr, true)
	if known != nil && known.vaddr == addr && known.size == size {
		return true
	}
	entry := (^binary.Bin_String)(util.calloc(1, size_of(binary.Bin_String)))
	copied := util.rz_str_ndup(([^]u8)(text), int(size))
	if entry == nil || copied == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed allocate new go string\n")
		util.free(entry)
		util.free(rawptr(copied))
		return false
	}
	entry^ = {
		string = copied,
		vaddr  = addr,
		paddr  = io.rz_io_v2p(core.io, addr),
		size   = size,
		length = size,
		type   = .Utf8,
	}
	if !binary.rz_bin_string_database_add(file.o.strings, entry) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed append new go string to strings database\n")
		binary.rz_bin_string_free(entry)
		return false
	}
	return true
}

// Adds the string and its flag if there is printable text at the address.
@(private = "file")
recover_string :: proc "contextless" (search: ^String_Search, addr, size: u64) -> bool {
	core := search.core
	if size < 2 || size > MAX_STRING_SIZE || addr == 0 || addr == max(u64) || loaded_section_at(core, addr) == nil {
		return false
	}
	// Pointers to symbols are no strings
	symbol := flag.rz_flag_get_by_spaces(core.flags, addr, cstring("symbols"), rawptr(nil))
	if symbol != nil && util.rz_str_startswith(symbol.name, "sym.") {
		return false
	}

	text := cstring(raw_data(&search.text))
	count := io.rz_io_nread_at(core.io, addr, raw_data(&search.text), c.size_t(size))
	if count < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read string value at address %llx\n", addr)
		return false
	}
	if !is_complete(core, count, size) {
		return false
	}
	search.text[size] = 0
	if u64(util.rz_str_utf8_ansi_cols(text)) != size {
		return false
	}

	name := cstring(raw_data(&search.flag_name))
	filtered := search.flag_name[len(FLAG_PREFIX):]
	copy(search.flag_name[:], FLAG_PREFIX)
	mem.copy_non_overlapping(raw_data(filtered), &search.text, int(size) + 1)
	util.rz_name_filter(raw_data(filtered), c.int(size), true)
	if util.rz_str_utf8_ansi_cols(name) <= len(FLAG_PREFIX) || !add_string(core, text, addr, u32(size)) {
		return false
	}

	flag.rz_flag_unset_all_off(core.flags, addr)
	util.rz_spaces_push(&core.flags.spaces, "strings")
	flag.rz_flag_set(core.flags, name, addr, u32(size))
	util.rz_spaces_pop(&core.flags.spaces)
	search.found += 1
	return true
}

@(private = "file")
Decoded_Values :: struct {
	value, pointer, displacement: u64,
}

@(private = "file")
decode_values :: proc "contextless" (core: ^Core, addr: u64, code: []u8) -> (values: Decoded_Values, ok: bool) {
	op: arch.Analysis_Op = ---
	arch.rz_analysis_op_init(&op)
	length := arch.rz_analysis_op(core.analysis, &op, addr, raw_data(code), u64(len(code)), arch.OP_MASK_BASIC)
	values = {op.val, u64(op.ptr), op.disp}
	arch.rz_analysis_op_fini(&op)
	return values, length >= 1
}

// The size of the instruction, or 0 if it is invalid.
@(private = "file")
decode_size :: proc "contextless" (core: ^Core, addr: u64, code: []u8) -> u32 {
	op: arch.Analysis_Op = ---
	arch.rz_analysis_op_init(&op)
	length := arch.rz_analysis_op(core.analysis, &op, addr, raw_data(code), u64(len(code)), arch.OP_MASK_BASIC)
	size := op.size
	arch.rz_analysis_op_fini(&op)
	return u32(size) if length >= 1 && size > 0 else 0
}

@(private = "file")
decode_step :: proc "contextless" (
	core: ^Core,
	found: ^Go_String,
	decoding: Go_Decoding,
	addr: u64,
	code: []u8,
) -> bool {
	#partial switch decoding {
	case .Ignore:
		return true
	case .Table:
		if !is_usable(found.addr) {
			return false
		}
		data: [16]u8
		if !is_complete(core, io.rz_io_nread_at(core.io, found.addr, raw_data(&data), len(data)), len(data)) {
			return false
		}
		bits := u32(arch.rz_asm_get_bits(core.rasm))
		big_endian := bool(arch.rz_asm_is_big_endian_set(core.rasm))
		found.addr = read_word(raw_data(&data), big_endian, bits)
		found.size = read_word(raw_data(data[bits / 8:]), big_endian, bits)
		return true
	}

	values := decode_values(core, addr, code) or_return
	#partial switch decoding {
	case .Size:
		found.size = values.value
	case .Address:
		found.addr = values.value
	case .Upper_Address:
		found.addr = values.value << 16
	case .Relative_Address:
		found.addr = addr + values.value
	case .Address_Offset:
		found.addr += values.value
	case .Pointer:
		found.addr = values.pointer
		return is_usable(values.pointer)
	case .Displacement:
		found.addr = values.displacement
		return is_usable(values.displacement)
	case .Loaded_Address:
		data: [4]u8
		if !is_usable(values.pointer) ||
		   !is_complete(core, io.rz_io_nread_at(core.io, values.pointer, raw_data(&data), len(data)), len(data)) {
			return false
		}
		found.addr = read_word(raw_data(&data), bool(arch.rz_asm_is_big_endian_set(core.rasm)), 32)
	}
	return true
}

@(private = "file")
is_usable :: proc "contextless" (addr: u64) -> bool {
	return addr != 0 && addr != max(u64)
}

// The first bytes of the code as number.
@(private = "file")
load_code :: proc "contextless" (code: []u8, big_endian: bool) -> (value: u32) {
	if len(code) >= 4 {
		value = read_u32_le(raw_data(code))
	} else {
		for byte, i in code {
			value |= u32(byte) << uint(i * 8)
		}
	}
	return intrinsics.byte_swap(value) if big_endian else value
}

@(private = "file")
matches :: proc "contextless" (search: ^String_Search, signature: ^Go_Signature, code: []u8) -> bool {
	rest := code
	for &step in signature {
		if step.pattern.size == 0 {
			break
		}
		pattern := step.pattern
		if int(pattern.size) > len(rest) || load_code(rest, search.big_endian) & pattern.mask != pattern.value {
			return false
		}
		rest = rest[pattern.size:]
	}
	return true
}

@(private = "file")
decode_signature :: proc "contextless" (
	core: ^Core,
	signature: ^Go_Signature,
	addr: u64,
	code: []u8,
) -> (
	found: Go_String,
	ok: bool,
) {
	offset: u64
	for &step in signature {
		if step.pattern.size == 0 {
			break
		}
		decode_step(core, &found, step.decoding, addr + offset, code[offset:]) or_return
		if step.pattern.is_reference {
			found.from = addr + offset
		}
		offset += u64(step.pattern.size)
	}
	return found, true
}

// Recovers the string which is used by the instructions at the start of the code.
@(private = "file")
recover_string_in_code :: proc "contextless" (search: ^String_Search, addr: u64, code: []u8) {
	for &signature in go_signatures(search.architecture.id) {
		if !matches(search, &signature, code) {
			continue
		}
		if found, ok := decode_signature(search.core, &signature, addr, code); ok {
			if recover_string(search, found.addr, found.size) {
				arch.rz_analysis_xrefs_set(search.core.analysis, found.from, found.addr, .String)
			}
			return
		}
	}
}

// Structures have the pointer to a string followed by its size.
@(private = "file")
recover_strings_in_data :: proc "contextless" (search: ^String_Search, maps: ^util.Pointer_Vector) {
	core := search.core
	bits := u32(arch.rz_asm_get_bits(core.rasm))
	switch bits {
	case 8, 16, 32, 64:
	case:
		return
	}
	big_endian := bool(arch.rz_asm_is_big_endian_set(core.rasm))
	word_size := u64(bits / 8)
	invalid_pointer: u64 = max(u64) if bits == 64 else u64(max(u32))
	data := ([^]u8)(util.malloc(MAX_TABLE_SIZE))
	if data == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to allocate table buffer\n")
		return
	}
	defer util.free(data)

	for element in util.pointers(maps) {
		mapping := (^binary.Bin_Map)(element)
		if !binary.rz_bin_map_is_data(mapping) {
			continue
		}
		end := mapping.vaddr + mapping.psize
		start := mapping.vaddr
		for {
			length := min(end - start, MAX_TABLE_SIZE)
			if length < word_size * 2 {
				break
			}
			count := io.rz_io_nread_at(core.io, start, data, c.size_t(length))
			if count < 0 {
				util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read map at address %llx\n", start)
				break
			}
			for i: u64; i + word_size * 2 <= u64(count); i += word_size {
				addr := read_word(data[i:], big_endian, bits)
				if addr == 0 || addr == invalid_pointer {
					continue
				}
				size := read_word(data[i + word_size:], big_endian, bits)
				if recover_string(search, addr, size) {
					arch.rz_analysis_xrefs_set(core.analysis, start + i, addr, .String)
				}
			}
			// The last word can be the pointer of the next pair
			start += length - word_size
			if start >= end {
				break
			}
		}
	}
}

// Recovers the strings in the code of a block, which starts at the address.
@(private = "file")
recover_strings_in_block :: proc "contextless" (search: ^String_Search, block: ^arch.Analysis_Block, code: []u8) {
	if block.ninstr > 0 && len(code) <= int(max(u16)) && block.ninstr - 1 <= block.op_pos_size {
		for i in 0 ..< block.ninstr {
			offset := arch.rz_analysis_block_get_op_offset(block, c.size_t(i))
			if int(offset) >= len(code) {
				break
			}
			recover_string_in_code(search, block.addr + u64(offset), code[offset:])
		}
		return
	}
	// The offsets of the instructions are not known
	min_op_size := u32(arch.rz_analysis_archinfo(search.core.analysis, .Min_Op_Size))
	for offset: u64; offset < u64(len(code)); {
		addr := block.addr + offset
		size := search.architecture.op_size
		if size == 0 {
			size = decode_size(search.core, addr, code[offset:])
		}
		recover_string_in_code(search, addr, code[offset:])
		offset += u64(max(size, min_op_size))
	}
}

// Returns false if there is not enough memory.
@(private = "file")
recover_strings_in_function :: proc "contextless" (
	search: ^String_Search,
	function: ^arch.Analysis_Function,
	buffer: ^[]u8,
) -> bool {
	core := search.core
	for element in vector_pointers(function.bbs) {
		block := (^arch.Analysis_Block)(element)
		if block.size == 0 {
			continue
		}
		if block.size > u64(len(buffer)) {
			data := ([^]u8)(util.realloc(raw_data(buffer^), c.size_t(block.size)))
			if data == nil {
				util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to allocate basic block bytes buffer\n")
				return false
			}
			buffer^ = data[:block.size]
		}
		count := io.rz_io_nread_at(core.io, block.addr, raw_data(buffer^), c.size_t(block.size))
		if count < 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Failed to read function basic block at address %llx\n",
				block.addr,
			)
			continue
		}
		if is_complete(core, count, block.size) {
			recover_strings_in_block(search, block, buffer[:block.size])
		}
	}
	return true
}

@(private = "file")
find_architecture :: proc "contextless" (name: cstring, bits: u32) -> (found: ^Go_Architecture, is_known: bool) {
	if name == nil {
		return
	}
	for &candidate in go_architectures {
		if candidate.name == name {
			if candidate.bits == bits {
				return &candidate, true
			}
			is_known = true
		}
	}
	return
}

@(private = "file")
CODE_MESSAGE :: "Analyze all instructions to recover all strings used in sym.go.*"

// Looks for strings in the data and all functions, or only in one function without messages.
@(private = "file")
recover_strings :: proc "contextless" (core: ^Core, function: ^arch.Analysis_Function) {
	functions: ^util.List
	if function == nil {
		functions = arch.rz_analysis_function_list(core.analysis)
		if functions == nil {
			return
		}
	}
	name := config.rz_config_get(core.config, "asm.arch")
	bits := u32(config.rz_config_get_i(core.config, "asm.bits"))
	search: String_Search = ---
	search.core = core
	search.found = 0
	if function == nil {
		DATA_MESSAGE :: "Recovering go strings from bin maps"
		rz_core_notify_begin(core, DATA_MESSAGE)
		object := binary.rz_bin_cur_object(core.bin)
		maps := binary.rz_bin_object_get_maps(object) if object != nil else nil
		if maps != nil {
			recover_strings_in_data(&search, maps)
		} else {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to get the RzBinMap list\n")
		}
		rz_core_notify_done(core, DATA_MESSAGE)
		rz_core_notify_begin(core, CODE_MESSAGE)
	}

	is_known: bool
	search.architecture, is_known = find_architecture(name, bits)
	if search.architecture == nil {
		if function == nil {
			report_unsupported_architecture(core, name, bits, is_known)
		}
		return
	}
	search.big_endian = search.architecture.has_endianness && bool(arch.rz_asm_is_big_endian_set(core.rasm))

	buffer: []u8
	defer util.free(raw_data(buffer))
	if function != nil {
		recover_strings_in_function(&search, function, &buffer)
		return
	}
	for node := first_node(functions); node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		if !recover_strings_in_function(&search, (^arch.Analysis_Function)(node.val), &buffer) {
			return
		}
	}
	rz_core_notify_done(core, CODE_MESSAGE)
	rz_core_notify_done(core, "Recovered %d strings from the sym.go.* functions.", search.found)
}

@(private = "file")
report_unsupported_architecture :: proc "contextless" (core: ^Core, name: cstring, bits: u32, is_known: bool) {
	if name != nil && name == "sysz" {
		// The strings have a NUL byte and were found already, with an instruction
		// like 'larl %r0, str.XXXX'
		rz_core_notify_done(core, CODE_MESSAGE)
		return
	}
	if is_known {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"golang: string recovery for %s bits %d is not implemented.\n",
			name,
			bits,
		)
	}
	rz_core_notify_error(
		core,
		"Cannot resolve go strings because arch '%s:%u' is not supported.",
		name if name != nil else cstring(""),
		bits,
	)
}

// Whether the function has the name, the calling convention or a flag of a function
// which was recovered from a Go binary.
@(export)
rz_core_analysis_is_golang_fcn :: proc "c" (core: ^Core, fcn: ^arch.Analysis_Function) -> c.bool {
	is_symbol :: proc "contextless" (name: cstring) -> bool {
		return name != nil && libc.strncmp(name, "sym.go.", 7) == 0
	}
	if !util.precondition(core != nil && fcn != nil) {
		return false
	}
	if is_symbol(fcn.name) || fcn.cc != nil && libc.strncmp(fcn.cc, "golang", 6) == 0 {
		return true
	}
	if core.flags == nil {
		return false
	}
	for node := first_node(flag.rz_flag_get_list(core.flags, fcn.addr)); node != nil; node = node.next {
		if is_symbol((^flag.Flag_Item)(node.val).name) {
			return true
		}
	}
	return false
}

// Recovers the strings which are used by the function.
@(export)
rz_core_analysis_resolve_golang_fcn_strings :: proc "c" (core: ^Core, fcn: ^arch.Analysis_Function) {
	if util.precondition(core != nil && core.analysis != nil && core.io != nil && fcn != nil) {
		recover_strings(core, fcn)
	}
}

// Recovers the strings in the data and those which are used by all functions.
@(export)
rz_core_analysis_resolve_golang_strings :: proc "c" (core: ^Core) {
	if util.precondition(core != nil && core.analysis != nil && core.io != nil) {
		recover_strings(core, nil)
	}
}
