// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import io "rz:io/odin"
import util "rz:util/odin"

// Brainfuck. The file is mapped at 0 and the cells are at a fixed address.

@(private = "file")
DATA_ADDRESS :: 0x10000
@(private = "file")
DATA_SIZE :: 30000

@(private = "file")
load_buffer :: proc "c" (file: ^Bin_File, object: ^Bin_Object, buffer: ^util.Buffer, sdb: ^util.Sdb) -> c.bool {
	return true
}

// There is no context.
@(private = "file")
destroy :: proc "c" (file: ^Bin_File) {}

@(private = "file")
baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return 0
}

// The printed characters of a program are no strings.
@(private = "file")
strings :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	return util.rz_pvector_new(rz_bin_string_free)
}

@(private = "file")
DEBUGGER_SETUP :: "Brainfuck debugger setup:\n" +
	"f input 128 @ 0x3000\n" +
	"o malloc://128 0x3000\n" +
	"f screen 80*25 @ 0x4000\n" +
	"o malloc://80*25 0x4000\n" +
	"f stack 0x200 @ 0x5000\n" +
	"o malloc://0x200 0x5000\n" +
	"f data 0x1000 @ 0x6000\n" +
	"o malloc://0x1000 0x6000\n" +
	"ar\n" +
	"ar brk=stack\n" +
	"ar scr=screen\n" +
	"ar kbd=input\n" +
	"ar ptr=data\n" +
	"e cmd.vprompt=\"pxa 32@stack;pxa 32@screen;pxa 32@data\"\n" +
	"s 0\n" +
	"e asm.bits=32\n" +
	"dL bf\n"

@(private = "file")
info :: proc "c" (file: ^Bin_File) -> ^Bin_Info {
	result := cache_new(Bin_Info)
	if result == nil {
		return nil
	}
	result.file = util.rz_str_dup(file.file)
	result.type = util.rz_str_dup("brainfuck")
	result.bclass = util.rz_str_dup("1.0")
	result.rclass = util.rz_str_dup("program")
	result.os = util.rz_str_dup("any")
	result.subsystem = util.rz_str_dup("unknown")
	result.machine = util.rz_str_dup("brainfuck")
	result.arch = util.rz_str_dup("bf")
	result.has_va = true
	// The size of the values in the RzIL of the instructions.
	result.bits = 64
	result.dbg_info = BIN_DBG_STRIPPED
	log_text(.Info, "%s", DEBUGGER_SETUP, "info")
	return result
}

// Whether the start of the file consists of instructions and white space.
@(private = "file")
check_buffer :: proc "c" (buffer: ^util.Buffer) -> c.bool {
	if !util.precondition(buffer != nil) {
		return false
	}
	start: [16]u8
	length := util.rz_buf_read_at(buffer, 0, &start[0], size_of(start))
	if length <= 0 {
		return false
	}
	for character in start[:length] {
		switch character {
		case '+', '-', '>', '<', '[', ']', ',', '.', ' ', '\n', '\r':
		case:
			return false
		}
	}
	return true
}

@(private = "file")
check_filename :: proc "c" (filename: cstring) -> c.bool {
	return util.rz_str_endswith_icase(filename, ".bf")
}

@(private = "file")
entries :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.free)
	if result == nil {
		return nil
	}
	if entry := cache_new(Bin_Addr); entry != nil {
		append_pointer(result, entry)
	}
	return result
}

@(private = "file")
maps :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	result := util.rz_pvector_new(util.Pointer_Free(rawptr(rz_bin_map_free)))
	code := cache_new(Bin_Map)
	memory := cache_new(Bin_Map)
	if result == nil || code == nil || memory == nil {
		util.free(code)
		util.free(memory)
		util.rz_pvector_free(result)
		return nil
	}
	code.psize = u64(file.size)
	code.vsize = u64(file.size)
	code.perm = io.PERM_RWX
	code.name = util.rz_str_dup("code")
	append_pointer(result, code)
	memory.vaddr = DATA_ADDRESS
	memory.vsize = DATA_SIZE
	memory.perm = io.PERM_RW
	memory.name = util.rz_str_dup("mem")
	append_pointer(result, memory)
	return result
}

// Count each byte of the file. It stops at the first one which cannot be read.
@(private = "file")
count_bytes :: proc "contextless" (buffer: ^util.Buffer) -> (counts: [256]u64) {
	if buffer == nil {
		return
	}
	block: [4096]u8 = ---
	// Other buffers can have a gap, which is only visible if a read ends in it.
	is_contiguous := buffer.type == .Bytes || buffer.type == .Mmap || buffer.type == .Io_Fd
	step: u64 = len(block) if is_contiguous else 1
	size := util.rz_buf_size(buffer)
	for offset: u64 = 0; offset < size; {
		length := util.rz_buf_read_at(buffer, offset, &block[0], min(size - offset, step))
		if length <= 0 {
			break
		}
		for byte in block[:length] {
			counts[byte] += 1
		}
		offset += u64(length)
	}
	return
}

@(private = "file")
structure :: proc "c" (file: ^Bin_File) -> ^util.Structured_Data {
	Instruction :: struct {
		character: u8,
		name:      cstring,
	}
	INSTRUCTIONS :: [?]Instruction {
		{'+', "increment"},
		{'-', "decrement"},
		{'>', "move_right"},
		{'<', "move_left"},
		{'[', "loop_start"},
		{']', "loop_end"},
		{',', "input"},
		{'.', "output"},
	}
	add :: util.rz_structured_data_map_add_unsigned

	if !util.precondition(file != nil) {
		return nil
	}
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	output := util.rz_structured_data_map_add_map(root, "bf")
	if output == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	add(output, "file_size", u64(file.size), false)
	add(output, "entry_point", 0, true)

	instructions := INSTRUCTIONS
	counts := count_bytes(file.buf)
	total: u64
	for &instruction in instructions {
		total += counts[instruction.character]
	}
	add(output, "total_instructions", total, false)
	if parent := util.rz_structured_data_map_add_map(output, "instructions"); parent != nil {
		for &instruction in instructions {
			add(parent, instruction.name, counts[instruction.character], false)
		}
	}
	if parent := util.rz_structured_data_map_add_map(output, "memory"); parent != nil {
		add(parent, "data_area", DATA_ADDRESS, true)
		add(parent, "data_size", DATA_SIZE, false)
	}
	return root
}

@(export)
rz_bin_plugin_bf: Bin_Plugin = {
	name           = "bf",
	desc           = "Brainfuck",
	license        = "LGPL3",
	author         = "pancake",
	load_buffer    = load_buffer,
	destroy        = destroy,
	check_buffer   = check_buffer,
	check_filename = check_filename,
	baddr          = baddr,
	entries        = entries,
	strings        = strings,
	maps           = maps,
	info           = info,
	bin_structure  = structure,
}
