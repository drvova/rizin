// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Moves an entry point which is not in the file to a section.
@(private = "file")
replace_entry :: proc "contextless" (bin: ^Pe_Object($A), entry: ^Pe_Address) {
	base := pe_image_base(bin)
	for i in 0 ..< bin.num_sections {
		section := &bin.sections[i]
		if section.perm & PE_SECTION_EXECUTE != 0 {
			entry.paddr = section.paddr
			entry.vaddr = section.vaddr + base
			return
		}
	}
	// Use the first section in the file.
	lowest := max(u64)
	for i in 0 ..< bin.num_sections {
		section := &bin.sections[i]
		if section.paddr < lowest {
			entry.paddr = section.paddr
			entry.vaddr = section.vaddr + base
			lowest = section.paddr
		}
	}
	if lowest == max(u64) {
		// This does not always work for files without sections.
		MIN_ALIGNMENT :: 0x1000
		alignment := max(bin.optional_header.section_alignment, MIN_ALIGNMENT)
		entry.paddr = u64(bin.optional_header.address_of_entry_point & (alignment * 2 - 1))
		entry.vaddr = entry.paddr + base
	}
}

// Returns the entry point, owned by the caller. For malformed files, it is the
// best guess.
pe_new_entry :: proc "contextless" (bin: ^Pe_Object($A)) -> ^Pe_Address {
	if bin == nil || bin.optional_header == nil {
		return nil
	}
	entry := (^Pe_Address)(util.malloc(size_of(Pe_Address)))
	if entry == nil {
		return nil
	}
	rva := A(bin.optional_header.address_of_entry_point)
	entry.vaddr = u64(pe_rva_to_va(bin, rva))
	entry.paddr = u64(pe_rva_to_paddr(bin, rva))
	entry.haddr = u64(
		bin.dos_header.e_lfanew +
		u32(offset_of(Pe_Nt_Headers(A), optional_header)) +
		u32(offset_of(Pe_Optional_Header(A), address_of_entry_point)),
	)
	if entry.paddr >= bin.size {
		replace_entry(bin, entry)
	}
	if entry.paddr == 0 {
		for i in 0 ..< bin.num_sections {
			section := &bin.sections[i]
			if section.perm & (PE_SECTION_EXECUTE | PE_SECTION_WRITE) == PE_SECTION_EXECUTE {
				entry.paddr = section.paddr
				entry.vaddr = section.vaddr + pe_image_base(bin)
				break
			}
		}
	}
	if pe_is_arm(bin) && entry.vaddr & 1 != 0 {
		// This is the bit for the Thumb mode.
		entry.vaddr -= 1
		entry.paddr &~= 1
	}
	return entry
}

// The code at an address. main() is found by following the calls of the startup
// code of known compilers.
@(private = "file")
Code :: struct {
	buffer:     ^util.Buffer,
	big_endian: bool,
	entry:      ^Pe_Address,
	bytes:      []u8,
}

// Bytes which can not be read keep the value they have.
@(private = "file")
read_code :: proc "contextless" (code: ^Code) -> i64 {
	return util.rz_buf_read_at(code.buffer, code.entry.paddr, raw_data(code.bytes), u64(len(code.bytes)))
}

@(private = "file")
move_entry :: proc "contextless" (code: ^Code, instruction: int, size_of_call: i32) {
	operand := intrinsics.unaligned_load((^u32)(&code.bytes[instruction + 1]))
	distance := i64(i32(pe_byte_order(operand, code.big_endian)) + i32(instruction) + size_of_call)
	code.entry.paddr += u64(distance)
	code.entry.vaddr += u64(distance)
}

@(private = "file")
INSTRUCTION_CALL :: 0xe8
@(private = "file")
INSTRUCTION_JUMP :: 0xe9
// Of both of them.
@(private = "file")
INSTRUCTION_SIZE :: 5

@(private = "file")
read_and_follow_jump :: proc "contextless" (code: ^Code) -> bool {
	// An address which is not valid returns -1 here, which is not an error.
	if read_code(code) == 0 {
		return false
	}
	if code.bytes[0] != INSTRUCTION_JUMP {
		return true
	}
	move_entry(code, 0, INSTRUCTION_SIZE)
	return read_code(code) > 0
}

// Continues at the target of the call or jump. If that is a jump, it is followed as
// well.
@(private = "file")
follow :: proc "contextless" (code: ^Code, instruction: int) -> bool {
	if instruction + INSTRUCTION_SIZE >= len(code.bytes) {
		return false
	}
	move_entry(code, instruction, INSTRUCTION_SIZE)
	return read_and_follow_jump(code)
}

// The value of a byte, or ANY.
@(private = "file")
Pattern :: []i16

@(private = "file")
ANY :: -1

@(private = "file")
matches :: proc "contextless" (code: ^Code, position: int, pattern: Pattern) -> bool {
	bytes := code.bytes[position:][:len(pattern)]
	for value, i in pattern {
		if value != ANY && i16(bytes[i]) != value {
			return false
		}
	}
	return true
}

// Returns the position of the last byte of the pattern, which is that of a call.
// The search ends skip bytes before the end of the code.
@(private = "file")
find_call :: proc "contextless" (code: ^Code, pattern: Pattern, skip: int) -> (call: int, ok: bool) {
	for i in 0 ..< len(code.bytes) - skip {
		if matches(code, i, pattern) {
			return i + len(pattern) - 1, true
		}
	}
	return 0, false
}

@(private = "file")
Search :: struct {
	pattern: Pattern,
	skip:    int,
}

// How the startup code of MSVC with SEH calls main() after pushing the arguments.
@(private = "file", rodata)
seh_searches := [?]Search {
	// push eax; push dword [edi]; push dword [esi]; call
	{{0x50, 0xff, ANY, 0xff, ANY, 0xe8}, 6},
	// push eax; push dword [address]; push dword [address]; call
	{{0x50, 0xff, ANY, ANY, ANY, ANY, ANY, 0xff, ANY, ANY, ANY, ANY, ANY, 0xe8}, 20},
	// push eax; push edi; push dword [esi]; call
	{{0x50, 0x57, 0xff, ANY, 0xe8}, 5},
	// push edi; push esi; push dword [eax]; call
	{{0x57, 0x56, 0xff, ANY, 0xe8}, 5},
}

@(private = "file")
follow_seh :: proc "contextless" (code: ^Code, image_base: u32) -> bool {
	// push the image base; call
	for i in 0 ..< len(code.bytes) - 6 {
		if code.bytes[i] != 0x68 || code.bytes[i + 5] != INSTRUCTION_CALL {
			continue
		}
		operand := intrinsics.unaligned_load((^u32)(&code.bytes[i + 1]))
		if pe_byte_order(operand, code.big_endian) == image_base {
			follow(code, i + 5)
			return true
		}
	}
	for &search in seh_searches {
		if call, found := find_call(code, search.pattern, search.skip); found {
			follow(code, call)
			return true
		}
	}
	return false
}

// push ebp; mov ebp, esp; call; pop ebp; ret
@(private = "file")
follow_msvc_debug :: proc "contextless" (code: ^Code) -> bool {
	follow(code, 3)
	if code.bytes[8] != INSTRUCTION_CALL {
		return false
	}
	// The same with two calls
	follow(code, 8)
	// call __register_thread_local_exe_atexit_callback; add esp, 4; call; mov
	// [address], eax; call
	pattern := Pattern {
		0xe8, ANY, ANY, ANY, ANY, 0x83, 0xc4, 0x04, 0xe8, ANY, ANY, ANY, ANY, 0x89, ANY, ANY, 0xe8,
	}
	for i in 0 ..< len(code.bytes) - 17 {
		if !matches(code, i, pattern) {
			continue
		}
		follow(code, i + 8)
		calls := 0
		for byte, j in code.bytes[:len(code.bytes) - 4] {
			if byte != INSTRUCTION_CALL {
				continue
			}
			calls += 1
			if calls == 4 {
				follow(code, j)
				return true
			}
		}
	}
	return false
}

@(private = "file")
follow_msvc_x64 :: proc "contextless" (code: ^Code) -> bool {
	// sub rsp, 0x28; call; add rsp, 0x28; then a jump or ret
	start := 0
	limit := len(code.bytes) - 14
	sub_rsp := Pattern{0x48, 0x83, 0xec}
	for start < limit && !matches(code, start, sub_rsp) {
		start += 1
	}
	found_caller := false
	if code.bytes[start + 13] == INSTRUCTION_JUMP {
		found_caller = follow(code, start + 13)
	} else {
		// Debug builds can have a second call.
		follow(code, start + 4)
		if code.bytes[9] == INSTRUCTION_CALL {
			follow(code, 9)
			MAIN_CALLER :: 0x129
			if code.bytes[MAIN_CALLER] == INSTRUCTION_CALL {
				found_caller = follow(code, MAIN_CALLER)
			}
		}
	}
	if !found_caller {
		return false
	}
	// mov r8, rax; mov rdx, [rdi]; mov ecx, [rbx]; call main
	with_registers := Pattern{0x4c, ANY, ANY, 0x48, ANY, ANY, 0x8b, ANY, 0xe8}
	// mov r8, [rsp + 0x28]; mov rdx, [rsp + 0x30]; mov ecx, [rsp + 0x20]; call main
	with_stack := Pattern{0x4c, ANY, ANY, ANY, ANY, 0x48, ANY, ANY, ANY, ANY, 0x8b, ANY, ANY, ANY, 0xe8}
	for i in 0 ..< limit {
		if matches(code, i, with_registers) {
			follow(code, i + len(with_registers) - 1)
			return true
		}
		if matches(code, i, with_stack) {
			follow(code, i + len(with_stack) - 1)
			return true
		}
	}
	return false
}

// The order of the steps matters: a step which fails can move the entry, and the
// next one continues there.
@(private = "file")
follow_msvc :: proc "contextless" (code: ^Code, image_base: u32) -> bool {
	read_and_follow_jump(code)
	if code.bytes[0] == INSTRUCTION_CALL && code.bytes[5] == INSTRUCTION_JUMP && follow(code, 5) {
		if follow_seh(code, image_base) {
			return true
		}
	}
	if code.bytes[3] == INSTRUCTION_CALL && follow_msvc_debug(code) {
		return true
	}
	if follow_msvc_x64(code) {
		return true
	}
	// push eax; call main
	if code.bytes[188] == 0x50 && code.bytes[201] == INSTRUCTION_CALL {
		follow(code, 201)
		return true
	}
	if code.bytes[292] == 0x50 && code.bytes[303] == INSTRUCTION_CALL {
		follow(code, 303)
		return true
	}
	return false
}

@(private = "file")
follow_mingw :: proc "contextless" (code: ^Code) -> bool {
	found := false
	// push ebp; mov ebp, esp; sub esp, 8; mov [esp], 1; call __set_app_type; call
	// __mingw_CRTStartup
	if matches(
		code,
		0,
		{0x55, 0x89, ANY, 0x83, ANY, ANY, 0xc7, ANY, ANY, ANY, ANY, ANY, ANY, 0xff, ANY, ANY, ANY, ANY, ANY, 0xe8},
	) {
		found = follow(code, 19)
	}
	// sub esp, 0x1c; mov [esp], 1; call __set_app_type; call __mingw_CRTStartup
	if matches(
		code,
		0,
		{0x83, ANY, ANY, 0xc7, ANY, ANY, ANY, ANY, ANY, ANY, 0xff, ANY, ANY, ANY, ANY, ANY, 0xe8},
	) {
		found = follow(code, 16)
	}
	// sub esp, 0xc; mov [_mingw_app_type], 0; call __security_init_cookie; add esp,
	// 0xc; jmp __tmainCRTStartup
	bytes := code.bytes
	if bytes[0] == 0x83 && bytes[3] == 0xc7 && bytes[13] == 0xe8 && bytes[18] == 0x83 && bytes[21] == 0xe9 {
		found = follow(code, 21)
	}
	if !found {
		return false
	}
	// mov eax, [address]; mov [esp], eax; call
	call := find_call(code, {0xa1, ANY, ANY, ANY, ANY, 0x89, ANY, ANY, 0xe8}, 12) or_return
	follow(code, call)
	return true
}

@(private = "file")
follow_unknown_compiler :: proc "contextless" (code: ^Code) -> bool {
	// This byte alone can be wrong.
	MAIN_CALL :: 367
	if code.bytes[MAIN_CALL] == INSTRUCTION_CALL {
		follow(code, MAIN_CALL)
		return true
	}
	// call [address]; push eax; call main
	call := find_call(code, {0xff, 0x15, ANY, ANY, ANY, ANY, 0x50, 0xe8}, 16) or_return
	follow(code, call)
	return true
}

@(private = "file")
Compiler :: enum {
	Msvc,
	Mingw,
	Unknown,
}

@(private = "file")
find_main :: proc "contextless" (bin: ^Pe_Object($A), compiler: Compiler) -> ^Pe_Address {
	entry := pe_new_entry(bin)
	if entry == nil {
		return nil
	}
	bytes: [1024]u8
	MSVC_CODE_SIZE :: 512
	code := Code{bin.b, bin.big_endian != 0, entry, bytes[:] if compiler == .Mingw else bytes[:MSVC_CODE_SIZE]}
	read := read_code(&code)
	found := false
	if read < 0 || (compiler == .Unknown && read == 0) {
		util.rz_log(
			"pe",
			#file,
			#line,
			.Info,
			nil,
			"Cannot read entry at 0x%08llx\n",
			c.ulonglong(entry.paddr),
		)
	} else {
		switch compiler {
		case .Msvc:
			found = follow_msvc(&code, u32(bin.nt_headers.optional_header.image_base))
		case .Mingw:
			found = follow_mingw(&code)
		case .Unknown:
			found = follow_unknown_compiler(&code)
		}
	}
	if !found {
		util.free(entry)
		return nil
	}
	return entry
}

// Returns the address of main(), owned by the caller, or nil if the startup code is
// not known.
pe_new_main :: proc "contextless" (bin: ^Pe_Object($A)) -> ^Pe_Address {
	for compiler in Compiler {
		if entry := find_main(bin, compiler); entry != nil {
			return entry
		}
	}
	return nil
}
