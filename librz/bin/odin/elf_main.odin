// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2008-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2020 alvaro_fe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The offset of the function main of an ELF file.
package rz_bin

import util "rz:util/odin"

// Size of the code at the entry point which is compared with the known start files.
@(private = "file")
CODE_SIZE :: 256

@(private = "file")
Code :: ^[CODE_SIZE]u8

@(private = "file")
le16 :: #force_inline proc "contextless" (code: Code, index: int) -> u16 {
	return u16(code[index]) | u16(code[index + 1]) << 8
}

@(private = "file")
le32 :: #force_inline proc "contextless" (code: Code, index: int) -> u32 {
	return u32(le16(code, index)) | u32(le16(code, index + 2)) << 16
}

// A distance in the code.
@(private = "file")
signed32 :: #force_inline proc "contextless" (code: Code, index: int) -> u64 {
	return u64(i64(i32(le32(code, index))))
}

@(private = "file")
has_bytes :: #force_inline proc "contextless" (code: Code, index: int, bytes: string) -> bool {
	return string(code[index:][:len(bytes)]) == bytes
}

@(private = "file")
find_in_arm64 :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entry: u64, code: Code) -> u64 {
	if code[0x1b] != 0x58 || code[0x2f] != 0 {
		return max(u64)
	}
	entry_address := elf_offset_to_address(object, entry)
	main_address := u64(le32(code, 0x30))
	if entry_address == max(u64) || main_address >> 16 != entry_address >> 16 {
		return max(u64)
	}
	return elf_address_to_offset(object, main_address)
}

@(private = "file")
find_in_thumb :: proc "contextless" (object: ^Elf_Object($A, $P, $S), code: Code) -> u64 {
	// GCC uses push and pop in newer versions, ldr and str in 4.5.
	index := 0
	if has_bytes(code, 0, "\xf0\x00\x0b\x4f\xf0\x00\x0e\x02\xbc\x6a\x46") {
		index = 0x27
	} else if has_bytes(code, 0, "\xf0\x00\x0b\x4f\xf0\x00\x0e\x5d\xf8\x04\x1b") {
		index = 0x2f
	} else {
		return max(u64)
	}
	offset := elf_address_to_offset(object, u64(le32(code, index) &~ 1))
	return offset if offset < util.rz_buf_size(object.b) else max(u64)
}

@(private = "file")
find_in_arm :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entry: u64, code: Code) -> u64 {
	if elf_is_thumb_address(entry) {
		return find_in_thumb(object, code)
	}
	if has_bytes(code, 0, "\x00\xb0\xa0\xe3\x00\xe0\xa0\xe3") {
		return elf_address_to_offset(object, u64(le32(code, 0x34) &~ 1))
	}
	if has_bytes(code, 0, "\x24\xc0\x9f\xe5\x00\xb0\xa0\xe3") {
		return elf_address_to_offset(object, u64(le32(code, 0x30) &~ 1))
	}
	return max(u64)
}

// The start code loads the arguments of __libc_start_main from the GOT, main is the first:
//     lw a0, offset(gp)
// Returns 0 if this instruction or the GOT is missing.
@(private = "file")
find_in_mips :: proc "contextless" (object: ^Elf_Object($A, $P, $S), code: Code) -> u64 {
	GP_OFFSET :: 0x7ff0

	if !has_bytes(code, 0, "\x21\x00\xe0\x03\x01\x00\x11\x04") {
		return max(u64)
	}
	got, ok := elf_find_dynamic(object, DT_PLTGOT)
	if !ok {
		return 0
	}
	gp := elf_address_to_offset(object, got) + GP_OFFSET
	for i := 0; i < CODE_SIZE; i += 4 {
		instruction := le32(code, i)
		if instruction & 0xffff0000 == 0x8f840000 {
			distance := u64(i64(i16(u16(instruction))))
			util.rz_buf_read_at(object.b, gp + distance, raw_data(code[:]), 4)
			return elf_address_to_offset(object, u64(le32(code, 0)))
		}
	}
	return 0
}

// The first instruction is a call of main.
@(private = "file")
find_in_x86_call :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entry: u64, code: Code) -> u64 {
	CALL_SIZE :: 5

	if code[0] != 0xe8 && !has_bytes(code, 5, "\x50\xe8\x00\x00\x00\x00\xb8\x01\x00\x00\x00\x53") {
		return max(u64)
	}
	return elf_address_to_offset(object, elf_offset_to_address(object, entry + CALL_SIZE) + signed32(code, 1))
}

@(private = "file")
find_in_x86_pie :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entry: u64, code: Code) -> u64 {
	if code[0] == 0x48 && code[0x1e] == 0x8d && code[0x11] == 0xe8 {
		address := elf_offset_to_address(object, u64(le32(code, 0x30)))
		if address >> 16 == elf_offset_to_address(object, entry) >> 16 {
			return address
		}
	}
	if code[0x1d] == 0x48 && code[0x1e] == 0x8b && has_bytes(code, 0, "\x31\xed\x49\x89") {
		// The entry of the GOT for main, which is relative to the next instruction.
		pointer: [4]u8
		if util.rz_buf_read_at(object.b, entry + 0x24 + u64(le32(code, 0x20)), raw_data(pointer[:]), 4) == -1 {
			return 0
		}
		base := u64(object.ehdr.e_entry) &~ 0xffff
		if object.segments != nil {
			base = elf_base_address(object, nil)
		}
		return base + u64(transmute(u32le)pointer)
	}
	return max(u64)
}

@(private = "file")
find_in_x86_non_pie :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entry: u64, code: Code) -> u64 {
	when size_of(A) == 8 {
		// OpenBSD
		if has_bytes(code, 0, "\x49\x89\xd9") && code[156] == 0xe8 {
			return u64(le32(code, 157)) + entry + 156 + 5
		}
		// mov rdi, main
		if has_bytes(code, 29, "\x48\xc7\xc7") {
			return elf_address_to_offset(object, u64(le32(code, 32)))
		}
	} else {
		// push main
		if code[23] == 0x68 {
			return elf_address_to_offset(object, u64(le32(code, 24)))
		}
	}
	return max(u64)
}

@(private = "file")
find_in_x86_64_pie :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entry: u64, code: Code) -> u64 {
	INSTRUCTION_SIZE :: 7

	// The offset of the instruction which loads main depends on the start code.
	index := 29
	if has_bytes(code, 0, "\xf3\x0f\x1e\xfa") {
		// endbr64
		index = 24 if has_bytes(code, 19, "\x45\x31\xc0\x31\xc9") else 33
	}
	if code[index] != 0x48 {
		return max(u64)
	}
	switch code[index + 1] {
	case 0x8d:
		// lea rdi, [rip + distance]
		address := elf_offset_to_address(object, entry)
		if address == max(u64) {
			return max(u64)
		}
		return elf_address_to_offset(object, address + u64(index) + signed32(code, index + 3) + INSTRUCTION_SIZE)
	case 0xc7:
		// mov rdi, main
		return elf_address_to_offset(object, u64(le32(code, index + 3)))
	}
	return max(u64)
}

@(private = "file")
find_in_v850 :: proc "contextless" (object: ^Elf_Object($A, $P, $S), entry: u64, code: Code) -> u64 {
	index := 0
	if has_bytes(code, 0, "\x20\xa6\xff\x00\x35\x06\xff\xff\x00\x00") {
		// movea 0xff, r0, r20; mov 0xffff, r21
		index = 0x64
	} else if has_bytes(code, 0, "\x20\xa6\xff\x00\x00\xa8") {
		// movea 0xff, r0, r20; mov r0, r21
		index = 0x4e
	} else {
		return max(u64)
	}
	address := elf_offset_to_address(object, entry) + u64(index) - 2 + u64(le16(code, index))
	return elf_address_to_offset(object, address &~ 1)
}

@(private = "file")
find_in_symbols :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	for &symbol in elf_symbols_of(object) {
		if util.strcmp(symbol.name, "main") == 0 {
			return symbol.paddr if symbol.paddr != max(u64) else symbol.vaddr
		}
	}
	return max(u64)
}

// The offset of main, or max(u64) if it is unknown. All architectures are tried, because the
// patterns are specific enough. Some of them return 0 if they match, but have no main.
elf_main_offset :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	entry := elf_entry_offset(object)
	if entry == max(u64) || entry > object.size || entry + CODE_SIZE > object.size {
		return max(u64)
	}
	storage: [CODE_SIZE]u8
	code := &storage
	if util.rz_buf_read_at(object.b, entry, raw_data(code[:]), CODE_SIZE) < 0 {
		return max(u64)
	}
	offset := find_in_arm64(object, entry, code)
	if offset == max(u64) {
		offset = find_in_arm(object, entry, code)
	}
	if offset == max(u64) {
		offset = find_in_mips(object, code)
	}
	if offset == max(u64) {
		offset = find_in_x86_call(object, entry, code)
	}
	if offset == max(u64) {
		offset = find_in_x86_pie(object, entry, code)
	}
	if offset == max(u64) {
		offset = find_in_x86_non_pie(object, entry, code)
	}
	if offset == max(u64) {
		offset = find_in_x86_64_pie(object, entry, code)
	}
	if offset == max(u64) {
		offset = find_in_v850(object, entry, code)
	}
	return offset if offset != max(u64) else find_in_symbols(object)
}
