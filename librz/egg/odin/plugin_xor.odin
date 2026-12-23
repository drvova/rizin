// SPDX-FileCopyrightText: 2011-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// based on @santitox patch
package rz_egg

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
DEFAULT_KEY :: "0xFF"

// Also the limit of the loop counter, which is one byte.
@(private = "file")
LENGTH_MAX :: 240

// Largest length for a push, which extends the sign of its operand.
@(private = "file")
PUSH_MAX :: 0x7f

// Decodes the bytes after it. rcx has their number and bl the key. The same code
// works for x86-32, where the prefix 0x48 is a "dec eax" that is made up for.
@(private = "file")
DECODER ::
	"\xe8\xff\xff\xff\xff" + // call $$+4
	"\xc0" + // ffc0 = inc eax (preserves the exact length in ecx)
	"\x5e" + // pop esi
	"\x48\x83\xc6\x0d" + // add rsi, 0x0d (dec eax; add esi, 0x0d on x86-32)
	// loop0:
	"\x30\x1e" + // xor [rsi], bl / xor [esi], bl
	"\x48\xff\xc6" + // inc rsi (dec eax; inc esi on x86-32)
	"\xe2\xf9" // loop loop0

@(private = "file")
get_key :: proc "contextless" (egg: ^Egg) -> (value: u8, ok: bool) {
	key := rz_egg_option_get(egg, "key")
	if util.str_is_empty(key) {
		util.free(rawptr(key))
		key = util.rz_str_dup(DEFAULT_KEY)
		libc.fprintf(libc.stderr, "XOR key not provided. Using (%s) as the key\n", key)
	}
	defer util.free(rawptr(key))
	number := util.rz_num_math_ut64(nil, key)
	value = u8(number)
	if number > 0xff {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "xor key wrapped to (%u)\n", c.uint(value))
	}
	if value == 0 {
		libc.fprintf(libc.stderr, "Invalid key (%s)\n", key)
		return
	}
	return value, true
}

@(private = "file")
build :: proc "c" (egg: ^Egg) -> ^util.Buffer {
	key, ok := get_key(egg)
	if !ok {
		return nil
	}
	if egg.arch != ARCH_X86 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "egg: xor encoder is only supported on x86\n")
		return nil
	}
	size := util.rz_buf_size(egg.bin)
	if size > LENGTH_MAX {
		libc.fprintf(libc.stderr, "shellcode is too long :(\n")
		return nil
	}
	if size == 0 {
		libc.fprintf(libc.stderr, "No shellcode found!\n")
		return nil
	}

	SETUP_MAX :: 7
	encoded: [SETUP_MAX + len(DECODER) + LENGTH_MAX]u8
	length := 0
	if size <= PUSH_MAX {
		// push size; pop ecx
		length += copy(encoded[length:], []u8{0x6a, u8(size), 0x59})
	} else {
		// xor ecx, ecx; mov cl, size
		length += copy(encoded[length:], []u8{0x31, 0xc9, 0xb1, u8(size)})
	}
	// push key; pop ebx
	length += copy(encoded[length:], []u8{0x6a, key, 0x5b})
	length += copy(encoded[length:], DECODER)

	code := encoded[length:][:size]
	// The buffer does not keep the address.
	if util.rz_buf_read_at(egg.bin, 0, ([^]u8)(rawptr(&encoded[length])), size) != i64(size) {
		return nil
	}
	for &value in code {
		value ~= key
		if value == 0 {
			libc.fprintf(libc.stderr, "This xor key generates null bytes. Try again.\n")
			return nil
		}
	}
	// Appending leaves the cursor at the end, unlike a buffer that is created with
	// the bytes.
	buffer := util.rz_buf_new_with_bytes(nil, 0)
	if buffer != nil {
		util.rz_buf_append_bytes(buffer, ([^]u8)(rawptr(&encoded)), u64(length) + size)
	}
	return buffer
}

@(export)
rz_egg_plugin_xor: Plugin = {
	name  = "xor",
	type  = PLUGIN_ENCODER,
	desc  = "xor encoder for shellcode",
	build = build,
}
