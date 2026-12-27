// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands wo, which change the bytes of the block.
package rz_core

import "core:c"
import crypto "rz:crypto/odin"
import util "rz:util/odin"

@(private = "file")
swap_bytes :: proc "contextless" (core: ^Core, operation: Write_Operation) -> Command_Status {
	return data_status(bool(rz_core_write_block_op_at(core, core.offset, operation, nil, 0)))
}

@(export)
rz_write_op_2byteswap_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return swap_bytes(core, .Byte_Swap_2)
}

@(export)
rz_write_op_4byteswap_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return swap_bytes(core, .Byte_Swap_4)
}

@(export)
rz_write_op_8byteswap_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return swap_bytes(core, .Byte_Swap_8)
}

@(private = "file")
apply_operands :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	operation: Write_Operation,
) -> Command_Status {
	if !util.precondition(argc > 1) {
		return .Wrong_Args
	}
	operands := write_hex_argument(argv[1])
	if operands == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot convert '%s' to hex data.\n", argv[1])
		return .Error
	}
	defer util.free(raw_data(operands))
	return data_status(
		bool(rz_core_write_block_op_at(core, core.offset, operation, raw_data(operands), len(operands))),
	)
}

@(export)
rz_write_op_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return apply_operands(core, argc, argv, .Add)
}

@(export)
rz_write_op_sub_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return apply_operands(core, argc, argv, .Sub)
}

@(export)
rz_write_op_mul_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return apply_operands(core, argc, argv, .Mul)
}

@(export)
rz_write_op_div_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return apply_operands(core, argc, argv, .Div)
}

@(export)
rz_write_op_xor_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return apply_operands(core, argc, argv, .Xor)
}

@(export)
rz_write_op_and_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return apply_operands(core, argc, argv, .And)
}

@(export)
rz_write_op_or_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return apply_operands(core, argc, argv, .Or)
}

@(export)
rz_write_op_shl_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return apply_operands(core, argc, argv, .Shift_Left)
}

@(export)
rz_write_op_shr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return apply_operands(core, argc, argv, .Shift_Right)
}

// Mirrors RZ_CRYPTO_DIR_*.
@(private = "file")
Direction :: enum c.int {
	Encrypt,
	Decrypt,
}

// text is either "s:" with a string or hexadecimal digits.
@(private = "file")
set_key :: proc "contextless" (core: ^Core, algorithm, text: cstring, direction: Direction) -> bool {
	is_string := bool(util.rz_str_startswith(text, "s:"))
	key := ([^]u8)(util.rz_str_dup(cstring(([^]u8)(text)[2:]) if is_string else text))
	if key == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot allocate the key\n")
		return false
	}
	defer util.free(key)
	length := c.int(len(cstring(key))) if is_string else util.rz_hex_str2bin(([^]u8)(text), key)
	needs_key := algorithm != "base64" && algorithm != "base91" && algorithm != "punycode"
	if needs_key && length < 1 {
		kind: cstring = "Encryption" if direction == .Encrypt else "Decryption"
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: %s key not defined. Use -S [key]\n", kind)
		return false
	}
	crypto.rz_crypto_reset(core.crypto)
	if !crypto.rz_crypto_use(core.crypto, algorithm) {
		kind: cstring = "encryption" if direction == .Encrypt else "decryption"
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Unknown %s algorithm '%s'\n", kind, algorithm)
		return false
	}
	if !crypto.rz_crypto_set_key(core.crypto, key, length, 0, c.int(direction)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid key\n")
		return false
	}
	return true
}

// text has hexadecimal digits, or is the initialization vector itself.
@(private = "file")
set_initialization_vector :: proc "contextless" (core: ^Core, text: cstring) -> bool {
	data := write_hex_argument(text)
	defer util.free(raw_data(data))
	vector := data if data != nil else util.str_slice(text)
	if !crypto.rz_crypto_set_iv(core.crypto, raw_data(vector), c.int(len(vector))) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid IV.\n")
		return false
	}
	return true
}

@(private = "file")
transform_block :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	direction: Direction,
) -> Command_Status {
	if !set_key(core, argv[1], argv[2], direction) {
		return .Error
	}
	if argc > 3 && !set_initialization_vector(core, argv[3]) {
		return .Error
	}
	crypto.rz_crypto_update(core.crypto, core.block, c.int(core.blocksize))
	crypto.rz_crypto_final(core.crypto, nil, 0)
	size: c.int
	result := crypto.rz_crypto_get_output(core.crypto, &size)
	if result == nil {
		return .Error
	}
	is_written := rz_core_write_at(core, core.offset, result, size)
	if !is_written {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: rz_core_write_at failed at 0x%08llx\n",
			core.offset,
		)
	}
	util.rz_log(#procedure, #file, #line, .Warn, nil, "core: Written %d byte(s)\n", size)
	return data_status(bool(is_written))
}

@(export)
rz_write_op_encrypt_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return transform_block(core, argc, argv, .Encrypt)
}

@(export)
rz_write_op_decrypt_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return transform_block(core, argc, argv, .Decrypt)
}

@(export)
rz_write_op_sequence_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	from := util.rz_num_math_ut64(nil, argv[1])
	to := util.rz_num_math_ut64(nil, argv[2])
	step := util.rz_num_math_ut64(nil, argv[3])
	value_size := c.int(util.rz_num_math_ut64(nil, argv[4]))
	if step < 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid <step> value: %lld\n", step)
		return .Error
	}
	switch value_size {
	case 1, 2, 4, 8:
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid <value_size> value: %d\n", value_size)
		return .Error
	}
	limit := max(u64) >> u64(64 - 8 * value_size)
	if from > limit {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid <from> value: %lld\n", from)
		return .Error
	}
	if to > limit {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid <to> value: %lld\n", to)
		return .Error
	}
	return data_status(bool(rz_core_write_seq_at(core, core.offset, from, to, step, value_size)))
}
