// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the block after an operation on its bytes, without writing it.
package rz_core

import "core:c"
import util "rz:util/odin"

// Uses the clipboard if there is no operand. Reports hexadecimal digits which are not usable.
@(private = "file")
print_transformed :: proc "contextless" (core: ^Core, operation: Write_Operation, operand: cstring) -> Command_Status {
	operands: [^]u8
	operand_count: c.size_t
	defer util.free(operands)
	if operand != nil {
		operands = ([^]u8)(util.malloc((c.size_t(len(operand)) + 1) / 2))
		if operands == nil {
			return .Error
		}
		size := util.rz_hex_str2bin(([^]u8)(operand), operands)
		if size == 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: \"%s\" is not a string of hexadecimal digits\n",
				operand,
			)
			return .Error
		}
		// An odd number of digits gives the negative number of bytes
		operand_count = c.size_t(abs(size))
	}
	size: c.size_t
	bytes := rz_core_transform_op(core, core.offset, operation, operands, operand_count, &size)
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	if size == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: no data at 0x%llx\n", core.offset)
		return .Error
	}
	rz_core_print_hexdump(core, core.offset, bytes, c.int(size), 16, 1, 1)
	return .Ok
}

@(export)
rz_print_operation_2swap_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Byte_Swap_2, nil)
}

@(export)
rz_print_operation_4swap_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Byte_Swap_4, nil)
}

@(export)
rz_print_operation_8swap_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Byte_Swap_8, nil)
}

@(export)
rz_print_operation_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Add, argv[1])
}

@(export)
rz_print_operation_and_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .And, argv[1])
}

@(export)
rz_print_operation_div_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Div, argv[1])
}

@(export)
rz_print_operation_shl_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Shift_Left, argv[1])
}

@(export)
rz_print_operation_mul_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Mul, argv[1])
}

@(export)
rz_print_operation_or_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Or, argv[1])
}

@(export)
rz_print_operation_shr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Shift_Right, argv[1])
}

@(export)
rz_print_operation_sub_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Sub, argv[1])
}

@(export)
rz_print_operation_xor_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_transformed(core, .Xor, argv[1])
}
