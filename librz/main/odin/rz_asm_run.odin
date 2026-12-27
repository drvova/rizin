// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The tasks of rz-asm on one input.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import arch "rz:arch/odin"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
stack_operation_name :: proc "contextless" (operation: arch.Analysis_Stack_Op) -> cstring {
	#partial switch operation {
	case .Null:
		return "null"
	case .Nop:
		return "nop"
	case .Get:
		return "get"
	case .Set:
		return "set"
	}
	return "unknown"
}

@(private = "file")
print_analysis :: proc "contextless" (op: ^arch.Analysis_Op, address: u64, code: []u8, writer: ^util.Pj) {
	INVALID :: max(u64)
	stack_operation := stack_operation_name(op.stackop)
	type := arch.rz_analysis_optype_to_string(c.int(op.type))
	esil := cstring(util.rz_strbuf_get(&op.esil))
	bytes := cstring(util.rz_hex_bin2strdup(raw_data(code), min(c.int(len(code)), op.size)))
	defer util.free(rawptr(bytes))
	if writer != nil {
		util.pj_o(writer)
		util.pj_kn(writer, "opcode", address)
		util.pj_ks(writer, "bytes", bytes)
		util.pj_ks(writer, "type", type)
		if op.jump != INVALID {
			util.pj_kn(writer, "jump", op.jump)
		}
		if op.fail != INVALID {
			util.pj_kn(writer, "fail", op.fail)
		}
		if op.val != INVALID {
			util.pj_kn(writer, "val", op.val)
		}
		if u64(op.ptr) != INVALID {
			util.pj_kn(writer, "ptr", u64(op.ptr))
		}
		util.pj_ks(writer, "stackop", stack_operation)
		util.pj_ks(writer, "esil", esil)
		util.pj_kN(writer, "stackptr", op.stackptr)
		util.pj_end(writer)
		return
	}
	libc.printf("offset:   0x%08llx\n", address)
	libc.printf("bytes:    %s\n", bytes)
	libc.printf("type:     %s\n", type)
	if op.jump != INVALID {
		libc.printf("jump:     0x%08llx\n", op.jump)
	}
	if op.fail != INVALID {
		libc.printf("fail:     0x%08llx\n", op.fail)
	}
	if op.val != INVALID {
		libc.printf("value:    0x%08llx\n", op.val)
	}
	libc.printf("stackop:  %s\n", stack_operation)
	libc.printf("esil:     %s\n", esil)
	libc.printf("stackptr: %lld\n", op.stackptr)
	libc.printf("\n")
}

// Prints what the analysis knows about each instruction. Returns the size of the
// instructions.
@(private = "file")
analyze :: proc "contextless" (tool: ^Asm_Tool, code: []u8) -> c.int {
	writer: ^util.Pj
	if tool.use_json {
		writer = util.pj_new()
		if writer == nil {
			return 0
		}
		util.pj_a(writer)
	}
	size := 0
	for size < len(code) {
		address := tool.address + u64(size)
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		rest := code[size:]
		result := arch.rz_analysis_op(
			tool.analysis,
			&op,
			address,
			raw_data(rest),
			u64(len(rest)),
			arch.OP_MASK_BASIC | arch.OP_MASK_ESIL,
		)
		if result < 1 {
			libc.fprintf(libc.stderr, "Error analyzing instruction at 0x%08llx\n", address)
			break
		}
		if op.size < 1 {
			if writer == nil {
				libc.fprintf(libc.stderr, "Invalid\n")
				break
			}
			bytes := cstring(util.rz_hex_bin2strdup(raw_data(code), c.int(size)))
			util.pj_o(writer)
			util.pj_ks(writer, "bytes", bytes if bytes != nil else "")
			util.pj_ks(writer, "type", "Invalid")
			util.pj_end(writer)
			util.free(rawptr(bytes))
			break
		}
		print_analysis(&op, address, rest, writer)
		size += int(op.size)
	}
	if writer != nil {
		util.pj_end(writer)
		libc.printf("%s\n", util.pj_string(writer))
		util.pj_free(writer)
	}
	return c.int(size)
}

@(private = "file")
print_and_check_il :: proc "contextless" (tool: ^Asm_Tool, op: ^arch.Analysis_Op) -> bool {
	effect := (^il.Effect)(op.il_op)
	if op.size < 1 || effect == nil {
		libc.fprintf(libc.stderr, "Invalid instruction of lifting not implemented.\n")
		return false
	}
	vm := arch.rz_analysis_il_vm_new(tool.analysis, nil)
	if vm == nil {
		libc.fprintf(libc.stderr, "Failed to initialize IL VM for this architecture.\n")
		return false
	}
	defer arch.rz_analysis_il_vm_free(vm)
	validation := il.rz_il_validate_global_context_new_from_vm(vm.vm)
	if validation == nil {
		libc.fprintf(libc.stderr, "Failed to derive context from IL VM.\n")
		return false
	}
	defer il.rz_il_validate_global_context_free(validation)

	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	il.rz_il_op_effect_stringify(effect, &text, false)
	libc.printf("%s\n", util.rz_strbuf_get(&text))
	// It has to appear before the report.
	libc.fflush(libc.stdout)
	util.rz_strbuf_fini(&text)

	report: cstring
	is_valid := il.rz_il_validate_effect(effect, validation, nil, nil, &report)
	if !is_valid {
		libc.fprintf(libc.stderr, "IL Validation failed%c\n", c.int('.' if report == nil else ':'))
	}
	if report != nil {
		libc.fprintf(libc.stderr, "%s\n", report)
		util.free(rawptr(report))
	}
	return bool(is_valid)
}

// Prints the lifted instructions. Returns their size, or 0 if one of them is invalid.
@(private = "file")
show_il :: proc "contextless" (tool: ^Asm_Tool, code: []u8) -> c.int {
	size := 0
	for size < len(code) {
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		rest := code[size:]
		if arch.rz_analysis_op(
			   tool.analysis,
			   &op,
			   tool.address + u64(size),
			   raw_data(rest),
			   u64(len(rest)),
			   arch.OP_MASK_IL,
		   ) <=
		   0 {
			libc.fprintf(libc.stderr, "Invalid\n")
			return 0
		}
		if !print_and_check_il(tool, &op) {
			return 0
		}
		size += int(op.size)
	}
	return c.int(size)
}

// Prints the ESIL expressions up to the first invalid instruction. Returns the size of
// the instructions.
@(private = "file")
show_esil :: proc "contextless" (tool: ^Asm_Tool, code: []u8) -> c.int {
	size := 0
	for size < len(code) {
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		rest := code[size:]
		if arch.rz_analysis_op(
			   tool.analysis,
			   &op,
			   tool.address + u64(size),
			   raw_data(rest),
			   u64(len(rest)),
			   arch.OP_MASK_ESIL,
		   ) >
		   0 {
			libc.printf("%s\n", util.rz_strbuf_get(&op.esil))
		}
		if op.size < 1 {
			libc.fprintf(libc.stderr, "Invalid\n")
			break
		}
		size += int(op.size)
	}
	return c.int(size)
}

@(private = "file")
disassemble_with_bytes :: proc "contextless" (tool: ^Asm_Tool, code: []u8) -> c.int {
	size := 0
	arch.rz_asm_set_pc(tool.assembler, tool.address)
	for size < len(code) {
		op: arch.Asm_Op
		defer arch.rz_asm_op_fini(&op)
		rest := code[size:]
		result := arch.rz_asm_disassemble(tool.assembler, &op, raw_data(rest), c.int(len(rest)))
		if result == -1 || op.size < 1 {
			op.size = 1
			arch.rz_asm_op_set_asm(&op, "invalid")
		}
		bytes := arch.rz_asm_op_get_hex(&op)
		libc.printf(
			"0x%08llx  %2d %24s  %s\n",
			arch.rz_asm_get_pc(tool.assembler),
			op.size,
			bytes,
			arch.rz_asm_op_get_asm(&op),
		)
		util.free(rawptr(bytes))
		size += int(op.size)
		arch.rz_asm_set_pc(tool.assembler, tool.address + u64(size))
	}
	return c.int(size)
}

@(private = "file")
disassemble :: proc "contextless" (tool: ^Asm_Tool, code: []u8) -> c.int {
	arch.rz_asm_set_pc(tool.assembler, tool.address)
	result := arch.rz_asm_mdisassemble(tool.assembler, raw_data(code), c.int(len(code)))
	if result == nil {
		return 0
	}
	defer arch.rz_asm_code_free(result)
	libc.printf("%s", result.assembly)
	return result.len
}

// Prints the digits as the text of a string in C, with 40 bytes in each line.
@(private = "file")
print_as_c_code :: proc "contextless" (digits: string) {
	libc.printf("\"")
	for i := 0; i + 1 < len(digits); i += 2 {
		if i > 0 && i % 40 == 0 {
			libc.printf("\" \\\n\"")
		}
		libc.printf("\\x%c%c", c.int(digits[i]), c.int(digits[i + 1]))
	}
	libc.printf("\"\n")
}

// Prints 8 words of 32 bits in each line. Zeros fill the last word.
@(private = "file")
print_as_dwords :: proc "contextless" (code: []u8) {
	for i := 0; i < len(code); i += size_of(u32) {
		dword: u32
		copy((^[4]u8)(&dword)[:], code[i:])
		libc.printf("0x%08x ", dword)
		if i / size_of(u32) % 8 == 7 || i + size_of(u32) >= len(code) {
			libc.printf("\n")
		}
	}
}

@(private = "file")
print_as_bits :: proc "contextless" (code: [^]u8, count: c.int) {
	for i in 0 ..< count {
		libc.printf("%c", c.int('1' if code[i / 8] & (1 << uint(i % 8)) != 0 else '0'))
	}
	libc.printf("\n")
}

// Returns the length of the code, in bits for architectures of 1 bit.
@(private = "file")
assemble :: proc "contextless" (tool: ^Asm_Tool, source: cstring) -> c.int {
	arch.rz_asm_set_pc(tool.assembler, tool.address)
	result := arch.rz_asm_rasm_assemble(tool.assembler, source, tool.use_spp)
	if result == nil {
		return 0
	}
	defer arch.rz_asm_code_free(result)
	if result.len <= 0 {
		return result.len
	}
	switch {
	case tool.is_binary:
		if posix.write(posix.STDOUT_FILENO, result.bytes, c.size_t(result.len)) != int(result.len) {
			libc.fprintf(libc.stderr, "Failed to write buffer\n")
			return 0
		}
	case bool(arch.rz_asm_is_bits(tool.assembler, 1)):
		print_as_bits(result.bytes, result.len)
	case tool.use_dwords:
		print_as_dwords(result.bytes[:result.len])
	case:
		digits := arch.rz_asm_code_get_hex(result)
		if digits == nil {
			break
		}
		if tool.use_c_code {
			print_as_c_code(string(digits))
		} else {
			libc.printf("%s\n", digits)
		}
		util.free(rawptr(digits))
	}
	return result.len
}

@(private = "file")
run_on_code :: proc "contextless" (tool: ^Asm_Tool, code: []u8) -> c.int {
	switch tool.task {
	case .Assemble:
	case .Analyze:
		return analyze(tool, code)
	case .Disassemble:
		return disassemble(tool, code)
	case .Disassemble_With_Bytes:
		return disassemble_with_bytes(tool, code)
	case .Show_Esil:
		return show_esil(tool, code)
	case .Show_IL:
		return show_il(tool, code)
	}
	return 0
}

// Runs the task on the input, which is terminated and has length bytes. Returns the size
// of the code, or 0 if there is none.
asm_run_task :: proc "contextless" (tool: ^Asm_Tool, input: cstring, length: c.int) -> c.int {
	if tool.task == .Assemble {
		return assemble(tool, input)
	}
	if tool.is_binary && tool.task != .Analyze {
		is_bits := arch.rz_asm_is_bits(tool.assembler, 1)
		return run_on_code(tool, ([^]u8)(input)[:length / 8 if is_bits else length])
	}
	code := ([^]u8)(util.malloc(len(input) / 2 + 1))
	if code == nil {
		return 0
	}
	defer util.free(code)
	// The length is negative for an odd number of digits.
	return run_on_code(tool, code[:abs(util.rz_hex_str2bin(([^]u8)(input), code))])
}
