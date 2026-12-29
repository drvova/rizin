// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Replaces the instruction at the current offset by a named variant of it.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

// What to write for an operation, whatever the current instruction is.
@(private = "file")
Fixed_Patch :: struct {
	operation: string,
	hexpairs:  cstring,
	// Used if there are no hexpairs
	assembly:  cstring,
}

@(rodata, private = "file")
DALVIK_PATCHES := [?]Fixed_Patch {
	{operation = "nop", hexpairs = "0000"},
	{operation = "ret2", hexpairs = "12200f00"}, // mov v0, 2; ret v0
	{operation = "jinf", hexpairs = "2800"},
	{operation = "ret1", hexpairs = "12100f00"}, // mov v0, 1; ret v0
	{operation = "ret0", hexpairs = "12000f00"}, // mov v0, 0; ret v0
}

@(rodata, private = "file")
ARM64_PATCHES := [?]Fixed_Patch {
	{operation = "nop", hexpairs = "1f2003d5"},
	{operation = "ret", hexpairs = "c0035fd6"},
	{operation = "trap", hexpairs = "000020d4"},
	{operation = "jinf", hexpairs = "00000014"},
	{operation = "ret1", assembly = "mov x0, 1,,ret"},
	{operation = "ret0", assembly = "mov x0, 0,,ret"},
	{operation = "retn", assembly = "mov x0, -1,,ret"},
}

@(rodata, private = "file")
ARM_PATCHES := [?]Fixed_Patch {
	{operation = "jinf", hexpairs = "feffffea"},
	{operation = "trap", hexpairs = "fedeffe7"},
	{operation = "ret1", hexpairs = "0100b0e31eff2fe1"}, // movs r0, 1; bx lr
	{operation = "ret0", hexpairs = "0000a0e31eff2fe1"}, // mov r0, 0; bx lr
	{operation = "retn", hexpairs = "ff00a0e31eff2fe1"}, // mov r0, 0xff; bx lr
}

@(rodata, private = "file")
THUMB_PATCHES := [?]Fixed_Patch {
	{operation = "jinf", hexpairs = "fee7"},
	{operation = "trap", hexpairs = "bebe"},
	{operation = "ret1", hexpairs = "01207047"}, // movs r0, 1; bx lr
	{operation = "ret0", hexpairs = "00207047"}, // movs r0, 0; bx lr
	{operation = "retn", hexpairs = "ff207047"}, // movs r0, 0xff; bx lr
}

@(rodata, private = "file")
X86_PATCHES := [?]Fixed_Patch {
	{operation = "trap", hexpairs = "cc"},
	{operation = "jinf", hexpairs = "ebfe"},
	{operation = "ret1", hexpairs = "c20100"},
	{operation = "ret0", hexpairs = "c20000"},
	{operation = "retn", hexpairs = "c2ffff"},
}

@(private = "file")
log_error :: proc "contextless" (message: cstring) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: hack: %s\n", message)
}

@(private = "file")
fail_unknown :: proc "contextless" (kind, operation: cstring) -> bool {
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: hack: %s operation '%s'\n", kind, operation)
	return false
}

@(private = "file")
write_fixed :: proc "contextless" (core: ^Core, patches: []Fixed_Patch, operation: string) -> bool {
	for &patch in patches {
		if patch.operation != operation {
			continue
		}
		if util.str_is_empty(patch.hexpairs) {
			rz_core_write_assembly(core, core.offset, patch.assembly)
		} else {
			rz_core_write_hexpair(core, core.offset, patch.hexpairs)
		}
		return true
	}
	return false
}

@(private = "file")
write_repeated :: proc "contextless" (core: ^Core, pair: string, count: int) -> bool {
	pairs := ([^]u8)(util.calloc(1, c.size_t(count * len(pair) + 1)))
	if pairs == nil {
		return false
	}
	defer util.free(pairs)
	for index in 0 ..< count {
		copy(pairs[index * len(pair):][:len(pair)], pair)
	}
	rz_core_write_hexpair(core, core.offset, cstring(pairs))
	return true
}

@(private = "file")
write_byte :: proc "contextless" (core: ^Core, addr: u64, value: u8, prefix := cstring("")) {
	pairs: [8]u8
	util.snprintf(raw_data(&pairs), len(pairs), "%s%02x", prefix, c.int(value))
	rz_core_write_hexpair(core, addr, cstring(raw_data(&pairs)))
}

@(private = "file")
patch_arm_nop :: proc "contextless" (core: ^Core, is_thumb: bool, size: int) -> bool {
	nop := "00bf" if is_thumb else "0000a0e1"
	nop_size := len(nop) / 2
	if size % nop_size != 0 {
		log_error("invalid nopcode size")
		return false
	}
	return write_repeated(core, nop, size / nop_size)
}

// The high byte of the conditional Thumb jump for the operation, 0 if the current one is
// not a jump which can be changed.
@(private = "file")
thumb_jump :: proc "contextless" (operation: string, current: u8) -> u8 {
	CBZ_LOW :: 0xb1
	CBZ_HIGH :: 0xb3
	CBNZ_LOW :: 0xb9
	CBNZ_HIGH :: 0xbb
	BEQ :: 0xd0
	BNE :: 0xd1
	B :: 0xe0
	switch operation {
	case "jz":
		switch current {
		case CBNZ_LOW:
			return CBZ_LOW
		case CBNZ_HIGH:
			return CBZ_HIGH
		case BNE:
			return BEQ
		}
	case "jnz":
		switch current {
		case CBZ_LOW:
			return CBNZ_LOW
		case CBZ_HIGH:
			return CBNZ_HIGH
		case BEQ:
			return BNE
		}
	case "nocj":
		switch current {
		case CBZ_LOW, CBZ_HIGH, CBNZ_LOW, CBNZ_HIGH, BEQ, BNE:
			return B
		}
	}
	return 0
}

@(private = "file")
patch_thumb_jump :: proc "contextless" (core: ^Core, operation: string) -> bool {
	jump := thumb_jump(operation, loaded_block(core)[1])
	if jump == 0 {
		log_error("current opcode is not conditional" if operation == "jz" else "Current opcode is not conditional")
		return false
	}
	write_byte(core, core.offset + 1, jump)
	return true
}

@(private = "file")
patch_arm :: proc "contextless" (core: ^Core, operation: string, size: int) -> bool {
	is_thumb := bool(arch.rz_asm_is_bits(core.rasm, 16))
	switch operation {
	case "nop":
		return patch_arm_nop(core, is_thumb, size)
	case "jz", "jnz", "nocj":
		if is_thumb {
			return patch_thumb_jump(core, operation)
		}
		switch operation {
		case "jz":
			log_error("ARM jz hack not supported")
		case "jnz":
			log_error("ARM jnz hack not supported")
		case "nocj":
			log_error("ARM un-cjmp hack not supported")
		}
		return false
	case "recj":
		log_error("please, use jnz or jz")
		return false
	}
	if !write_fixed(core, THUMB_PATCHES[:] if is_thumb else ARM_PATCHES[:], operation) {
		log_error("invalid operation")
		return false
	}
	return true
}

@(private = "file")
patch_x86_jump :: proc "contextless" (core: ^Core, operation: string) -> bool {
	JZ :: 0x74
	JNZ :: 0x75
	first, second := loaded_block(core)[0], loaded_block(core)[1]
	is_short := first >= 0x70 && first <= 0x7f
	is_near := first == 0x0f && second >= 0x80 && second <= 0x8f
	switch {
	case operation == "jz" && first == JNZ:
		write_byte(core, core.offset, JZ)
	case operation == "jnz" && first == JZ:
		write_byte(core, core.offset, JNZ)
	case operation == "nocj" && is_near:
		rz_core_write_hexpair(core, core.offset, "90e9")
	case operation == "nocj" && is_short:
		rz_core_write_hexpair(core, core.offset, "eb")
	// The lowest bit negates the condition
	case operation == "recj" && is_short:
		write_byte(core, core.offset, first ~ 1)
	case operation == "recj" && is_near:
		write_byte(core, core.offset, second ~ 1, "0f")
	case operation == "recj":
		log_error("invalid conditional jump opcode")
		return false
	case:
		log_error("current opcode is not conditional")
		return false
	}
	return true
}

@(private = "file")
patch_x86 :: proc "contextless" (core: ^Core, name: cstring, size: int) -> bool {
	operation := string(name)
	switch operation {
	case "nop":
		return write_repeated(core, "90", size)
	case "jz", "jnz", "nocj", "recj":
		return patch_x86_jump(core, operation)
	}
	return write_fixed(core, X86_PATCHES[:], operation) || fail_unknown("invalid", name)
}

// Writes the instructions for the operation at the current offset. The operations depend
// on the architecture.
@(export)
rz_core_hack :: proc "c" (core: ^Core, operation: cstring) -> c.bool {
	is_x86 := arch.rz_asm_is_arch(core.rasm, "x86")
	is_dalvik := !is_x86 && arch.rz_asm_is_arch(core.rasm, "dalvik")
	if !is_x86 && !is_dalvik && !arch.rz_asm_is_arch(core.rasm, "arm") {
		return false
	}

	instruction: arch.Analysis_Op
	arch.rz_analysis_op_init(&instruction)
	defer arch.rz_analysis_op_fini(&instruction)
	if arch.rz_analysis_op(
		   core.analysis,
		   &instruction,
		   core.offset,
		   loaded_block(core),
		   u64(core.blocksize),
		   arch.OP_MASK_BASIC,
	   ) <
	   1 {
		log_error("analysis op fail")
		return false
	}

	size := int(instruction.size)
	name := string(operation)
	switch {
	case is_x86:
		return patch_x86(core, operation, size)
	case is_dalvik:
		return write_fixed(core, DALVIK_PATCHES[:], name) || fail_unknown("unsupported", operation)
	case bool(arch.rz_asm_is_bits(core.rasm, 64)):
		return write_fixed(core, ARM64_PATCHES[:], name) || fail_unknown("invalid", operation)
	}
	return patch_arm(core, name, size)
}
