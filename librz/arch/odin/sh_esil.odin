// SPDX-FileCopyrightText: 2010-2013 eloi <limited-entropy.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of the SuperH, which is part of the table of the instructions.
package rz_arch

import "core:c"
import util "rz:util/odin"

// The SuperH-3 has no SGR.
@(private = "file")
TRAPA_SH3 :: "sr,ssr,=,pc,spc,=,0x70000000,sr,|=,0x100,vbr,+,pc,="

// Appends template with its placeholders replaced:
//   %1, %2  the register of the first or second operand
//   %i      the immediate, or the displacement in bytes
//   %a      target
@(private = "file")
append_template :: proc "contextless" (
	output: ^util.String_Buffer,
	template: string,
	instruction: ^Sh_Instruction,
	target: u64,
) {
	start: int
	for i := 0; i < len(template); i += 1 {
		if template[i] != '%' {
			continue
		}
		util.rz_strbuf_append_n(output, raw_data(template[start:]), c.size_t(i - start))
		i += 1
		start = i + 1
		switch template[i] {
		case '1':
			util.rz_strbuf_append(output, sh_register_names[instruction.operands[0].register])
		case '2':
			util.rz_strbuf_append(output, sh_register_names[instruction.operands[1].register])
		case 'i':
			util.rz_strbuf_appendf(output, "0x%x", c.uint(immediate(instruction)))
		case 'a':
			util.rz_strbuf_appendf(output, "0x%llx", target)
		}
	}
	util.rz_strbuf_append_n(output, raw_data(template[start:]), c.size_t(len(template[start:])))
}

@(private = "file")
immediate :: proc "contextless" (instruction: ^Sh_Instruction) -> u32 {
	for operand in instruction.operands {
		#partial switch operand.mode {
		case .Displacement, .Gbr_Displacement:
			return u32(operand.value) * u32(sh_bytes[instruction.definition.size])
		case .Unsigned_Immediate, .Signed_Immediate:
			return u32(u8(operand.value))
		}
	}
	return 0
}

// target is the address which a branch goes to or an operand relative to PC
// refers to.
sh_append_esil :: proc "contextless" (
	output: ^util.String_Buffer,
	instruction: ^Sh_Instruction,
	target: u64,
	cpu: Sh_Cpu,
) {
	definition := instruction.definition
	template := string(definition.esil)
	if definition.operation == .Trapa && cpu == .Sh3 {
		template = TRAPA_SH3
	}
	operands := &instruction.operands
	if definition.operation != .Mov {
		append_template(output, template, instruction, target)
		return
	}
	bytes := c.int(sh_bytes[definition.size])
	is_same := operands[0].register == operands[1].register
	if operands[1].mode == .Pre_Decrement && is_same {
		// The value before the decrement is stored.
		name := sh_register_names[operands[0].register]
		util.rz_strbuf_appendf(output, "%s,NUM,%d,%s,-=,%s,=[%d]", name, bytes, name, name, bytes)
		return
	}
	append_template(output, template, instruction, target)
	if operands[0].mode == .Post_Increment && !is_same {
		// Otherwise the loaded value replaces the incremented address.
		util.rz_strbuf_appendf(output, ",%d,%s,+=", bytes, sh_register_names[operands[0].register])
	}
}
