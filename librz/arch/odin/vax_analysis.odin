// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of DEC VAX-11.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The largest instruction without the table of a case instruction.
@(private = "file")
MAX_SIZE :: 56

@(private = "file")
archinfo :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align, .Can_Use_Pointers:
		return 1
	case .Max_Op_Size:
		return MAX_SIZE
	}
	return -1
}

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
REGISTER_PROFILE :: `=PC	pc
=SP	sp
=BP	fp
=A0	r0
=A1	r1
=A2	r2
=A3	r3
=R0	r0
gpr	r0	.32	0	0
gpr	r1	.32	4	0
gpr	r2	.32	8	0
gpr	r3	.32	12	0
gpr	r4	.32	16	0
gpr	r5	.32	20	0
gpr	r6	.32	24	0
gpr	r7	.32	28	0
gpr	r8	.32	32	0
gpr	r9	.32	36	0
gpr	r10	.32	40	0
gpr	r11	.32	44	0
gpr	ap	.32	48	0
gpr	fp	.32	52	0
gpr	sp	.32	56	0
gpr	pc	.32	60	0
gpr	psl	.32	64	0
flg	c	.1	512	0
flg	v	.1	513	0
flg	z	.1	514	0
flg	n	.1	515	0
`

// The first operand of a jump or call can be the address of a pointer to the
// destination, or of a table of them, whose contents are not known.
@(private = "file")
is_direct_target :: proc "contextless" (o: Vax_Operand) -> bool {
	#partial switch o.mode {
	case .Branch:
		return true
	case .Absolute, .Relative:
		return !o.is_indexed
	}
	return false
}

@(private = "file")
set_type :: proc "contextless" (op: ^Analysis_Op, i: ^Vax_Instruction, address: u64) {
	op.type = i.type
	op.family = i.family
	op.sign = c.bool(i.sign)
	if i.condition != .Al {
		op.cond = i.condition
	}
	if i.pushed != 0 {
		op.stackop = .Inc
		op.stackptr = i64(i.pushed)
	}
	if i.flow == .Next {
		return
	}
	next := address + u64(i.size)
	is_known := i.count > 0 && is_direct_target(i.operands[i.count - 1])
	if is_known && i.flow != .Stop {
		op.jump = i.operands[i.count - 1].target
	}
	switch i.flow {
	case .Next:
	case .Stop:
		op.eob = true
	case .Branch:
		op.fail = next
	case .Jump:
		op.eob = true
		if !is_known {
			op.type = OP_TYPE_UJMP
		}
	case .Call:
		op.fail = next
		if !is_known {
			op.type = OP_TYPE_UCALL
		}
	}
}

@(private = "file")
find_register :: proc "contextless" (analysis: ^Analysis, number: u8) -> ^regs.Item {
	return regs.rz_reg_get(analysis.reg, VAX_REGISTERS[number], c.int(regs.Register_Type.Any))
}

@(private = "file")
make_value :: proc "contextless" (analysis: ^Analysis, o: Vax_Operand, access: c.uint) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil {
		return nil
	}
	value.access = access
	switch o.mode {
	case .Literal, .Immediate:
		value.type = .Imm
		value.imm = i64(o.value)
	case .Register:
		value.type = .Reg
		value.reg = find_register(analysis, o.register)
	case .Register_Deferred,
	     .Autodecrement,
	     .Autoincrement,
	     .Autoincrement_Deferred,
	     .Displacement,
	     .Displacement_Deferred:
		value.type = .Mem
		value.reg = find_register(analysis, o.register)
		value.delta = o.displacement
		value.memref = c.int(o.size)
	case .Absolute, .Relative, .Relative_Deferred:
		value.type = .Mem
		value.base = o.target
		value.memref = c.int(o.size)
	case .Branch:
		value.type = .Unk
	}
	if o.is_indexed {
		value.regdelta = find_register(analysis, o.index)
		value.mul = u64(o.size)
	}
	return value
}

@(private = "file")
fill_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, i: ^Vax_Instruction) {
	source_count := 0
	has_value, has_pointer: bool
	for o in i.operands[:i.count] {
		if o.mode == .Branch {
			continue
		}
		if !has_value && (o.mode == .Literal || o.mode == .Immediate) {
			op.val = o.value
			has_value = true
		}
		if !has_pointer {
			if vax_has_target(o.mode) {
				op.ptr = i64(o.target)
				op.refptr = c.int(o.size)
				has_pointer = true
			} else if o.mode == .Displacement {
				op.disp = u64(o.displacement)
			}
		}
		is_written := o.access == 'w' || o.access == 'm'
		is_read := o.access != 'w'
		if is_written && op.dst == nil {
			op.dst = make_value(analysis, o, ACC_R | ACC_W if is_read else ACC_W)
			if o.mode == .Register {
				op.reg = VAX_REGISTERS[o.register]
			}
		} else if is_read {
			op.src[source_count] = make_value(analysis, o, ACC_R)
			source_count += 1
		}
	}
}

@(private = "file")
describe_operand :: proc "contextless" (data: ^util.Structured_Data, o: Vax_Operand) {
	add_text :: util.rz_structured_data_map_add_string
	add_flag :: util.rz_structured_data_map_add_boolean

	switch o.mode {
	case .Literal, .Immediate:
		add_text(data, "type", "imm")
		util.rz_structured_data_map_add_signed(data, "value", i64(o.value))
	case .Branch:
		add_text(data, "type", "imm")
		util.rz_structured_data_map_add_unsigned(data, "value", o.target, true)
	case .Register:
		add_text(data, "type", "reg")
		add_text(data, "value", VAX_REGISTERS[o.register])
	case .Register_Deferred, .Autodecrement, .Autoincrement, .Autoincrement_Deferred, .Displacement, .Displacement_Deferred:
		add_text(data, "type", "mem")
		add_text(data, "base", VAX_REGISTERS[o.register])
	case .Absolute, .Relative, .Relative_Deferred:
		add_text(data, "type", "mem")
		util.rz_structured_data_map_add_unsigned(data, "target", o.target, true)
	}
	#partial switch o.mode {
	case .Autodecrement:
		add_flag(data, "autodecrement", true)
	case .Autoincrement, .Autoincrement_Deferred:
		add_flag(data, "autoincrement", true)
	case .Displacement, .Displacement_Deferred:
		util.rz_structured_data_map_add_signed(data, "disp", o.displacement)
	}
	#partial switch o.mode {
	case .Autoincrement_Deferred, .Displacement_Deferred, .Relative_Deferred:
		add_flag(data, "deferred", true)
	}
	if o.is_indexed {
		add_text(data, "index", VAX_REGISTERS[o.index])
	}
}

// Describe the operands for the user. The caller owns the result.
@(private = "file")
describe :: proc "contextless" (i: ^Vax_Instruction) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	opex := util.rz_structured_data_map_add_map(root, "opex")
	if opex == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	util.rz_structured_data_map_add_string(opex, "mnemonic", i.name)
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	if operands == nil {
		return root
	}
	for o in i.operands[:i.count] {
		if data := util.rz_structured_data_array_add_map(operands); data != nil {
			describe_operand(data, o)
		}
	}
	return root
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if analysis == nil || op == nil || data == nil || length < 1 {
		return -1
	}
	i, ok := vax_decode(data[:length], address)
	op.addr = address
	op.size = 1
	if ok {
		op.size = c.int(i.size)
		op.id = c.int(i.opcode)
		op.nopcode = 2 if i.opcode >= 0xfd00 else 1
	}
	if !ok || i.name == nil {
		op.type = OP_TYPE_ILL
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		return op.size
	}
	set_type(op, &i, address)
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		util.rz_strbuf_init(&text)
		vax_format(&i, &text)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
		util.rz_strbuf_fini(&text)
	}
	if mask & OP_MASK_VAL != 0 {
		fill_values(analysis, op, &i)
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = describe(&i)
	}
	return op.size
}

@(export)
rz_analysis_plugin_vax: Analysis_Plugin = {
	name            = "vax",
	desc            = "DEC VAX-11 code analysis plugin",
	license         = "LGPL3",
	arch            = "vax",
	bits            = 32,
	archinfo        = archinfo,
	get_reg_profile = reg_profile,
	op              = analyze,
}
