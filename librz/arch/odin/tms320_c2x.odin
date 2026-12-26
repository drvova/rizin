// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The TMS320C2x (for example the TMS320C25) and its successor C5x: fixed-point DSPs
// with one accumulator and code of big endian words. The C5x has more registers and
// another encoding, but shares the registers of the operands and the analysis.
package rz_arch

import "core:c"
import regs "rz:reg/odin"

@(rodata, private = "file")
ACC := C55_Register_Info{"acc", "acc", 32}
@(rodata, private = "file")
T := C55_Register_Info{"t", "t", 16}
@(rodata, private = "file")
DP := C55_Register_Info{"dp", "dp", 16}
@(rodata, private = "file")
ARP := C55_Register_Info{"arp", "arp", 16}
@(rodata, private = "file")
AUXILIARY_REGISTERS := [?]C55_Register_Info {
	{"ar0", "ar0", 16},
	{"ar1", "ar1", 16},
	{"ar2", "ar2", 16},
	{"ar3", "ar3", 16},
	{"ar4", "ar4", 16},
	{"ar5", "ar5", 16},
	{"ar6", "ar6", 16},
	{"ar7", "ar7", 16},
}
@(rodata, private = "file")
STATUS_REGISTERS := [?]C55_Register_Info{{"st0", "st0", 16}, {"st1", "st1", 16}}
@(rodata, private = "file")
SPECIAL_REGISTERS := [?]C55_Register_Info{{"p", "p", 32}, {"pc", "pc", 16}}

@(private = "file")
register_info :: proc "c" (class: C55_Register_Class, number: u8, part: C55_Sub_Register) -> ^C55_Register_Info {
	#partial switch class {
	case .Ac:
		return &ACC
	case .T:
		return &T
	case .Dp:
		return &DP
	case .Arp:
		return &ARP
	case .Ar:
		return &AUXILIARY_REGISTERS[number] if int(number) < len(AUXILIARY_REGISTERS) else nil
	case .St:
		return &STATUS_REGISTERS[number] if int(number) < len(STATUS_REGISTERS) else nil
	case .Special:
		return &SPECIAL_REGISTERS[min(number, 1)]
	}
	return nil
}

// Does not have the instruction table, see c2x_decode().
@(rodata)
C2X_FAMILY: C55_Family = {
	arch     = .C2x,
	cpu_name = "c2x",
	reg_info = register_info,
	mnemonic = c2x_mnemonic,
	op_type  = c2x_operation_type,
	lift     = c2x_lift,
	mem      = {ptr_width = 16, big_endian = true, page_reg = "dp"},
	ea       = c2x_direct_address,
}

// c5x_decode() finds the instructions.
@(rodata)
C5X_FAMILY: C55_Family = {
	arch     = .C5x,
	cpu_name = "c5x",
	reg_info = register_info,
	mnemonic = c5x_mnemonic,
	op_type  = c5x_operation_type,
	lift     = c5x_lift,
	mem      = {ptr_width = 16, big_endian = true, page_reg = "dp"},
	ea       = c2x_direct_address,
}

// Decode the instruction at the start of the code.
c2x_decode :: proc "contextless" (code: []u8, out: ^C55_Instruction) -> bool {
	family := C2X_FAMILY
	family.table = C2X_INSTRUCTIONS[:]
	return bool(c55_decode(&family, raw_data(code), c.int(len(code)), out))
}

// The values that the operation reads and writes. The accumulator is implicit and has
// none.
@(private = "file")
fill_values :: proc "contextless" (analysis: ^Analysis, family: ^C55_Family, instruction: ^C55_Instruction, op: ^Analysis_Op) {
	is_store := op.type == OP_TYPE_STORE
	is_load := op.type == OP_TYPE_LOAD || op.type == OP_TYPE_MOV
	has_memory := false
	count := 0
	for &operand in instruction.ops[:instruction.n_ops] {
		is_destination := false
		value := Analysis_Value{}
		#partial switch operand.kind {
		case .Mem:
			has_memory = true
			is_destination = is_store
			value.type = .Mem
			value.memref = c.int(operand.access / 8)
			// The register of an indirect operand is only known at run time.
			if operand.amode == .Direct {
				value.base = u64(operand.disp)
				op.ptr = i64(value.base)
				op.ptrsize = value.memref
			}
		case .Reg:
			info := family.reg_info(operand.reg.cls, operand.reg.num, operand.reg.sub)
			if info == nil {
				continue
			}
			is_destination = is_load
			value.type = .Reg
			value.reg = regs.rz_reg_get(rz_analysis_get_reg(analysis), info.name, c.int(regs.Register_Type.Any))
		case .Imm:
			value.type = .Imm
			value.imm = i64(operand.imm)
		case:
			continue
		}
		// An instruction has at most as many operands as there are sources.
		target := &op.src[count]
		if is_destination && op.dst == nil {
			target = &op.dst
		} else {
			count += 1
		}
		target^ = rz_analysis_value_new()
		if target^ != nil {
			target^^ = value
		}
	}
	if has_memory {
		if is_store {
			op.direction = OP_DIR_WRITE
		} else if is_load || op.direction == 0 {
			op.direction = OP_DIR_READ
		}
	}
}

// Analyse one instruction of the C2x or, for C5X_FAMILY, of the C5x. Returns its size,
// zero without any code, or -1 for an unknown instruction, which is illegal and has
// the size of one byte.
c2x_analyse :: proc "contextless" (
	analysis: ^Analysis,
	family: ^C55_Family,
	op: ^Analysis_Op,
	address: u64,
	code: []u8,
	mask: c.uint,
) -> c.int {
	if len(code) == 0 {
		return 0
	}
	op.addr = address
	op.type = OP_TYPE_NULL
	instruction: C55_Instruction
	if !(c5x_decode(code, &instruction) if family.arch == .C5x else c2x_decode(code, &instruction)) {
		op.type = OP_TYPE_ILL
		op.size = 1
		return -1
	}
	c55_fill_analysis(family, &instruction, op)
	fill_values(analysis, family, &instruction, op)
	if mask & OP_MASK_IL != 0 {
		op.il_op = c55_lift(family, &instruction, address)
	}
	return op.size
}
