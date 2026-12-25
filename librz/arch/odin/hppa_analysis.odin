// SPDX-FileCopyrightText: 2024 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import util "rz:util/odin"

HPPA_INSTRUCTION_SIZE :: 4

@(private = "file")
Operation :: struct {
	type:        u32,
	family:      Analysis_Op_Family,
	// The number of bytes which a load or store accesses, 0 if it is not known
	access_size: u8,
	// It has forms with a condition, which nullify the next instruction if it holds.
	nullifies:   bool,
}

// OP_TYPE_UNK is not listed, nor the types which depend on more than the id.
@(rodata, private = "file")
OPERATIONS := [cs.HPPA_INS_ENDING]Operation {
	cs.HPPA_INS_ADD ..= cs.HPPA_INS_ADDIO = {type = OP_TYPE_ADD, nullifies = true},
	cs.HPPA_INS_ADDIT ..= cs.HPPA_INS_ADDITO = {type = OP_TYPE_ADD},
	cs.HPPA_INS_ADDIL = {type = OP_TYPE_ADD},
	cs.HPPA_INS_ADDC ..= cs.HPPA_INS_ADDO = {type = OP_TYPE_ADD, nullifies = true},
	cs.HPPA_INS_AND ..= cs.HPPA_INS_ANDCM = {type = OP_TYPE_AND, nullifies = true},
	cs.HPPA_INS_BREAK = {type = OP_TYPE_TRAP},
	cs.HPPA_INS_CMPCLR = {type = OP_TYPE_CMP, nullifies = true},
	cs.HPPA_INS_CMPICLR = {type = OP_TYPE_CMP, nullifies = true},
	cs.HPPA_INS_COMCLR = {type = OP_TYPE_CMP, nullifies = true},
	cs.HPPA_INS_COMICLR = {type = OP_TYPE_CMP, nullifies = true},
	cs.HPPA_INS_COPY = {type = OP_TYPE_MOV},
	cs.HPPA_INS_DCOR = {nullifies = true},
	cs.HPPA_INS_DEP ..= cs.HPPA_INS_DEPWI = {type = OP_TYPE_SHL, nullifies = true},
	cs.HPPA_INS_DIAG = {family = .Priv},
	cs.HPPA_INS_DS = {type = OP_TYPE_DIV, nullifies = true},
	cs.HPPA_INS_EXTRD = {nullifies = true},
	cs.HPPA_INS_EXTRS = {type = OP_TYPE_SAR, nullifies = true},
	cs.HPPA_INS_EXTRU = {type = OP_TYPE_SHR, nullifies = true},
	cs.HPPA_INS_EXTRW = {nullifies = true},
	cs.HPPA_INS_FABS = {type = OP_TYPE_ABS, family = .Fpu},
	cs.HPPA_INS_FADD = {type = OP_TYPE_ADD, family = .Fpu},
	cs.HPPA_INS_FCMP = {type = OP_TYPE_CMP, family = .Fpu},
	cs.HPPA_INS_FCNV ..= cs.HPPA_INS_FCNVXF = {type = OP_TYPE_CAST, family = .Fpu},
	cs.HPPA_INS_FCPY = {type = OP_TYPE_MOV, family = .Fpu},
	cs.HPPA_INS_FDIV = {type = OP_TYPE_DIV, family = .Fpu},
	cs.HPPA_INS_FLDD ..= cs.HPPA_INS_FLDDX = {type = OP_TYPE_LOAD, family = .Fpu, access_size = 8},
	cs.HPPA_INS_FLDW ..= cs.HPPA_INS_FLDWX = {type = OP_TYPE_LOAD, family = .Fpu, access_size = 4},
	cs.HPPA_INS_FMPY = {type = OP_TYPE_MUL, family = .Fpu},
	cs.HPPA_INS_FSTD ..= cs.HPPA_INS_FSTDX = {type = OP_TYPE_STORE, family = .Fpu, access_size = 8},
	cs.HPPA_INS_FSTW ..= cs.HPPA_INS_FSTWX = {type = OP_TYPE_STORE, family = .Fpu, access_size = 4},
	cs.HPPA_INS_FSTQS ..= cs.HPPA_INS_FSTQX = {type = OP_TYPE_STORE, family = .Fpu},
	cs.HPPA_INS_FSUB = {type = OP_TYPE_SUB, family = .Fpu},
	cs.HPPA_INS_GRSHDW = {type = OP_TYPE_MOV, family = .Priv},
	cs.HPPA_INS_IDCOR = {nullifies = true},
	cs.HPPA_INS_LCI = {type = OP_TYPE_LEA},
	cs.HPPA_INS_LDB ..= cs.HPPA_INS_LDBX = {type = OP_TYPE_LOAD, access_size = 1},
	cs.HPPA_INS_LDCD = {type = OP_TYPE_LOAD, access_size = 8},
	cs.HPPA_INS_LDCW ..= cs.HPPA_INS_LDCWX = {type = OP_TYPE_LOAD, access_size = 4},
	cs.HPPA_INS_LDD ..= cs.HPPA_INS_LDDA = {type = OP_TYPE_LOAD, access_size = 8},
	cs.HPPA_INS_LDH ..= cs.HPPA_INS_LDHX = {type = OP_TYPE_LOAD, access_size = 2},
	cs.HPPA_INS_LDI = {type = OP_TYPE_LEA},
	cs.HPPA_INS_LDIL = {type = OP_TYPE_MOV},
	cs.HPPA_INS_LDO = {type = OP_TYPE_LEA},
	cs.HPPA_INS_LDSID = {type = OP_TYPE_MOV},
	cs.HPPA_INS_LDW ..= cs.HPPA_INS_LDWX = {type = OP_TYPE_LOAD, access_size = 4},
	cs.HPPA_INS_MFCTL ..= cs.HPPA_INS_MFSP = {type = OP_TYPE_MOV},
	cs.HPPA_INS_MTCTL ..= cs.HPPA_INS_MTSARCM = {type = OP_TYPE_MOV},
	cs.HPPA_INS_MTSP = {type = OP_TYPE_MOV},
	cs.HPPA_INS_NOP = {type = OP_TYPE_NOP},
	cs.HPPA_INS_OR = {type = OP_TYPE_OR, nullifies = true},
	cs.HPPA_INS_RFI ..= cs.HPPA_INS_RFIR = {type = OP_TYPE_RET, family = .Priv},
	cs.HPPA_INS_SHDWGR = {type = OP_TYPE_MOV, family = .Priv},
	cs.HPPA_INS_SHLADD ..= cs.HPPA_INS_SH3ADDO = {type = OP_TYPE_ADD, nullifies = true},
	cs.HPPA_INS_SHD ..= cs.HPPA_INS_SHRPW = {type = OP_TYPE_SHR, nullifies = true},
	cs.HPPA_INS_STB ..= cs.HPPA_INS_STBS = {type = OP_TYPE_STORE, access_size = 1},
	cs.HPPA_INS_STBY ..= cs.HPPA_INS_STBYS = {type = OP_TYPE_STORE},
	cs.HPPA_INS_STD ..= cs.HPPA_INS_STDA = {type = OP_TYPE_STORE, access_size = 8},
	cs.HPPA_INS_STDBY = {type = OP_TYPE_STORE},
	cs.HPPA_INS_STH ..= cs.HPPA_INS_STHS = {type = OP_TYPE_STORE, access_size = 2},
	cs.HPPA_INS_STW ..= cs.HPPA_INS_STWM = {type = OP_TYPE_STORE, access_size = 4},
	cs.HPPA_INS_SUB ..= cs.HPPA_INS_SUBO = {type = OP_TYPE_SUB, nullifies = true},
	cs.HPPA_INS_SUBT ..= cs.HPPA_INS_SUBTO = {type = OP_TYPE_SUB},
	cs.HPPA_INS_SYNC ..= cs.HPPA_INS_SYNCDMA = {type = OP_TYPE_SYNC},
	cs.HPPA_INS_TOCDIS ..= cs.HPPA_INS_TOCEN = {family = .Priv},
	cs.HPPA_INS_UADDCM = {type = OP_TYPE_ADD, nullifies = true},
	cs.HPPA_INS_UXOR = {nullifies = true},
	cs.HPPA_INS_VDEP ..= cs.HPPA_INS_VDEPI = {type = OP_TYPE_SHL, nullifies = true},
	cs.HPPA_INS_VEXTRS = {type = OP_TYPE_SAR, nullifies = true},
	cs.HPPA_INS_VEXTRU ..= cs.HPPA_INS_VSHD = {type = OP_TYPE_SHR, nullifies = true},
	cs.HPPA_INS_XMPYU = {type = OP_TYPE_MUL, family = .Fpu},
	cs.HPPA_INS_XOR = {type = OP_TYPE_XOR, nullifies = true},
	cs.HPPA_INS_ZDEP ..= cs.HPPA_INS_ZVDEPI = {type = OP_TYPE_SHL, nullifies = true},
	cs.HPPA_INS_MFDIAG ..= cs.HPPA_INS_MTDIAG = {type = OP_TYPE_MOV, family = .Priv},
	cs.HPPA_INS_SFDIAG ..= cs.HPPA_INS_STDIAG = {family = .Priv},
}

@(private = "file")
operation_of :: proc "contextless" (instruction: ^cs.cs_insn) -> Operation {
	return OPERATIONS[instruction.id] if instruction.id < len(OPERATIONS) else {}
}

// Returns the first completer of text and removes it with what precedes it: "n" of
// "cmpb,<>,n" is the second one.
@(private = "file")
next_completer :: proc "contextless" (text: ^string) -> (completer: string, ok: bool) {
	index_of_comma :: proc "contextless" (text: string) -> int {
		for byte, index in transmute([]u8)text {
			if byte == ',' {
				return index
			}
		}
		return -1
	}
	start := index_of_comma(text^)
	if start < 0 {
		return "", false
	}
	completer = text[start + 1:]
	if end := index_of_comma(completer); end >= 0 {
		completer = completer[:end]
	}
	text^ = text[start + 1 + len(completer):]
	return completer, true
}

@(private = "file")
mnemonic_of :: proc "contextless" (instruction: ^cs.cs_insn) -> string {
	return string(cstring(&instruction.mnemonic[0]))
}

@(private = "file")
has_completer :: proc "contextless" (instruction: ^cs.cs_insn, name: string) -> bool {
	text := mnemonic_of(instruction)
	for completer in next_completer(&text) {
		if completer == name {
			return true
		}
	}
	return false
}

// A condition can start with "*", then it applies to all 64 bits.
@(private = "file")
strip_doubleword :: proc "contextless" (condition: string) -> string {
	return condition[1:] if len(condition) > 0 && condition[0] == '*' else condition
}

@(private = "file")
is_condition :: proc "contextless" (completer: string) -> bool {
	condition := strip_doubleword(completer)
	switch condition {
	case "sv", "nsv", "od", "ev", "tr", "nuv", "uv", "znv", "vnz":
		return true
	case "swz", "sbz", "shz", "sdc", "swc", "sbc", "shc":
		return true
	case "nwz", "nbz", "nhz", "ndc", "nwc", "nbc", "nhc":
		return true
	}
	return len(condition) > 0 && (condition[0] == '<' || condition[0] == '>' || condition[0] == '=')
}

// The name of a register in the register profile, which numbers the general
// registers and some of the control registers unlike Capstone.
@(private = "file")
register_name :: proc "contextless" (handle: cs.csh, register: u32) -> cstring {
	switch register {
	case cs.HPPA_REG_GR2, cs.HPPA_REG_GR27 ..= cs.HPPA_REG_GR30:
		return hppa_gpr_names[register - cs.HPPA_REG_GR0]
	case cs.HPPA_REG_FPR0 ..= cs.HPPA_REG_FPR3:
		return hppa_fpr_names[register - cs.HPPA_REG_FPR0].full
	case cs.HPPA_REG_CR0:
		return "cr0"
	case cs.HPPA_REG_CR8:
		return "cr8"
	case cs.HPPA_REG_CR9:
		return "cr9"
	case cs.HPPA_REG_CR10:
		return "cr10"
	case cs.HPPA_REG_CR12:
		return "cr12"
	case cs.HPPA_REG_CR13:
		return "cr13"
	case cs.HPPA_REG_CR15:
		return "cr15"
	case cs.HPPA_REG_CR24:
		return "cr24"
	case cs.HPPA_REG_CR25:
		return "cr25"
	case cs.HPPA_REG_CR26:
		return "cr26"
	case cs.HPPA_REG_CR27:
		return "cr27"
	case cs.HPPA_REG_CR28:
		return "cr28"
	case cs.HPPA_REG_CR29:
		return "cr29"
	case cs.HPPA_REG_CR30:
		return "cr30"
	case cs.HPPA_REG_CR31:
		return "cr31"
	}
	return cs.cs_reg_name(handle, register)
}

@(private = "file")
register_item :: proc "contextless" (reg: ^regs.Reg, handle: cs.csh, register: u32) -> ^regs.Item {
	name := register_name(handle, register)
	return regs.rz_reg_get(reg, name, -1) if name != nil else nil
}

@(private = "file")
find_operand :: proc "contextless" (instruction: ^cs.cs_insn, type: cs.hppa_op_type) -> ^cs.cs_hppa_op {
	details := &instruction.detail.hppa
	for &operand in details.operands[:details.op_count] {
		if operand.type == type {
			return &operand
		}
	}
	return nil
}

// Whether a load or store accesses the memory at its base register before it adds
// the offset to it. LDWM and STWM of PA 1.1 do so if the displacement is positive.
@(private = "file")
modifies_after :: proc "contextless" (instruction: ^cs.cs_insn, offset: ^cs.cs_hppa_op) -> bool {
	if instruction.id == cs.HPPA_INS_LDWM || instruction.id == cs.HPPA_INS_STWM {
		return offset.type == cs.HPPA_OP_DISP && offset.imm >= 0
	}
	return has_completer(instruction, "ma") || has_completer(instruction, "m") || has_completer(instruction, "sm")
}

// Sets the target and the delay slot of a branch. The completer "n" nullifies the
// delay slot of an unconditional branch, and of a conditional one if it is taken
// forward or not taken backward. A slot that runs only if the branch is not taken
// belongs to that path instead.
@(private = "file")
set_target :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn, target: u64, is_conditional: bool) {
	after_slot := instruction.address + 2 * HPPA_INSTRUCTION_SIZE
	is_nullified := has_completer(instruction, "n")
	op.jump = target
	switch {
	case !is_conditional:
		op.delay = 0 if is_nullified else 1
	case is_nullified && target >= after_slot:
		op.fail = instruction.address + HPPA_INSTRUCTION_SIZE
	case:
		op.delay = 1
		op.fail = after_slot
	}
}

// B, BL and GATE
@(private = "file")
set_branch_and_link :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn, word: u32) {
	// The major opcode of BL, GATE, BLR, BV, BVE and the B forms of PA 2.0
	BRANCH_OPCODE :: 0x3a
	target := find_operand(instruction, cs.HPPA_OP_TARGET)
	if word >> 26 != BRANCH_OPCODE || target == nil {
		return
	}
	link := word >> 21 & 0x1f
	switch word >> 13 & 7 {
	case 4, 5:
		// These link to rp, and have more bits of the displacement in the place of
		// the link register.
		link = 2
	}
	op.type = OP_TYPE_JMP
	if link != 0 {
		op.type = OP_TYPE_CALL
		op.fail = instruction.address + 2 * HPPA_INSTRUCTION_SIZE
	}
	set_target(op, instruction, instruction.address + u64(target.imm), is_conditional = false)
}

@(private = "file")
Branch_Condition :: enum {
	Depends,
	Always,
	Never,
}

// The condition of a compare, add or move and branch is the first completer. PA 2.0
// writes "tr" for always and no condition for never. In PA 1.1 the forms that branch
// if the condition is false have none if they are always taken, the others if they
// never are.
@(private = "file")
branch_condition :: proc "contextless" (instruction: ^cs.cs_insn) -> Branch_Condition {
	text := mnemonic_of(instruction)
	completer, _ := next_completer(&text)
	switch strip_doubleword(completer) {
	case "tr":
		return .Always
	case "", "n":
		switch instruction.id {
		case cs.HPPA_INS_COMBF, cs.HPPA_INS_COMIBF, cs.HPPA_INS_ADDBF, cs.HPPA_INS_ADDIBF:
			return .Always
		case cs.HPPA_INS_BB, cs.HPPA_INS_BVB:
			return .Depends
		}
		return .Never
	}
	return .Depends
}

@(private = "file")
set_conditional_branch :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn) {
	target := find_operand(instruction, cs.HPPA_OP_TARGET)
	if target == nil {
		return
	}
	switch branch_condition(instruction) {
	case .Always:
		op.type = OP_TYPE_JMP
		set_target(op, instruction, instruction.address + u64(target.imm), is_conditional = false)
	case .Depends:
		op.type = OP_TYPE_CJMP
		set_target(op, instruction, instruction.address + u64(target.imm), is_conditional = true)
	case .Never:
		switch instruction.id {
		case cs.HPPA_INS_ADDB, cs.HPPA_INS_ADDIB, cs.HPPA_INS_ADDBT, cs.HPPA_INS_ADDIBT:
			op.type = OP_TYPE_ADD
		case cs.HPPA_INS_MOVB, cs.HPPA_INS_MOVIB:
			op.type = OP_TYPE_MOV
		case:
			op.type = OP_TYPE_NOP
		}
	}
}

// BV, BVE, BE and BLE return through rp, or jump to and call an address in a register
// or a constant one. Linux has its system calls in the gateway page at 0(sr2,r0).
@(private = "file")
set_external_branch :: proc "contextless" (op: ^Analysis_Op, handle: cs.csh, instruction: ^cs.cs_insn) {
	memory := find_operand(instruction, cs.HPPA_OP_MEM)
	if memory == nil {
		return
	}
	index := find_operand(instruction, cs.HPPA_OP_IDX_REG)
	displacement := find_operand(instruction, cs.HPPA_OP_DISP)
	is_indexed := index != nil && index.reg != cs.HPPA_REG_GR0
	links := instruction.id == cs.HPPA_INS_BLE || has_completer(instruction, "l")
	switch {
	case !links && !is_indexed && displacement == nil && memory.mem.base == cs.HPPA_REG_GR2:
		op.type = OP_TYPE_RET
	case memory.mem.base == cs.HPPA_REG_GR0 && displacement != nil:
		if links && memory.mem.space == cs.HPPA_REG_SR2 {
			op.type = OP_TYPE_SWI
			break
		}
		op.type = OP_TYPE_CALL if links else OP_TYPE_JMP
		op.jump = u64(displacement.imm)
	case:
		op.type = OP_TYPE_RCALL if links else OP_TYPE_RJMP
		op.reg = register_name(handle, memory.mem.base)
		if is_indexed {
			op.ireg = register_name(handle, index.reg)
			op.scale = 8
		}
		if displacement != nil {
			op.disp = u64(displacement.imm)
		}
	}
	if links {
		op.fail = instruction.address + 2 * HPPA_INSTRUCTION_SIZE
	}
	set_target(op, instruction, op.jump, is_conditional = false)
}

// BLR indexes a table of branches, which follows the delay slot.
@(private = "file")
set_table_branch :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn) {
	details := &instruction.detail.hppa
	op.type = OP_TYPE_RJMP
	if details.op_count == 2 && details.operands[1].reg != cs.HPPA_REG_GR0 {
		op.type = OP_TYPE_RCALL
		op.fail = instruction.address + 2 * HPPA_INSTRUCTION_SIZE
	}
	set_target(op, instruction, max(u64), is_conditional = false)
}

// An instruction that nullifies the next one is shown as a branch over it. Returns
// false if this one never does. The condition of the forms with "tc" traps instead.
@(private = "file")
set_nullification :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn) -> bool {
	condition: string
	if instruction.id != cs.HPPA_INS_FTEST {
		if !operation_of(instruction).nullifies || has_completer(instruction, "tc") {
			return false
		}
		text := mnemonic_of(instruction)
		for completer in next_completer(&text) {
			if is_condition(completer) {
				condition = strip_doubleword(completer)
				break
			}
		}
		if condition == "" {
			return false
		}
	}
	op.jump = instruction.address + 2 * HPPA_INSTRUCTION_SIZE
	if condition == "tr" {
		op.type = OP_TYPE_JMP
	} else {
		op.type = OP_TYPE_CJMP
		op.fail = instruction.address + HPPA_INSTRUCTION_SIZE
	}
	return true
}

// The address of a load or store: a constant one relative to r0, or the place in the
// stack relative to sp.
@(private = "file")
set_memory_access :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn, access_size: u8) {
	memory := find_operand(instruction, cs.HPPA_OP_MEM)
	displacement := find_operand(instruction, cs.HPPA_OP_DISP)
	if memory == nil || displacement == nil {
		return
	}
	switch memory.mem.base {
	case cs.HPPA_REG_GR0:
		op.ptr = displacement.imm
		op.refptr = c.int(access_size)
	case cs.HPPA_REG_GR30:
		op.stackop = .Set if op.type == OP_TYPE_STORE else .Get
		op.stackptr = 0 if modifies_after(instruction, displacement) else displacement.imm
	}
}

// The value of LDI and LDIL
@(private = "file")
loaded_immediate :: proc "contextless" (instruction: ^cs.cs_insn) -> i64 {
	details := &instruction.detail.hppa
	if details.op_count == 0 || details.operands[0].type != cs.HPPA_OP_IMM {
		return 0
	}
	return details.operands[0].imm
}

@(private = "file")
set_operation :: proc "contextless" (op: ^Analysis_Op, handle: cs.csh, instruction: ^cs.cs_insn, word: u32) {
	if set_nullification(op, instruction) {
		return
	}
	switch instruction.id {
	case cs.HPPA_INS_ADDB,
	     cs.HPPA_INS_ADDIB,
	     cs.HPPA_INS_ADDBT,
	     cs.HPPA_INS_ADDBF,
	     cs.HPPA_INS_ADDIBT,
	     cs.HPPA_INS_ADDIBF,
	     cs.HPPA_INS_BB,
	     cs.HPPA_INS_BVB,
	     cs.HPPA_INS_CMPB,
	     cs.HPPA_INS_CMPIB,
	     cs.HPPA_INS_COMBT,
	     cs.HPPA_INS_COMBF,
	     cs.HPPA_INS_COMIBT,
	     cs.HPPA_INS_COMIBF,
	     cs.HPPA_INS_MOVB,
	     cs.HPPA_INS_MOVIB:
		set_conditional_branch(op, instruction)
		return
	case cs.HPPA_INS_B, cs.HPPA_INS_BL, cs.HPPA_INS_GATE:
		set_branch_and_link(op, instruction, word)
		return
	case cs.HPPA_INS_BE, cs.HPPA_INS_BLE, cs.HPPA_INS_BV, cs.HPPA_INS_BVE:
		set_external_branch(op, handle, instruction)
		return
	case cs.HPPA_INS_BLR:
		set_table_branch(op, instruction)
		return
	}
	operation := operation_of(instruction)
	details := &instruction.detail.hppa
	op.type = operation.type if operation.type != OP_TYPE_NULL else OP_TYPE_UNK
	op.family = operation.family
	switch op.type {
	case OP_TYPE_LOAD, OP_TYPE_STORE:
		set_memory_access(op, instruction, operation.access_size)
	}
	switch instruction.id {
	case cs.HPPA_INS_EXTRD, cs.HPPA_INS_EXTRW:
		op.type = OP_TYPE_SAR if has_completer(instruction, "s") else OP_TYPE_SHR
	case cs.HPPA_INS_LDI, cs.HPPA_INS_LDIL:
		op.val = u64(loaded_immediate(instruction))
	case cs.HPPA_INS_LDO:
		memory := find_operand(instruction, cs.HPPA_OP_MEM)
		displacement := find_operand(instruction, cs.HPPA_OP_DISP)
		if memory != nil && displacement != nil && memory.mem.base == cs.HPPA_REG_GR0 {
			op.val = u64(displacement.imm)
		}
	case cs.HPPA_INS_OR:
		// Older assemblers write "copy" and "nop" like this.
		if details.op_count == 3 && details.operands[1].reg == cs.HPPA_REG_GR0 {
			op.type = OP_TYPE_NOP if details.operands[2].reg == cs.HPPA_REG_GR0 else OP_TYPE_MOV
		}
	}
}

// The addresses in 32-bit code that come from immediates, which are sign extended
@(private = "file")
truncate_addresses :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn) {
	switch instruction.id {
	case cs.HPPA_INS_BE, cs.HPPA_INS_BLE:
		if op.jump != max(u64) {
			op.jump &= 0xffffffff
		}
	case cs.HPPA_INS_LDIL:
		op.val &= 0xffffffff
	case:
		if op.ptr != -1 {
			op.ptr &= 0xffffffff
		}
	}
}

// Capstone reports the displacement or the index register of a memory operand as an
// operand of its own, offset.
@(private = "file")
fill_value :: proc "contextless" (
	value: ^Analysis_Value,
	reg: ^regs.Reg,
	handle: cs.csh,
	instruction: ^cs.cs_insn,
	operand, offset: ^cs.cs_hppa_op,
) {
	switch operand.type {
	case cs.HPPA_OP_IMM, cs.HPPA_OP_DISP:
		value.type = .Imm
		value.imm = operand.imm
	case cs.HPPA_OP_TARGET:
		value.type = .Imm
		value.imm = i64(instruction.address) + operand.imm
	case cs.HPPA_OP_REG, cs.HPPA_OP_IDX_REG:
		value.type = .Reg
		value.reg = register_item(reg, handle, operand.reg)
	case cs.HPPA_OP_MEM:
		value.reg = register_item(reg, handle, operand.mem.base)
		if instruction.id == cs.HPPA_INS_LDO {
			// It adds without an access to memory.
			value.type = .Reg
			break
		}
		value.type = .Mem
		if operand.mem.space != cs.HPPA_REG_INVALID {
			value.seg = register_item(reg, handle, operand.mem.space)
		}
		value.memref = c.int(operation_of(instruction).access_size)
		switch {
		case offset == nil || modifies_after(instruction, offset):
		case offset.type == cs.HPPA_OP_DISP:
			value.delta = offset.imm
		case:
			value.regdelta = register_item(reg, handle, offset.reg)
			value.mul = u64(value.memref) if has_completer(instruction, "s") else 1
		}
	}
}

// How an instruction uses an operand. For memory, Capstone reports the access of the
// base register, and nothing useful for immediates and targets.
@(private = "file")
access_of :: proc "contextless" (operand: ^cs.cs_hppa_op, is_store: bool) -> (is_read, is_written: bool) {
	switch operand.type {
	case cs.HPPA_OP_MEM:
		return !is_store, is_store
	case cs.HPPA_OP_IMM, cs.HPPA_OP_DISP:
		return true, false
	case cs.HPPA_OP_REG, cs.HPPA_OP_IDX_REG:
		return operand.access & cs.CS_AC_READ != 0, operand.access & cs.CS_AC_WRITE != 0
	}
	return false, false
}

@(private = "file")
set_values :: proc "contextless" (op: ^Analysis_Op, reg: ^regs.Reg, handle: cs.csh, instruction: ^cs.cs_insn) {
	new_value :: proc "contextless" (
		access: c.uint,
		reg: ^regs.Reg,
		handle: cs.csh,
		instruction: ^cs.cs_insn,
		operand, offset: ^cs.cs_hppa_op,
	) -> ^Analysis_Value {
		value := rz_analysis_value_new()
		if value != nil {
			value.access = access
			fill_value(value, reg, handle, instruction, operand, offset)
		}
		return value
	}
	operands := instruction.detail.hppa.operands[:instruction.detail.hppa.op_count]
	is_store := op.type & OP_TYPE_MASK == OP_TYPE_STORE
	source_count := 0
	for index := 0; index < len(operands); index += 1 {
		operand := &operands[index]
		offset: ^cs.cs_hppa_op
		if (operand.type == cs.HPPA_OP_DISP || operand.type == cs.HPPA_OP_IDX_REG) &&
		   instruction.id != cs.HPPA_INS_LDO &&
		   index + 1 < len(operands) &&
		   operands[index + 1].type == cs.HPPA_OP_MEM {
			index += 1
			offset = operand
			operand = &operands[index]
		}
		is_read, is_written := access_of(operand, is_store)
		is_read &&= source_count < len(op.src)
		access := (ACC_R if is_read else 0) | (ACC_W if is_written else 0)
		if is_read {
			op.src[source_count] = new_value(c.uint(access), reg, handle, instruction, operand, offset)
			source_count += 1
		}
		if is_written {
			// There is only one place for a value which is written.
			util.free(op.dst)
			op.dst = new_value(c.uint(access), reg, handle, instruction, operand, offset)
		}
	}
}

// All registers that are read and written, also the base register which a load or
// store changes.
@(private = "file")
set_register_accesses :: proc "contextless" (op: ^Analysis_Op, reg: ^regs.Reg, handle: cs.csh, instruction: ^cs.cs_insn) {
	add_accesses :: proc "contextless" (
		values: ^util.List,
		reg: ^regs.Reg,
		handle: cs.csh,
		registers: []u16,
		access: c.uint,
	) {
		for register in registers {
			item := register_item(reg, handle, u32(register))
			if item == nil {
				continue
			}
			value := rz_analysis_value_new()
			if value == nil {
				return
			}
			value.type = .Reg
			value.reg = item
			value.access = access
			util.rz_list_append(values, value)
		}
	}
	reads, writes: cs.cs_regs = ---, ---
	read_count, write_count: u8
	if cs.cs_regs_access(handle, instruction, &reads, &read_count, &writes, &write_count) != cs.CS_ERR_OK {
		return
	}
	op.access = util.rz_list_newf(util.free)
	if op.access != nil {
		add_accesses(op.access, reg, handle, reads[:read_count], ACC_R)
		add_accesses(op.access, reg, handle, writes[:write_count], ACC_W)
	}
}

@(private = "file")
operands_data :: proc "contextless" (handle: cs.csh, instruction: ^cs.cs_insn) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	details := &instruction.detail.hppa
	for &op in details.operands[:details.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		switch op.type {
		case cs.HPPA_OP_REG, cs.HPPA_OP_IDX_REG:
			type: cstring = "reg" if op.type == cs.HPPA_OP_REG else "idx_reg"
			util.rz_structured_data_map_add_string(operand, "type", type)
			util.rz_structured_data_map_add_string(operand, "value", cs.cs_reg_name(handle, op.reg))
		case cs.HPPA_OP_IMM, cs.HPPA_OP_DISP, cs.HPPA_OP_TARGET:
			type: cstring = "target"
			if op.type != cs.HPPA_OP_TARGET {
				type = "imm" if op.type == cs.HPPA_OP_IMM else "disp"
			}
			util.rz_structured_data_map_add_string(operand, "type", type)
			util.rz_structured_data_map_add_signed(operand, "value", op.imm)
		case cs.HPPA_OP_MEM:
			util.rz_structured_data_map_add_string(operand, "type", "mem")
			if op.mem.base != cs.HPPA_REG_INVALID {
				util.rz_structured_data_map_add_string(operand, "base", cs.cs_reg_name(handle, op.mem.base))
			}
			has_space := op.mem.space != cs.HPPA_REG_INVALID
			space := cs.cs_reg_name(handle, op.mem.space) if has_space else "unavailable"
			util.rz_structured_data_map_add_string(operand, "space", space)
		case:
			util.rz_structured_data_map_add_string(operand, "type", "invalid")
		}
	}
	return root
}

hppa_analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	addr: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	if analysis == nil || op == nil || data == nil || length <= 0 {
		return -1
	}
	state := (^Capstone)(analysis.plugin_data)
	is_big_endian := analysis.big_endian != 0
	if !capstone_open_or_log(state, cs.CS_ARCH_HPPA, hppa_mode(rz_analysis_get_cpu(analysis), is_big_endian), true) {
		return -1
	}
	op.size = HPPA_INSTRUCTION_SIZE
	instruction := capstone_disassemble_one(state, data, length, addr)
	if instruction == nil {
		op.type = OP_TYPE_ILL
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		return op.size
	}
	defer cs.cs_free(instruction, 1)
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = capstone_new_text(instruction)
	}
	op.size = c.int(instruction.size)
	op.id = c.int(instruction.id)
	op.addr = instruction.address
	if instruction.detail == nil {
		op.type = OP_TYPE_UNK
		return op.size
	}
	bytes := (^[4]u8)(&instruction.bytes[0])^
	word := u32(transmute(u32be)bytes) if is_big_endian else u32(transmute(u32le)bytes)
	set_operation(op, state.handle, instruction, word)
	if analysis.bits == 32 {
		truncate_addresses(op, instruction)
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = operands_data(state.handle, instruction)
	}
	if mask & OP_MASK_VAL != 0 {
		set_values(op, analysis.reg, state.handle, instruction)
		set_register_accesses(op, analysis.reg, state.handle, instruction)
	}
	return op.size
}
