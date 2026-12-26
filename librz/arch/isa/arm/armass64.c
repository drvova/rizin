// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "asm-arm.h"
#include "armass64_const.h"

#define ARM64_INVALID      UT32_MAX
#define ARM64_MAX_OPERANDS 7

typedef enum {
	ARM64_REGISTER,
	ARM64_CONSTANT,
	ARM64_BARRIER, ///< option of dmb, dsb and isb
	ARM64_SYSTEM_REGISTER,
	ARM64_SHIFT,
	ARM64_EXTEND,
} Arm64OperandType;

// The order is the one of the encodings
typedef enum {
	ARM64_LSL,
	ARM64_LSR,
	ARM64_ASR,
	ARM64_ROR,
} Arm64Shift;

typedef enum {
	ARM64_UXTB,
	ARM64_UXTH,
	ARM64_UXTW,
	ARM64_UXTX,
	ARM64_SXTB,
	ARM64_SXTH,
	ARM64_SXTW,
	ARM64_SXTX,
} Arm64Extend;

typedef struct {
	Arm64OperandType type;
	bool mem_start; ///< follows a '['
	bool mem_end; ///< is followed by a ']'
	bool is64; ///< register: x instead of w
	bool is_sp; ///< register: number 31 is the stack pointer, not the zero register
	bool has_amount; ///< shift, extend: the amount is given
	ut32 kind; ///< number of the register, Arm64Shift or Arm64Extend
	ut64 value; ///< constant, option, encoding of the system register or amount
} Arm64Operand;

typedef struct {
	const char *mnemonic;
	bool writeback; ///< there is a '!' after the ']'
	size_t count;
	Arm64Operand operands[ARM64_MAX_OPERANDS];
} Arm64Line;

typedef ut32 (*Arm64Encoder)(const Arm64Line *line, ut32 base, ut64 pc);

typedef struct {
	const char *mnemonic;
	Arm64Encoder encode;
	ut32 base;
} Arm64Instruction;

static bool is_register(const Arm64Line *line, size_t i) {
	return i < line->count && line->operands[i].type == ARM64_REGISTER;
}

static bool is_constant(const Arm64Line *line, size_t i) {
	return i < line->count && line->operands[i].type == ARM64_CONSTANT;
}

/// A register whose number 31 means the zero register
static bool is_general(const Arm64Line *line, size_t i) {
	return is_register(line, i) && !line->operands[i].is_sp;
}

static bool is_zero_register(const Arm64Operand *o) {
	return o->kind == 31 && !o->is_sp;
}

static bool has_brackets(const Arm64Line *line) {
	for (size_t i = 0; i < line->count; i++) {
		if (line->operands[i].mem_start || line->operands[i].mem_end) {
			return true;
		}
	}
	return false;
}

/**
 * Encode a word offset of the given width, or return false if it is out of range. An offset which is not aligned is
 * rounded down: the first passes over a program with labels use addresses which are not final, but need the size.
 */
static bool branch_offset(ut64 target, ut64 pc, ut32 bits, ut32 *out) {
	st64 offset = (st64)(target - pc);
	const st64 limit = 1LL << (bits + 1);
	if (offset < -limit || offset >= limit) {
		return false;
	}
	*out = (ut32)((ut64)offset >> 2) & rz_num_bitmask(bits);
	return true;
}

// See https://llvm.org/doxygen/AArch64AddressingModes_8h_source.html
/// Encode N:immr:imms of a logical immediate
static ut32 encode_bitmask(ut64 imm, ut32 reg_size) {
	if (!imm || (reg_size == 32 ? imm == UT32_MAX || imm > UT32_MAX : imm == UT64_MAX)) {
		return ARM64_INVALID;
	}
	// smallest element which is repeated
	ut32 size = reg_size;
	while (size > 2) {
		const ut32 half = size / 2;
		const ut64 mask = rz_num_bitmask(half);
		if ((imm & mask) != ((imm >> half) & mask)) {
			break;
		}
		size = half;
	}
	const ut64 mask = rz_num_bitmask(size);
	imm &= mask;
	// number of rotations to the right which lead to a run of ones at bit 0
	ut32 ones = 0;
	for (ut64 v = imm; v; v &= v - 1) {
		ones++;
	}
	const ut64 run = rz_num_bitmask(ones);
	for (ut32 r = 0; r < size; r++) {
		const ut64 rotated = r ? ((run >> r) | (run << (size - r))) & mask : run;
		if (rotated == imm) {
			const ut32 n = size == 64;
			const ut32 imms = ((~(size - 1) << 1) | (ones - 1)) & 0x3f;
			return n << 12 | r << 6 | imms;
		}
	}
	return ARM64_INVALID;
}

/// Bring a constant to the width of the register. 32 bit constants may be sign extended.
static bool register_constant(ut64 *value, bool is64) {
	if (is64) {
		return true;
	}
	if (*value > UT32_MAX && ~*value > UT32_MAX) {
		return false;
	}
	*value &= UT32_MAX;
	return true;
}

#define SF(o) ((ut32)(o)->is64 << 31)

static ut32 encode_mov_wide(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count < 2 || line->count > 3 || !is_general(line, 0) || !is_constant(line, 1)) {
		return ARM64_INVALID;
	}
	const Arm64Operand *rd = &line->operands[0];
	const ut64 imm = line->operands[1].value;
	ut64 shift = 0;
	if (line->count == 3) {
		const Arm64Operand *lsl = &line->operands[2];
		if (lsl->type != ARM64_SHIFT || lsl->kind != ARM64_LSL) {
			return ARM64_INVALID;
		}
		shift = lsl->value;
	}
	if (imm > UT16_MAX || (shift & 0xf) || shift >= (rd->is64 ? 64 : 32)) {
		return ARM64_INVALID;
	}
	return base | SF(rd) | (ut32)(shift / 16) << 21 | (ut32)imm << 5 | rd->kind;
}

#define ARM64_MOVN 0x12800000
#define ARM64_MOVZ 0x52800000
#define ARM64_MOVK 0x72800000

static ut32 encode_mov(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count != 2 || !is_register(line, 0)) {
		return ARM64_INVALID;
	}
	const Arm64Operand *rd = &line->operands[0];
	const Arm64Operand *src = &line->operands[1];
	if (src->type == ARM64_REGISTER) {
		if (rd->is64 != src->is64) {
			return ARM64_INVALID;
		}
		if (rd->is_sp || src->is_sp) { // alias of add
			if (is_zero_register(rd) || is_zero_register(src)) {
				return ARM64_INVALID;
			}
			return 0x11000000 | SF(rd) | src->kind << 5 | rd->kind;
		}
		return 0x2a0003e0 | SF(rd) | src->kind << 16 | rd->kind; // alias of orr
	}
	ut64 imm = src->value;
	if (src->type != ARM64_CONSTANT || !register_constant(&imm, rd->is64)) {
		return ARM64_INVALID;
	}
	const ut64 mask = rd->is64 ? UT64_MAX : UT32_MAX;
	if (!rd->is_sp) {
		for (int inverted = 0; inverted < 2; inverted++) {
			const ut64 v = inverted ? ~imm & mask : imm;
			for (ut32 shift = 0; shift < (rd->is64 ? 64 : 32); shift += 16) {
				if (!(v & ~((ut64)UT16_MAX << shift))) {
					return (inverted ? ARM64_MOVN : ARM64_MOVZ) | SF(rd) | (shift / 16) << 21 | (ut32)(v >> shift) << 5 | rd->kind;
				}
			}
		}
	}
	const ut32 bitmask = encode_bitmask(imm, rd->is64 ? 64 : 32); // alias of orr, which writes to the stack pointer
	if (bitmask == ARM64_INVALID || is_zero_register(rd)) {
		return ARM64_INVALID;
	}
	return 0x320003e0 | SF(rd) | bitmask << 10 | rd->kind;
}

static ut32 encode_compare_branch(const Arm64Line *line, ut32 base, ut64 pc) {
	ut32 offset;
	if (line->count != 2 || !is_general(line, 0) || !is_constant(line, 1) || !branch_offset(line->operands[1].value, pc, 19, &offset)) {
		return ARM64_INVALID;
	}
	return base | SF(&line->operands[0]) | offset << 5 | line->operands[0].kind;
}

static ut32 encode_branch(const Arm64Line *line, ut32 base, ut64 pc) {
	ut32 offset;
	if (line->count != 1 || !is_constant(line, 0) || !branch_offset(line->operands[0].value, pc, 26, &offset)) {
		return ARM64_INVALID;
	}
	return base | offset;
}

static ut32 encode_branch_register(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count != 1 || !is_general(line, 0) || !line->operands[0].is64 || line->operands[0].kind == 31) {
		return ARM64_INVALID;
	}
	return base | line->operands[0].kind << 5;
}

static ut32 encode_branch_condition(const Arm64Line *line, ut64 pc) {
	static const struct {
		char name[3];
		ut8 code;
	} conditions[] = {
		{ "eq", 0x0 }, { "ne", 0x1 }, { "cs", 0x2 }, { "hs", 0x2 }, { "cc", 0x3 }, { "lo", 0x3 },
		{ "mi", 0x4 }, { "pl", 0x5 }, { "vs", 0x6 }, { "vc", 0x7 }, { "hi", 0x8 }, { "ls", 0x9 },
		{ "ge", 0xa }, { "lt", 0xb }, { "gt", 0xc }, { "le", 0xd }, { "al", 0xe }, { "nv", 0xf }
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(conditions); i++) {
		if (strcmp(line->mnemonic + 2, conditions[i].name)) {
			continue;
		}
		ut32 offset;
		if (line->count != 1 || !is_constant(line, 0) || !branch_offset(line->operands[0].value, pc, 19, &offset)) {
			return ARM64_INVALID;
		}
		return 0x54000000 | offset << 5 | conditions[i].code;
	}
	RZ_LOG_ERROR("assembler: arm64: invalid condition\n");
	return ARM64_INVALID;
}

#define ARM64_SUB       0x40000000
#define ARM64_SET_FLAGS 0x20000000

/// add, sub and their aliases. Rd and Rn are given explicitly, the operands which follow start at index i.
static ut32 encode_add_sub(const Arm64Line *line, ut32 base, const Arm64Operand *rd, const Arm64Operand *rn, size_t i) {
	if (i >= line->count || rd->is64 != rn->is64 || line->count > i + 2) {
		return ARM64_INVALID;
	}
	const Arm64Operand *src = &line->operands[i];
	const Arm64Operand *modifier = i + 1 < line->count ? &line->operands[i + 1] : NULL;
	const bool flags = base & ARM64_SET_FLAGS;
	const ut32 result = base | SF(rd) | rn->kind << 5 | rd->kind;
	if (src->type == ARM64_CONSTANT) {
		if (is_zero_register(rn) || (flags ? rd->is_sp : is_zero_register(rd))) {
			return ARM64_INVALID;
		}
		ut64 imm = src->value;
		ut32 negated = 0;
		if ((st64)imm < 0) {
			imm = -imm;
			negated = ARM64_SUB;
		}
		ut32 shift = 0;
		if (modifier) {
			if (modifier->type != ARM64_SHIFT || modifier->kind != ARM64_LSL || (modifier->value != 0 && modifier->value != 12)) {
				return ARM64_INVALID;
			}
			shift = modifier->value == 12;
		} else if (imm > 0xfff && !(imm & 0xfff)) {
			imm >>= 12;
			shift = 1;
		}
		if (imm > 0xfff) {
			return ARM64_INVALID;
		}
		return (result ^ negated) | 0x11000000 | shift << 22 | (ut32)imm << 10;
	}
	if (src->type != ARM64_REGISTER || src->is_sp) {
		return ARM64_INVALID;
	}
	ut32 extend = rd->is64 ? ARM64_UXTX : ARM64_UXTW;
	ut64 amount = 0;
	if (modifier && modifier->type == ARM64_EXTEND) {
		extend = modifier->kind;
		amount = modifier->value;
		if (src->is64 != (rd->is64 && (extend & 3) == ARM64_UXTX)) {
			return ARM64_INVALID;
		}
	} else if (src->is64 != rd->is64) {
		return ARM64_INVALID;
	} else if (!rd->is_sp && !rn->is_sp) {
		if (!modifier) {
			return result | 0x0b000000 | src->kind << 16;
		}
		if (modifier->type != ARM64_SHIFT || modifier->kind == ARM64_ROR || modifier->value >= (rd->is64 ? 64 : 32)) {
			return ARM64_INVALID;
		}
		return result | 0x0b000000 | modifier->kind << 22 | src->kind << 16 | (ut32)modifier->value << 10;
	} else if (modifier) {
		if (modifier->type != ARM64_SHIFT || modifier->kind != ARM64_LSL) {
			return ARM64_INVALID;
		}
		amount = modifier->value;
	}
	// the extended register form is the only one which can access the stack pointer
	if (amount > 4 || is_zero_register(rn) || (flags ? rd->is_sp : is_zero_register(rd))) {
		return ARM64_INVALID;
	}
	return result | 0x0b200000 | src->kind << 16 | extend << 13 | (ut32)amount << 10;
}

static ut32 encode_arithmetic(const Arm64Line *line, ut32 base, ut64 pc) {
	if (!is_register(line, 0) || !is_register(line, 1)) {
		return ARM64_INVALID;
	}
	return encode_add_sub(line, base, &line->operands[0], &line->operands[1], 2);
}

static ut32 encode_compare(const Arm64Line *line, ut32 base, ut64 pc) {
	if (!is_register(line, 0)) {
		return ARM64_INVALID;
	}
	const Arm64Operand zero = { .type = ARM64_REGISTER, .is64 = line->operands[0].is64, .kind = 31 };
	return encode_add_sub(line, base, &zero, &line->operands[0], 1);
}

static ut32 encode_negate(const Arm64Line *line, ut32 base, ut64 pc) {
	if (!is_general(line, 0) || !is_general(line, 1)) {
		return ARM64_INVALID;
	}
	const Arm64Operand zero = { .type = ARM64_REGISTER, .is64 = line->operands[0].is64, .kind = 31 };
	return encode_add_sub(line, base, &line->operands[0], &zero, 1);
}

#define ARM64_INVERT 0x00200000 ///< the second source of a logical instruction is inverted

static ut32 encode_logical(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count < 3 || !is_register(line, 0) || !is_general(line, 1)) {
		return ARM64_INVALID;
	}
	const Arm64Operand *rd = &line->operands[0];
	const Arm64Operand *rn = &line->operands[1];
	const Arm64Operand *src = &line->operands[2];
	if (rd->is64 != rn->is64) {
		return ARM64_INVALID;
	}
	const ut32 result = base | SF(rd) | rn->kind << 5 | rd->kind;
	if (src->type == ARM64_CONSTANT) {
		const bool flags = (base >> 29) == 3;
		ut64 imm = src->value;
		// there are no inverted immediates, and only ands can write to the zero register
		if (line->count != 3 || (base & ARM64_INVERT) || (flags ? rd->is_sp : is_zero_register(rd)) || !register_constant(&imm, rd->is64)) {
			return ARM64_INVALID;
		}
		const ut32 bitmask = encode_bitmask(imm, rd->is64 ? 64 : 32);
		return bitmask == ARM64_INVALID ? ARM64_INVALID : result | 0x12000000 | bitmask << 10;
	}
	if (!is_general(line, 2) || rd->is_sp || src->is64 != rd->is64 || line->count > 4) {
		return ARM64_INVALID;
	}
	ut32 shift = 0;
	if (line->count == 4) {
		const Arm64Operand *modifier = &line->operands[3];
		if (modifier->type != ARM64_SHIFT || modifier->value >= (rd->is64 ? 64 : 32)) {
			return ARM64_INVALID;
		}
		shift = modifier->kind << 22 | (ut32)modifier->value << 10;
	}
	return result | 0x0a000000 | shift | src->kind << 16;
}

static ut32 encode_bitfield(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count != 4 || !is_general(line, 0) || !is_general(line, 1) || !is_constant(line, 2) || !is_constant(line, 3)) {
		return ARM64_INVALID;
	}
	const Arm64Operand *rd = &line->operands[0];
	const Arm64Operand *rn = &line->operands[1];
	const ut64 bits = rd->is64 ? 64 : 32;
	ut64 immr = line->operands[2].value;
	ut64 imms = line->operands[3].value;
	if (rd->is64 != rn->is64 || immr >= bits) {
		return ARM64_INVALID;
	}
	if (rz_str_endswith(line->mnemonic, "bfx") || rz_str_endswith(line->mnemonic, "bfiz")) { // lsb and width
		const ut64 lsb = immr;
		const ut64 width = imms;
		if (!width || width > bits - lsb) {
			return ARM64_INVALID;
		}
		if (rz_str_endswith(line->mnemonic, "x")) {
			imms = lsb + width - 1;
		} else {
			immr = (bits - lsb) % bits;
			imms = width - 1;
		}
	}
	if (imms >= bits) {
		return ARM64_INVALID;
	}
	return base | SF(rd) | (ut32)rd->is64 << 22 | (ut32)immr << 16 | (ut32)imms << 10 | rn->kind << 5 | rd->kind;
}

static ut32 encode_adr(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count != 2 || !is_general(line, 0) || !line->operands[0].is64 || !is_constant(line, 1)) {
		return ARM64_INVALID;
	}
	const st64 offset = (st64)(line->operands[1].value - pc);
	if (offset < -0x100000 || offset >= 0x100000) {
		return ARM64_INVALID;
	}
	return base | (offset & 3) << 29 | ((ut32)((ut64)offset >> 2) & 0x7ffff) << 5 | line->operands[0].kind;
}

static ut32 encode_adrp(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count != 2 || !is_general(line, 0) || !line->operands[0].is64 || !is_constant(line, 1)) {
		RZ_LOG_ERROR("assembler: arm64: adrp: invalid assembly. valid usage: adrp x0, addr\n");
		return ARM64_INVALID;
	}
	const st64 pages = (st64)((line->operands[1].value & ~0xfffULL) - (pc & ~0xfffULL)) >> 12;
	if (pages < -0x100000 || pages >= 0x100000) {
		return ARM64_INVALID;
	}
	return base | (pages & 3) << 29 | ((ut32)((ut64)pages >> 2) & 0x7ffff) << 5 | line->operands[0].kind;
}

static ut32 encode_exception(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count != 1 || !is_constant(line, 0) || line->operands[0].value > UT16_MAX) {
		return ARM64_INVALID;
	}
	return base | (ut32)line->operands[0].value << 5;
}

static ut32 encode_barrier(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count != 1 || (line->operands[0].type != ARM64_BARRIER && line->operands[0].type != ARM64_CONSTANT) || line->operands[0].value > 15) {
		return ARM64_INVALID;
	}
	return base | (ut32)line->operands[0].value << 8;
}

static ut32 encode_isb(const Arm64Line *line, ut32 base, ut64 pc) {
	if (!line->count) {
		return base | 15 << 8;
	}
	return line->operands[0].value == 15 ? encode_barrier(line, base, pc) : ARM64_INVALID;
}

static ut32 encode_plain(const Arm64Line *line, ut32 base, ut64 pc) {
	return line->count ? ARM64_INVALID : base;
}

static ut32 encode_mrs(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count != 2 || !is_general(line, 0) || !line->operands[0].is64 || line->operands[1].type != ARM64_SYSTEM_REGISTER || !(line->operands[1].value >> 15)) {
		return ARM64_INVALID;
	}
	return base | (ut32)line->operands[1].value << 5 | line->operands[0].kind;
}

static ut32 encode_msr(const Arm64Line *line, ut32 base, ut64 pc) {
	if (line->count != 2 || line->operands[0].type != ARM64_SYSTEM_REGISTER) {
		return ARM64_INVALID;
	}
	const ut32 reg = line->operands[0].value;
	if (is_constant(line, 1)) { // write to a field of PSTATE
		ut32 field;
		switch (reg) {
		case 0xc214: // UAO
			field = 0x03;
			break;
		case 0xc213: // PAN
			field = 0x04;
			break;
		case 0xc210: // SPSel
			field = 0x05;
			break;
		case 0x36: // DAIFSet
		case 0x37: // DAIFClr
			field = reg;
			break;
		default:
			return ARM64_INVALID;
		}
		if (line->operands[1].value > 15) {
			return ARM64_INVALID;
		}
		return 0xd500401f | (field >> 4) << 16 | (ut32)line->operands[1].value << 8 | (field & 7) << 5;
	}
	if (!is_general(line, 1) || !line->operands[1].is64 || !(reg >> 15)) {
		return ARM64_INVALID;
	}
	return base | reg << 5 | line->operands[1].kind;
}

/// Loads and stores of a pair
static ut32 encode_pair(const Arm64Line *line, ut32 base, ut64 pc) {
	const size_t n = line->count;
	if (n < 3 || n > 4 || !is_general(line, 0) || !is_general(line, 1) || !is_register(line, 2)) {
		return ARM64_INVALID;
	}
	const Arm64Operand *rt = &line->operands[0];
	const Arm64Operand *rt2 = &line->operands[1];
	const Arm64Operand *rn = &line->operands[2];
	const bool load = base & 0x00400000;
	const bool ldpsw = base >> 30;
	if (rt->mem_start || rt->mem_end || rt2->mem_start || rt2->mem_end || !rn->mem_start || !rn->is64 || is_zero_register(rn) ||
		rt->is64 != rt2->is64 || (ldpsw && !rt->is64) || (load && rt->kind == rt2->kind)) {
		return ARM64_INVALID;
	}
	st64 offset = 0;
	ut32 mode = 0x01000000; // signed offset
	if (n == 4) {
		if (!is_constant(line, 3) || line->operands[3].mem_start || rn->mem_end == line->operands[3].mem_end) {
			return ARM64_INVALID;
		}
		offset = (st64)line->operands[3].value;
		if (rn->mem_end) {
			mode = 0x00800000;
		}
	} else if (!rn->mem_end) {
		return ARM64_INVALID;
	}
	if (line->writeback) {
		if (mode != 0x01000000) {
			return ARM64_INVALID;
		}
		mode = 0x01800000;
	}
	const st64 scale = rt->is64 && !ldpsw ? 8 : 4;
	if (offset % scale || offset < -64 * scale || offset >= 64 * scale) {
		return ARM64_INVALID;
	}
	return base | (ldpsw ? 0 : SF(rt)) | mode | ((ut32)(offset / scale) & 0x7f) << 15 | rt2->kind << 10 | rn->kind << 5 | rt->kind;
}

/// ldr and ldrsw with the address of the data
static ut32 encode_literal(const Arm64Line *line, ut32 base, ut64 pc) {
	const bool is64 = line->operands[0].is64;
	ut32 opcode;
	if (!strcmp(line->mnemonic, "ldr")) {
		opcode = is64 ? 0x58000000 : 0x18000000;
	} else if (!strcmp(line->mnemonic, "ldrsw") && is64) {
		opcode = 0x98000000;
	} else {
		return ARM64_INVALID;
	}
	ut32 offset;
	if (has_brackets(line) || !branch_offset(line->operands[1].value, pc, 19, &offset)) {
		return ARM64_INVALID;
	}
	return opcode | offset << 5 | line->operands[0].kind;
}

#define ARM64_UNSCALED 1 ///< in the base: only the form with an unscaled offset
#define ARM64_ANY_SIZE 2 ///< in the base: the register determines the size

/// Loads and stores of one register. The base has the size in bits 30 and 31, and the opc of the variant for x registers in bits 22 and 23.
static ut32 encode_load_store(const Arm64Line *line, ut32 base, ut64 pc) {
	const size_t n = line->count;
	if (n < 2 || !is_general(line, 0)) {
		return ARM64_INVALID;
	}
	const bool unscaled = base & ARM64_UNSCALED;
	if (n == 2 && !unscaled && is_constant(line, 1)) {
		return encode_literal(line, base, pc);
	}
	const Arm64Operand *rt = &line->operands[0];
	const Arm64Operand *rn = &line->operands[1];
	if (rn->type != ARM64_REGISTER || rt->mem_start || rt->mem_end || !rn->mem_start || !rn->is64 || is_zero_register(rn)) {
		return ARM64_INVALID;
	}
	const ut32 opc = (base >> 22) & 3;
	if (base & ARM64_ANY_SIZE) {
		base |= (ut32)rt->is64 << 30;
	} else if (opc == 2) { // sign extension
		if (!rt->is64) {
			if (base >> 30 == 2) {
				return ARM64_INVALID; // ldrsw
			}
			base |= 1 << 22;
		}
	} else if (rt->is64) {
		return ARM64_INVALID;
	}
	base &= ~(ARM64_UNSCALED | ARM64_ANY_SIZE);
	const ut32 size = base >> 30;
	const ut32 result = base | rn->kind << 5 | rt->kind;

	if (is_register(line, 2)) {
		const Arm64Operand *rm = &line->operands[2];
		const Arm64Operand *last = &line->operands[n - 1];
		if (n > 4 || unscaled || rm->is_sp || rm->mem_start || rn->mem_end || !last->mem_end || last->mem_start || (n == 4 && rm->mem_end) || line->writeback) {
			return ARM64_INVALID;
		}
		ut32 extend = ARM64_UXTX;
		bool scaled = false;
		if (n == 4) {
			if (last->type == ARM64_EXTEND) {
				extend = last->kind;
				if ((extend & 3) < ARM64_UXTW || extend == ARM64_UXTX) {
					return ARM64_INVALID;
				}
			} else if (last->type != ARM64_SHIFT || last->kind != ARM64_LSL) {
				return ARM64_INVALID;
			}
			if (last->value != 0 && last->value != size) {
				return ARM64_INVALID;
			}
			// the bit tells apart if the amount 0 is given for bytes
			scaled = size ? last->value != 0 : last->has_amount;
		}
		if (rm->is64 != ((extend & 3) == ARM64_UXTX)) {
			return ARM64_INVALID;
		}
		return result | 0x00200800 | rm->kind << 16 | extend << 13 | (ut32)scaled << 12;
	}

	st64 offset = 0;
	bool post = false;
	if (n == 3) {
		const Arm64Operand *o = &line->operands[2];
		if (o->type != ARM64_CONSTANT || o->mem_start || rn->mem_end == o->mem_end) {
			return ARM64_INVALID;
		}
		offset = (st64)o->value;
		post = rn->mem_end;
	} else if (n != 2 || !rn->mem_end) {
		return ARM64_INVALID;
	}
	if (unscaled ? post || line->writeback : post && line->writeback) {
		return ARM64_INVALID;
	}
	if (!post && !line->writeback && !unscaled && offset >= 0 && !(offset & ((1 << size) - 1)) && offset >> size <= 0xfff) {
		return result | 0x01000000 | (ut32)(offset >> size) << 10;
	}
	if (offset < -256 || offset > 255) {
		return ARM64_INVALID;
	}
	const ut32 mode = post ? 1 : line->writeback ? 3
						     : 0;
	return result | ((ut32)offset & 0x1ff) << 12 | mode << 10;
}

static const Arm64Instruction instructions[] = {
	{ "mov", encode_mov },
	{ "movz", encode_mov_wide, ARM64_MOVZ },
	{ "movn", encode_mov_wide, ARM64_MOVN },
	{ "movk", encode_mov_wide, ARM64_MOVK },
	{ "cbz", encode_compare_branch, 0x34000000 },
	{ "cbnz", encode_compare_branch, 0x35000000 },
	{ "b", encode_branch, 0x14000000 },
	{ "bl", encode_branch, 0x94000000 },
	{ "br", encode_branch_register, 0xd61f0000 },
	{ "blr", encode_branch_register, 0xd63f0000 },
	{ "add", encode_arithmetic, 0 },
	{ "adds", encode_arithmetic, ARM64_SET_FLAGS },
	{ "sub", encode_arithmetic, ARM64_SUB },
	{ "subs", encode_arithmetic, ARM64_SUB | ARM64_SET_FLAGS },
	{ "cmp", encode_compare, ARM64_SUB | ARM64_SET_FLAGS },
	{ "neg", encode_negate, ARM64_SUB },
	{ "negs", encode_negate, ARM64_SUB | ARM64_SET_FLAGS },
	{ "adr", encode_adr, 0x10000000 },
	{ "adrp", encode_adrp, 0x90000000 },
	{ "and", encode_logical, 0 },
	{ "bic", encode_logical, ARM64_INVERT },
	{ "orr", encode_logical, 0x20000000 },
	{ "orn", encode_logical, 0x20000000 | ARM64_INVERT },
	{ "eor", encode_logical, 0x40000000 },
	{ "eon", encode_logical, 0x40000000 | ARM64_INVERT },
	{ "ands", encode_logical, 0x60000000 },
	{ "bics", encode_logical, 0x60000000 | ARM64_INVERT },
	{ "sbfm", encode_bitfield, 0x13000000 },
	{ "sbfx", encode_bitfield, 0x13000000 },
	{ "sbfiz", encode_bitfield, 0x13000000 },
	{ "ubfm", encode_bitfield, 0x53000000 },
	{ "ubfx", encode_bitfield, 0x53000000 },
	{ "ubfiz", encode_bitfield, 0x53000000 },
	{ "ldr", encode_load_store, 0xb8400000 | ARM64_ANY_SIZE },
	{ "ldrb", encode_load_store, 0x38400000 },
	{ "ldrh", encode_load_store, 0x78400000 },
	{ "ldrsb", encode_load_store, 0x38800000 },
	{ "ldrsh", encode_load_store, 0x78800000 },
	{ "ldrsw", encode_load_store, 0xb8800000 },
	{ "str", encode_load_store, 0xb8000000 | ARM64_ANY_SIZE },
	{ "strb", encode_load_store, 0x38000000 },
	{ "strh", encode_load_store, 0x78000000 },
	{ "ldur", encode_load_store, 0xb8400000 | ARM64_ANY_SIZE | ARM64_UNSCALED },
	{ "ldurb", encode_load_store, 0x38400000 | ARM64_UNSCALED },
	{ "ldurh", encode_load_store, 0x78400000 | ARM64_UNSCALED },
	{ "ldursb", encode_load_store, 0x38800000 | ARM64_UNSCALED },
	{ "ldursh", encode_load_store, 0x78800000 | ARM64_UNSCALED },
	{ "ldursw", encode_load_store, 0xb8800000 | ARM64_UNSCALED },
	{ "stur", encode_load_store, 0xb8000000 | ARM64_ANY_SIZE | ARM64_UNSCALED },
	{ "sturb", encode_load_store, 0x38000000 | ARM64_UNSCALED },
	{ "sturh", encode_load_store, 0x78000000 | ARM64_UNSCALED },
	{ "ldp", encode_pair, 0x28400000 },
	{ "ldpsw", encode_pair, 0x68400000 },
	{ "stp", encode_pair, 0x28000000 },
	{ "svc", encode_exception, 0xd4000001 },
	{ "hvc", encode_exception, 0xd4000002 },
	{ "smc", encode_exception, 0xd4000003 },
	{ "brk", encode_exception, 0xd4200000 },
	{ "hlt", encode_exception, 0xd4400000 },
	{ "dmb", encode_barrier, 0xd50330bf },
	{ "dsb", encode_barrier, 0xd503309f },
	{ "isb", encode_isb, 0xd50330df },
	{ "mrs", encode_mrs, 0xd5200000 },
	{ "msr", encode_msr, 0xd5000000 },
	{ "nop", encode_plain, 0xd503201f },
	{ "ret", encode_plain, 0xd65f03c0 },
	{ "retab", encode_plain, 0xd65f0fff },
	{ "paciaz", encode_plain, 0xd503231f },
	{ "paciasp", encode_plain, 0xd503233f },
	{ "pacibz", encode_plain, 0xd503235f },
	{ "pacibsp", encode_plain, 0xd503237f },
	{ "autiaz", encode_plain, 0xd503239f },
	{ "autiasp", encode_plain, 0xd50323bf },
	{ "autibz", encode_plain, 0xd50323df },
	{ "autibsp", encode_plain, 0xd50323ff },
};

/// Parse a number which makes up the whole token
static bool parse_number(const char *token, ut64 *value) {
	const char *end;
	if (*token == '#') {
		token++;
	}
	*value = rz_num_get_leading(NULL, token, &end);
	return end != token && !*end;
}

static bool parse_register(const char *token, Arm64Operand *o) {
	o->type = ARM64_REGISTER;
	o->is64 = true;
	if (!rz_str_casecmp(token, "sp")) {
		o->kind = 31;
		o->is_sp = true;
		return true;
	}
	if (!strcmp(token, "fp")) {
		o->kind = 29;
		return true;
	}
	if (!strcmp(token, "lr")) {
		o->kind = 30;
		return true;
	}
	if (*token != 'x' && *token != 'w') {
		return false;
	}
	o->is64 = *token++ == 'x';
	if (!strcmp(token, "zr")) {
		o->kind = 31;
		return true;
	}
	if (!o->is64 && !strcmp(token, "sp")) {
		o->kind = 31;
		o->is_sp = true;
		return true;
	}
	if (!IS_DIGIT(token[0]) || (token[1] && (!IS_DIGIT(token[1]) || token[2]))) {
		return false;
	}
	o->kind = atoi(token);
	return o->kind < 31;
}

/// Parse a shift or an extension. Only the latter can do without an amount.
static bool parse_modifier(const char *token, Arm64Operand *o) {
	static const char *const shifts[] = { "lsl", "lsr", "asr", "ror" };
	static const char *const extends[] = { "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx" };
	const char *amount = NULL;
	for (ut32 i = 0; i < RZ_ARRAY_SIZE(shifts); i++) {
		if (rz_str_startswith(token, shifts[i])) {
			o->type = ARM64_SHIFT;
			o->kind = i;
			amount = token + 3;
		}
	}
	for (ut32 i = 0; i < RZ_ARRAY_SIZE(extends); i++) {
		if (rz_str_startswith(token, extends[i])) {
			o->type = ARM64_EXTEND;
			o->kind = i;
			amount = token + 4;
		}
	}
	if (!amount) {
		return false;
	}
	amount = rz_str_trim_head_ro(amount);
	o->has_amount = *amount;
	if (!o->has_amount) {
		return o->type == ARM64_EXTEND;
	}
	return parse_number(amount, &o->value) && o->value < 64;
}

static bool parse_barrier(const char *token, Arm64Operand *o) {
	static const struct {
		const char *name;
		ut8 option;
	} options[] = {
		{ "sy", 15 }, { "st", 14 }, { "ld", 13 }, { "ish", 11 }, { "ishst", 10 }, { "ishld", 9 },
		{ "nsh", 7 }, { "nshst", 6 }, { "nshld", 5 }, { "osh", 3 }, { "oshst", 2 }, { "oshld", 1 }
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(options); i++) {
		if (!rz_str_casecmp(token, options[i].name)) {
			o->type = ARM64_BARRIER;
			o->value = options[i].option;
			return true;
		}
	}
	return false;
}

static bool parse_system_register(const char *token, Arm64Operand *o) {
	o->type = ARM64_SYSTEM_REGISTER;
	for (size_t i = 0; msr_const[i].name; i++) {
		if (!rz_str_casecmp(token, msr_const[i].name)) {
			o->value = msr_const[i].val;
			return true;
		}
	}
	return parse_number(token, &o->value) && o->value <= UT16_MAX;
}

/// Parse the operand in the given token, which gets modified
static bool parse_operand(char *token, Arm64Line *line, ut64 pc) {
	Arm64Operand *o = &line->operands[line->count];
	*o = (Arm64Operand){ 0 };
	rz_str_trim(token);
	if (*token == '[') {
		o->mem_start = true;
		token++;
	}
	if (rz_str_endswith(token, "]!")) {
		line->writeback = true;
		token[strlen(token) - 1] = '\0';
	}
	if (rz_str_endswith(token, "]")) {
		o->mem_end = true;
		token[strlen(token) - 1] = '\0';
	}
	rz_str_trim(token);
	if (line->count == (strcmp(line->mnemonic, "msr") ? 1 : 0) && (!strcmp(line->mnemonic, "msr") || !strcmp(line->mnemonic, "mrs"))) {
		return parse_system_register(token, o);
	}
	if (!strcmp(token, ".")) {
		o->type = ARM64_CONSTANT;
		o->value = pc;
		return true;
	}
	if (parse_number(token, &o->value)) {
		o->type = ARM64_CONSTANT;
		return true;
	}
	return parse_register(token, o) || parse_modifier(token, o) || parse_barrier(token, o);
}

static bool parse_operands(char *text, Arm64Line *line, ut64 pc) {
	while (text) {
		char *next = strchr(text, ',');
		if (next) {
			*next++ = '\0';
		}
		if (line->count >= ARM64_MAX_OPERANDS) {
			RZ_LOG_ERROR("assembler: arm64: maximum number of operands reached.\n");
			return false;
		}
		if (!parse_operand(text, line, pc)) {
			return false;
		}
		line->count++;
		text = next;
	}
	return true;
}

static ut32 assemble_line(const Arm64Line *line, ut64 pc) {
	if (rz_str_startswith(line->mnemonic, "b.")) {
		return encode_branch_condition(line, pc);
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(instructions); i++) {
		const Arm64Instruction *insn = &instructions[i];
		if (strcmp(line->mnemonic, insn->mnemonic)) {
			continue;
		}
		if (insn->encode != encode_load_store && insn->encode != encode_pair && (line->writeback || has_brackets(line))) {
			return ARM64_INVALID;
		}
		return insn->encode(line, insn->base, pc);
	}
	return ARM64_INVALID;
}

/**
 * \brief Assemble one instruction of AArch64
 * \param str the text, the mnemonic is separated by a space from its operands
 * \param op receives the four bytes of the instruction as big endian number, or UT32_MAX
 * \return true on success
 */
RZ_IPI bool arm64ass(const char *str, ut64 addr, ut32 *op) {
	*op = UT32_MAX;
	char *text = rz_str_dup(str);
	if (!text) {
		return false;
	}
	Arm64Line line = { .mnemonic = text };
	rz_str_trim_tail(text);
	char *operands = strchr(text, ' ');
	if (operands) {
		*operands++ = '\0';
	}
	if (parse_operands(operands, &line, addr)) {
		const ut32 insn = assemble_line(&line, addr);
		if (insn != ARM64_INVALID) {
			*op = rz_swap_ut32(insn);
		}
	}
	free(text);
	return *op != UT32_MAX;
}
