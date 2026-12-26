// SPDX-FileCopyrightText: 2008-2020 pancake
// SPDX-FileCopyrightText: 2008-2020 unlogic
// SPDX-FileCopyrightText: 2008-2020 emvivre
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_asm.h>
#include <rz_lib.h>
#include <rz_types.h>
#include <rz_util.h>
#include "asm_private.h"

#define MAX_OPERANDS 3
// The longest instruction has 15 bytes, prefixes like bnd and rep come on top.
#define MAX_ENCODED 24
#define NO_REG      (-1)

// Numbers of registers with a fixed role, as in the encoding
enum {
	REG_ACC = 0, // al, ax, eax, rax
	REG_CX = 1,
	REG_DX = 2,
	REG_BX = 3,
	REG_SP = 4,
	REG_BP = 5,
	REG_SI = 6,
	REG_DI = 7,
	REG_IP = 16, // only as the base of an address
};

enum {
	SEG_ES = 0,
	SEG_CS,
	SEG_SS,
	SEG_DS,
	SEG_FS,
	SEG_GS,
};

static const ut8 segment_prefixes[] = { 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65 };

typedef enum {
	OPERAND_NONE = 0,
	OPERAND_IMMEDIATE,
	OPERAND_MEMORY,
	OPERAND_GP, ///< general purpose register
	OPERAND_SEGMENT,
	OPERAND_CONTROL,
	OPERAND_DEBUG,
	OPERAND_FPU,
} OperandKind;

typedef struct {
	OperandKind kind;
	int size; ///< bytes of a general purpose register, or as given by a keyword like dword, 0 if unknown
	int reg; ///< number of the register
	// OPERAND_IMMEDIATE
	ut64 magnitude;
	bool negative;
	// OPERAND_MEMORY
	int base; ///< register, REG_IP or NO_REG
	int index; ///< register or NO_REG
	int scale;
	st64 displacement;
	int address_size; ///< bytes of the registers in the address, 0 without any
	int segment; ///< explicit segment or NO_REG
} Operand;

typedef enum {
	DISTANCE_DEFAULT = 0,
	DISTANCE_SHORT,
	DISTANCE_FAR,
} Distance;

typedef struct {
	const char *mnemonic;
	size_t mnemonic_length;
	bool has_bnd;
	Distance distance;
	Operand operands[MAX_OPERANDS];
	int count;
} Line;

typedef struct {
	int bits;
	ut64 pc;
	ut8 data[MAX_ENCODED];
	int length;
} Encoder;

struct definition_t;
typedef bool (*Encode)(Encoder *e, const struct definition_t *def, const Line *line);

typedef enum {
	FLAG_NOT_64 = 1 << 0, ///< does not exist in 64-bit mode
	FLAG_BND = 1 << 1, ///< accepts the prefix bnd
	FLAG_WAIT = 1 << 2, ///< starts with fwait
	FLAG_PREFIX_66 = 1 << 3, ///< mandatory prefix
	FLAG_PREFIX_F3 = 1 << 4, ///< mandatory prefix
} DefinitionFlags;

typedef struct definition_t {
	const char *mnemonic;
	Encode encode;
	ut32 opcode; ///< up to 4 bytes, the first one is the most significant
	ut8 extension; ///< the field reg of ModRM, or what the function documents
	ut8 size; ///< bytes of the operand, 0 if there is no single one
	ut32 flags;
} Definition;

/* Output */

static void put(Encoder *e, ut64 value, int size) {
	for (int i = 0; i < size && e->length < MAX_ENCODED; i++, value >>= 8) {
		e->data[e->length++] = value;
	}
}

static void put_opcode(Encoder *e, ut32 opcode) {
	for (int shift = 24; shift >= 0; shift -= 8) {
		if (opcode >> shift || !shift) {
			put(e, opcode >> shift, 1);
		}
	}
}

/**
 * \brief Write the prefixes and the opcode.
 *
 * \param operand_size 2, 4 or 8 to select it with a prefix, everything else if the opcode implies it.
 * \param reg Register in the field reg, or NULL.
 * \param rm Register or memory operand in the field rm or in the opcode, or NULL.
 */
static bool put_head(Encoder *e, ut32 flags, ut32 opcode, int operand_size, const Operand *reg, const Operand *rm) {
	const bool is_memory = rm && rm->kind == OPERAND_MEMORY;
	if (flags & FLAG_WAIT) {
		put(e, 0x9b, 1);
	}
	if (is_memory) {
		if (rm->segment != NO_REG) {
			put(e, segment_prefixes[rm->segment], 1);
		}
		if (rm->address_size && rm->address_size * 8 != e->bits) {
			if (rm->address_size == 8 || (rm->address_size == 2 && e->bits == 64)) {
				return false;
			}
			put(e, 0x67, 1);
		}
	}
	if ((operand_size == 2 && e->bits != 16) || (operand_size == 4 && e->bits == 16) || flags & FLAG_PREFIX_66) {
		put(e, 0x66, 1);
	}
	if (flags & FLAG_PREFIX_F3) {
		put(e, 0xf3, 1);
	}
	ut8 rex = 0;
	if (operand_size == 8) {
		rex |= 0x48;
	}
	if (reg && reg->reg >= 8) {
		rex |= 0x44;
	}
	if (is_memory) {
		if (rm->index >= 8) {
			rex |= 0x42;
		}
		if (rm->base >= 8 && rm->base != REG_IP) {
			rex |= 0x41;
		}
	} else if (rm && rm->reg >= 8) {
		rex |= 0x41;
	}
	if (rex) {
		const Operand *registers[] = { reg, is_memory ? NULL : rm };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(registers); i++) {
			const Operand *r = registers[i];
			// With REX the numbers of ah, ch, dh and bh mean spl, bpl, sil and dil
			if (r && r->kind == OPERAND_GP && r->size == 1 && r->reg >= 4 && r->reg < 8) {
				return false;
			}
		}
		if (e->bits != 64) {
			return false;
		}
		put(e, rex, 1);
	}
	put_opcode(e, opcode);
	return true;
}

static int scale_bits(int scale) {
	switch (scale) {
	case 8: return 3;
	case 4: return 2;
	case 2: return 1;
	default: return 0;
	}
}

static bool put_address_16(Encoder *e, int field, const Operand *m) {
	int base = m->base, index = m->index;
	if (index == REG_BX || index == REG_BP) {
		base = m->index;
		index = m->base;
	}
	int rm;
	if (m->scale > 1) {
		return false;
	} else if (base == REG_BX && index == REG_SI) {
		rm = 0;
	} else if (base == REG_BX && index == REG_DI) {
		rm = 1;
	} else if (base == REG_BP && index == REG_SI) {
		rm = 2;
	} else if (base == REG_BP && index == REG_DI) {
		rm = 3;
	} else if (index != NO_REG) {
		return false;
	} else if (base == REG_SI) {
		rm = 4;
	} else if (base == REG_DI) {
		rm = 5;
	} else if (base == REG_BP) {
		rm = 6;
	} else if (base == REG_BX) {
		rm = 7;
	} else {
		return false;
	}
	if (m->displacement < ST16_MIN || m->displacement > UT16_MAX) {
		return false;
	}
	const st16 displacement = m->displacement;
	// [bp] without a displacement encodes something else
	int mod = displacement || rm == 6 ? 1 : 0;
	if (displacement < ST8_MIN || displacement > ST8_MAX) {
		mod = 2;
	}
	put(e, mod << 6 | field << 3 | rm, 1);
	put(e, displacement, mod);
	return true;
}

/// Whether 4 bytes are enough. 64-bit addresses extend their sign, the other ones wrap around.
static bool displacement_fits(st64 displacement, int address_size) {
	if (address_size == 8) {
		return displacement >= ST32_MIN && displacement <= ST32_MAX;
	}
	return displacement >= -(st64)UT32_MAX && displacement <= UT32_MAX;
}

/**
 * \brief Write ModRM, SIB and the displacement of an address.
 *
 * \param field The field reg of ModRM, without the bit in REX.
 * \param wide Use 4 bytes for a displacement which fits into one byte.
 */
static bool put_address(Encoder *e, int field, const Operand *m, bool wide) {
	if (m->address_size == 2) {
		return put_address_16(e, field, m);
	}
	if (!m->address_size) {
		if (e->bits == 16) {
			if (m->displacement < ST16_MIN || m->displacement > UT16_MAX) {
				return false;
			}
			put(e, field << 3 | 6, 1);
			put(e, m->displacement, 2);
			return true;
		}
		if (!displacement_fits(m->displacement, e->bits / 8)) {
			return false;
		}
		if (e->bits == 64) {
			// Without SIB it would be relative to rip
			put(e, field << 3 | 4, 1);
			put(e, 0x25, 1);
		} else {
			put(e, field << 3 | 5, 1);
		}
		put(e, m->displacement, 4);
		return true;
	}
	if (!displacement_fits(m->displacement, m->address_size)) {
		return false;
	}
	const st32 displacement = m->displacement;
	if (m->base == REG_IP) {
		if (m->index != NO_REG || e->bits == 16) {
			return false;
		}
		put(e, field << 3 | 5, 1);
		put(e, displacement, 4);
		return true;
	}
	if (m->index == REG_SP) {
		return false;
	}
	const int scale = scale_bits(m->scale);
	if (m->base == NO_REG) {
		put(e, field << 3 | 4, 1);
		put(e, scale << 6 | (m->index & 7) << 3 | 5, 1);
		put(e, displacement, 4);
		return true;
	}
	// ebp and r13 without a displacement encode something else
	int mod = !displacement && (m->base & 7) != REG_BP ? 0 : 1;
	if (displacement < ST8_MIN || displacement > ST8_MAX || wide) {
		mod = 2;
	}
	if (m->index != NO_REG || (m->base & 7) == REG_SP) {
		put(e, mod << 6 | field << 3 | 4, 1);
		put(e, scale << 6 | (m->index == NO_REG ? 4 : m->index & 7) << 3 | (m->base & 7), 1);
	} else {
		put(e, mod << 6 | field << 3 | (m->base & 7), 1);
	}
	put(e, displacement, mod == 2 ? 4 : mod);
	return true;
}

static bool put_rm(Encoder *e, int field, const Operand *rm) {
	if (rm->kind == OPERAND_MEMORY) {
		return put_address(e, field, rm, false);
	}
	put(e, 0xc0 | field << 3 | (rm->reg & 7), 1);
	return true;
}

/**
 * \brief Write an instruction with the operands \p reg and \p rm, up to the displacement.
 */
static bool put_reg_rm(Encoder *e, ut32 opcode, int operand_size, const Operand *reg, const Operand *rm) {
	return put_head(e, 0, opcode, operand_size, reg, rm) && put_rm(e, reg->reg & 7, rm);
}

/**
 * \brief Write an instruction with the operand \p rm, whose field reg extends the opcode.
 */
static bool put_extended(Encoder *e, ut32 flags, ut32 opcode, int operand_size, int extension, const Operand *rm) {
	return put_head(e, flags, opcode, operand_size, NULL, rm) && put_rm(e, extension, rm);
}

/**
 * \brief Write an instruction whose opcode contains the register.
 */
static bool put_in_opcode(Encoder *e, ut32 opcode, int operand_size, const Operand *reg) {
	return put_head(e, 0, opcode + (reg->reg & 7), operand_size, NULL, reg);
}

/* Operands */

static bool is_rm(const Operand *o) {
	return o->kind == OPERAND_GP || o->kind == OPERAND_MEMORY;
}

static bool is_accumulator(const Operand *o) {
	return o->kind == OPERAND_GP && o->reg == REG_ACC;
}

static bool is_register(const Operand *o, int reg, int size) {
	return o->kind == OPERAND_GP && o->reg == reg && o->size == size;
}

/// Memory of any or of the given size
static bool is_memory(const Operand *o, int size) {
	return o->kind == OPERAND_MEMORY && (!size || !o->size || o->size == size);
}

/// Memory of an unknown size has the one of the registers in the address
static int size_of(const Operand *o) {
	return o->kind == OPERAND_MEMORY && !o->size ? o->address_size : o->size;
}

/// The size which two operands have in common, 0 if they do not match
static int common_size(const Operand *a, const Operand *b) {
	if (a->kind == OPERAND_MEMORY && b->kind == OPERAND_MEMORY) {
		return 0;
	}
	if (a->kind == OPERAND_MEMORY && !a->size) {
		return b->size;
	}
	if (b->kind == OPERAND_MEMORY && !b->size) {
		return a->size;
	}
	return a->size == b->size ? a->size : 0;
}

static ut64 immediate_bits(const Operand *o) {
	return o->negative ? 0 - o->magnitude : o->magnitude;
}

/**
 * \brief Whether \p size bytes hold an immediate, as a signed or unsigned number.
 *
 * A negative number can be as small as the largest unsigned one: `add cl, -255` is `add cl, 1`.
 */
static bool immediate_fits(const Operand *o, int size) {
	if (size >= 8) {
		return true;
	}
	const ut64 limit = 1ULL << (8 * size);
	return o->magnitude < limit || (!o->negative && o->magnitude >= 0 - limit / 2);
}

/// Whether the number is one of a byte: -128 to 255
static bool is_byte(const Operand *o) {
	return immediate_fits(o, 1) && !(o->negative && o->magnitude > 128);
}

/**
 * \brief Whether the processor gets the same number if it extends the sign of the lower \p from bytes to \p to bytes.
 */
static bool immediate_extends(const Operand *o, int from, int to) {
	const ut64 mask = to >= 8 ? UT64_MAX : (1ULL << (8 * to)) - 1;
	const ut64 bits = immediate_bits(o);
	const int unused = 64 - 8 * from;
	const ut64 extended = (st64)(bits << unused) >> unused;
	return immediate_fits(o, to) && (extended & mask) == (bits & mask);
}

/**
 * \brief Write an immediate of an operation with \p operand_size bytes. 8 byte operations extend 4 bytes.
 */
static bool put_immediate(Encoder *e, const Operand *o, int operand_size) {
	if (operand_size == 8 ? !immediate_extends(o, 4, 8) : !immediate_fits(o, operand_size)) {
		return false;
	}
	put(e, immediate_bits(o), RZ_MIN(operand_size, 4));
	return true;
}

/* Encoding functions of the table */

/// An instruction without operands. \p size is the operand size, if it has to be selected.
static bool encode_fixed(Encoder *e, const Definition *def, const Line *line) {
	return !line->count && put_head(e, def->flags, def->opcode, def->size, NULL, NULL);
}

/// Other modes than the 64-bit mode have always accepted cdqe for the default size.
static bool encode_cdqe(Encoder *e, const Definition *def, const Line *line) {
	if (line->count || e->bits == 16) {
		return false;
	}
	return put_head(e, 0, def->opcode, e->bits == 64 ? 8 : 0, NULL, NULL);
}

// The implicit operands of a string instruction, the first one in the upper half of the extension
enum {
	STRING_SOURCE = 1, // [si]
	STRING_DESTINATION, // es:[di]
	STRING_ACCUMULATOR,
	STRING_PORT, // dx
};
#define STRING(first, second) (STRING_##first << 4 | STRING_##second)

static bool encode_string(Encoder *e, const Definition *def, const Line *line) {
	if (!line->count) {
		return put_head(e, 0, def->opcode, def->size, NULL, NULL);
	}
	if (line->count != 2) {
		return false;
	}
	const int native = e->bits == 16 ? 2 : 4;
	const int size = def->size ? def->size : native;
	Operand address = { 0 };
	for (int i = 0; i < 2; i++) {
		const Operand *o = &line->operands[i];
		const int role = i ? def->extension & 0xf : def->extension >> 4;
		if (role == STRING_ACCUMULATOR) {
			if (!is_register(o, REG_ACC, size)) {
				return false;
			}
			continue;
		} else if (role == STRING_PORT) {
			if (!is_register(o, REG_DX, 2)) {
				return false;
			}
			continue;
		}
		if (!is_memory(o, size) || o->index != NO_REG || o->displacement ||
			o->base != (role == STRING_SOURCE ? REG_SI : REG_DI) ||
			(address.kind && address.address_size != o->address_size)) {
			return false;
		}
		const int segment = role == STRING_SOURCE ? SEG_DS : SEG_ES;
		const bool overrides = o->segment != NO_REG && o->segment != segment;
		if (overrides && role == STRING_DESTINATION) {
			return false;
		}
		const int previous = address.kind ? address.segment : NO_REG;
		address = *o;
		address.segment = overrides ? o->segment : previous;
	}
	return put_head(e, 0, def->opcode, def->size, NULL, &address);
}

static bool encode_arithmetic_immediate(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *immediate = &line->operands[1];
	const int extension = def->extension;
	const int size = size_of(dst);
	if (!is_rm(dst) || !size || size > 8) {
		return false;
	}
	if (size == 1) {
		if (!immediate_fits(immediate, 1)) {
			RZ_LOG_ERROR("assembler: x86.nz: %s: the immediate value exceeds bounds (imm > 255)\n", def->mnemonic);
			return false;
		}
		if (is_accumulator(dst)) {
			return put_head(e, 0, extension << 3 | 4, 1, NULL, NULL) && put_immediate(e, immediate, 1);
		}
		return put_extended(e, 0, 0x80, 1, extension, dst) && put_immediate(e, immediate, 1);
	}
	if (immediate->magnitude < 128) {
		return put_extended(e, 0, 0x83, size, extension, dst) && put_immediate(e, immediate, 1);
	}
	if (is_accumulator(dst)) {
		return put_head(e, 0, extension << 3 | 5, size, NULL, NULL) && put_immediate(e, immediate, size);
	}
	return put_extended(e, 0, 0x81, size, extension, dst) && put_immediate(e, immediate, size);
}

/// add, or, adc, sbb, and, sub, xor, cmp
static bool encode_arithmetic(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *src = &line->operands[1];
	if (line->count != 2) {
		return false;
	}
	if (src->kind == OPERAND_IMMEDIATE) {
		return encode_arithmetic_immediate(e, def, line);
	}
	if (!is_rm(dst) || !is_rm(src)) {
		return false;
	}
	const int size = common_size(dst, src);
	if (!size) {
		RZ_LOG_ERROR("assembler: x86.nz: %s: mismatched operand sizes\n", def->mnemonic);
		return false;
	}
	const ut32 opcode = def->extension << 3 | (size > 1);
	return src->kind == OPERAND_MEMORY ? put_reg_rm(e, opcode | 2, size, dst, src) : put_reg_rm(e, opcode, size, src, dst);
}

static bool encode_test(Encoder *e, const Definition *def, const Line *line) {
	const Operand *a = &line->operands[0], *b = &line->operands[1];
	if (line->count != 2) {
		RZ_LOG_ERROR("assembler: x86.nz: %s: invalid operands\n", def->mnemonic);
		return false;
	}
	if (!is_rm(a)) {
		return false;
	}
	if (b->kind == OPERAND_IMMEDIATE) {
		const int size = size_of(a);
		return size && size <= 8 && put_extended(e, 0, size > 1 ? 0xf7 : 0xf6, size, 0, a) && put_immediate(e, b, size);
	}
	const int size = is_rm(b) ? common_size(a, b) : 0;
	const ut32 opcode = size > 1 ? 0x85 : 0x84;
	if (!size) {
		return false;
	}
	return b->kind == OPERAND_MEMORY ? put_reg_rm(e, opcode, size, a, b) : put_reg_rm(e, opcode, size, b, a);
}

/// not, neg, mul, imul, div, idiv
static bool encode_unary(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	const int size = size_of(o);
	return line->count == 1 && is_rm(o) && size && size <= 8 &&
		put_extended(e, 0, size > 1 ? 0xf7 : 0xf6, size, def->extension, o);
}

static bool encode_imul(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *src = &line->operands[1], *immediate = &line->operands[2];
	if (line->count < 2) {
		return encode_unary(e, def, line);
	}
	const int size = dst->size;
	if (dst->kind != OPERAND_GP || size < 2) {
		return false;
	}
	if (line->count == 2) {
		if (src->kind != OPERAND_IMMEDIATE) {
			return is_rm(src) && common_size(dst, src) && put_reg_rm(e, 0x0faf, size, dst, src);
		}
		if (src->magnitude == UT64_MAX) {
			RZ_LOG_ERROR("assembler: x86.nz: %s: immediate operand exceeds max value (imm == -1)\n", def->mnemonic);
			return false;
		}
		immediate = src;
		src = dst;
	}
	if (!is_rm(src) || !common_size(dst, src) || immediate->kind != OPERAND_IMMEDIATE) {
		return false;
	}
	const st64 value = immediate_bits(immediate);
	const bool is_short = value >= ST8_MIN && value <= ST8_MAX;
	return put_reg_rm(e, is_short ? 0x6b : 0x69, size, dst, src) && put_immediate(e, immediate, is_short ? 1 : size);
}

/// rol, ror, rcl, rcr, shl, shr, sal, sar
static bool encode_shift(Encoder *e, const Definition *def, const Line *line) {
	static const Operand once = { .kind = OPERAND_IMMEDIATE, .magnitude = 1 };
	const Operand *dst = &line->operands[0];
	// `rcl mem [reg]` is an alias for `rcl mem [reg], 1`
	const Operand *count = line->count == 1 ? &once : &line->operands[1];
	const int size = size_of(dst);
	if (line->count < 1 || line->count > 2 || !is_rm(dst) || !size || size > 8) {
		return false;
	}
	const int wide = size > 1;
	if (count->kind != OPERAND_IMMEDIATE) {
		return is_register(count, REG_CX, 1) && put_extended(e, 0, 0xd2 | wide, size, def->extension, dst);
	}
	if (!is_byte(count)) {
		RZ_LOG_ERROR("assembler: x86.nz: %s: the immediate value exceeds bounds (imm > 255 or imm < -128)\n", def->mnemonic);
		return false;
	}
	if (immediate_bits(count) == 1) {
		return put_extended(e, 0, 0xd0 | wide, size, def->extension, dst);
	}
	return put_extended(e, 0, 0xc0 | wide, size, def->extension, dst) && put_immediate(e, count, 1);
}

/// inc and dec
static bool encode_step(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	const int size = size_of(o);
	if (line->count != 1) {
		RZ_LOG_ERROR("assembler: x86.nz: %s: invalid operands\n", def->mnemonic);
		return false;
	}
	if (!is_rm(o) || !size || size > 8) {
		return false;
	}
	if (o->kind == OPERAND_GP && size > 1 && e->bits != 64) {
		return put_in_opcode(e, 0x40 | def->extension << 3, size, o);
	}
	return put_extended(e, 0, size > 1 ? 0xff : 0xfe, size, def->extension, o);
}

/// bsf, bsr
static bool encode_bit_scan(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *src = &line->operands[1];
	return line->count == 2 && dst->kind == OPERAND_GP && dst->size > 1 && is_rm(src) &&
		common_size(dst, src) && put_reg_rm(e, def->opcode, dst->size, dst, src);
}

static bool encode_bswap(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	return line->count == 1 && o->kind == OPERAND_GP && o->size > 2 && put_in_opcode(e, def->opcode, o->size, o);
}

static bool encode_xadd(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *src = &line->operands[1];
	if (line->count != 2 || !is_rm(dst) || src->kind != OPERAND_GP) {
		return false;
	}
	const int size = common_size(dst, src);
	return size && put_reg_rm(e, def->opcode | (size > 1), size, src, dst);
}

static bool encode_xchg(Encoder *e, const Definition *def, const Line *line) {
	const Operand *a = &line->operands[0], *b = &line->operands[1];
	if (line->count != 2 || !is_rm(a) || !is_rm(b)) {
		return false;
	}
	const int size = common_size(a, b);
	if (!size) {
		return false;
	}
	if (b->kind == OPERAND_MEMORY) {
		return put_reg_rm(e, def->opcode | (size > 1), size, a, b);
	}
	const bool same = is_accumulator(a) && is_accumulator(b);
	// In 64-bit mode 0x90 is nop, which does not clear the upper half of rax like `xchg eax, eax`
	if (size > 1 && a->kind == OPERAND_GP && (is_accumulator(a) || is_accumulator(b)) &&
		!(same && size == 4 && e->bits == 64)) {
		return put_in_opcode(e, 0x90, size, is_accumulator(a) ? b : a);
	}
	return put_reg_rm(e, def->opcode | (size > 1), size, b, a);
}

/// Conditional moves
static bool encode_cmov(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *src = &line->operands[1];
	if (line->count != 2 || dst->kind != OPERAND_GP || dst->size < 2 || !is_rm(src) || !common_size(dst, src)) {
		return false;
	}
	Operand pair = *src;
	if (src->kind == OPERAND_MEMORY && src->base == NO_REG && src->index != NO_REG && src->scale == 2) {
		// [eax*2] is shorter as [eax+eax]
		pair.base = src->index;
		pair.scale = 1;
	}
	return put_reg_rm(e, def->opcode, dst->size, dst, &pair);
}

static bool encode_set(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	return line->count == 1 && (is_memory(o, 1) || (o->kind == OPERAND_GP && o->size == 1)) &&
		put_extended(e, 0, def->opcode, 0, 0, o);
}

/// movzx and movsx from memory
static bool encode_mov_extended(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *src = &line->operands[1];
	const int size = src->size ? src->size : 1;
	return line->count == 2 && dst->kind == OPERAND_GP && is_memory(src, 0) && size <= 2 && size < dst->size &&
		put_reg_rm(e, def->opcode | (size == 2), dst->size, dst, src);
}

static bool encode_mov_immediate(Encoder *e, const Operand *dst, const Operand *immediate) {
	const int size = size_of(dst);
	if (!is_rm(dst) || !size || size > 8) {
		return false;
	}
	if (dst->kind == OPERAND_MEMORY) {
		return put_extended(e, 0, size > 1 ? 0xc7 : 0xc6, size, 0, dst) && put_immediate(e, immediate, size);
	}
	if (size < 8) {
		return put_in_opcode(e, size > 1 ? 0xb8 : 0xb0, size, dst) && put_immediate(e, immediate, size);
	}
	if (immediate_extends(immediate, 4, 8)) {
		return put_extended(e, 0, 0xc7, size, 0, dst) && put_immediate(e, immediate, size);
	}
	if (!put_in_opcode(e, 0xb8, size, dst)) {
		return false;
	}
	put(e, immediate_bits(immediate), 8);
	return true;
}

/// mov to or from a control or debug register, which always have the native size
static bool encode_mov_system(Encoder *e, const Operand *system, const Operand *gp, bool to_system) {
	if (gp->kind != OPERAND_GP || gp->size != (e->bits == 64 ? 8 : 4)) {
		return false;
	}
	const bool is_debug = system->kind == OPERAND_DEBUG;
	if (!is_debug && system->reg != 0 && system->reg != 2 && system->reg != 3 && system->reg != 4) {
		return false;
	}
	return put_reg_rm(e, 0x0f20 | is_debug | to_system << 1, 0, system, gp);
}

static bool encode_mov_segment(Encoder *e, const Operand *segment, const Operand *rm, bool to_segment) {
	if (!is_rm(rm) || (rm->size && rm->size != 2) || (to_segment && segment->reg == SEG_CS)) {
		return false;
	}
	// Memory has always 16 bits, only a register is extended
	const int size = rm->kind == OPERAND_GP && !to_segment ? 2 : 0;
	return put_reg_rm(e, to_segment ? 0x8e : 0x8c, size, segment, rm);
}

/// The accumulator from an absolute address, which has the size of the mode
static bool encode_mov_offset(Encoder *e, const Operand *dst, const Operand *src) {
	const st64 displacement = src->displacement;
	if ((e->bits == 16 && (displacement < ST16_MIN || displacement > UT16_MAX)) ||
		(e->bits == 32 && (displacement < ST32_MIN || displacement > UT32_MAX))) {
		return false;
	}
	if (!put_head(e, 0, dst->size > 1 ? 0xa1 : 0xa0, dst->size, NULL, src)) {
		return false;
	}
	put(e, displacement, e->bits / 8);
	return true;
}

static bool encode_mov(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *src = &line->operands[1];
	if (line->count != 2) {
		return false;
	}
	if (src->kind == OPERAND_IMMEDIATE) {
		return encode_mov_immediate(e, dst, src);
	}
	if (dst->kind == OPERAND_CONTROL || dst->kind == OPERAND_DEBUG) {
		return encode_mov_system(e, dst, src, true);
	}
	if (src->kind == OPERAND_CONTROL || src->kind == OPERAND_DEBUG) {
		return encode_mov_system(e, src, dst, false);
	}
	if (dst->kind == OPERAND_SEGMENT) {
		return encode_mov_segment(e, dst, src, true);
	}
	if (src->kind == OPERAND_SEGMENT) {
		return encode_mov_segment(e, src, dst, false);
	}
	const int size = is_rm(dst) && is_rm(src) ? common_size(dst, src) : 0;
	if (!size) {
		return false;
	}
	if (src->kind == OPERAND_MEMORY) {
		if (is_accumulator(dst) && !src->address_size) {
			return encode_mov_offset(e, dst, src);
		}
		return put_reg_rm(e, size > 1 ? 0x8b : 0x8a, size, dst, src);
	}
	const ut32 opcode = size > 1 ? 0x89 : 0x88;
	if (dst->kind == OPERAND_MEMORY) {
		const bool wide = dst->address_size > 2 && dst->base == REG_BP && dst->index == NO_REG;
		return put_head(e, 0, opcode, size, src, dst) && put_address(e, src->reg & 7, dst, wide);
	}
	return put_reg_rm(e, opcode, size, src, dst);
}

/// Only for MOV r64, imm64
static bool encode_movabs(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *src = &line->operands[1];
	if (line->count != 2 || dst->kind != OPERAND_GP || dst->size != 8 || src->kind != OPERAND_IMMEDIATE ||
		!put_in_opcode(e, def->opcode, 8, dst)) {
		return false;
	}
	put(e, immediate_bits(src), 8);
	return true;
}

static bool encode_lea(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0];
	Operand src = line->operands[1];
	if (line->count != 2 || dst->kind != OPERAND_GP || dst->size < 2) {
		return false;
	}
	if (src.kind == OPERAND_IMMEDIATE) {
		const st64 address = immediate_bits(&src);
		src = (Operand){ .kind = OPERAND_MEMORY, .base = NO_REG, .index = NO_REG, .segment = NO_REG, .displacement = address };
	}
	if (src.kind != OPERAND_MEMORY) {
		return false;
	}
	if (e->bits == 64 && !src.address_size) {
		const int prefixes = (dst->size != 4 || dst->reg >= 8) + (src.segment != NO_REG);
		// opcode, ModRM and displacement have 6 bytes
		const ut64 next = e->pc + e->length + prefixes + 6;
		const st64 distance = (ut64)src.displacement - next;
		if (distance >= ST32_MIN && distance <= ST32_MAX) {
			src.base = REG_IP;
			src.address_size = 8;
			src.displacement = distance;
		}
	}
	return put_reg_rm(e, def->opcode, dst->size, dst, &src);
}

static bool encode_les(Encoder *e, const Definition *def, const Line *line) {
	const Operand *dst = &line->operands[0], *src = &line->operands[1];
	return line->count == 2 && dst->kind == OPERAND_GP && dst->size > 1 && src->kind == OPERAND_MEMORY &&
		put_reg_rm(e, def->opcode, dst->size, dst, src);
}

/**
 * \brief The operand size of push, pop and indirect branches.
 *
 * \return 0 if it is the one of the mode, 2 or 4 if a prefix has to select it, -1 if it is not possible.
 */
static int stack_size(const Encoder *e, int size) {
	if (!size || size * 8 == e->bits) {
		return 0;
	}
	return size == 2 || (size == 4 && e->bits == 16) ? size : -1;
}

/// The extension 1 is for pop, 0 for push
static bool encode_stack_segment(Encoder *e, int reg, int is_pop) {
	if (reg == SEG_FS || reg == SEG_GS) {
		return put_head(e, 0, (reg == SEG_FS ? 0x0fa0 : 0x0fa8) | is_pop, 0, NULL, NULL);
	}
	if (e->bits == 64 || (is_pop && reg == SEG_CS)) {
		return false;
	}
	return put_head(e, 0, 6 | reg << 3 | is_pop, 0, NULL, NULL);
}

static bool encode_push(Encoder *e, const Definition *def, const Line *line) {
	static const Operand zero = { .kind = OPERAND_IMMEDIATE };
	// `push` has always been accepted for `push 0`
	const Operand *o = line->count ? &line->operands[0] : &zero;
	if (line->count > 1) {
		return false;
	}
	if (o->kind == OPERAND_SEGMENT) {
		return encode_stack_segment(e, o->reg, 0);
	}
	if (o->kind == OPERAND_IMMEDIATE) {
		// 64-bit mode extends 4 bytes
		const bool is_native = o->size == 1 || (o->size == 4 && e->bits == 64);
		const int selected = is_native ? 0 : stack_size(e, o->size);
		if (selected < 0) {
			return false;
		}
		const int size = selected ? selected : e->bits / 8;
		const bool is_short = immediate_extends(o, 1, size);
		if (o->size == 1 && !is_short) {
			return false;
		}
		if (!put_head(e, 0, is_short ? 0x6a : 0x68, size == 8 ? 0 : size, NULL, NULL)) {
			return false;
		}
		if (is_short) {
			put(e, immediate_bits(o), 1);
			return true;
		}
		return put_immediate(e, o, size);
	}
	const int size = is_rm(o) ? stack_size(e, o->size) : -1;
	if (size < 0) {
		return false;
	}
	return o->kind == OPERAND_GP ? put_in_opcode(e, def->opcode, size, o) : put_extended(e, 0, 0xff, size, 6, o);
}

static bool encode_pop(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	if (line->count != 1) {
		return false;
	}
	if (o->kind == OPERAND_SEGMENT) {
		return encode_stack_segment(e, o->reg, 1);
	}
	const int size = is_rm(o) ? stack_size(e, o->size) : -1;
	if (size < 0) {
		return false;
	}
	return o->kind == OPERAND_GP ? put_in_opcode(e, def->opcode, size, o) : put_extended(e, 0, 0x8f, size, 0, o);
}

/// Shared by in and out
static bool encode_port(Encoder *e, const Definition *def, const Line *line, const Operand *data, const Operand *port) {
	if (line->count != 2 || !is_accumulator(data) || data->size > 4) {
		return false;
	}
	const ut32 opcode = def->opcode | (data->size > 1);
	if (is_register(port, REG_DX, 2)) {
		return put_head(e, 0, opcode | 8, data->size, NULL, NULL);
	}
	return port->kind == OPERAND_IMMEDIATE && is_byte(port) &&
		put_head(e, 0, opcode, data->size, NULL, NULL) && put_immediate(e, port, 1);
}

static bool encode_in(Encoder *e, const Definition *def, const Line *line) {
	return encode_port(e, def, line, &line->operands[0], &line->operands[1]);
}

static bool encode_out(Encoder *e, const Definition *def, const Line *line) {
	return encode_port(e, def, line, &line->operands[1], &line->operands[0]);
}

static bool encode_int(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	return line->count == 1 && o->kind == OPERAND_IMMEDIATE && is_byte(o) &&
		put_head(e, 0, def->opcode, 0, NULL, NULL) && put_immediate(e, o, 1);
}

/// aam and aad, their default base is 10
static bool encode_ascii_adjust(Encoder *e, const Definition *def, const Line *line) {
	if (line->count) {
		return encode_int(e, def, line);
	}
	put(e, def->opcode, 1);
	put(e, 10, 1);
	return true;
}

/// ret and retf. The far return is the opcode with bit 3.
static bool encode_ret(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	const ut32 opcode = def->opcode | (line->distance == DISTANCE_FAR ? 8 : 0);
	if (!line->count) {
		return put_head(e, 0, opcode | 1, 0, NULL, NULL);
	}
	return line->count == 1 && o->kind == OPERAND_IMMEDIATE && put_head(e, 0, opcode, 0, NULL, NULL) &&
		put_immediate(e, o, 2);
}

/**
 * \brief The distance from the end of an instruction with \p size further bytes to the target.
 *
 * The addresses of 16-bit and 32-bit code wrap around.
 *
 * \return false if 4 bytes are not enough.
 */
static bool branch_distance(const Encoder *e, const Operand *target, int size, st64 *distance) {
	const ut64 next = e->pc + e->length + size;
	ut64 address = immediate_bits(target);
	if (e->bits != 64 && immediate_fits(target, 4)) {
		address &= UT32_MAX;
	}
	*distance = address - next;
	if (*distance >= ST32_MIN && *distance <= ST32_MAX) {
		return true;
	}
	if (e->bits == 64 || address > UT32_MAX || next > UT32_MAX) {
		return false;
	}
	*distance = (st32)*distance;
	return true;
}

static bool put_short_branch(Encoder *e, ut32 opcode, const Operand *target) {
	st64 distance;
	if (!branch_distance(e, target, 2, &distance) || distance < ST8_MIN || distance > ST8_MAX) {
		return false;
	}
	put(e, opcode, 1);
	put(e, distance, 1);
	return true;
}

/// jmp and call to an address. 16-bit code only needs a prefix for another 64 KB.
static bool put_near_branch(Encoder *e, ut32 opcode, const Operand *target) {
	st64 distance;
	if (e->bits == 16) {
		const ut64 next = e->pc + e->length + 3;
		const bool same_segment = (immediate_bits(target) ^ next) <= UT16_MAX || (target->negative && next <= UT16_MAX);
		if (branch_distance(e, target, 3, &distance) &&
			(same_segment || (distance >= ST16_MIN && distance <= ST16_MAX))) {
			put(e, opcode, 1);
			put(e, distance, 2);
			return true;
		}
		put(e, 0x66, 1);
	}
	if (!branch_distance(e, target, 5, &distance)) {
		return false;
	}
	put(e, opcode, 1);
	put(e, distance, 4);
	return true;
}

/// jmp and call through a register or memory
static bool put_indirect_branch(Encoder *e, int extension, const Operand *o) {
	int size = is_rm(o) ? stack_size(e, o->size) : -1;
	if (o->kind == OPERAND_GP && o->size == 4 && e->bits == 64) {
		// `call eax` has always been accepted for `call rax`
		size = 0;
	}
	// The 16-bit forms do not exist on all processors in 64-bit mode
	return size >= 0 && !(size && e->bits == 64) && put_extended(e, 0, 0xff, size, extension, o);
}

static bool encode_call(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	if (line->count != 1) {
		return false;
	}
	return o->kind == OPERAND_IMMEDIATE ? put_near_branch(e, def->opcode, o) : put_indirect_branch(e, 2, o);
}

static bool encode_jmp(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	if (line->count != 1) {
		return false;
	}
	if (o->kind != OPERAND_IMMEDIATE) {
		return line->distance == DISTANCE_DEFAULT && put_indirect_branch(e, 4, o);
	}
	// The short form has no variant with bnd
	return (!line->has_bnd && put_short_branch(e, 0xeb, o)) || (line->distance == DISTANCE_DEFAULT && put_near_branch(e, def->opcode, o));
}

static bool encode_jcc(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	st64 distance;
	if (line->count != 1 || o->kind != OPERAND_IMMEDIATE) {
		return false;
	}
	if (put_short_branch(e, 0x70 | (def->opcode & 0xf), o)) {
		return true;
	}
	if (line->distance != DISTANCE_DEFAULT) {
		return false;
	}
	if (e->bits == 16) {
		put(e, 0x66, 1);
	}
	if (!branch_distance(e, o, 6, &distance)) {
		return false;
	}
	put_opcode(e, def->opcode);
	put(e, distance, 4);
	return true;
}

static bool encode_loop(Encoder *e, const Definition *def, const Line *line) {
	Operand target = line->operands[0];
	if (line->count != 1 || target.kind != OPERAND_IMMEDIATE) {
		return false;
	}
	const ut64 next = e->pc + e->length + 2;
	if (e->bits == 16 && (immediate_bits(&target) ^ next) <= UT16_MAX) {
		// The addresses of a segment wrap around
		target.magnitude = next + (st16)(immediate_bits(&target) - next);
		target.negative = false;
	}
	return put_short_branch(e, def->opcode, &target);
}

/// An instruction with one operand in memory, of \p size bytes if it is not 0
static bool encode_memory(Encoder *e, const Definition *def, const Line *line) {
	return line->count == 1 && is_memory(&line->operands[0], def->size) &&
		put_extended(e, def->flags, def->opcode, 0, def->extension, &line->operands[0]);
}

/// lldt, lmsw, verr, verw: one 16-bit operand
static bool encode_load_word(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	return line->count == 1 && is_rm(o) && (!o->size || o->size == 2) &&
		put_extended(e, 0, def->opcode, 0, def->extension, o);
}

/// sldt, smsw, str: 16 bits in memory, or extended to the size of a register
static bool encode_store_word(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	if (line->count != 1 || !(is_memory(o, 2) || (o->kind == OPERAND_GP && o->size > 1))) {
		return false;
	}
	return put_extended(e, 0, def->opcode, o->kind == OPERAND_GP ? o->size : 0, def->extension, o);
}

/// Two bytes, the second one with the number of a register of the FPU
static bool put_fpu(Encoder *e, ut32 opcode, int reg) {
	put_opcode(e, opcode | reg);
	return true;
}

/// fadd, fmul, fsub, fsubr, fdiv, fdivr. st(i) as the destination swaps the reversed forms.
static bool encode_fpu_arithmetic(Encoder *e, const Definition *def, const Line *line) {
	const Operand *a = &line->operands[0], *b = &line->operands[1];
	const int extension = def->extension;
	if (line->count == 1 && a->kind == OPERAND_MEMORY) {
		const int size = size_of(a);
		return (size == 4 || size == 8) && put_extended(e, 0, size == 8 ? 0xdc : 0xd8, 0, extension, a);
	}
	if (line->count != 2 || a->kind != OPERAND_FPU || b->kind != OPERAND_FPU) {
		return false;
	}
	if (!a->reg) {
		return put_fpu(e, 0xd8c0 | extension << 3, b->reg);
	}
	return !b->reg && put_fpu(e, 0xdcc0 | (extension < 4 ? extension : extension ^ 1) << 3, a->reg);
}

/// faddp, fmulp, fsubp, fsubrp, fdivp, fdivrp: st(1) is the default
static bool encode_fpu_pop(Encoder *e, const Definition *def, const Line *line) {
	const Operand *a = &line->operands[0], *b = &line->operands[1];
	if (!line->count) {
		return put_fpu(e, def->opcode, 1);
	}
	return line->count == 2 && a->kind == OPERAND_FPU && b->kind == OPERAND_FPU && !b->reg && put_fpu(e, def->opcode, a->reg);
}

/// fxch, fucom, fucomp, ffree. st(1) is the default if the extension is 1.
static bool encode_fpu_register(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	if (!line->count) {
		return def->extension && put_fpu(e, def->opcode, 1);
	}
	return line->count == 1 && o->kind == OPERAND_FPU && put_fpu(e, def->opcode, o->reg);
}

static bool encode_fpu_cmov(Encoder *e, const Definition *def, const Line *line) {
	const Operand *a = &line->operands[0], *b = &line->operands[1];
	return line->count == 2 && a->kind == OPERAND_FPU && !a->reg && b->kind == OPERAND_FPU && put_fpu(e, def->opcode, b->reg);
}

/// fiadd, fimul, ficom, ficomp, fisub, fisubr, fidiv, fidivr
static bool encode_fpu_integer(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	const int size = size_of(o);
	return line->count == 1 && o->kind == OPERAND_MEMORY && (size == 2 || size == 4) &&
		put_extended(e, 0, size == 2 ? 0xde : 0xda, 0, def->extension, o);
}

/// fild, fist, fistp, fisttp. The opcode is the one for 8 bytes, whose field reg is in \p size.
static bool encode_fpu_convert(Encoder *e, const Definition *def, const Line *line) {
	const Operand *o = &line->operands[0];
	const int size = size_of(o);
	if (line->count != 1 || o->kind != OPERAND_MEMORY) {
		return false;
	}
	switch (size) {
	case 2: return put_extended(e, 0, 0xdf, 0, def->extension, o);
	case 4: return put_extended(e, 0, 0xdb, 0, def->extension, o);
	case 8: return def->opcode && put_extended(e, 0, def->opcode, 0, def->size, o);
	default: return false;
	}
}

/// fstsw and fnstsw
static bool encode_fpu_status(Encoder *e, const Definition *def, const Line *line) {
	if (line->count == 1 && is_register(&line->operands[0], REG_ACC, 2)) {
		return put_head(e, def->flags, 0xdfe0, 0, NULL, NULL);
	}
	return encode_memory(e, def, line);
}

static const Definition definitions[] = {
	{ "aaa", encode_fixed, 0x37, 0, 0, FLAG_NOT_64 },
	{ "aad", encode_ascii_adjust, 0xd5, 0, 0, FLAG_NOT_64 },
	{ "aam", encode_ascii_adjust, 0xd4, 0, 0, FLAG_NOT_64 },
	{ "aas", encode_fixed, 0x3f, 0, 0, FLAG_NOT_64 },
	{ "adc", encode_arithmetic, 0, 2 },
	{ "add", encode_arithmetic, 0, 0 },
	{ "adx", encode_fixed, 0xd4, 0, 0, FLAG_NOT_64 },
	{ "amx", encode_fixed, 0xd5, 0, 0, FLAG_NOT_64 },
	{ "and", encode_arithmetic, 0, 4 },
	{ "bsf", encode_bit_scan, 0x0fbc },
	{ "bsr", encode_bit_scan, 0x0fbd },
	{ "bswap", encode_bswap, 0x0fc8 },
	{ "call", encode_call, 0xe8, 0, 0, FLAG_BND },
	{ "cbw", encode_fixed, 0x98, 0, 2 },
	{ "cdq", encode_fixed, 0x99, 0, 4 },
	{ "cdqe", encode_cdqe, 0x98 },
	{ "clc", encode_fixed, 0xf8 },
	{ "cld", encode_fixed, 0xfc },
	{ "clflush", encode_memory, 0x0fae, 7 },
	{ "clgi", encode_fixed, 0x0f01dd },
	{ "cli", encode_fixed, 0xfa },
	{ "clts", encode_fixed, 0x0f06 },
	{ "cmc", encode_fixed, 0xf5 },
	{ "cmova", encode_cmov, 0x0f47 },
	{ "cmovae", encode_cmov, 0x0f43 },
	{ "cmovb", encode_cmov, 0x0f42 },
	{ "cmovbe", encode_cmov, 0x0f46 },
	{ "cmovc", encode_cmov, 0x0f42 },
	{ "cmove", encode_cmov, 0x0f44 },
	{ "cmovg", encode_cmov, 0x0f4f },
	{ "cmovge", encode_cmov, 0x0f4d },
	{ "cmovl", encode_cmov, 0x0f4c },
	{ "cmovle", encode_cmov, 0x0f4e },
	{ "cmovna", encode_cmov, 0x0f46 },
	{ "cmovnae", encode_cmov, 0x0f42 },
	{ "cmovnb", encode_cmov, 0x0f43 },
	{ "cmovnbe", encode_cmov, 0x0f47 },
	{ "cmovnc", encode_cmov, 0x0f43 },
	{ "cmovne", encode_cmov, 0x0f45 },
	{ "cmovng", encode_cmov, 0x0f4e },
	{ "cmovnge", encode_cmov, 0x0f4c },
	{ "cmovnl", encode_cmov, 0x0f4d },
	{ "cmovnle", encode_cmov, 0x0f4f },
	{ "cmovno", encode_cmov, 0x0f41 },
	{ "cmovnp", encode_cmov, 0x0f4b },
	{ "cmovns", encode_cmov, 0x0f49 },
	{ "cmovnz", encode_cmov, 0x0f45 },
	{ "cmovo", encode_cmov, 0x0f40 },
	{ "cmovp", encode_cmov, 0x0f4a },
	{ "cmovpe", encode_cmov, 0x0f4a },
	{ "cmovpo", encode_cmov, 0x0f4b },
	{ "cmovs", encode_cmov, 0x0f48 },
	{ "cmovz", encode_cmov, 0x0f44 },
	{ "cmp", encode_arithmetic, 0, 7 },
	{ "cmpsb", encode_string, 0xa6, STRING(SOURCE, DESTINATION), 1 },
	{ "cmpsd", encode_string, 0xa7, STRING(SOURCE, DESTINATION), 4 },
	{ "cmpsw", encode_string, 0xa7, STRING(SOURCE, DESTINATION), 2 },
	{ "cpuid", encode_fixed, 0x0fa2 },
	{ "cwd", encode_fixed, 0x99, 0, 2 },
	{ "cwde", encode_fixed, 0x98, 0, 4 },
	{ "daa", encode_fixed, 0x27, 0, 0, FLAG_NOT_64 },
	{ "das", encode_fixed, 0x2f, 0, 0, FLAG_NOT_64 },
	{ "dec", encode_step, 0, 1 },
	{ "div", encode_unary, 0, 6 },
	{ "emms", encode_fixed, 0x0f77 },
	{ "endbr32", encode_fixed, 0xf30f1efb },
	{ "endbr64", encode_fixed, 0xf30f1efa },
	{ "f2xm1", encode_fixed, 0xd9f0 },
	{ "fabs", encode_fixed, 0xd9e1 },
	{ "fadd", encode_fpu_arithmetic, 0, 0 },
	{ "faddp", encode_fpu_pop, 0xdec0 },
	{ "fbld", encode_memory, 0xdf, 4, 10 },
	{ "fbstp", encode_memory, 0xdf, 6, 10 },
	{ "fchs", encode_fixed, 0xd9e0 },
	{ "fclex", encode_fixed, 0xdbe2, 0, 0, FLAG_WAIT },
	{ "fcmovb", encode_fpu_cmov, 0xdac0 },
	{ "fcmovbe", encode_fpu_cmov, 0xdad0 },
	{ "fcmove", encode_fpu_cmov, 0xdac8 },
	{ "fcmovnb", encode_fpu_cmov, 0xdbc0 },
	{ "fcmovnbe", encode_fpu_cmov, 0xdbd0 },
	{ "fcmovne", encode_fpu_cmov, 0xdbc8 },
	{ "fcmovnu", encode_fpu_cmov, 0xdbd8 },
	{ "fcmovu", encode_fpu_cmov, 0xdad8 },
	{ "fcos", encode_fixed, 0xd9ff },
	{ "fdecstp", encode_fixed, 0xd9f6 },
	{ "fdiv", encode_fpu_arithmetic, 0, 6 },
	{ "fdivp", encode_fpu_pop, 0xdef8 },
	{ "fdivr", encode_fpu_arithmetic, 0, 7 },
	{ "fdivrp", encode_fpu_pop, 0xdef0 },
	{ "femms", encode_fixed, 0x0f0e },
	{ "ffree", encode_fpu_register, 0xddc0 },
	{ "fiadd", encode_fpu_integer, 0, 0 },
	{ "ficom", encode_fpu_integer, 0, 2 },
	{ "ficomp", encode_fpu_integer, 0, 3 },
	{ "fidiv", encode_fpu_integer, 0, 6 },
	{ "fidivr", encode_fpu_integer, 0, 7 },
	{ "fild", encode_fpu_convert, 0xdf, 0, 5 },
	{ "fimul", encode_fpu_integer, 0, 1 },
	{ "fincstp", encode_fixed, 0xd9f7 },
	{ "finit", encode_fixed, 0xdbe3, 0, 0, FLAG_WAIT },
	{ "fist", encode_fpu_convert, 0, 2 },
	{ "fistp", encode_fpu_convert, 0xdf, 3, 7 },
	{ "fisttp", encode_fpu_convert, 0xdd, 1, 1 },
	{ "fisub", encode_fpu_integer, 0, 4 },
	{ "fisubr", encode_fpu_integer, 0, 5 },
	{ "fld1", encode_fixed, 0xd9e8 },
	{ "fldcw", encode_memory, 0xd9, 5, 2 },
	{ "fldenv", encode_memory, 0xd9, 4 },
	{ "fldl2e", encode_fixed, 0xd9ea },
	{ "fldl2t", encode_fixed, 0xd9e9 },
	{ "fldlg2", encode_fixed, 0xd9ec },
	{ "fldln2", encode_fixed, 0xd9ed },
	{ "fldpi", encode_fixed, 0xd9eb },
	{ "fldz", encode_fixed, 0xd9ee },
	{ "fmul", encode_fpu_arithmetic, 0, 1 },
	{ "fmulp", encode_fpu_pop, 0xdec8 },
	{ "fnclex", encode_fixed, 0xdbe2 },
	{ "fninit", encode_fixed, 0xdbe3 },
	{ "fnop", encode_fixed, 0xd9d0 },
	{ "fnsave", encode_memory, 0xdd, 6 },
	{ "fnstcw", encode_memory, 0xd9, 7, 2 },
	{ "fnstenv", encode_memory, 0xd9, 6 },
	{ "fnstsw", encode_fpu_status, 0xdd, 7, 2 },
	{ "fpatan", encode_fixed, 0xd9f3 },
	{ "fprem", encode_fixed, 0xd9f8 },
	{ "fprem1", encode_fixed, 0xd9f5 },
	{ "fptan", encode_fixed, 0xd9f2 },
	{ "frndint", encode_fixed, 0xd9fc },
	{ "frstor", encode_memory, 0xdd, 4 },
	{ "fsave", encode_memory, 0xdd, 6, 0, FLAG_WAIT },
	{ "fscale", encode_fixed, 0xd9fd },
	{ "fsin", encode_fixed, 0xd9fe },
	{ "fsincos", encode_fixed, 0xd9fb },
	{ "fsqrt", encode_fixed, 0xd9fa },
	{ "fstcw", encode_memory, 0xd9, 7, 2, FLAG_WAIT },
	{ "fstenv", encode_memory, 0xd9, 6, 0, FLAG_WAIT },
	{ "fstsw", encode_fpu_status, 0xdd, 7, 2, FLAG_WAIT },
	{ "fsub", encode_fpu_arithmetic, 0, 4 },
	{ "fsubp", encode_fpu_pop, 0xdee8 },
	{ "fsubr", encode_fpu_arithmetic, 0, 5 },
	{ "fsubrp", encode_fpu_pop, 0xdee0 },
	{ "ftst", encode_fixed, 0xd9e4 },
	{ "fucom", encode_fpu_register, 0xdde0, 1 },
	{ "fucomp", encode_fpu_register, 0xdde8, 1 },
	{ "fucompp", encode_fixed, 0xdae9 },
	{ "fwait", encode_fixed, 0x9b },
	{ "fxam", encode_fixed, 0xd9e5 },
	{ "fxch", encode_fpu_register, 0xd9c8, 1 },
	{ "fxrstor", encode_memory, 0x0fae, 1 },
	{ "fxsave", encode_memory, 0x0fae, 0 },
	{ "fxtract", encode_fixed, 0xd9f4 },
	{ "fyl2x", encode_fixed, 0xd9f1 },
	{ "fyl2xp1", encode_fixed, 0xd9f9 },
	{ "getsec", encode_fixed, 0x0f37 },
	{ "hlt", encode_fixed, 0xf4 },
	{ "idiv", encode_unary, 0, 7 },
	{ "imul", encode_imul, 0, 5 },
	{ "in", encode_in, 0xe4 },
	{ "inc", encode_step, 0, 0 },
	{ "ins", encode_string, 0x6d, STRING(DESTINATION, PORT) },
	{ "insb", encode_string, 0x6c, STRING(DESTINATION, PORT), 1 },
	{ "insd", encode_string, 0x6d, STRING(DESTINATION, PORT), 4 },
	{ "insw", encode_string, 0x6d, STRING(DESTINATION, PORT), 2 },
	{ "int", encode_int, 0xcd },
	{ "int1", encode_fixed, 0xf1 },
	{ "int3", encode_fixed, 0xcc },
	{ "into", encode_fixed, 0xce, 0, 0, FLAG_NOT_64 },
	{ "invd", encode_fixed, 0x0f08 },
	{ "iret", encode_fixed, 0xcf, 0, 2 },
	{ "iretd", encode_fixed, 0xcf, 0, 4 },
	{ "ja", encode_jcc, 0x0f87, 0, 0, FLAG_BND },
	{ "jae", encode_jcc, 0x0f83, 0, 0, FLAG_BND },
	{ "jb", encode_jcc, 0x0f82, 0, 0, FLAG_BND },
	{ "jbe", encode_jcc, 0x0f86, 0, 0, FLAG_BND },
	{ "jc", encode_jcc, 0x0f82, 0, 0, FLAG_BND },
	{ "je", encode_jcc, 0x0f84, 0, 0, FLAG_BND },
	{ "jg", encode_jcc, 0x0f8f, 0, 0, FLAG_BND },
	{ "jge", encode_jcc, 0x0f8d, 0, 0, FLAG_BND },
	{ "jl", encode_jcc, 0x0f8c, 0, 0, FLAG_BND },
	{ "jle", encode_jcc, 0x0f8e, 0, 0, FLAG_BND },
	{ "jmp", encode_jmp, 0xe9, 0, 0, FLAG_BND },
	{ "jna", encode_jcc, 0x0f86, 0, 0, FLAG_BND },
	{ "jnae", encode_jcc, 0x0f82, 0, 0, FLAG_BND },
	{ "jnb", encode_jcc, 0x0f83, 0, 0, FLAG_BND },
	{ "jnbe", encode_jcc, 0x0f87, 0, 0, FLAG_BND },
	{ "jnc", encode_jcc, 0x0f83, 0, 0, FLAG_BND },
	{ "jne", encode_jcc, 0x0f85, 0, 0, FLAG_BND },
	{ "jng", encode_jcc, 0x0f8e, 0, 0, FLAG_BND },
	{ "jnge", encode_jcc, 0x0f8c, 0, 0, FLAG_BND },
	{ "jnl", encode_jcc, 0x0f8d, 0, 0, FLAG_BND },
	{ "jnle", encode_jcc, 0x0f8f, 0, 0, FLAG_BND },
	{ "jno", encode_jcc, 0x0f81, 0, 0, FLAG_BND },
	{ "jnp", encode_jcc, 0x0f8b, 0, 0, FLAG_BND },
	{ "jns", encode_jcc, 0x0f89, 0, 0, FLAG_BND },
	{ "jnz", encode_jcc, 0x0f85, 0, 0, FLAG_BND },
	{ "jo", encode_jcc, 0x0f80, 0, 0, FLAG_BND },
	{ "jp", encode_jcc, 0x0f8a, 0, 0, FLAG_BND },
	{ "jpe", encode_jcc, 0x0f8a, 0, 0, FLAG_BND },
	{ "jpo", encode_jcc, 0x0f8b, 0, 0, FLAG_BND },
	{ "js", encode_jcc, 0x0f88, 0, 0, FLAG_BND },
	{ "jz", encode_jcc, 0x0f84, 0, 0, FLAG_BND },
	{ "lahf", encode_fixed, 0x9f },
	{ "lea", encode_lea, 0x8d },
	{ "leave", encode_fixed, 0xc9 },
	{ "les", encode_les, 0xc4, 0, 0, FLAG_NOT_64 },
	{ "lfence", encode_fixed, 0x0faee8 },
	{ "lgdt", encode_memory, 0x0f01, 2 },
	{ "lidt", encode_memory, 0x0f01, 3 },
	{ "lldt", encode_load_word, 0x0f00, 2 },
	{ "lmsw", encode_load_word, 0x0f01, 6 },
	{ "lodsb", encode_string, 0xac, STRING(ACCUMULATOR, SOURCE), 1 },
	{ "lodsd", encode_string, 0xad, STRING(ACCUMULATOR, SOURCE), 4 },
	{ "lodsw", encode_string, 0xad, STRING(ACCUMULATOR, SOURCE), 2 },
	{ "loop", encode_loop, 0xe2 },
	{ "mfence", encode_fixed, 0x0faef0 },
	{ "monitor", encode_fixed, 0x0f01c8 },
	{ "mov", encode_mov },
	{ "movabs", encode_movabs, 0xb8 },
	{ "movsb", encode_string, 0xa4, STRING(DESTINATION, SOURCE), 1 },
	{ "movsd", encode_string, 0xa5, STRING(DESTINATION, SOURCE), 4 },
	{ "movsw", encode_string, 0xa5, STRING(DESTINATION, SOURCE), 2 },
	{ "movsx", encode_mov_extended, 0x0fbe },
	{ "movzx", encode_mov_extended, 0x0fb6 },
	{ "mul", encode_unary, 0, 4 },
	{ "mwait", encode_fixed, 0x0f01c9 },
	{ "neg", encode_unary, 0, 3 },
	{ "nop", encode_fixed, 0x90 },
	{ "not", encode_unary, 0, 2 },
	{ "or", encode_arithmetic, 0, 1 },
	{ "out", encode_out, 0xe6 },
	{ "outs", encode_string, 0x6f, STRING(PORT, SOURCE) },
	{ "outsb", encode_string, 0x6e, STRING(PORT, SOURCE), 1 },
	{ "outsd", encode_string, 0x6f, STRING(PORT, SOURCE), 4 },
	{ "outsw", encode_string, 0x6f, STRING(PORT, SOURCE), 2 },
	{ "pop", encode_pop, 0x58 },
	{ "popa", encode_fixed, 0x61, 0, 0, FLAG_NOT_64 },
	{ "popad", encode_fixed, 0x61, 0, 4, FLAG_NOT_64 },
	{ "popal", encode_fixed, 0x61, 0, 4, FLAG_NOT_64 },
	{ "popaw", encode_fixed, 0x61, 0, 2, FLAG_NOT_64 },
	{ "popfd", encode_fixed, 0x9d, 0, 4, FLAG_NOT_64 },
	{ "prefetch", encode_memory, 0x0f0d, 0, 1 },
	{ "push", encode_push, 0x50 },
	{ "pusha", encode_fixed, 0x60, 0, 0, FLAG_NOT_64 },
	{ "pushad", encode_fixed, 0x60, 0, 4, FLAG_NOT_64 },
	{ "pushal", encode_fixed, 0x60, 0, 4, FLAG_NOT_64 },
	{ "pushfd", encode_fixed, 0x9c, 0, 4, FLAG_NOT_64 },
	{ "rcl", encode_shift, 0, 2 },
	{ "rcr", encode_shift, 0, 3 },
	{ "rdmsr", encode_fixed, 0x0f32 },
	{ "rdpmc", encode_fixed, 0x0f33 },
	{ "rdtsc", encode_fixed, 0x0f31 },
	{ "rdtscp", encode_fixed, 0x0f01f9 },
	{ "ret", encode_ret, 0xc2, 0, 0, FLAG_BND },
	{ "retf", encode_ret, 0xca },
	{ "retw", encode_fixed, 0xc3, 0, 2 },
	{ "rol", encode_shift, 0, 0 },
	{ "ror", encode_shift, 0, 1 },
	{ "rsm", encode_fixed, 0x0faa },
	{ "sahf", encode_fixed, 0x9e },
	{ "sal", encode_shift, 0, 6 },
	{ "salc", encode_fixed, 0xd6, 0, 0, FLAG_NOT_64 },
	{ "sar", encode_shift, 0, 7 },
	{ "sbb", encode_arithmetic, 0, 3 },
	{ "scasb", encode_string, 0xae, STRING(ACCUMULATOR, DESTINATION), 1 },
	{ "scasd", encode_string, 0xaf, STRING(ACCUMULATOR, DESTINATION), 4 },
	{ "scasw", encode_string, 0xaf, STRING(ACCUMULATOR, DESTINATION), 2 },
	{ "seta", encode_set, 0x0f97 },
	{ "setae", encode_set, 0x0f93 },
	{ "setb", encode_set, 0x0f92 },
	{ "setbe", encode_set, 0x0f96 },
	{ "setc", encode_set, 0x0f92 },
	{ "sete", encode_set, 0x0f94 },
	{ "setg", encode_set, 0x0f9f },
	{ "setge", encode_set, 0x0f9d },
	{ "setl", encode_set, 0x0f9c },
	{ "setle", encode_set, 0x0f9e },
	{ "setna", encode_set, 0x0f96 },
	{ "setnae", encode_set, 0x0f92 },
	{ "setnb", encode_set, 0x0f93 },
	{ "setnbe", encode_set, 0x0f97 },
	{ "setnc", encode_set, 0x0f93 },
	{ "setne", encode_set, 0x0f95 },
	{ "setng", encode_set, 0x0f9e },
	{ "setnge", encode_set, 0x0f9c },
	{ "setnl", encode_set, 0x0f9d },
	{ "setnle", encode_set, 0x0f9f },
	{ "setno", encode_set, 0x0f91 },
	{ "setnp", encode_set, 0x0f9b },
	{ "setns", encode_set, 0x0f99 },
	{ "setnz", encode_set, 0x0f95 },
	{ "seto", encode_set, 0x0f90 },
	{ "setp", encode_set, 0x0f9a },
	{ "setpe", encode_set, 0x0f9a },
	{ "setpo", encode_set, 0x0f9b },
	{ "sets", encode_set, 0x0f98 },
	{ "setz", encode_set, 0x0f94 },
	{ "sfence", encode_fixed, 0x0faef8 },
	{ "sgdt", encode_memory, 0x0f01, 0 },
	{ "shl", encode_shift, 0, 4 },
	{ "shr", encode_shift, 0, 5 },
	{ "sidt", encode_memory, 0x0f01, 1 },
	{ "sldt", encode_store_word, 0x0f00, 0 },
	{ "smsw", encode_store_word, 0x0f01, 4 },
	{ "stc", encode_fixed, 0xf9 },
	{ "std", encode_fixed, 0xfd },
	{ "stgi", encode_fixed, 0x0f01dc },
	{ "sti", encode_fixed, 0xfb },
	{ "stmxcsr", encode_memory, 0x0fae, 3, 4 },
	{ "stosb", encode_string, 0xaa, STRING(DESTINATION, ACCUMULATOR), 1 },
	{ "stosd", encode_string, 0xab, STRING(DESTINATION, ACCUMULATOR), 4 },
	{ "stosw", encode_string, 0xab, STRING(DESTINATION, ACCUMULATOR), 2 },
	{ "str", encode_store_word, 0x0f00, 1 },
	{ "sub", encode_arithmetic, 0, 5 },
	{ "swapgs", encode_fixed, 0x0f01f8 },
	{ "syscall", encode_fixed, 0x0f05 },
	{ "sysenter", encode_fixed, 0x0f34 },
	{ "sysexit", encode_fixed, 0x0f35 },
	{ "sysret", encode_fixed, 0x0f07 },
	{ "test", encode_test },
	{ "ud2", encode_fixed, 0x0f0b },
	{ "verr", encode_load_word, 0x0f00, 4 },
	{ "verw", encode_load_word, 0x0f00, 5 },
	{ "vmcall", encode_fixed, 0x0f01c1 },
	{ "vmclear", encode_memory, 0x0fc7, 6, 8, FLAG_PREFIX_66 },
	{ "vmlaunch", encode_fixed, 0x0f01c2 },
	{ "vmload", encode_fixed, 0x0f01da },
	{ "vmmcall", encode_fixed, 0x0f01d9 },
	{ "vmptrld", encode_memory, 0x0fc7, 6, 8 },
	{ "vmptrst", encode_memory, 0x0fc7, 7, 8 },
	{ "vmresume", encode_fixed, 0x0f01c3 },
	{ "vmrun", encode_fixed, 0x0f01d8 },
	{ "vmsave", encode_fixed, 0x0f01db },
	{ "vmxoff", encode_fixed, 0x0f01c4 },
	{ "vmxon", encode_memory, 0x0fc7, 6, 8, FLAG_PREFIX_F3 },
	{ "vzeroall", encode_fixed, 0xc5fc77 },
	{ "vzeroupper", encode_fixed, 0xc5f877 },
	{ "wait", encode_fixed, 0x9b },
	{ "wbinvd", encode_fixed, 0x0f09 },
	{ "wrmsr", encode_fixed, 0x0f30 },
	{ "xadd", encode_xadd, 0x0fc0 },
	{ "xchg", encode_xchg, 0x86 },
	{ "xgetbv", encode_fixed, 0x0f01d0 },
	{ "xlatb", encode_fixed, 0xd7 },
	{ "xor", encode_arithmetic, 0, 6 },
	{ "xsetbv", encode_fixed, 0x0f01d1 },
};

/* Parser */

/// The part of a line which is not read yet
typedef struct {
	const char *at;
	const char *end;
} Cursor;

typedef struct {
	const char *text;
	size_t length;
} Word;

static void skip_space(Cursor *c) {
	while (c->at < c->end && IS_WHITECHAR(*c->at)) {
		c->at++;
	}
}

static bool at_end(Cursor *c) {
	skip_space(c);
	return c->at == c->end;
}

static bool accept_char(Cursor *c, char wanted) {
	skip_space(c);
	if (c->at == c->end || *c->at != wanted) {
		return false;
	}
	c->at++;
	return true;
}

/// Letters and digits. The word is empty if the next character is another one.
static Word read_word(Cursor *c) {
	skip_space(c);
	Word word = { c->at, 0 };
	while (c->at < c->end && IS_ALPHANUM(*c->at)) {
		c->at++;
	}
	word.length = c->at - word.text;
	return word;
}

static bool word_is(Word word, const char *name) {
	return strlen(name) == word.length && !rz_str_ncasecmp(name, word.text, word.length);
}

static bool accept_word(Cursor *c, const char *name) {
	Cursor next = *c;
	if (!word_is(read_word(&next), name)) {
		return false;
	}
	*c = next;
	return true;
}

/**
 * \brief Read the text up to \p end, ignoring what is in brackets.
 */
static Cursor read_until(Cursor *c, char end) {
	Cursor part = *c;
	int depth = 0;
	for (; c->at < c->end; c->at++) {
		if (!depth && *c->at == end) {
			part.end = c->at++;
			return part;
		}
		if (*c->at == '(' || *c->at == '[') {
			depth++;
		} else if (*c->at == ')' || *c->at == ']') {
			depth--;
		}
	}
	return part;
}

/// Read any number of signs. Returns whether they negate what follows.
static bool read_signs(Cursor *c) {
	bool negative = false;
	for (;;) {
		if (accept_char(c, '-')) {
			negative = !negative;
		} else if (!accept_char(c, '+')) {
			return negative;
		}
	}
}

/// Whether an expression contains a name. Only numbers and quoted characters have a value.
static bool has_name(Cursor text) {
	char previous = 0;
	for (; text.at < text.end; previous = *text.at++) {
		if (IS_ALPHA(*text.at) && !IS_ALPHANUM(previous) && previous != '"') {
			return true;
		}
	}
	return false;
}

/**
 * \brief Evaluate an expression with an optional $ in front of the first number.
 *
 * A number wider than 64 bits saturates: "mov rax, 0x112233445566778899" is the same as "mov rax, -1".
 */
static bool evaluate(Cursor text, ut64 *magnitude, bool *negative) {
	const bool starts_negative = read_signs(&text);
	accept_char(&text, '$');
	if (at_end(&text)) {
		return false;
	}
	char *expression = rz_str_newf("%s%.*s", starts_negative ? "-" : "", (int)(text.end - text.at), text.at);
	if (!expression) {
		return false;
	}
	RzNumValue value;
	rz_num_value_init(&value);
	char *error = NULL;
	bool ok = rz_num_math_value(NULL, expression, &value, &error);
	if (ok && value.kind == RZ_NUM_KIND_BIG) {
		*negative = false;
		*magnitude = UT64_MAX;
		ok = !starts_negative;
	} else if (ok) {
		*magnitude = rz_num_value_to_ut64(&value);
		*negative = value.kind == RZ_NUM_KIND_UT64 ? value.negative : starts_negative && (st64)*magnitude < 0;
		if (*negative) {
			*magnitude = 0 - *magnitude;
		}
	}
	rz_num_value_fini(&value);
	free(error);
	free(expression);
	return ok;
}

static int find_word(Word word, const char *const *names, size_t count) {
	for (size_t i = 0; i < count; i++) {
		if (word_is(word, names[i])) {
			return i;
		}
	}
	return NO_REG;
}

static bool parse_register(Word word, Operand *o) {
	// All in the order of the encoding
	static const char *const names[][16] = {
		{ "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh" },
		{ "ax", "cx", "dx", "bx", "sp", "bp", "si", "di" },
		{ "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
			"r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d" },
		{ "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
			"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" },
	};
	static const char *const segments[] = { "es", "cs", "ss", "ds", "fs", "gs" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		o->reg = find_word(word, names[i], i < 2 ? 8 : 16);
		if (o->reg != NO_REG) {
			o->kind = OPERAND_GP;
			o->size = 1 << i;
			return true;
		}
	}
	o->reg = find_word(word, segments, RZ_ARRAY_SIZE(segments));
	if (o->reg != NO_REG) {
		o->kind = OPERAND_SEGMENT;
		o->size = 2;
		return true;
	}
	if (word.length == 3 && word.text[2] >= '0' && word.text[2] <= '7') {
		static const struct {
			const char *name;
			OperandKind kind;
		} numbered[] = { { "cr", OPERAND_CONTROL }, { "dr", OPERAND_DEBUG }, { "st", OPERAND_FPU } };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(numbered); i++) {
			if (!rz_str_ncasecmp(word.text, numbered[i].name, 2)) {
				o->kind = numbered[i].kind;
				o->reg = word.text[2] - '0';
				return true;
			}
		}
	}
	return false;
}

/**
 * \brief Read one summand of an address: factors, of which one can be a register.
 */
static bool parse_term(Cursor *c, bool negative, Operand *m) {
	st64 product = negative ? -1 : 1;
	int reg = NO_REG, size = 0;
	do {
		skip_space(c);
		if (c->at < c->end && IS_ALPHA(*c->at)) {
			const Word word = read_word(c);
			Operand o = { 0 };
			if (reg != NO_REG) {
				return false;
			}
			if (word_is(word, "rip") || word_is(word, "eip")) {
				reg = REG_IP;
				size = word_is(word, "rip") ? 8 : 4;
			} else if (parse_register(word, &o) && o.kind == OPERAND_GP && o.size > 1) {
				reg = o.reg;
				size = o.size;
			} else {
				return false;
			}
			continue;
		}
		Cursor number = *c;
		if (accept_char(c, '(')) {
			read_until(c, ')');
		} else {
			accept_char(c, '$');
			if (!read_word(c).length) {
				return false;
			}
		}
		number.end = c->at;
		ut64 magnitude;
		bool is_negative;
		if (has_name(number) || !evaluate(number, &magnitude, &is_negative)) {
			return false;
		}
		product = (ut64)product * (is_negative ? 0 - magnitude : magnitude);
	} while (accept_char(c, '*'));
	if (reg == NO_REG) {
		m->displacement = (ut64)m->displacement + (ut64)product;
		return true;
	}
	if (m->address_size && m->address_size != size) {
		return false;
	}
	m->address_size = size;
	if (product == 1 && m->base == NO_REG) {
		m->base = reg;
		return true;
	}
	if (m->index != NO_REG || reg == REG_IP || (product != 1 && product != 2 && product != 4 && product != 8)) {
		return false;
	}
	m->index = reg;
	m->scale = product;
	return true;
}

static bool parse_address(Cursor text, Operand *m) {
	do {
		const bool negative = read_signs(&text);
		if (!parse_term(&text, negative, m)) {
			return false;
		}
		skip_space(&text);
	} while (text.at < text.end && (*text.at == '+' || *text.at == '-'));
	if (!at_end(&text)) {
		return false;
	}
	if (m->index == REG_SP && m->scale == 1) {
		// esp can not be the index
		m->index = m->base;
		m->base = REG_SP;
	}
	return true;
}

/// Read "fs:" in front of an address
static bool parse_segment(Cursor *c, Operand *m) {
	Cursor next = *c;
	Operand o = { 0 };
	if (parse_register(read_word(&next), &o) && o.kind == OPERAND_SEGMENT && accept_char(&next, ':')) {
		m->segment = o.reg;
		*c = next;
		return true;
	}
	return false;
}

static bool parse_memory(Cursor *text, Operand *m) {
	m->kind = OPERAND_MEMORY;
	m->base = m->index = NO_REG;
	m->scale = 1;
	if (accept_char(text, '[')) {
		Cursor address = read_until(text, ']');
		if (address.end == text->end || !at_end(text)) {
			return false;
		}
		if (m->segment == NO_REG) {
			parse_segment(&address, m);
		}
		return parse_address(address, m);
	}
	// fs:0x30 is the same as fs:[0x30]
	return m->segment != NO_REG && parse_address(*text, m);
}

/// Names of targets consist of letters, digits, dots and underscores, and do not start with a digit
static bool is_name(Cursor text) {
	if (text.at < text.end && IS_DIGIT(*text.at)) {
		return false;
	}
	while (text.at < text.end && (IS_ALPHANUM(*text.at) || *text.at == '.' || *text.at == '_')) {
		text.at++;
	}
	return at_end(&text);
}

/**
 * \brief Read one operand, which takes the whole text.
 *
 * \param is_target Whether a name which is no register is an address. It counts as 0, like in all expressions.
 */
static bool parse_operand(Cursor text, bool is_target, Operand *o) {
	static const struct {
		const char *name;
		int size;
	} sizes[] = {
		{ "byte", 1 },
		{ "word", 2 },
		{ "dword", 4 },
		{ "qword", 8 },
		{ "tbyte", 10 },
		{ "oword", 16 },
	};
	memset(o, 0, sizeof(*o));
	o->segment = NO_REG;
	int size = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(sizes); i++) {
		if (accept_word(&text, sizes[i].name)) {
			size = sizes[i].size;
			break;
		}
	}
	accept_word(&text, "ptr");
	if (at_end(&text)) {
		return false;
	}
	o->size = size;
	if (*text.at == '[' || parse_segment(&text, o)) {
		return parse_memory(&text, o);
	}
	if (!IS_ALPHA(*text.at)) {
		o->kind = OPERAND_IMMEDIATE;
		return (!has_name(text) || (is_target && is_name(text))) && evaluate(text, &o->magnitude, &o->negative);
	}
	const Cursor name = text;
	const Word word = read_word(&text);
	if (word_is(word, "st")) {
		if (!accept_char(&text, '(')) {
			return false;
		}
		const Word number = read_word(&text);
		o->kind = OPERAND_FPU;
		o->reg = number.length == 1 ? *number.text - '0' : NO_REG;
		if (o->reg < 0 || o->reg > 7 || !accept_char(&text, ')')) {
			return false;
		}
	} else if (!parse_register(word, o)) {
		o->kind = OPERAND_IMMEDIATE;
		return is_target && is_name(name) && evaluate(name, &o->magnitude, &o->negative);
	}
	return at_end(&text) && (!size || size == o->size);
}

/* Assembler */

static const Definition *find_definition(Word mnemonic) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(definitions); i++) {
		if (word_is(mnemonic, definitions[i].mnemonic)) {
			return &definitions[i];
		}
	}
	return NULL;
}

static Word read_mnemonic(Cursor *c) {
	skip_space(c);
	Word word = { c->at, 0 };
	while (c->at < c->end && !IS_WHITECHAR(*c->at)) {
		c->at++;
	}
	word.length = c->at - word.text;
	return word;
}

/**
 * \brief Write the prefix of a string instruction in front of another one, if there is one.
 */
static bool encode_repeat(Encoder *e, Word mnemonic) {
	if (word_is(mnemonic, "rep") || word_is(mnemonic, "repe") || word_is(mnemonic, "repz")) {
		put(e, 0xf3, 1);
		return true;
	}
	if (word_is(mnemonic, "repne") || word_is(mnemonic, "repnz")) {
		put(e, 0xf2, 1);
		return true;
	}
	return false;
}

static bool encode_line(Encoder *e, const char *text) {
	Cursor c = { text, text + strlen(text) };
	Word mnemonic = read_mnemonic(&c);
	bool has_bnd = false;
	if (word_is(mnemonic, "bnd")) {
		has_bnd = true;
		put(e, 0xf2, 1);
		mnemonic = read_mnemonic(&c);
	} else if (encode_repeat(e, mnemonic)) {
		mnemonic = read_mnemonic(&c);
	}
	const Definition *def = find_definition(mnemonic);
	if (!def || (has_bnd && !(def->flags & FLAG_BND)) || (e->bits == 64 && def->flags & FLAG_NOT_64)) {
		return false;
	}
	Line line = { .has_bnd = has_bnd };
	const bool is_branch = def->encode == encode_jmp || def->encode == encode_jcc || def->encode == encode_call || def->encode == encode_loop;
	const bool is_jump = def->encode == encode_jmp || def->encode == encode_jcc;
	if (is_jump && accept_word(&c, "short")) {
		line.distance = DISTANCE_SHORT;
	} else if (def->encode == encode_ret && accept_word(&c, "far")) {
		line.distance = DISTANCE_FAR;
	}
	while (!at_end(&c)) {
		const Cursor part = read_until(&c, ',');
		// Nothing follows a comma at the end
		if (line.count == MAX_OPERANDS || !parse_operand(part, is_branch, &line.operands[line.count]) || (part.end < c.end && at_end(&c))) {
			return false;
		}
		line.count++;
	}
	return def->encode(e, def, &line);
}

static int assemble(const RzAsm *a, RzAsmOp *ao, const char *str) {
	Encoder e = { .bits = a->bits, .pc = a->pc };
	if (!encode_line(&e, str)) {
		return -1;
	}
	rz_asm_op_set_buf(ao, e.data, e.length);
	return e.length;
}

RzAsmPlugin rz_asm_plugin_x86_nz = {
	.name = "x86.nz",
	.desc = "x86 handmade assembler",
	.license = "LGPL3",
	.arch = "x86",
	.bits = 16 | 32 | 64,
	.endian = RZ_SYS_ENDIAN_LITTLE,
	.assemble = &assemble
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_ASM,
	.data = &rz_asm_plugin_x86_nz,
	.version = RZ_VERSION
};
#endif
