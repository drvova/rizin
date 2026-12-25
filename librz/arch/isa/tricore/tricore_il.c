// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include "tricore.inc"

#include "tricore_il.h"

static const char *TriCoreREGs[] = {
	"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15",
	"d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",
	"PCXI",
	"PSW",
	"PC",
	"SYSCON",
	"CPU_ID",
	"CORE_ID",
	"BIV",
	"BTV",
	"ISP",
	"ICR",
	"FCX",
	"LCX",
	"COMPAT",
	"DPR0_L",
	"DPR0_U",
	"DPR1_L",
	"DPR1_U",
	"DPR2_L",
	"DPR2_U",
	"DPR3_L",
	"DPR3_U",
	"DPR4_L",
	"DPR4_U",
	"DPR5_L",
	"DPR5_U",
	"DPR6_L",
	"DPR6_U",
	"DPR7_L",
	"DPR7_U",
	"DPR8_L",
	"DPR8_U",
	"DPR9_L",
	"DPR9_U",
	"DPR10_L",
	"DPR10_U",
	"DPR11_L",
	"DPR11_U",
	"DPR12_L",
	"DPR12_U",
	"DPR13_L",
	"DPR13_U",
	"DPR14_L",
	"DPR14_U",
	"DPR15_L",
	"DPR15_U",
	"CPR0_L",
	"CPR0_U",
	"CPR1_L",
	"CPR1_U",
	"CPR2_L",
	"CPR2_U",
	"CPR3_L",
	"CPR3_U",
	"CPR4_L",
	"CPR4_U",
	"CPR5_L",
	"CPR5_U",
	"CPR6_L",
	"CPR6_U",
	"CPR7_L",
	"CPR7_U",
	"CPR8_L",
	"CPR8_U",
	"CPR9_L",
	"CPR9_U",
	"CPR10_L",
	"CPR10_U",
	"CPR11_L",
	"CPR11_U",
	"CPR12_L",
	"CPR12_U",
	"CPR13_L",
	"CPR13_U",
	"CPR14_L",
	"CPR14_U",
	"CPR15_L",
	"CPR15_U",
	"CPXE_0",
	"CPXE_1",
	"CPXE_2",
	"CPXE_3",
	"CPXE_4",
	"CPXE_5",
	"CPXE_6",
	"CPXE_7",
	"DPRE_0",
	"DPRE_1",
	"DPRE_2",
	"DPRE_3",
	"DPRE_4",
	"DPRE_5",
	"DPRE_6",
	"DPRE_7",
	"DPWE_0",
	"DPWE_1",
	"DPWE_2",
	"DPWE_3",
	"DPWE_4",
	"DPWE_5",
	"DPWE_6",
	"DPWE_7",
	"TPS_CON",
	"TPS_TIMER0",
	"TPS_TIMER1",
	"TPS_TIMER2",
	"TPS_EXTIM_ENTRY_CVAL",
	"TPS_EXTIM_ENTRY_LVAL",
	"TPS_EXTIM_EXIT_CVAL",
	"TPS_EXTIM_EXIT_LVAL",
	"TPS_EXTIM_CLASS_EN",
	"TPS_EXTIM_STAT",
	"TPS_EXTIM_FCX",
	"MMU_CON",
	"MMU_ASI",
	"MMU_TVA",
	"MMU_TPA",
	"MMU_TPX",
	"MMU_TFA",
	"MMU_TFAS",
	"PMA01_",
	"PMA01",
	"PMA11",
	"PMA21",
	"DCON2",
	"DCON1",
	"SMACON",
	"DSTR",
	"DATR",
	"DEADD",
	"DIEAR",
	"DIETR",
	"DCON0",
	"PSTR",
	"PCON1",
	"PCON2",
	"PCON0",
	"PIEAR",
	"PIETR",
	"DBGSR",
	"EXEVT",
	"CREVT",
	"SWEVT",
	"TR0EVT",
	"TR0ADR",
	"TR1EVT",
	"TR1ADR",
	"TR2EVT",
	"TR2ADR",
	"TR3EVT",
	"TR3ADR",
	"TR4EVT",
	"TR4ADR",
	"TR5EVT",
	"TR5ADR",
	"TR6EVT",
	"TR6ADR",
	"TR7EVT",
	"TR7ADR",
	"TRIG_ACC",
	"DMS",
	"DCX",
	"TASK_ASI",
	"DBGTCR",
	"CCTRL",
	"CCNT",
	"ICNT",
	"M1CNT",
	"M2CNT",
	"M3CNT",
	"FPU_TRAP_CON",
	"FPU_TRAP_PC",
	"FPU_TRAP_OPC",
	"FPU_TRAP_SRC1",
	"FPU_TRAP_SRC2",
	"FPU_TRAP_SRC3",
	"set_FI",
	"set_FV",
	"set_FZ",
	"set_FU",
	"set_FX",
	NULL
};

static const char *CR_Table(unsigned addr_offset) {
	addr_offset &= 0xffff;
	switch (addr_offset) {
	/// GPR
	case 0xFF00: return "d0";
	case 0xFF04: return "d1";
	case 0xFF08: return "d2";
	case 0xFF0C: return "d3";
	case 0xFF10: return "d4";
	case 0xFF14: return "d5";
	case 0xFF18: return "d6";
	case 0xFF1C: return "d7";
	case 0xFF20: return "d8";
	case 0xFF24: return "d9";
	case 0xFF28: return "d10";
	case 0xFF2C: return "d11";
	case 0xFF30: return "d12";
	case 0xFF34: return "d13";
	case 0xFF38: return "d14";
	case 0xFF3C: return "d15";
	case 0xFF80: return "a0";
	case 0xFF84: return "a1";
	case 0xFF88: return "a2";
	case 0xFF8C: return "a3";
	case 0xFF90: return "a4";
	case 0xFF94: return "a5";
	case 0xFF98: return "a6";
	case 0xFF9C: return "a7";
	case 0xFFA0: return "a8";
	case 0xFFA4: return "a9";
	case 0xFFA8: return "a10";
	case 0xFFAC: return "a11";
	case 0xFFB0: return "a12";
	case 0xFFB4: return "a13";
	case 0xFFB8: return "a14";
	case 0xFFBC: return "a15";
	/// CSFR
	case 0xFE00: return "PCXI";
	case 0xFE04: return "PSW";
	case 0xFE08: return "PC";
	case 0xFE14: return "SYSCON";
	case 0xFE18: return "CPU_ID";
	case 0xFE1C: return "CORE_ID";
	case 0xFE20: return "BIV";
	case 0xFE24: return "BTV";
	case 0xFE28: return "ISP";
	case 0xFE2C: return "ICR";
	case 0xFE38: return "FCX";
	case 0xFE3C: return "LCX";
	case 0x9400: return "COMPAT";
	/// Memory Protection Registers
	case 0xC000: return "DPR0_L";
	case 0xC004: return "DPR0_U";
	case 0xC008: return "DPR1_L";
	case 0xC00C: return "DPR1_U";
	case 0xC010: return "DPR2_L";
	case 0xC014: return "DPR2_U";
	case 0xC018: return "DPR3_L";
	case 0xC01C: return "DPR3_U";
	case 0xC020: return "DPR4_L";
	case 0xC024: return "DPR4_U";
	case 0xC028: return "DPR5_L";
	case 0xC02C: return "DPR5_U";
	case 0xC030: return "DPR6_L";
	case 0xC034: return "DPR6_U";
	case 0xC038: return "DPR7_L";
	case 0xC03C: return "DPR7_U";
	case 0xC040: return "DPR8_L";
	case 0xC044: return "DPR8_U";
	case 0xC048: return "DPR9_L";
	case 0xC04C: return "DPR9_U";
	case 0xC050: return "DPR10_L";
	case 0xC054: return "DPR10_U";
	case 0xC058: return "DPR11_L";
	case 0xC05C: return "DPR11_U";
	case 0xC060: return "DPR12_L";
	case 0xC064: return "DPR12_U";
	case 0xC068: return "DPR13_L";
	case 0xC06C: return "DPR13_U";
	case 0xC070: return "DPR14_L";
	case 0xC074: return "DPR14_U";
	case 0xC078: return "DPR15_L";
	case 0xC07C: return "DPR15_U";
	case 0xD000: return "CPR0_L";
	case 0xD004: return "CPR0_U";
	case 0xD008: return "CPR1_L";
	case 0xD00C: return "CPR1_U";
	case 0xD010: return "CPR2_L";
	case 0xD014: return "CPR2_U";
	case 0xD018: return "CPR3_L";
	case 0xD01C: return "CPR3_U";
	case 0xD020: return "CPR4_L";
	case 0xD024: return "CPR4_U";
	case 0xD028: return "CPR5_L";
	case 0xD02C: return "CPR5_U";
	case 0xD030: return "CPR6_L";
	case 0xD034: return "CPR6_U";
	case 0xD038: return "CPR7_L";
	case 0xD03C: return "CPR7_U";
	case 0xD040: return "CPR8_L";
	case 0xD044: return "CPR8_U";
	case 0xD048: return "CPR9_L";
	case 0xD04C: return "CPR9_U";
	case 0xD050: return "CPR10_L";
	case 0xD054: return "CPR10_U";
	case 0xD058: return "CPR11_L";
	case 0xD05C: return "CPR11_U";
	case 0xD060: return "CPR12_L";
	case 0xD064: return "CPR12_U";
	case 0xD068: return "CPR13_L";
	case 0xD06C: return "CPR13_U";
	case 0xD070: return "CPR14_L";
	case 0xD074: return "CPR14_U";
	case 0xD078: return "CPR15_L";
	case 0xD07C: return "CPR15_U";
	case 0xE000: return "CPXE_0";
	case 0xE004: return "CPXE_1";
	case 0xE008: return "CPXE_2";
	case 0xE00C: return "CPXE_3";
	case 0xE040: return "CPXE_4";
	case 0xE044: return "CPXE_5";
	case 0xE048: return "CPXE_6";
	case 0xE04C: return "CPXE_7";
	case 0xE010: return "DPRE_0";
	case 0xE014: return "DPRE_1";
	case 0xE018: return "DPRE_2";
	case 0xE01C: return "DPRE_3";
	case 0xE050: return "DPRE_4";
	case 0xE054: return "DPRE_5";
	case 0xE058: return "DPRE_6";
	case 0xE05C: return "DPRE_7";
	case 0xE020: return "DPWE_0";
	case 0xE024: return "DPWE_1";
	case 0xE028: return "DPWE_2";
	case 0xE02C: return "DPWE_3";
	case 0xE060: return "DPWE_4";
	case 0xE064: return "DPWE_5";
	case 0xE068: return "DPWE_6";
	case 0xE06C: return "DPWE_7";
	case 0xE400: return "TPS_CON";
	case 0xE404: return "TPS_TIMER0";
	case 0xE408: return "TPS_TIMER1";
	case 0xE40C: return "TPS_TIMER2";
	case 0xE440: return "TPS_EXTIM_ENTRY_CVAL";
	case 0xE444: return "TPS_EXTIM_ENTRY_LVAL";
	case 0xE448: return "TPS_EXTIM_EXIT_CVAL";
	case 0xE44C: return "TPS_EXTIM_EXIT_LVAL";
	case 0xE450: return "TPS_EXTIM_CLASS_EN";
	case 0xE454: return "TPS_EXTIM_STAT";
	case 0xE458: return "TPS_EXTIM_FCX";
	/// Memory Management Registers (If implemented)
	case 0x8000: return "MMU_CON";
	// case 0x8004: return "MMU_ASI";
	case 0x800C: return "MMU_TVA";
	case 0x8010: return "MMU_TPA";
	case 0x8014: return "MMU_TPX";
	case 0x8018: return "MMU_TFA";
	case 0x8020: return "MMU_TFAS";
	case 0x801C: return "PMA01_";
	case 0x8100: return "PMA01";
	case 0x8104: return "PMA11";
	case 0x8108: return "PMA21";
	case 0x9000: return "DCON2";
	case 0x9008: return "DCON1";
	case 0x900C: return "SMACON";
	case 0x9010: return "DSTR";
	case 0x9018: return "DATR";
	case 0x901C: return "DEADD";
	case 0x9020: return "DIEAR";
	case 0x9024: return "DIETR";
	case 0x9040: return "DCON0";
	case 0x9200: return "PSTR";
	case 0x9204: return "PCON1";
	case 0x9208: return "PCON2";
	case 0x920C: return "PCON0";
	case 0x9210: return "PIEAR";
	case 0x9214: return "PIETR";
	/// Debug Registers
	case 0xFD00: return "DBGSR";
	case 0xFD08: return "EXEVT";
	case 0xFD0C: return "CREVT";
	case 0xFD10: return "SWEVT";
	case 0xF000: return "TR0EVT";
	case 0xF004: return "TR0ADR";
	case 0xF008: return "TR1EVT";
	case 0xF00C: return "TR1ADR";
	case 0xF010: return "TR2EVT";
	case 0xF014: return "TR2ADR";
	case 0xF018: return "TR3EVT";
	case 0xF01C: return "TR3ADR";
	case 0xF020: return "TR4EVT";
	case 0xF024: return "TR4ADR";
	case 0xF028: return "TR5EVT";
	case 0xF02C: return "TR5ADR";
	case 0xF030: return "TR6EVT";
	case 0xF034: return "TR6ADR";
	case 0xF038: return "TR7EVT";
	case 0xF03C: return "TR7ADR";
	case 0xFD30: return "TRIG_ACC";
	case 0xFD40: return "DMS";
	case 0xFD44: return "DCX";
	case 0x8004: return "TASK_ASI";
	case 0xFD48: return "DBGTCR";
	case 0xFC00: return "CCTRL";
	case 0xFC04: return "CCNT";
	case 0xFC08: return "ICNT";
	case 0xFC0C: return "M1CNT";
	case 0xFC10: return "M2CNT";
	case 0xFC14: return "M3CNT";
	/// Floating Point Registers
	case 0xA000: return "FPU_TRAP_CON";
	case 0xA004: return "FPU_TRAP_PC";
	case 0xA008: return "FPU_TRAP_OPC";
	case 0xA010: return "FPU_TRAP_SRC1";
	case 0xA014: return "FPU_TRAP_SRC2";
	case 0xA018: return "FPU_TRAP_SRC3";
	default: break;
	}
	return NULL;
}

#include <rz_il/rz_il_opbuilder_begin.h>

/// Number of the address or data registers
#define TRICORE_REGISTERS 16
/// Bits of a register and of a pair of registers
#define WORD_BITS        32
#define DOUBLE_WORD_BITS 64
#define WORD_BYTES       4

#define A(i) (TriCoreREGs[(i)])
#define D(i) (TriCoreREGs[TRICORE_REGISTERS + (i)])

/**
 * \brief Compare the types of the operands with \p shape: 'r' register, 'p' pair of registers, 'i' immediate,
 * 'v' register or immediate, 'm' memory. The other functions rely on it, because the operands of the same
 * instruction depend on the CPU and on the version of Capstone.
 */
static bool operands_are(const RzAsmTriCoreContext *ctx, const char *shape) {
	const cs_detail *detail = ctx->insn->detail;
	if (!detail || detail->tricore.op_count != strlen(shape)) {
		return false;
	}
	for (size_t i = 0; shape[i]; i++) {
		const cs_tricore_op *op = &detail->tricore.operands[i];
		const bool reg = op->type == TRICORE_OP_REG && op->reg >= TRICORE_REG_A0 && op->reg <= TRICORE_REG_D15;
		const bool pair = op->type == TRICORE_OP_REG && op->reg >= TRICORE_REG_E0 && op->reg <= TRICORE_REG_P14;
		bool ok = false;
		switch (shape[i]) {
		case 'r': ok = reg; break;
		case 'p': ok = pair; break;
		case 'i': ok = op->type == TRICORE_OP_IMM; break;
		case 'v': ok = reg || op->type == TRICORE_OP_IMM; break;
		case 'm': ok = op->type == TRICORE_OP_MEM; break;
		default: break;
		}
		if (!ok) {
			return false;
		}
	}
	return true;
}

static const cs_tricore_op *operand(const RzAsmTriCoreContext *ctx, ut32 i) {
	return &ctx->insn->detail->tricore.operands[i];
}

static ut32 operand_count(const RzAsmTriCoreContext *ctx) {
	return ctx->insn->detail ? ctx->insn->detail->tricore.op_count : 0;
}

static bool is_pair(ut32 reg) {
	return reg >= TRICORE_REG_E0 && reg <= TRICORE_REG_P14;
}

/**
 * \brief Index of an address or data register in TriCoreREGs, for a pair that of the register with the lower half
 */
static ut32 register_index(ut32 reg) {
	if (reg >= TRICORE_REG_P0) {
		return (reg - TRICORE_REG_P0) * 2;
	}
	if (reg >= TRICORE_REG_E0) {
		return TRICORE_REGISTERS + (reg - TRICORE_REG_E0) * 2;
	}
	return reg - TRICORE_REG_A0;
}

static ut32 imm(const RzAsmTriCoreContext *ctx, ut32 i) {
	return (ut32)operand(ctx, i)->imm;
}

static ut32 word_bits(const RzAsmTriCoreContext *ctx, ut32 start, ut32 length) {
	return ctx->word >> start & ((1u << length) - 1);
}

/**
 * \brief Bits of the constant which is the last source operand, WORD_BITS if Capstone always extends it correctly
 */
static ut32 constant_bits(const RzAsmTriCoreContext *ctx) {
	switch (ctx->insn->bytes[0]) {
	case 0x13: /// RCR
	case 0x33:
	case 0x53:
	case 0xab:
	case 0x8b: /// RC
	case 0x8f: return 9;
	case 0x9f: /// BRC
	case 0xbf:
	case 0xdf:
	case 0xff: return 4;
	case 0xfb: return 16; /// RLC
	default: return WORD_BITS;
	}
}

/**
 * \brief Value of a register, a pair of registers (64 bits) or an immediate
 *
 * \param sign  extend the sign of the immediate. Capstone does not know which instructions do it.
 */
static RzILOpBitVector *source(const RzAsmTriCoreContext *ctx, ut32 i, bool sign) {
	const cs_tricore_op *op = operand(ctx, i);
	if (op->type == TRICORE_OP_IMM) {
		const ut32 unused = WORD_BITS - constant_bits(ctx);
		const ut32 x = (ut32)op->imm << unused;
		return U32(sign ? (ut32)((st32)x >> unused) : x >> unused);
	}
	const ut32 index = register_index(op->reg);
	if (is_pair(op->reg)) {
		return APPEND(VARG(TriCoreREGs[index + 1]), VARG(TriCoreREGs[index]));
	}
	return VARG(TriCoreREGs[index]);
}

static RzILOpBitVector *value(const RzAsmTriCoreContext *ctx, ut32 i) {
	return source(ctx, i, true);
}

/**
 * \brief One register of a pair
 */
static const char *half_name(const RzAsmTriCoreContext *ctx, ut32 i, bool upper) {
	return TriCoreREGs[register_index(operand(ctx, i)->reg) + (upper ? 1 : 0)];
}

static RzILOpBitVector *low_word(RzILOpBitVector *x) {
	return UNSIGNED(WORD_BITS, x);
}

static RzILOpBitVector *high_word(RzILOpBitVector *x) {
	return UNSIGNED(WORD_BITS, SHIFTR0(x, U8(WORD_BITS)));
}

/**
 * \brief Write a register, or 64 bits into a pair of registers
 */
static RzILOpEffect *write_operand(const RzAsmTriCoreContext *ctx, ut32 i, RzILOpBitVector *x) {
	const ut32 index = register_index(operand(ctx, i)->reg);
	if (!is_pair(operand(ctx, i)->reg)) {
		return SETG(TriCoreREGs[index], x);
	}
	return SEQ3(
		SETL("pair", x),
		SETG(TriCoreREGs[index], low_word(VARL("pair"))),
		SETG(TriCoreREGs[index + 1], high_word(VARL("pair"))));
}

/**
 * \brief Sequence of two effects of which one may be missing
 */
static RzILOpEffect *then(RzILOpEffect *first, RzILOpEffect *second) {
	if (!first) {
		return second;
	}
	return second ? SEQ2(first, second) : first;
}

static RzILOpBitVector *bool_word(RzILOpBool *x) {
	return BOOL_TO_BV(x, WORD_BITS);
}

static RzILOpBool *any_bit(const char *global, ut32 mask) {
	return NON_ZERO(LOGAND(VARG(global), U32(mask)));
}

static RzILOpEffect *set_bits(const char *global, ut32 mask, RzILOpBitVector *x) {
	return SETG(global, LOGOR(LOGAND(VARG(global), U32(~mask)), x));
}

/// Status flags

/**
 * \brief Set the status flags of an arithmetic instruction
 *
 * \param carry      new carry, NULL if it is not changed
 * \param overflow   new overflow, NULL to clear it. The sticky bit is only ever set.
 * \param advanced   new advanced overflow, NULL to clear it. The sticky bit is only ever set.
 */
static RzILOpEffect *set_status(RZ_NULLABLE RzILOpBool *carry, RZ_NULLABLE RzILOpBool *overflow, RZ_NULLABLE RzILOpBool *advanced) {
	ut32 mask = TRICORE_PSW_V | TRICORE_PSW_AV;
	RzILOpBitVector *bits = NULL;
	if (overflow) {
		bits = ITE(overflow, U32(TRICORE_PSW_V | TRICORE_PSW_SV), U32(0));
	}
	if (advanced) {
		RzILOpBitVector *x = ITE(advanced, U32(TRICORE_PSW_AV | TRICORE_PSW_SAV), U32(0));
		bits = bits ? LOGOR(bits, x) : x;
	}
	if (carry) {
		mask |= TRICORE_PSW_C;
		RzILOpBitVector *x = ITE(carry, U32(TRICORE_PSW_C), U32(0));
		bits = bits ? LOGOR(bits, x) : x;
	}
	return bits ? set_bits("PSW", mask, bits) : SETG("PSW", LOGAND(VARG("PSW"), U32(~mask)));
}

/// Lanes: the packed bytes, half-words or words of a result, or the whole result

#define MAX_LANES 4

/// Local variables with the exact results of the lanes
static const char *lane_names[MAX_LANES] = { "r0", "r1", "r2", "r3" };

typedef struct {
	ut32 count; ///< Number of lanes
	ut32 bits; ///< Bits of a lane
	ut32 wide; ///< Bits of the local variables, enough for the exact result
	bool sign; ///< The range of the lanes is that of signed numbers
	bool saturate; ///< Limit the result to the range
	bool round; ///< Keep only the upper half of each lane
	bool no_overflow; ///< The overflow flag is cleared
} Lanes;

static Lanes word_lane(bool sign, bool saturate) {
	const Lanes lanes = { .count = 1, .bits = WORD_BITS, .wide = DOUBLE_WORD_BITS, .sign = sign, .saturate = saturate };
	return lanes;
}

static RzILOpBitVector *extend(ut32 bits, bool sign, RzILOpBitVector *x) {
	return sign ? SIGNED(bits, x) : UNSIGNED(bits, x);
}

/**
 * \brief Extended lane \p i of a word or double word
 */
static RzILOpBitVector *lane_of(const Lanes *lanes, RzILOpBitVector *x, ut32 i) {
	if (lanes->count == 1) {
		return extend(lanes->wide, lanes->sign, x);
	}
	return extend(lanes->wide, lanes->sign, UNSIGNED(lanes->bits, i ? SHIFTR0(x, U8(i * lanes->bits)) : x));
}

static RzILOpBitVector *lane_low(const Lanes *lanes, ut32 i) {
	return UNSIGNED(lanes->bits, VARL(lane_names[i]));
}

static RzILOpBitVector *lane_saturated(const Lanes *lanes, ut32 i) {
	const ut64 all = lanes->bits == DOUBLE_WORD_BITS ? UT64_MAX : (1ull << lanes->bits) - 1;
	const ut64 max = lanes->sign ? all >> 1 : all;
	const ut64 min = lanes->sign ? max + 1 : 0;
	return ITE(SGT(VARL(lane_names[i]), extend(lanes->wide, lanes->sign, UN(lanes->bits, max))),
		UN(lanes->bits, max),
		ITE(SLT(VARL(lane_names[i]), extend(lanes->wide, lanes->sign, UN(lanes->bits, min))),
			UN(lanes->bits, min),
			lane_low(lanes, i)));
}

/**
 * \brief The results of the lanes in one bit vector
 */
static RzILOpBitVector *join_lanes(const Lanes *lanes) {
	RzILOpBitVector *result = NULL;
	for (ut32 i = 0; i < lanes->count; i++) {
		RzILOpBitVector *x = lanes->saturate ? lane_saturated(lanes, i) : lane_low(lanes, i);
		if (lanes->round) {
			x = UNSIGNED(lanes->bits / 2, SHIFTR0(x, U8(lanes->bits / 2)));
		}
		result = result ? APPEND(x, result) : x;
	}
	return result;
}

static RzILOpBool *lanes_overflow(const Lanes *lanes) {
	RzILOpBool *result = NULL;
	for (ut32 i = 0; i < lanes->count; i++) {
		RzILOpBool *x = NE(VARL(lane_names[i]), extend(lanes->wide, lanes->sign, lane_low(lanes, i)));
		result = result ? OR(result, x) : x;
	}
	return result;
}

static RzILOpBool *lanes_advanced_overflow(const Lanes *lanes) {
	RzILOpBool *result = NULL;
	for (ut32 i = 0; i < lanes->count; i++) {
		RzILOpBool *x = MSB(LOGXOR(lane_low(lanes, i), SHIFTL0(lane_low(lanes, i), U8(1))));
		result = result ? OR(result, x) : x;
	}
	return result;
}

/**
 * \brief Set the status flags and the first operand from the local variables with the results of the lanes
 */
static RzILOpEffect *finish_lanes(const RzAsmTriCoreContext *ctx, const Lanes *lanes, RZ_NULLABLE RzILOpBool *carry) {
	return SEQ2(
		set_status(carry, lanes->no_overflow ? NULL : lanes_overflow(lanes), lanes_advanced_overflow(lanes)),
		write_operand(ctx, 0, join_lanes(lanes)));
}

/// Arithmetic and comparisons

typedef enum {
	ALU_ADD,
	ALU_SUB,
	ALU_RSUB,
	ALU_ABS, ///< Uses only the second value
	ALU_ABSDIF,
	ALU_MIN,
	ALU_MAX,
} Alu;

/**
 * \brief Exact result of an operation with two extended values
 */
static RzILOpBitVector *alu(Alu op, RzILOpBitVector *a, RzILOpBitVector *b) {
	switch (op) {
	default:
	case ALU_ADD: return ADD(a, b);
	case ALU_SUB: return SUB(a, b);
	case ALU_RSUB: return SUB(b, a);
	case ALU_ABS:
		rz_il_op_pure_free(a);
		return ITE(MSB(b), NEG(DUP(b)), DUP(b));
	case ALU_ABSDIF: return ITE(SGT(a, b), SUB(DUP(a), DUP(b)), SUB(DUP(b), DUP(a)));
	case ALU_MIN: return ITE(SLT(a, b), DUP(a), DUP(b));
	case ALU_MAX: return ITE(SGT(a, b), DUP(a), DUP(b));
	}
}

/**
 * \brief Index of the first source operand. It is the destination too if the instruction has only two operands.
 */
static ut32 first_source(const RzAsmTriCoreContext *ctx) {
	return operand_count(ctx) == 3 ? 1 : 0;
}

/**
 * \brief Arithmetic instruction with the operands c, a, b or a, b
 */
static RzILOpEffect *arithmetic(const RzAsmTriCoreContext *ctx, Alu op, Lanes lanes) {
	if (!operands_are(ctx, "rrv") && !operands_are(ctx, "rv")) {
		return NULL;
	}
	RzILOpEffect *effect = NULL;
	for (ut32 i = 0; i < lanes.count; i++) {
		RzILOpBitVector *a = lane_of(&lanes, value(ctx, first_source(ctx)), i);
		RzILOpBitVector *b = lane_of(&lanes, value(ctx, first_source(ctx) + 1), i);
		effect = then(effect, SETL(lane_names[i], alu(op, a, b)));
	}
	return then(effect, finish_lanes(ctx, &lanes, NULL));
}

static RzILOpEffect *word_arithmetic(const RzAsmTriCoreContext *ctx, Alu op, bool sign, bool saturate) {
	return arithmetic(ctx, op, word_lane(sign, saturate));
}

static RzILOpEffect *packed_arithmetic(const RzAsmTriCoreContext *ctx, Alu op, ut32 bits, bool sign, bool saturate) {
	const Lanes lanes = { .count = WORD_BITS / bits, .bits = bits, .wide = bits * 2, .sign = sign, .saturate = saturate };
	return arithmetic(ctx, op, lanes);
}

/**
 * \brief rsub D[a]
 */
static RzILOpEffect *negate(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "r")) {
		return NULL;
	}
	const Lanes lanes = word_lane(true, false);
	return SEQ2(
		SETL(lane_names[0], NEG(lane_of(&lanes, value(ctx, 0), 0))),
		finish_lanes(ctx, &lanes, NULL));
}

/**
 * \brief Addition which sets the carry, \p subtract adds the complement of the second value
 */
static RzILOpEffect *add_with_carry(const RzAsmTriCoreContext *ctx, bool subtract, bool use_carry) {
	if (!operands_are(ctx, "rrv")) {
		return NULL;
	}
	const Lanes lanes = word_lane(true, false);
	RzILOpBitVector *b = subtract ? LOGNOT(value(ctx, 2)) : value(ctx, 2);
	RzILOpBitVector *sum = ADD(UNSIGNED(lanes.wide, value(ctx, 1)), UNSIGNED(lanes.wide, DUP(b)));
	RzILOpBitVector *result = ADD(SIGNED(lanes.wide, value(ctx, 1)), SIGNED(lanes.wide, b));
	RzILOpEffect *carry_in = NULL;
	if (use_carry) {
		carry_in = SETL("carry", BOOL_TO_BV(any_bit("PSW", TRICORE_PSW_C), DOUBLE_WORD_BITS));
		sum = ADD(sum, VARL("carry"));
		result = ADD(result, VARL("carry"));
	} else if (subtract) {
		sum = ADD(sum, U64(1));
		result = ADD(result, U64(1));
	}
	return then(carry_in, SEQ3(SETL("sum", sum), SETL(lane_names[0], result), finish_lanes(ctx, &lanes, NON_ZERO(high_word(VARL("sum"))))));
}

/**
 * \brief cadd, caddn, csub and csubn. The flags are only changed if the condition is true.
 */
static RzILOpEffect *conditional_arithmetic(const RzAsmTriCoreContext *ctx, Alu op, bool negated) {
	ut32 a = 0;
	ut32 condition = 1;
	ut32 b = 2;
	if (operands_are(ctx, "rrrv")) {
		condition = 1;
		a = 2;
		b = 3;
	} else if (!operands_are(ctx, "rri")) {
		return NULL;
	}
	const Lanes lanes = word_lane(true, false);
	RzILOpEffect *yes = SEQ2(
		SETL(lane_names[0], alu(op, lane_of(&lanes, value(ctx, a), 0), lane_of(&lanes, value(ctx, b), 0))),
		finish_lanes(ctx, &lanes, NULL));
	RzILOpEffect *no = a ? write_operand(ctx, 0, value(ctx, a)) : NOP();
	return negated ? BRANCH(NON_ZERO(value(ctx, condition)), no, yes) : BRANCH(NON_ZERO(value(ctx, condition)), yes, no);
}

/**
 * \brief Operation with addresses or packed minimum and maximum, which do not change the flags
 */
static RzILOpEffect *plain_arithmetic(const RzAsmTriCoreContext *ctx, Alu op, ut32 bits, bool sign) {
	if (!operands_are(ctx, "rrv") && !operands_are(ctx, "rv")) {
		return NULL;
	}
	const Lanes lanes = { .count = WORD_BITS / bits, .bits = bits, .wide = bits * 2, .sign = sign };
	RzILOpBitVector *result = NULL;
	for (ut32 i = 0; i < lanes.count; i++) {
		RzILOpBitVector *a = lane_of(&lanes, value(ctx, first_source(ctx)), i);
		RzILOpBitVector *b = lane_of(&lanes, source(ctx, first_source(ctx) + 1, sign), i);
		RzILOpBitVector *x = UNSIGNED(bits, alu(op, a, b));
		result = result ? APPEND(x, result) : x;
	}
	return write_operand(ctx, 0, result);
}

/**
 * \brief Addition or subtraction of addresses, which does not change the flags
 */
static RzILOpEffect *address_arithmetic(const RzAsmTriCoreContext *ctx, bool subtract) {
	if (!operands_are(ctx, "rrv") && !operands_are(ctx, "rv")) {
		return NULL;
	}
	RzILOpBitVector *a = value(ctx, first_source(ctx));
	RzILOpBitVector *b = value(ctx, first_source(ctx) + 1);
	return write_operand(ctx, 0, subtract ? SUB(a, b) : ADD(a, b));
}

typedef enum {
	COMPARE_EQ,
	COMPARE_NE,
	COMPARE_LT,
	COMPARE_GE,
	COMPARE_LTU,
	COMPARE_GEU,
	COMPARE_GT,
	COMPARE_LE,
} Compare;

static RzILOpBool *compare(Compare op, RzILOpBitVector *a, RzILOpBitVector *b) {
	switch (op) {
	default:
	case COMPARE_EQ: return EQ(a, b);
	case COMPARE_NE: return NE(a, b);
	case COMPARE_LT: return SLT(a, b);
	case COMPARE_GE: return SGE(a, b);
	case COMPARE_LTU: return ULT(a, b);
	case COMPARE_GEU: return UGE(a, b);
	case COMPARE_GT: return SGT(a, b);
	case COMPARE_LE: return SLE(a, b);
	}
}

/**
 * \brief A constant is only zero extended if it is compared with an unsigned number.
 */
static RzILOpBool *compare_operands(const RzAsmTriCoreContext *ctx, Compare op, ut32 a, ut32 b) {
	return compare(op, value(ctx, a), source(ctx, b, op != COMPARE_LTU && op != COMPARE_GEU));
}

/// How the result of a comparison or of a logical operation with two bits is combined with the old destination
typedef enum {
	ACCUMULATE_NONE,
	ACCUMULATE_AND,
	ACCUMULATE_OR,
	ACCUMULATE_XOR,
	ACCUMULATE_SHIFT,
} Accumulate;

static RzILOpEffect *accumulate(const RzAsmTriCoreContext *ctx, Accumulate how, RzILOpBool *x) {
	RzILOpBitVector *result;
	switch (how) {
	default:
	case ACCUMULATE_NONE: result = bool_word(x); break;
	case ACCUMULATE_AND: result = LOGAND(value(ctx, 0), ITE(x, U32(UT32_MAX), U32(UT32_MAX - 1))); break;
	case ACCUMULATE_OR: result = LOGOR(value(ctx, 0), bool_word(x)); break;
	case ACCUMULATE_XOR: result = LOGXOR(value(ctx, 0), bool_word(x)); break;
	case ACCUMULATE_SHIFT: result = LOGOR(SHIFTL0(value(ctx, 0), U8(1)), bool_word(x)); break;
	}
	return write_operand(ctx, 0, result);
}

static RzILOpEffect *comparison(const RzAsmTriCoreContext *ctx, Compare op, Accumulate how) {
	if (!operands_are(ctx, "rrv")) {
		return NULL;
	}
	return accumulate(ctx, how, compare_operands(ctx, op, 1, 2));
}

/**
 * \brief eqz.a and nez.a
 */
static RzILOpEffect *zero_comparison(const RzAsmTriCoreContext *ctx, bool negated) {
	if (!operands_are(ctx, "rr")) {
		return NULL;
	}
	return accumulate(ctx, ACCUMULATE_NONE, negated ? NON_ZERO(value(ctx, 1)) : IS_ZERO(value(ctx, 1)));
}

/**
 * \brief Comparison of each lane. The result has all bits of a lane set if it is true.
 */
static RzILOpEffect *packed_comparison(const RzAsmTriCoreContext *ctx, Compare op, ut32 bits) {
	if (!operands_are(ctx, "rrr")) {
		return NULL;
	}
	const Lanes lanes = { .count = WORD_BITS / bits, .bits = bits, .wide = bits };
	RzILOpBitVector *result = NULL;
	for (ut32 i = 0; i < lanes.count; i++) {
		RzILOpBitVector *x = ITE(compare(op, lane_of(&lanes, value(ctx, 1), i), lane_of(&lanes, value(ctx, 2), i)),
			UN(bits, UT32_MAX >> (WORD_BITS - bits)), UN(bits, 0));
		result = result ? APPEND(x, result) : x;
	}
	return write_operand(ctx, 0, result);
}

/**
 * \brief eqany.b and eqany.h
 */
static RzILOpEffect *any_equal(const RzAsmTriCoreContext *ctx, ut32 bits) {
	if (!operands_are(ctx, "rrv")) {
		return NULL;
	}
	const Lanes lanes = { .count = WORD_BITS / bits, .bits = bits, .wide = bits };
	RzILOpBool *result = NULL;
	for (ut32 i = 0; i < lanes.count; i++) {
		RzILOpBool *x = EQ(lane_of(&lanes, value(ctx, 1), i), lane_of(&lanes, value(ctx, 2), i));
		result = result ? OR(result, x) : x;
	}
	return accumulate(ctx, ACCUMULATE_NONE, result);
}

/**
 * \brief sat.b, sat.bu, sat.h and sat.hu
 */
static RzILOpEffect *saturate(const RzAsmTriCoreContext *ctx, ut32 bits, bool sign) {
	if (!operands_are(ctx, "rr") && !operands_are(ctx, "r")) {
		return NULL;
	}
	const ut32 source = operand_count(ctx) - 1;
	const ut32 all = (1u << bits) - 1;
	if (!sign) {
		return write_operand(ctx, 0, ITE(UGT(value(ctx, source), U32(all)), U32(all), value(ctx, source)));
	}
	const st32 max = all >> 1;
	const st32 min = -max - 1;
	return write_operand(ctx, 0,
		ITE(SGT(value(ctx, source), S32(max)), S32(max),
			ITE(SLT(value(ctx, source), S32(min)), S32(min), value(ctx, source))));
}

/// Logic

typedef enum {
	LOGIC_AND,
	LOGIC_ANDN,
	LOGIC_NAND,
	LOGIC_NOR,
	LOGIC_OR,
	LOGIC_ORN,
	LOGIC_XNOR,
	LOGIC_XOR,
} Logic;

static RzILOpBitVector *logic(Logic op, RzILOpBitVector *a, RzILOpBitVector *b) {
	switch (op) {
	default:
	case LOGIC_AND: return LOGAND(a, b);
	case LOGIC_ANDN: return LOGAND(a, LOGNOT(b));
	case LOGIC_NAND: return LOGNOT(LOGAND(a, b));
	case LOGIC_NOR: return LOGNOT(LOGOR(a, b));
	case LOGIC_OR: return LOGOR(a, b);
	case LOGIC_ORN: return LOGOR(a, LOGNOT(b));
	case LOGIC_XNOR: return LOGNOT(LOGXOR(a, b));
	case LOGIC_XOR: return LOGXOR(a, b);
	}
}

static RzILOpEffect *word_logic(const RzAsmTriCoreContext *ctx, Logic op) {
	if (!operands_are(ctx, "rrv") && !operands_are(ctx, "rv")) {
		return NULL;
	}
	return write_operand(ctx, 0, logic(op, value(ctx, first_source(ctx)), source(ctx, first_source(ctx) + 1, false)));
}

static RzILOpBitVector *bit_of(RzILOpBitVector *x, ut32 position) {
	return UNSIGNED(1, SHIFTR0(x, U8(position)));
}

/**
 * \brief Operation with bit pos1 of D[a] and bit pos2 of D[b]
 */
static RzILOpEffect *bit_logic(const RzAsmTriCoreContext *ctx, Logic op, Accumulate how) {
	if (!operands_are(ctx, "rriri")) {
		return NULL;
	}
	return accumulate(ctx, how, NON_ZERO(logic(op, bit_of(value(ctx, 1), imm(ctx, 2)), bit_of(value(ctx, 3), imm(ctx, 4)))));
}

/**
 * \brief ins.t and insn.t: D[a] with bit pos1 replaced by bit pos2 of D[b] or by its complement
 */
static RzILOpEffect *insert_bit(const RzAsmTriCoreContext *ctx, bool inverted) {
	if (!operands_are(ctx, "rriri")) {
		return NULL;
	}
	const ut32 position = imm(ctx, 2) & (WORD_BITS - 1);
	RzILOpBitVector *bit = bit_of(value(ctx, 3), imm(ctx, 4));
	return write_operand(ctx, 0,
		LOGOR(LOGAND(value(ctx, 1), U32(~(1u << position))),
			SHIFTL0(UNSIGNED(WORD_BITS, inverted ? LOGNOT(bit) : bit), U8(position))));
}

/// Shifts

typedef struct {
	ut32 bits; ///< Bits of a lane
	bool arithmetic; ///< Shift copies of the sign to the right
	bool flags; ///< Set the overflow flags
	bool carry; ///< Set the carry from the bits which are shifted out
	bool saturate; ///< Limit the result to the range of signed numbers
} Shift;

#define SHIFT_COUNT_BITS 8

/**
 * \brief Exact result of a shift to the left, or to the right if the count is negative
 *
 * \param x a lane, extended to twice its size
 */
static RzILOpBitVector *shifted(const RzAsmTriCoreContext *ctx, const Shift *shift, RzILOpBitVector *x, st32 constant) {
	if (operand(ctx, first_source(ctx) + 1)->type != TRICORE_OP_IMM) {
		x = SHIFTL0(x, U8(shift->bits));
		RzILOpBitVector *count = SUB(U8(shift->bits), VARL("count"));
		return shift->arithmetic ? SHIFTRA(x, count) : SHIFTR0(x, count);
	}
	if (constant >= 0) {
		return SHIFTL0(x, U8(constant));
	}
	return shift->arithmetic ? SHIFTRA(x, U8(-constant)) : SHIFTR0(x, U8(-constant));
}

static RzILOpEffect *shift_instruction(const RzAsmTriCoreContext *ctx, Shift shift) {
	if (!operands_are(ctx, "rrv") && !operands_are(ctx, "rv")) {
		return NULL;
	}
	const ut32 a = first_source(ctx);
	const ut32 b = a + 1;
	/// The count has one bit more than needed for the positions in a lane.
	const ut32 count_bits = shift.bits == WORD_BITS ? 6 : 5;
	const st32 sign_bit = 1 << (count_bits - 1);
	const st32 constant = operand(ctx, b)->type == TRICORE_OP_IMM ? (st32)((imm(ctx, b) & (sign_bit * 2 - 1)) ^ sign_bit) - sign_bit : 0;
	RzILOpEffect *effect = NULL;
	if (operand(ctx, b)->type != TRICORE_OP_IMM) {
		effect = SETL("count", SIGNED(SHIFT_COUNT_BITS, UNSIGNED(count_bits, value(ctx, b))));
	}
	const Lanes lanes = { .count = WORD_BITS / shift.bits, .bits = shift.bits, .wide = shift.bits * 2, .sign = shift.arithmetic, .saturate = shift.saturate };
	for (ut32 i = 0; i < lanes.count; i++) {
		effect = then(effect, SETL(lane_names[i], shifted(ctx, &shift, lane_of(&lanes, value(ctx, a), i), constant)));
	}
	if (!shift.flags) {
		return then(effect, write_operand(ctx, 0, join_lanes(&lanes)));
	}
	RzILOpBool *carry = NULL;
	if (shift.carry && operand(ctx, b)->type != TRICORE_OP_IMM) {
		carry = ITE(MSB(VARL("count")),
			NON_ZERO(LOGAND(value(ctx, a), SUB(SHIFTL0(U32(1), NEG(VARL("count"))), U32(1)))),
			NON_ZERO(high_word(SHIFTL0(UNSIGNED(DOUBLE_WORD_BITS, value(ctx, a)), VARL("count")))));
	} else if (shift.carry && constant > 0) {
		carry = NON_ZERO(SHIFTR0(value(ctx, a), U8(WORD_BITS - constant)));
	} else if (shift.carry) {
		carry = NON_ZERO(LOGAND(value(ctx, a), U32((ut32)((1ull << -constant) - 1))));
	}
	return then(effect, finish_lanes(ctx, &lanes, carry));
}

static RzILOpEffect *logical_shift(const RzAsmTriCoreContext *ctx, ut32 bits) {
	const Shift shift = { .bits = bits };
	return shift_instruction(ctx, shift);
}

static RzILOpEffect *arithmetic_shift(const RzAsmTriCoreContext *ctx, ut32 bits, bool flags, bool saturated) {
	const Shift shift = { .bits = bits, .arithmetic = true, .flags = flags, .carry = flags && !saturated, .saturate = saturated };
	return shift_instruction(ctx, shift);
}

/// Bit fields

typedef struct {
	RzILOpBitVector *position;
	RzILOpBitVector *width;
	ut32 constant_width; ///< UT32_MAX if the width is in a register
	ut32 constant_position; ///< UT32_MAX if the position is in a register
} Field;

/**
 * \brief Position and width of a bit field: two operands, or both in a pair of registers
 */
static Field field_operands(const RzAsmTriCoreContext *ctx, ut32 i) {
	Field field = { .constant_width = UT32_MAX, .constant_position = UT32_MAX };
	if (operand_count(ctx) == i + 1) {
		field.position = UNSIGNED(5, VARG(half_name(ctx, i, false)));
		field.width = UNSIGNED(5, VARG(half_name(ctx, i, true)));
		return field;
	}
	if (operand(ctx, i)->type == TRICORE_OP_IMM) {
		field.constant_position = imm(ctx, i) & (WORD_BITS - 1);
		field.position = U8(field.constant_position);
	} else {
		field.position = UNSIGNED(5, value(ctx, i));
	}
	field.constant_width = imm(ctx, i + 1) & (WORD_BITS - 1);
	field.width = U8(field.constant_width);
	return field;
}

static bool are_field_operands(const RzAsmTriCoreContext *ctx, const char *prefix) {
	char shape[8];
	const char *const fields[] = { "p", "vi" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fields); i++) {
		rz_strf(shape, "%s%s", prefix, fields[i]);
		if (operands_are(ctx, shape)) {
			return true;
		}
	}
	return false;
}

/**
 * \brief Mask with the bits of the field. Frees or uses the expressions of \p field.
 */
static RzILOpBitVector *field_mask(Field *field) {
	if (field->constant_width != UT32_MAX) {
		const ut32 mask = (1u << field->constant_width) - 1;
		rz_il_op_pure_free(field->width);
		if (field->constant_position != UT32_MAX) {
			rz_il_op_pure_free(field->position);
			return U32(mask << field->constant_position);
		}
		return SHIFTL0(U32(mask), field->position);
	}
	return SHIFTL0(SUB(SHIFTL0(U32(1), field->width), U32(1)), field->position);
}

static RzILOpEffect *extract_field(const RzAsmTriCoreContext *ctx, bool sign) {
	if (!are_field_operands(ctx, "rr")) {
		return NULL;
	}
	Field field = field_operands(ctx, 2);
	RzILOpBitVector *x = SHIFTR0(value(ctx, 1), field.position);
	if (field.constant_width == UT32_MAX) {
		x = SHIFTL0(x, SUB(U8(WORD_BITS), UNSIGNED(8, field.width)));
		RzILOpBitVector *count = SUB(U8(WORD_BITS), UNSIGNED(8, DUP(field.width)));
		return write_operand(ctx, 0, sign ? SHIFTRA(x, count) : SHIFTR0(x, count));
	}
	rz_il_op_pure_free(field.width);
	if (!field.constant_width) {
		rz_il_op_pure_free(x);
		return write_operand(ctx, 0, U32(0));
	}
	return write_operand(ctx, 0, extend(WORD_BITS, sign, UNSIGNED(field.constant_width, x)));
}

static RzILOpEffect *insert_field(const RzAsmTriCoreContext *ctx) {
	if (!are_field_operands(ctx, "rrv")) {
		return NULL;
	}
	Field field = field_operands(ctx, 3);
	RzILOpBitVector *x = SHIFTL0(value(ctx, 2), DUP(field.position));
	return SEQ2(
		SETL("mask", field_mask(&field)),
		write_operand(ctx, 0, LOGOR(LOGAND(value(ctx, 1), LOGNOT(VARL("mask"))), LOGAND(x, VARL("mask")))));
}

/**
 * \brief imask: a mask and a shifted value for ldmst
 */
static RzILOpEffect *insert_mask(const RzAsmTriCoreContext *ctx) {
	if (!are_field_operands(ctx, "pv")) {
		return NULL;
	}
	Field field = field_operands(ctx, 2);
	RzILOpBitVector *x = SHIFTL0(value(ctx, 1), DUP(field.position));
	return write_operand(ctx, 0, APPEND(field_mask(&field), x));
}

/**
 * \brief dextr: 32 bits out of two registers
 */
static RzILOpEffect *extract_double(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rrrv")) {
		return NULL;
	}
	RzILOpBitVector *position = operand(ctx, 3)->type == TRICORE_OP_IMM ? U8(imm(ctx, 3)) : UNSIGNED(5, value(ctx, 3));
	return write_operand(ctx, 0, high_word(SHIFTL0(APPEND(value(ctx, 1), value(ctx, 2)), position)));
}

/// Permutations and counts of bits

/**
 * \brief Number of leading zeros of a bit vector with 16 or 32 bits
 */
static RzILOpBitVector *leading_zeros(ut32 bits, RzILOpBitVector *x) {
#define SMEAR(name, shift) LOGOR(VARLP(name), SHIFTR0(VARLP(name), U8(shift)))
	x = UNSIGNED(WORD_BITS, x);
	RzILOpBitVector *smeared = LET("s0", x, LET("s1", SMEAR("s0", 1), LET("s2", SMEAR("s1", 2), LET("s3", SMEAR("s2", 4), LET("s4", SMEAR("s3", 8), SMEAR("s4", 16))))));
#undef SMEAR
	/// The product has the sum of the bytes in its most significant byte.
	RzILOpBitVector *count = SHIFTR0(MUL(POPCOUNT_BYTES32(smeared), U32(0x01010101)), U8(24));
	return SUB(U32(bits), count);
}

typedef enum {
	COUNT_LEADING_ONES,
	COUNT_LEADING_SIGNS, ///< Without the sign itself
	COUNT_LEADING_ZEROS,
} CountLeading;

static RzILOpEffect *count_leading(const RzAsmTriCoreContext *ctx, CountLeading what, ut32 bits) {
	if (!operands_are(ctx, "rr")) {
		return NULL;
	}
	const Lanes lanes = { .count = WORD_BITS / bits, .bits = bits, .wide = bits };
	RzILOpBitVector *result = NULL;
	for (ut32 i = 0; i < lanes.count; i++) {
		RzILOpBitVector *x = lane_of(&lanes, value(ctx, 1), i);
		switch (what) {
		case COUNT_LEADING_ONES:
			x = leading_zeros(bits, LOGNOT(x));
			break;
		case COUNT_LEADING_SIGNS:
			x = SUB(leading_zeros(bits, LOGXOR(x, SHIFTRA(DUP(x), U8(1)))), U32(1));
			break;
		case COUNT_LEADING_ZEROS:
			x = leading_zeros(bits, x);
			break;
		}
		x = UNSIGNED(bits, x);
		result = result ? APPEND(x, result) : x;
	}
	return write_operand(ctx, 0, result);
}

static RzILOpEffect *population_count(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rr")) {
		return NULL;
	}
	return write_operand(ctx, 0, SHIFTR0(MUL(POPCOUNT_BYTES32(value(ctx, 1)), U32(0x01010101)), U8(24)));
}

/**
 * \brief Parity of each byte
 */
static RzILOpEffect *parity(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rr")) {
		return NULL;
	}
	return write_operand(ctx, 0, LOGAND(POPCOUNT_BYTES32(value(ctx, 1)), U32(0x01010101)));
}

/**
 * \brief bmerge: the bits of D[a] at the odd and those of D[b] at the even positions
 */
static RzILOpEffect *merge_bits(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rrr")) {
		return NULL;
	}
	return write_operand(ctx, 0, INTERLEAVE32(APPEND(UNSIGNED(16, value(ctx, 1)), UNSIGNED(16, value(ctx, 2)))));
}

/**
 * \brief bsplit: the bits of even positions in the lower, those of odd positions in the upper register
 */
static RzILOpEffect *split_bits(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "pr")) {
		return NULL;
	}
	return SEQ3(
		SETL("split", DEINTERLEAVE32(value(ctx, 1))),
		SETG(half_name(ctx, 0, false), LOGAND(VARL("split"), U32(UT16_MAX))),
		SETG(half_name(ctx, 0, true), SHIFTR0(VARL("split"), U8(16))));
}

#define SHUFFLE_REVERSE 0x100 ///< Reverse the bits of the selected bytes

static RzILOpEffect *shuffle(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rri")) {
		return NULL;
	}
	const ut32 control = imm(ctx, 2);
	const bool reverse = control & SHUFFLE_REVERSE;
	RzILOpBitVector *result = NULL;
	for (ut32 i = 0; i < WORD_BYTES; i++) {
		ut32 byte = control >> (i * 2) & 3;
		if (reverse) {
			/// Reversing the whole word also reverses the order of the bytes.
			byte = WORD_BYTES - 1 - byte;
		}
		RzILOpBitVector *x = UNSIGNED(8, SHIFTR0(VARL("bytes"), U8(byte * 8)));
		result = result ? APPEND(x, result) : x;
	}
	return SEQ2(
		SETL("bytes", reverse ? BITREV32(value(ctx, 1)) : value(ctx, 1)),
		write_operand(ctx, 0, result));
}

/// Cyclic redundancy checks

#define CRC32_GENERATOR 0x04c11db7

typedef enum {
	CRC32_BYTE, ///< The lowest byte of D[a]
	CRC32_BIG, ///< The bytes of D[a], beginning with the most significant one
	CRC32_LITTLE, ///< The bytes of D[a], beginning with the least significant one
} Crc32;

static RzILOpEffect *crc32(const RzAsmTriCoreContext *ctx, Crc32 kind) {
	if (!operands_are(ctx, "rrr")) {
		return NULL;
	}
	RzILOpBitVector *data = value(ctx, 2);
	switch (kind) {
	case CRC32_BYTE: data = SHIFTL0(SHIFTR0(BITREV32(data), U8(24)), U8(24)); break;
	case CRC32_BIG: data = BITREV32(BSWAP32(data)); break;
	case CRC32_LITTLE: data = BITREV32(data); break;
	}
	return SEQ4(
		SETL("crc", LOGXOR(data, LOGNOT(BITREV32(value(ctx, 1))))),
		SETL("bits", U8(kind == CRC32_BYTE ? 8 : WORD_BITS)),
		REPEAT(NON_ZERO(VARL("bits")),
			SEQ2(
				SETL("crc", LOGXOR(SHIFTL0(VARL("crc"), U8(1)), ITE(MSB(VARL("crc")), U32(CRC32_GENERATOR), U32(0)))),
				SETL("bits", SUB(VARL("bits"), U8(1))))),
		write_operand(ctx, 0, LOGNOT(BITREV32(VARL("crc")))));
}

/**
 * \brief crcn: N bits of a CRC with the generator, the sizes and the bit order in D[a]
 */
static RzILOpEffect *crcn(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rrrr")) {
		return NULL;
	}
#define CONTROL(position, bits) LOGAND(SHIFTR0(value(ctx, 2), U8(position)), U32((1u << (bits)) - 1))
	return rz_il_op_new_seqn(10,
		SETL("n", ADD(CONTROL(12, 4), U32(1))),
		SETL("bits", ADD(CONTROL(0, 3), U32(1))),
		SETL("mask", SUB(SHIFTL0(U32(1), VARL("n")), U32(1))),
		SETL("invert", ITE(NON_ZERO(CONTROL(9, 1)), VARL("mask"), U32(0))),
		SETL("generator", LOGOR(LOGAND(CONTROL(16, 16), VARL("mask")), SHIFTL0(U32(1), VARL("n")))),
		SETL("data", ITE(NON_ZERO(CONTROL(8, 1)), SHIFTR0(BITREV32(value(ctx, 3)), SUB(U32(WORD_BITS), VARL("bits"))), LOGAND(value(ctx, 3), SUB(SHIFTL0(U32(1), VARL("bits")), U32(1))))),
		SETL("seed", LOGXOR(LOGAND(value(ctx, 1), VARL("mask")), VARL("invert"))),
		/// Dividend of N + M bits
		SETL("crc", LOGXOR(SHIFTL0(VARL("data"), VARL("n")), SHIFTL0(VARL("seed"), VARL("bits")))),
		REPEAT(NON_ZERO(VARL("bits")),
			SEQ2(
				SETL("bits", SUB(VARL("bits"), U32(1))),
				SETL("crc", LOGXOR(VARL("crc"), ITE(NON_ZERO(LOGAND(SHIFTR0(VARL("crc"), ADD(VARL("n"), VARL("bits"))), U32(1))), SHIFTL0(VARL("generator"), VARL("bits")), U32(0)))))),
		write_operand(ctx, 0, LOGXOR(VARL("crc"), VARL("invert"))));
#undef CONTROL
}

/// Moves and selections

static RzILOpEffect *move(const RzAsmTriCoreContext *ctx) {
	if (operands_are(ctx, "rv")) {
		return write_operand(ctx, 0, value(ctx, 1));
	}
	if (operands_are(ctx, "pv")) {
		return write_operand(ctx, 0, SIGNED(DOUBLE_WORD_BITS, value(ctx, 1)));
	}
	if (operands_are(ctx, "prr")) {
		return write_operand(ctx, 0, APPEND(value(ctx, 1), value(ctx, 2)));
	}
	return NULL;
}

static RzILOpEffect *move_high(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "ri")) {
		return NULL;
	}
	return write_operand(ctx, 0, U32(imm(ctx, 1) << 16));
}

static RzILOpEffect *add_high(const RzAsmTriCoreContext *ctx, bool address) {
	if (!operands_are(ctx, "rri")) {
		return NULL;
	}
	const ut32 constant = imm(ctx, 2) << 16;
	if (address) {
		return write_operand(ctx, 0, ADD(value(ctx, 1), U32(constant)));
	}
	const Lanes lanes = word_lane(true, false);
	return SEQ2(
		SETL(lane_names[0], ADD(lane_of(&lanes, value(ctx, 1), 0), SIGNED(lanes.wide, U32(constant)))),
		finish_lanes(ctx, &lanes, NULL));
}

/**
 * \brief sel, seln, cmov and cmovn
 */
static RzILOpEffect *select_operand(const RzAsmTriCoreContext *ctx, bool negated) {
	ut32 yes;
	ut32 no;
	if (operands_are(ctx, "rrrv")) {
		yes = 2;
		no = 3;
	} else if (operands_are(ctx, "rrv")) {
		yes = 2;
		no = 0;
	} else {
		return NULL;
	}
	return write_operand(ctx, 0, ITE(NON_ZERO(value(ctx, 1)), value(ctx, negated ? no : yes), value(ctx, negated ? yes : no)));
}

static RzILOpEffect *add_scaled(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rrri")) {
		return NULL;
	}
	RzILOpBitVector *index = value(ctx, 2);
	return write_operand(ctx, 0, ADD(value(ctx, 1), imm(ctx, 3) ? SHIFTL0(index, U8(imm(ctx, 3))) : index));
}

/**
 * \brief addsc.at: address of the word with the bit D[a]
 */
static RzILOpEffect *add_scaled_bit(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rrr")) {
		return NULL;
	}
	return write_operand(ctx, 0, LOGAND(ADD(value(ctx, 1), SHIFTRA(value(ctx, 2), U8(3))), U32(~3u)));
}

/// Multiplications

typedef enum {
	PART_WORD,
	PART_LOW, ///< Lower half-word
	PART_HIGH, ///< Upper half-word
} Part;

/**
 * \brief Exact product of two registers or of parts of them
 *
 * \param shift  the product is shifted to the left by it, the operand n of the instructions with fractions
 */
static RzILOpBitVector *product(ut32 wide, bool sign, RzILOpBitVector *a, Part a_part, RzILOpBitVector *b, Part b_part, ut32 shift) {
	RzILOpBitVector *values[] = { a, b };
	const Part parts[] = { a_part, b_part };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(values); i++) {
		switch (parts[i]) {
		case PART_WORD: break;
		case PART_LOW: values[i] = UNSIGNED(16, values[i]); break;
		case PART_HIGH: values[i] = UNSIGNED(16, SHIFTR0(values[i], U8(16))); break;
		}
		values[i] = extend(wide, sign, values[i]);
	}
	RzILOpBitVector *x = MUL(values[0], values[1]);
	if (!shift) {
		return x;
	}
	if (shift == 1 && a_part != PART_WORD && b_part != PART_WORD) {
		/// (-1) * (-1) as fractions is the only product which has to be saturated.
		return LET("product", x, ITE(EQ(VARLP("product"), UN(wide, 0x40000000)), UN(wide, ST32_MAX), SHIFTL0(VARLP("product"), U8(1))));
	}
	return SHIFTL0(x, U8(shift));
}

#define ROUND_HALF 0x8000 ///< Half of the least significant bit of a rounded result

/**
 * \brief Round the product of two half-words. A saturated one is not rounded, it would leave the range.
 */
static RzILOpBitVector *rounded_product(ut32 wide, RzILOpBitVector *x) {
	return LET("rounded", x, ITE(EQ(VARLP("rounded"), UN(wide, ST32_MAX)), VARLP("rounded"), ADD(VARLP("rounded"), UN(wide, ROUND_HALF))));
}

static RzILOpBitVector *signed_sum(RzILOpBitVector *x, bool subtract, RzILOpBitVector *y) {
	return subtract ? SUB(x, y) : ADD(x, y);
}

/**
 * \brief mul, madd and msub with words, which have a word or double word as result
 *
 * \param accumulator  the first source is added or subtracted from
 */
static RzILOpEffect *multiply(const RzAsmTriCoreContext *ctx, bool accumulator, bool subtract, bool sign, bool saturated) {
	const bool is_double = operand_count(ctx) && is_pair(operand(ctx, 0)->reg);
	if (accumulator ? !operands_are(ctx, is_double ? "pprv" : "rrrv") : !operands_are(ctx, is_double ? "prv" : "rrv") && !operands_are(ctx, "rr")) {
		return NULL;
	}
	const Lanes lanes = {
		.count = 1,
		.bits = is_double ? DOUBLE_WORD_BITS : WORD_BITS,
		.wide = DOUBLE_WORD_BITS * 2,
		.sign = sign,
		.saturate = saturated,
	};
	const ut32 b = operand_count(ctx) - 1;
	RzILOpBitVector *x = product(lanes.wide, sign, value(ctx, b - 1), PART_WORD, source(ctx, b, sign), PART_WORD, 0);
	if (accumulator) {
		x = signed_sum(lane_of(&lanes, value(ctx, 1), 0), subtract, x);
	}
	return SEQ2(SETL(lane_names[0], x), finish_lanes(ctx, &lanes, NULL));
}

/// The lower bits of the second opcode select the parts of the registers, this one is set if the result is saturated.
#define FRACTION_FORM      0x1f
#define FRACTION_SATURATED 0x20

/// Forms of the multiplications with one product of fractions
typedef struct {
	ut8 form; ///< Lower bits of the second opcode
	ut8 a; ///< Part of D[a], see Part
	ut8 b; ///< Part of D[b], see Part
	ut8 left; ///< The product is shifted to the left before it is added
	ut8 right; ///< Bits of the sum which are not in the result
	bool round; ///< Only the rounded upper half-word is in the result
} FractionForm;

static const FractionForm fraction_forms[] = {
	{ 0x00, PART_WORD, PART_HIGH, 0, 16, false },
	{ 0x01, PART_WORD, PART_LOW, 0, 16, false },
	{ 0x02, PART_WORD, PART_WORD, 0, 32, false },
	{ 0x04, PART_HIGH, PART_HIGH, 0, 0, false },
	{ 0x05, PART_LOW, PART_LOW, 0, 0, false },
	{ 0x06, PART_HIGH, PART_HIGH, 0, 0, true },
	{ 0x07, PART_LOW, PART_LOW, 0, 0, true },
	{ 0x18, PART_WORD, PART_HIGH, 0, 0, false },
	{ 0x19, PART_WORD, PART_LOW, 0, 0, false },
	{ 0x1b, PART_WORD, PART_WORD, 0, 0, false },
	{ 0x1c, PART_HIGH, PART_HIGH, 16, 0, false },
	{ 0x1d, PART_LOW, PART_LOW, 16, 0, false },
};

static ut32 second_opcode(const RzAsmTriCoreContext *ctx) {
	return word_bits(ctx, 18, 6);
}

static const FractionForm *find_fraction_form(ut32 form) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fraction_forms); i++) {
		if (fraction_forms[i].form == form) {
			return &fraction_forms[i];
		}
	}
	return NULL;
}

/**
 * \brief mul.q, mulr.q, madd.q, maddr.q, msub.q, msubr.q and the variants with saturation
 */
static RzILOpEffect *multiply_fractions(const RzAsmTriCoreContext *ctx, bool accumulator, bool subtract) {
	const bool is_double = operand_count(ctx) && is_pair(operand(ctx, 0)->reg);
	if (!operands_are(ctx, accumulator ? (is_double ? "pprri" : "rrrri") : (is_double ? "prri" : "rrri"))) {
		return NULL;
	}
	const FractionForm *form = find_fraction_form(second_opcode(ctx) & FRACTION_FORM);
	if (!form) {
		return NULL;
	}
	const Lanes lanes = {
		.count = 1,
		.bits = is_double ? DOUBLE_WORD_BITS : WORD_BITS,
		.wide = DOUBLE_WORD_BITS * 2,
		.sign = true,
		.saturate = second_opcode(ctx) & FRACTION_SATURATED,
		/// The product can not overflow, except that of two words
		.no_overflow = !accumulator && form->round,
	};
	const ut32 a = accumulator ? 2 : 1;
	RzILOpBitVector *x = product(lanes.wide, true, value(ctx, a), form->a, value(ctx, a + 1), form->b, imm(ctx, a + 2));
	if (form->left) {
		x = SHIFTL0(x, U8(form->left));
	}
	if (accumulator) {
		RzILOpBitVector *old = lane_of(&lanes, value(ctx, 1), 0);
		x = signed_sum(form->right ? SHIFTL0(old, U8(form->right)) : old, subtract, x);
	}
	if (form->right) {
		x = SHIFTRA(x, U8(form->right));
	}
	if (!form->round) {
		return SEQ2(SETL(lane_names[0], x), finish_lanes(ctx, &lanes, NULL));
	}
	return SEQ3(
		SETL(lane_names[0], accumulator ? ADD(x, UN(lanes.wide, ROUND_HALF)) : rounded_product(lanes.wide, x)),
		set_status(NULL, lanes.no_overflow ? NULL : lanes_overflow(&lanes), lanes_advanced_overflow(&lanes)),
		write_operand(ctx, 0, LOGAND(join_lanes(&lanes), U32(0xffff0000))));
}

/// Forms of the multiplications with two products of half-words, the first index is that of the product
static const ut8 half_word_parts[4][2][2] = {
	{ { PART_LOW, PART_LOW }, { PART_HIGH, PART_HIGH } }, // UL
	{ { PART_LOW, PART_HIGH }, { PART_HIGH, PART_LOW } }, // LU
	{ { PART_LOW, PART_LOW }, { PART_HIGH, PART_LOW } }, // LL
	{ { PART_HIGH, PART_HIGH }, { PART_LOW, PART_HIGH } }, // UU
};

typedef enum {
	HALF_WORDS_ROUNDED = 0x0c, ///< Two rounded half-words
	HALF_WORDS_PACKED = 0x18, ///< Two words
	HALF_WORDS_SUM = 0x1c, ///< Sum of the products
	HALF_WORDS_KIND = 0x1c, ///< Bits of the second opcode with the kind
} HalfWords;

/**
 * \brief Multiplications with two products: mul.h, madd.h, msub.h, maddsu.h, msubad.h and the variants with rounding,
 * with multi-precision and with saturation
 *
 * \param subtract  whether the lower and the upper product are subtracted
 */
static RzILOpEffect *multiply_half_words(const RzAsmTriCoreContext *ctx, bool accumulator, const bool subtract[2]) {
	/// maddr.h and msubr.h have a form with a double word as accumulator, which has the major opcode of madd.q.
	const bool from_double = accumulator && operands_are(ctx, "rprri");
	const ut32 kind = from_double ? HALF_WORDS_ROUNDED : second_opcode(ctx) & HALF_WORDS_KIND;
	const char *shape = kind == HALF_WORDS_ROUNDED ? (accumulator ? "rrrri" : "rrri") : (accumulator ? "pprri" : "prri");
	if (!from_double && !operands_are(ctx, shape)) {
		return NULL;
	}
	const ut32 a = accumulator ? 2 : 1;
	const ut8(*parts)[2] = half_word_parts[from_double ? 0 : second_opcode(ctx) & 3];
	const bool sum = kind == HALF_WORDS_SUM;
	const ut32 wide = sum ? DOUBLE_WORD_BITS * 2 : DOUBLE_WORD_BITS;
	RzILOpBitVector *products[2];
	for (ut32 i = 0; i < 2; i++) {
		products[i] = product(wide, true, value(ctx, a), parts[i][0], value(ctx, a + 1), parts[i][1], imm(ctx, a + 2));
	}
	const bool saturated = second_opcode(ctx) & FRACTION_SATURATED;
	if (sum) {
		RzILOpBitVector *x = signed_sum(subtract[1] ? NEG(products[1]) : products[1], subtract[0], products[0]);
		x = SHIFTL0(x, U8(16));
		if (!accumulator) {
			return SEQ2(set_status(NULL, NULL, NULL), write_operand(ctx, 0, UNSIGNED(DOUBLE_WORD_BITS, x)));
		}
		const Lanes lanes = { .count = 1, .bits = DOUBLE_WORD_BITS, .wide = wide, .sign = true, .saturate = saturated };
		return SEQ2(
			SETL(lane_names[0], ADD(lane_of(&lanes, value(ctx, 1), 0), x)),
			finish_lanes(ctx, &lanes, NULL));
	}
	const Lanes lanes = {
		.count = 2,
		.bits = WORD_BITS,
		.wide = wide,
		.sign = true,
		.saturate = saturated,
		.round = kind == HALF_WORDS_ROUNDED,
		.no_overflow = !accumulator,
	};
	RzILOpEffect *effect = NULL;
	for (ut32 i = 0; i < 2; i++) {
		RzILOpBitVector *x = products[i];
		if (accumulator) {
			RzILOpBitVector *old = value(ctx, 1);
			if (!lanes.round || from_double) {
				old = lane_of(&lanes, old, i);
			} else {
				/// The accumulator has the upper halves of the lanes.
				old = SIGNED(wide, i ? LOGAND(old, U32(0xffff0000)) : SHIFTL0(old, U8(16)));
			}
			x = signed_sum(old, subtract[i], x);
		}
		if (lanes.round) {
			x = accumulator ? ADD(x, UN(wide, ROUND_HALF)) : rounded_product(wide, x);
		}
		effect = then(effect, SETL(lane_names[i], x));
	}
	return then(effect, finish_lanes(ctx, &lanes, NULL));
}

/// Divisions

/**
 * \brief The division overflows if the divisor is zero, or for \p min / -1
 */
static RzILOpBool *division_overflow(const RzAsmTriCoreContext *ctx, bool sign, ut32 min) {
	RzILOpBool *by_zero = IS_ZERO(value(ctx, 2));
	if (!sign) {
		return by_zero;
	}
	return OR(by_zero, AND(EQ(value(ctx, 2), U32(UT32_MAX)), EQ(value(ctx, 1), U32(min))));
}

static RzILOpEffect *divide(const RzAsmTriCoreContext *ctx, bool sign) {
	if (!operands_are(ctx, "prr")) {
		return NULL;
	}
	RzILOpBitVector *quotient;
	RzILOpBitVector *limit;
	if (sign) {
		quotient = SDIV(value(ctx, 1), value(ctx, 2));
		limit = ITE(AND(IS_ZERO(value(ctx, 2)), MSB(value(ctx, 1))), U32((ut32)ST32_MIN), U32(ST32_MAX));
	} else {
		quotient = DIV(value(ctx, 1), value(ctx, 2));
		limit = U32(UT32_MAX);
	}
	/// SMOD has the sign of the divisor, the remainder has that of the dividend.
	RzILOpBitVector *remainder = SUB(value(ctx, 1), MUL(VARL("quotient"), value(ctx, 2)));
	return SEQ4(
		SETL("quotient", quotient),
		SETL("overflow", division_overflow(ctx, sign, (ut32)ST32_MIN)),
		set_status(NULL, VARL("overflow"), NULL),
		write_operand(ctx, 0, ITE(VARL("overflow"), APPEND(U32(0), limit), APPEND(remainder, VARL("quotient")))));
}

/**
 * \brief dvinit: the first partial remainder of a division in steps
 *
 * \param bits  size of the quotient
 */
static RzILOpEffect *divide_init(const RzAsmTriCoreContext *ctx, ut32 bits, bool sign) {
	if (!operands_are(ctx, "prr")) {
		return NULL;
	}
	RzILOpBitVector *x = extend(DOUBLE_WORD_BITS, sign, value(ctx, 1));
	if (bits < WORD_BITS) {
		const ut32 position = WORD_BITS - bits;
		x = SHIFTL0(x, U8(position));
		if (sign) {
			x = LOGOR(x, ITE(MSB(LOGXOR(value(ctx, 1), value(ctx, 2))), U64((1ull << position) - 1), U64(0)));
		}
	}
	const ut32 min = UT32_MAX << (bits - 1);
	return SEQ2(
		set_status(NULL, division_overflow(ctx, sign, min), NULL),
		write_operand(ctx, 0, x));
}

/// Quotient bits of one dvstep
#define DIVIDE_STEP_BITS 8

static RzILOpEffect *divide_step(const RzAsmTriCoreContext *ctx, bool sign) {
	if (!operands_are(ctx, "ppr")) {
		return NULL;
	}
	RzILOpBitVector *divisor = extend(DOUBLE_WORD_BITS, sign, value(ctx, 2));
	RzILOpEffect *init = SEQ3(
		SETL("quotient", VARG(half_name(ctx, 1, false))),
		SETL("remainder", extend(DOUBLE_WORD_BITS, sign, VARG(half_name(ctx, 1, true)))),
		SETL("bits", U8(DIVIDE_STEP_BITS)));
	RzILOpBool *take;
	RzILOpBool *bit;
	if (sign) {
		init = SEQ4(init,
			SETL("negative", MSB(VARG(half_name(ctx, 1, true)))),
			SETL("differ", XOR(VARL("negative"), MSB(value(ctx, 2)))),
			SETL("addend", ITE(VARL("differ"), divisor, NEG(DUP(divisor)))));
		take = INV(XOR(MSB(VARL("next")), VARL("negative")));
		bit = XOR(VARL("take"), VARL("differ"));
	} else {
		init = SEQ2(init, SETL("addend", NEG(divisor)));
		take = INV(MSB(VARL("next")));
		bit = VARL("take");
	}
	RzILOpEffect *step = SEQ6(
		SETL("remainder", LOGOR(SHIFTL0(VARL("remainder"), U8(1)), BOOL_TO_BV(MSB(VARL("quotient")), DOUBLE_WORD_BITS))),
		SETL("next", ADD(VARL("remainder"), VARL("addend"))),
		SETL("take", take),
		SETL("remainder", ITE(VARL("take"), VARL("next"), VARL("remainder"))),
		SETL("quotient", LOGOR(SHIFTL0(VARL("quotient"), U8(1)), bool_word(bit))),
		SETL("bits", SUB(VARL("bits"), U8(1))));
	return SEQ3(init,
		REPEAT(NON_ZERO(VARL("bits")), step),
		write_operand(ctx, 0, APPEND(low_word(VARL("remainder")), VARL("quotient"))));
}

/**
 * \brief dvadj: correct the quotient and remainder of a signed division after the last step
 */
static RzILOpEffect *divide_adjust(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "ppr")) {
		return NULL;
	}
	const char *quotient = half_name(ctx, 1, false);
	const char *remainder = half_name(ctx, 1, true);
	return SEQ5(
		SETL("negative", MSB(VARG(remainder))),
		SETL("equal", AND(VARL("negative"), EQ(VARG(remainder), value(ctx, 2)))),
		SETL("opposite", AND(VARL("negative"), EQ(VARG(remainder), NEG(value(ctx, 2))))),
		SETL("increment", OR(VARL("equal"), AND(XOR(VARL("negative"), MSB(value(ctx, 2))), INV(VARL("opposite"))))),
		write_operand(ctx, 0,
			APPEND(ITE(OR(VARL("equal"), VARL("opposite")), U32(0), VARG(remainder)),
				ADD(VARG(quotient), bool_word(VARL("increment"))))));
}

/**
 * \brief ixmax and ixmin: compare the two half-words of D[b] with the current extremum in the third half-word of E[d].
 * The second one is its index and the first one the index of the next element.
 */
static RzILOpEffect *index_extremum(const RzAsmTriCoreContext *ctx, bool sign, bool minimum) {
	if (!operands_are(ctx, "ppr")) {
		return NULL;
	}
#define BETTER(x, y) (sign ? SGT(minimum ? (y) : (x), minimum ? (x) : (y)) : UGT(minimum ? (y) : (x), minimum ? (x) : (y)))
	RzILOpBool *second = BETTER(VARL("second"), VARL("first"));
	RzILOpBool *better = BETTER(VARL("candidate"), UNSIGNED(16, VARG(half_name(ctx, 1, true))));
#undef BETTER
	return SEQ6(
		SETL("first", UNSIGNED(16, value(ctx, 2))),
		SETL("second", UNSIGNED(16, SHIFTR0(value(ctx, 2), U8(16)))),
		SETL("use_second", second),
		SETL("candidate", ITE(VARL("use_second"), VARL("second"), VARL("first"))),
		SETL("index", UNSIGNED(16, VARG(half_name(ctx, 1, false)))),
		write_operand(ctx, 0,
			APPEND(APPEND(U16(0), ITE(better, VARL("candidate"), UNSIGNED(16, VARG(half_name(ctx, 1, true))))),
				APPEND(ITE(DUP(better), ADD(VARL("index"), BOOL_TO_BV(VARL("use_second"), 16)), UNSIGNED(16, SHIFTR0(VARG(half_name(ctx, 1, false)), U8(16)))),
					ADD(VARL("index"), U16(2))))));
}

/// Memory

typedef enum {
	ADDRESS_PLAIN, ///< Absolute, or a register with offset
	ADDRESS_POST_INCREMENT,
	ADDRESS_PRE_INCREMENT,
	ADDRESS_BIT_REVERSE,
	ADDRESS_CIRCULAR,
	ADDRESS_UNKNOWN,
} AddressMode;

/// Memory operand of an instruction
typedef struct {
	AddressMode mode;
	ut32 base; ///< Index of the address register in TriCoreREGs
	st32 offset; ///< Offset or increment
	bool absolute; ///< The offset is the address
} Address;

/**
 * \brief Addressing mode, which is not in the operands of Capstone
 */
static AddressMode address_mode(const RzAsmTriCoreContext *ctx) {
	if (ctx->insn->size == 2) {
		/// The opcodes of the first version differ from those of the others, but the text does not.
		return strchr(ctx->insn->op_str, '+') ? ADDRESS_POST_INCREMENT : ADDRESS_PLAIN;
	}
	const ut32 variant = word_bits(ctx, 26, 2);
	switch (word_bits(ctx, 0, 8)) {
	case 0x09: // ld
	case 0x49: // ldmst, swap, contexts
	case 0x89: // st, cache
	{
		static const AddressMode modes[] = { ADDRESS_POST_INCREMENT, ADDRESS_PRE_INCREMENT, ADDRESS_PLAIN, ADDRESS_UNKNOWN };
		return modes[variant];
	}
	case 0x29: // ld
	case 0x69: // ldmst, swap
	case 0xa9: // st, cache
	{
		static const AddressMode modes[] = { ADDRESS_BIT_REVERSE, ADDRESS_CIRCULAR, ADDRESS_UNKNOWN, ADDRESS_UNKNOWN };
		return modes[variant];
	}
	default:
		return ADDRESS_PLAIN;
	}
}

/**
 * \brief Decode the memory operand \p i for an access with \p size bytes
 */
static bool address_operand(const RzAsmTriCoreContext *ctx, ut32 i, ut32 size, Address *address) {
	const cs_tricore_op *op = operand(ctx, i);
	memset(address, 0, sizeof(*address));
	address->mode = address_mode(ctx);
	ut32 reg = TRICORE_REG_INVALID;
	switch (op->type) {
	case TRICORE_OP_IMM:
		address->absolute = true;
		address->offset = (st32)op->imm;
		return address->mode == ADDRESS_PLAIN;
	case TRICORE_OP_REG:
		reg = op->reg;
		if (address->mode == ADDRESS_POST_INCREMENT) {
			address->offset = ctx->insn->size == 2 ? size : 0;
		}
		break;
	case TRICORE_OP_MEM:
		reg = op->mem.base;
		address->offset = (st32)op->mem.disp;
		break;
	default:
		return false;
	}
	const bool pair = reg >= TRICORE_REG_P0 && reg <= TRICORE_REG_P14;
	if (!pair && !(reg >= TRICORE_REG_A0 && reg <= TRICORE_REG_A15)) {
		return false;
	}
	address->base = register_index(reg);
	switch (address->mode) {
	case ADDRESS_BIT_REVERSE:
	case ADDRESS_CIRCULAR:
		return pair;
	case ADDRESS_UNKNOWN:
		return false;
	default:
		return !pair;
	}
}

/// Upper half of the register with the index: the length of the buffer or the increment
static RzILOpBitVector *index_limit(const Address *address) {
	return SHIFTR0(VARG(A(address->base + 1)), U8(16));
}

/**
 * \brief Set the local variable "ea", for some modes also "index", before an access
 */
static RzILOpEffect *address_before(const Address *address) {
	switch (address->mode) {
	case ADDRESS_PRE_INCREMENT:
		return SETL("ea", ADD(VARG(A(address->base)), S32(address->offset)));
	case ADDRESS_BIT_REVERSE:
	case ADDRESS_CIRCULAR:
		return SEQ2(
			SETL("index", LOGAND(VARG(A(address->base + 1)), U32(UT16_MAX))),
			SETL("ea", ADD(VARG(A(address->base)), VARL("index"))));
	case ADDRESS_POST_INCREMENT:
		return SETL("ea", VARG(A(address->base)));
	default:
		if (address->absolute) {
			return SETL("ea", U32((ut32)address->offset));
		}
		return SETL("ea", address->offset ? ADD(VARG(A(address->base)), S32(address->offset)) : VARG(A(address->base)));
	}
}

static RzILOpBitVector *reverse_half_word(RzILOpBitVector *x) {
	return SHIFTR0(BITREV32(x), U8(16));
}

/**
 * \brief Change of the address registers after an access, or NULL
 */
static RzILOpEffect *address_after(const Address *address) {
	switch (address->mode) {
	case ADDRESS_PRE_INCREMENT:
		return SETG(A(address->base), VARL("ea"));
	case ADDRESS_POST_INCREMENT:
		return SETG(A(address->base), ADD(VARL("ea"), S32(address->offset)));
	case ADDRESS_BIT_REVERSE:
		return SETG(A(address->base + 1),
			LOGOR(LOGAND(VARG(A(address->base + 1)), U32(0xffff0000)),
				reverse_half_word(ADD(reverse_half_word(VARL("index")), reverse_half_word(index_limit(address))))));
	case ADDRESS_CIRCULAR:
		return SEQ2(
			SETL("index", ADD(VARL("index"), S32(address->offset))),
			SETG(A(address->base + 1),
				LOGOR(LOGAND(VARG(A(address->base + 1)), U32(0xffff0000)),
					LOGAND(ITE(MSB(VARL("index")), ADD(VARL("index"), index_limit(address)), MOD(VARL("index"), index_limit(address))),
						U32(UT16_MAX)))));
	default:
		return NULL;
	}
}

/**
 * \brief Address of the bytes from \p position on. Accesses to circular buffers can wrap around.
 */
static RzILOpBitVector *part_address(const Address *address, ut32 position) {
	if (!position) {
		return VARL("ea");
	}
	if (address->mode == ADDRESS_CIRCULAR) {
		return ADD(VARG(A(address->base)), MOD(ADD(VARL("index"), U32(position)), index_limit(address)));
	}
	return ADD(VARL("ea"), U32(position));
}

/// Data of a load or store
typedef struct {
	ut8 size; ///< Bytes in memory
	ut8 part; ///< Bytes which are always contiguous in a circular buffer
	bool sign; ///< Extend the sign of the loaded value
	bool upper; ///< Access the upper half of the register
} Access;

static const Access access_byte = { .size = 1, .part = 1, .sign = true };
static const Access access_byte_unsigned = { .size = 1, .part = 1 };
static const Access access_half_word = { .size = 2, .part = 2, .sign = true };
static const Access access_half_word_unsigned = { .size = 2, .part = 2 };
static const Access access_fraction = { .size = 2, .part = 2, .upper = true };
static const Access access_word = { .size = 4, .part = 2 };
static const Access access_double_word = { .size = 8, .part = 2 };
static const Access access_address = { .size = 4, .part = 4 };
static const Access access_address_pair = { .size = 8, .part = 4 };

static RzILOpBitVector *load_data(const Address *address, const Access *access) {
	if (address->mode != ADDRESS_CIRCULAR || access->part == access->size) {
		return LOADW(access->size * 8, VARL("ea"));
	}
	RzILOpBitVector *result = NULL;
	for (ut32 i = 0; i < access->size; i += access->part) {
		RzILOpBitVector *x = LOADW(access->part * 8, part_address(address, i));
		result = result ? APPEND(x, result) : x;
	}
	return result;
}

static RzILOpEffect *load(const RzAsmTriCoreContext *ctx, const Access *access) {
	Address address;
	const char destination = access->size > WORD_BYTES ? 'p' : 'r';
	const char shapes[4][3] = { { destination, 'm' }, { destination, 'i' }, { destination, 'r' }, { destination, 'p' } };
	bool ok = false;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(shapes); i++) {
		ok |= operands_are(ctx, shapes[i]);
	}
	if (!ok || !address_operand(ctx, 1, access->size, &address)) {
		return NULL;
	}
	RzILOpBitVector *x = load_data(&address, access);
	if (access->size < WORD_BYTES) {
		x = extend(WORD_BITS, access->sign, x);
	}
	if (access->upper) {
		x = SHIFTL0(x, U8(16));
	}
	RzILOpEffect *after = address_after(&address);
	if (!after) {
		return SEQ2(address_before(&address), write_operand(ctx, 0, x));
	}
	return SEQ4(address_before(&address), SETL("data", x), after, write_operand(ctx, 0, VARL("data")));
}

static RzILOpEffect *store(const RzAsmTriCoreContext *ctx, const Access *access) {
	Address address;
	const char source = access->size > WORD_BYTES ? 'p' : 'r';
	const char shapes[4][3] = { { 'm', source }, { 'i', source }, { 'r', source }, { 'p', source } };
	bool ok = false;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(shapes); i++) {
		ok |= operands_are(ctx, shapes[i]);
	}
	if (!ok || !address_operand(ctx, 0, access->size, &address)) {
		return NULL;
	}
	RzILOpBitVector *x = value(ctx, 1);
	if (access->upper) {
		x = SHIFTR0(x, U8(16));
	}
	RzILOpEffect *effect = address_before(&address);
	if (address.mode != ADDRESS_CIRCULAR || access->part == access->size) {
		x = access->size < WORD_BYTES ? UNSIGNED(access->size * 8, x) : x;
		effect = SEQ2(effect, STOREW(VARL("ea"), x));
	} else {
		effect = SEQ2(effect, SETL("data", x));
		for (ut32 i = 0; i < access->size; i += access->part) {
			effect = SEQ2(effect, STOREW(part_address(&address, i), UNSIGNED(access->part * 8, SHIFTR0(VARL("data"), U8(i * 8)))));
		}
	}
	return then(effect, address_after(&address));
}

/**
 * \brief lea and lha
 */
static RzILOpEffect *load_address(const RzAsmTriCoreContext *ctx) {
	Address address;
	if (!operands_are(ctx, "rm") && !operands_are(ctx, "ri")) {
		return NULL;
	}
	if (!address_operand(ctx, 1, WORD_BYTES, &address)) {
		return NULL;
	}
	return SEQ2(address_before(&address), write_operand(ctx, 0, VARL("ea")));
}

/**
 * \brief lha: the upper bits of an address. Its constant is no address, so that of Capstone cannot be used.
 */
static RzILOpEffect *load_high_address(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "ri")) {
		return NULL;
	}
	const ut32 constant = word_bits(ctx, 16, 6) | word_bits(ctx, 28, 4) << 6 |
		word_bits(ctx, 22, 4) << 10 | word_bits(ctx, 12, 4) << 14;
	return write_operand(ctx, 0, U32(constant << 14));
}

/**
 * \brief The cache instructions change nothing but the address registers.
 */
static RzILOpEffect *cache(const RzAsmTriCoreContext *ctx) {
	Address address;
	if ((!operands_are(ctx, "m") && !operands_are(ctx, "p")) || !address_operand(ctx, 0, WORD_BYTES, &address)) {
		return NULL;
	}
	RzILOpEffect *after = address_after(&address);
	return after ? SEQ2(address_before(&address), after) : NOP();
}

typedef enum {
	EXCHANGE_SWAP,
	EXCHANGE_COMPARE_SWAP,
	EXCHANGE_SWAP_MASK,
	EXCHANGE_MODIFY, ///< ldmst, which does not change the register
} Exchange;

/**
 * \brief Instructions which read and write a word in memory at once. The upper register of a pair has the mask or the
 * value to compare with.
 */
static RzILOpEffect *exchange(const RzAsmTriCoreContext *ctx, Exchange kind) {
	Address address;
	const bool pair = kind != EXCHANGE_SWAP;
	const char *const shapes[2][3] = { { "mr", "ir", "pr" }, { "mp", "ip", "pp" } };
	bool ok = false;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(shapes[0]); i++) {
		ok |= operands_are(ctx, shapes[pair][i]);
	}
	if (!ok || !address_operand(ctx, 0, WORD_BYTES, &address)) {
		return NULL;
	}
	const char *data = half_name(ctx, 1, false);
	RzILOpBitVector *x;
	switch (kind) {
	default:
	case EXCHANGE_SWAP:
		x = VARG(data);
		break;
	case EXCHANGE_COMPARE_SWAP:
		x = ITE(EQ(VARL("old"), VARG(half_name(ctx, 1, true))), VARG(data), VARL("old"));
		break;
	case EXCHANGE_SWAP_MASK:
	case EXCHANGE_MODIFY:
		x = LOGOR(LOGAND(VARL("old"), LOGNOT(VARG(half_name(ctx, 1, true)))), LOGAND(VARG(data), VARG(half_name(ctx, 1, true))));
		break;
	}
	RzILOpEffect *effect = SEQ3(address_before(&address), SETL("old", LOADW(WORD_BITS, VARL("ea"))), STOREW(VARL("ea"), x));
	if (kind != EXCHANGE_MODIFY) {
		effect = SEQ2(effect, SETG(data, VARL("old")));
	}
	return then(effect, address_after(&address));
}

/**
 * \brief st.t: write one bit in memory
 */
static RzILOpEffect *store_bit(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "iii")) {
		return NULL;
	}
	const ut32 position = imm(ctx, 1) & 7;
	const ut8 bit = (imm(ctx, 2) & 1) << position;
	RzILOpBitVector *others = LOGAND(LOADW(8, U32(imm(ctx, 0))), U8((ut8) ~(1u << position)));
	return STOREW(U32(imm(ctx, 0)), bit ? LOGOR(others, U8(bit)) : others);
}

/// Contexts

#define CONTEXT_WORDS 16

/// Registers of the contexts in the order in which they are in memory
static const char *const upper_context[CONTEXT_WORDS] = { "PCXI", "PSW", "a10", "a11", "d8", "d9", "d10", "d11", "a12", "a13", "a14", "a15", "d12", "d13", "d14", "d15" };
static const char *const lower_context[CONTEXT_WORDS] = { "PCXI", "a11", "a2", "a3", "d0", "d1", "d2", "d3", "a4", "a5", "a6", "a7", "d4", "d5", "d6", "d7" };

static RzILOpBitVector *context_word_address(ut32 i) {
	return i ? ADD(VARL("ea"), U32(i * WORD_BYTES)) : VARL("ea");
}

static RzILOpEffect *store_context(const char *const *registers) {
	RzILOpEffect *effect = NULL;
	for (ut32 i = 0; i < CONTEXT_WORDS; i++) {
		effect = then(effect, STOREW(context_word_address(i), VARG(registers[i])));
	}
	return effect;
}

/**
 * \brief Load the words from \p first up to and without \p end
 */
static RzILOpEffect *load_context(const char *const *registers, ut32 first, ut32 end) {
	RzILOpEffect *effect = NULL;
	for (ut32 i = first; i < end; i++) {
		effect = then(effect, SETG(registers[i], LOADW(WORD_BITS, context_word_address(i))));
	}
	return effect;
}

/**
 * \brief Address of the context save area in the register \p link
 */
static RzILOpBitVector *context_address(const char *link) {
	return LOGOR(
		SHIFTL0(LOGAND(VARG(link), U32(TRICORE_CSA_SEGMENT)), U8(12)),
		SHIFTL0(LOGAND(VARG(link), U32(TRICORE_CSA_OFFSET)), U8(6)));
}

/// Fields which are at other positions since version 1.6.1
typedef struct {
	ut8 pcpn; ///< Position of the previous CPU priority number in PCXI
	ut8 pie; ///< Bit of the previous interrupt enable in PCXI
	ut8 ul; ///< Bit in PCXI, set if the context is an upper context
	ut8 ie; ///< Bit of the interrupt enable in ICR
} SystemFields;

static SystemFields system_fields(const RzAsmTriCoreContext *ctx) {
	const SystemFields old = { .pcpn = 24, .pie = 23, .ul = 22, .ie = 8 };
	const SystemFields current = { .pcpn = 22, .pie = 21, .ul = 20, .ie = 15 };
	switch (ctx->mode) {
	case CS_MODE_TRICORE_110:
	case CS_MODE_TRICORE_120:
	case CS_MODE_TRICORE_130:
	case CS_MODE_TRICORE_131:
	case CS_MODE_TRICORE_160:
		return old;
	default:
		return current;
	}
}

/**
 * \brief Move bit \p from of a register to bit \p to
 */
static RzILOpBitVector *moved_bit(const char *global, ut8 from, ut8 to) {
	RzILOpBitVector *bit = LOGAND(VARG(global), U32(1u << from));
	return from > to ? SHIFTR0(bit, U8(from - to)) : SHIFTL0(bit, U8(to - from));
}

/**
 * \brief Store a context into the first free context save area and put it onto the list of the used ones
 */
static RzILOpEffect *save_context(const RzAsmTriCoreContext *ctx, bool upper) {
	const SystemFields fields = system_fields(ctx);
	const ut32 mask = TRICORE_ICR_CCPN << fields.pcpn | 1u << fields.pie | 1u << fields.ul | TRICORE_CSA_LINK;
	RzILOpBitVector *link = LOGOR(LOGAND(VARG("FCX"), U32(TRICORE_CSA_LINK)),
		LOGOR(SHIFTL0(LOGAND(VARG("ICR"), U32(TRICORE_ICR_CCPN)), U8(fields.pcpn)), moved_bit("ICR", fields.ie, fields.pie)));
	return SEQ5(
		SETL("ea", context_address("FCX")),
		SETL("next", LOADW(WORD_BITS, VARL("ea"))),
		store_context(upper ? upper_context : lower_context),
		set_bits("PCXI", mask, upper ? LOGOR(link, U32(1u << fields.ul)) : link),
		set_bits("FCX", TRICORE_CSA_LINK, LOGAND(VARL("next"), U32(TRICORE_CSA_LINK))));
}

/**
 * \brief Load the context to which PCXI points and return its save area to the list of the free ones
 */
static RzILOpEffect *restore_context(bool upper) {
	return SEQ6(
		SETL("ea", context_address("PCXI")),
		SETL("next", LOADW(WORD_BITS, VARL("ea"))),
		load_context(upper ? upper_context : lower_context, 1, CONTEXT_WORDS),
		STOREW(VARL("ea"), VARG("FCX")),
		set_bits("FCX", TRICORE_CSA_LINK, LOGAND(VARG("PCXI"), U32(TRICORE_CSA_LINK))),
		SETG("PCXI", VARL("next")));
}

/**
 * \brief ldlcx, lducx, stlcx and stucx, which do not change the lists of the context save areas
 */
static RzILOpEffect *transfer_context(const RzAsmTriCoreContext *ctx, bool upper, bool is_store) {
	Address address;
	if (!operands_are(ctx, "m") && !operands_are(ctx, "i") && !operands_are(ctx, "ri")) {
		return NULL;
	}
	if (!address_operand(ctx, 0, WORD_BYTES, &address)) {
		return NULL;
	}
	if (operand_count(ctx) == 2) {
		address.offset = (st32)imm(ctx, 1);
	}
	const char *const *registers = upper ? upper_context : lower_context;
	/// The link and the word after it are not loaded.
	return SEQ2(address_before(&address), is_store ? store_context(registers) : load_context(registers, 2, CONTEXT_WORDS));
}

/**
 * \brief Mask of the counter in PSW.CDC, whose size is given by the bits before it. 0 if the counter is disabled.
 */
static RzILOpBitVector *call_depth_mask(void) {
	RzILOpBitVector *mask = U32(0);
	for (ut32 bits = 1; bits <= 6; bits++) {
		/// The counter with this size is below the first cleared bit.
		mask = ITE(IS_ZERO(LOGAND(VARG("PSW"), U32(1u << bits))), U32((1u << bits) - 1), mask);
	}
	return mask;
}

/**
 * \brief Count the depth of the calls in PSW.CDC if it is enabled. An overflow would be a trap, which is not modeled.
 */
static RzILOpEffect *count_call_depth(bool is_return) {
	return BRANCH(any_bit("PSW", TRICORE_PSW_CDE),
		SEQ2(
			SETL("mask", call_depth_mask()),
			SETG("PSW",
				LOGOR(LOGAND(VARG("PSW"), LOGNOT(VARL("mask"))),
					LOGAND(is_return ? SUB(VARG("PSW"), U32(1)) : ADD(VARG("PSW"), U32(1)), VARL("mask"))))),
		NOP());
}

/// Jumps

static ut32 next_address(const RzAsmTriCoreContext *ctx) {
	return (ut32)(ctx->insn->address + ctx->insn->size);
}

static RzILOpBitVector *instruction_address(RzILOpBitVector *x) {
	return LOGAND(x, U32(UT32_MAX - 1));
}

/**
 * \brief Address of a jump from an immediate or an address register
 */
static RzILOpBitVector *jump_target(const RzAsmTriCoreContext *ctx) {
	return operand(ctx, 0)->type == TRICORE_OP_IMM ? value(ctx, 0) : instruction_address(value(ctx, 0));
}

static RzILOpEffect *jump(const RzAsmTriCoreContext *ctx) {
	return operands_are(ctx, "v") ? JMP(jump_target(ctx)) : NULL;
}

/**
 * \brief jl, jla and jli: jump and write the address of the next instruction into A[11]
 */
static RzILOpEffect *jump_and_link(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "v")) {
		return NULL;
	}
	return SEQ3(
		SETL("target", jump_target(ctx)),
		SETG("a11", U32(next_address(ctx))),
		JMP(VARL("target")));
}

static RzILOpEffect *call(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "v")) {
		return NULL;
	}
	return SEQ6(
		SETL("target", jump_target(ctx)),
		count_call_depth(false),
		SETG("PSW", LOGOR(VARG("PSW"), U32(TRICORE_PSW_CDE))),
		save_context(ctx, true),
		SETG("a11", U32(next_address(ctx))),
		JMP(VARL("target")));
}

static RzILOpEffect *return_from_call(void) {
	return SEQ6(
		count_call_depth(true),
		SETL("target", instruction_address(VARG("a11"))),
		SETL("rounding", LOGAND(VARG("PSW"), U32(TRICORE_PSW_RM))),
		restore_context(true),
		set_bits("PSW", TRICORE_PSW_RM, VARL("rounding")),
		JMP(VARL("target")));
}

/**
 * \brief Restore the interrupt enable and the priority from the previous ones in PCXI
 */
static RzILOpEffect *restore_priority(const RzAsmTriCoreContext *ctx) {
	const SystemFields fields = system_fields(ctx);
	return set_bits("ICR", TRICORE_ICR_CCPN | 1u << fields.ie,
		LOGOR(LOGAND(SHIFTR0(VARG("PCXI"), U8(fields.pcpn)), U32(TRICORE_ICR_CCPN)), moved_bit("PCXI", fields.pie, fields.ie)));
}

static RzILOpEffect *return_from_exception(const RzAsmTriCoreContext *ctx) {
	return SEQ4(
		SETL("target", instruction_address(VARG("a11"))),
		restore_priority(ctx),
		restore_context(true),
		JMP(VARL("target")));
}

/**
 * \brief rfm: return from the debug monitor, whose context is where DCX points
 */
static RzILOpEffect *return_from_monitor(const RzAsmTriCoreContext *ctx) {
	return BRANCH(any_bit("DBGSR", TRICORE_DBGSR_DE),
		SEQ6(
			SETL("target", instruction_address(VARG("a11"))),
			restore_priority(ctx),
			SETL("ea", VARG("DCX")),
			load_context(upper_context, 0, 4),
			SETG("DBGTCR", LOGAND(VARG("DBGTCR"), U32(~TRICORE_DBGTCR_DTA))),
			JMP(VARL("target"))),
		NOP());
}

/**
 * \brief bisr: save the lower context, enable the interrupts and set the priority
 */
static RzILOpEffect *begin_interrupt(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "i")) {
		return NULL;
	}
	const ut32 enable = 1u << system_fields(ctx).ie;
	return SEQ2(
		save_context(ctx, false),
		set_bits("ICR", TRICORE_ICR_CCPN | enable, U32(enable | (imm(ctx, 0) & TRICORE_ICR_CCPN))));
}

static RzILOpEffect *fast_call(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "v")) {
		return NULL;
	}
	return SEQ5(
		SETL("target", jump_target(ctx)),
		SETG("a10", SUB(VARG("a10"), U32(WORD_BYTES))),
		STOREW(VARG("a10"), VARG("a11")),
		SETG("a11", U32(next_address(ctx))),
		JMP(VARL("target")));
}

static RzILOpEffect *fast_return(void) {
	return SEQ4(
		SETL("target", instruction_address(VARG("a11"))),
		SETG("a11", LOADW(WORD_BITS, VARG("a10"))),
		SETG("a10", ADD(VARG("a10"), U32(WORD_BYTES))),
		JMP(VARL("target")));
}

/**
 * \brief Compare two operands and jump to the third one
 */
static RzILOpEffect *compare_and_jump(const RzAsmTriCoreContext *ctx, Compare op) {
	if (!operands_are(ctx, "rvi")) {
		return NULL;
	}
	return BRANCH(compare_operands(ctx, op, 0, 1), JMP(U32(imm(ctx, 2))), NOP());
}

/**
 * \brief Compare a register with zero and jump
 */
static RzILOpEffect *test_and_jump(const RzAsmTriCoreContext *ctx, Compare op) {
	if (!operands_are(ctx, "ri")) {
		return NULL;
	}
	return BRANCH(compare(op, value(ctx, 0), U32(0)), JMP(U32(imm(ctx, 1))), NOP());
}

static RzILOpEffect *test_bit_and_jump(const RzAsmTriCoreContext *ctx, bool set) {
	if (!operands_are(ctx, "rii")) {
		return NULL;
	}
	RzILOpBitVector *bit = bit_of(value(ctx, 0), imm(ctx, 1));
	return BRANCH(set ? NON_ZERO(bit) : IS_ZERO(bit), JMP(U32(imm(ctx, 2))), NOP());
}

/**
 * \brief jned, jnei and loop: compare a register, change it by \p step and jump if it was different
 */
static RzILOpEffect *step_and_jump(const RzAsmTriCoreContext *ctx, st32 step) {
	const ut32 target = operand_count(ctx) - 1;
	RzILOpBitVector *end;
	if (operands_are(ctx, "rvi")) {
		end = value(ctx, 1);
	} else if (operands_are(ctx, "ri")) {
		end = U32(0);
	} else {
		return NULL;
	}
	return SEQ3(
		SETL("continue", NE(value(ctx, 0), end)),
		write_operand(ctx, 0, ADD(value(ctx, 0), S32(step))),
		BRANCH(VARL("continue"), JMP(U32(imm(ctx, target))), NOP()));
}

/// System

static RzILOpEffect *read_core_register(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "ri")) {
		return NULL;
	}
	const ut32 address = imm(ctx, 1) & TRICORE_CSFR_ADDRESS;
	if (address == TRICORE_CSFR_PC) {
		return write_operand(ctx, 0, U32((ut32)ctx->insn->address));
	}
	const char *name = CR_Table(address);
	return name ? write_operand(ctx, 0, VARG(name)) : NULL;
}

static RzILOpEffect *write_core_register(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "ir")) {
		return NULL;
	}
	const char *name = CR_Table(imm(ctx, 0) & TRICORE_CSFR_ADDRESS);
	return name ? SETG(name, value(ctx, 1)) : NULL;
}

/**
 * \brief disable, which can also return the old state
 */
static RzILOpEffect *disable_interrupts(const RzAsmTriCoreContext *ctx) {
	const ut8 ie = system_fields(ctx).ie;
	RzILOpEffect *disable = SETG("ICR", LOGAND(VARG("ICR"), U32(~(1u << ie))));
	return operands_are(ctx, "r") ? SEQ2(write_operand(ctx, 0, moved_bit("ICR", ie, 0)), disable) : disable;
}

static RzILOpEffect *enable_interrupts(const RzAsmTriCoreContext *ctx) {
	return SETG("ICR", LOGOR(VARG("ICR"), U32(1u << system_fields(ctx).ie)));
}

static RzILOpEffect *restore_interrupts(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "r")) {
		return NULL;
	}
	const ut8 ie = system_fields(ctx).ie;
	return set_bits("ICR", 1u << ie, SHIFTL0(LOGAND(value(ctx, 0), U32(1)), U8(ie)));
}

#include "tricore_il_fp.inc"

/**
 * \brief Lift the instruction which was disassembled last
 *
 * \return NULL if the instruction is not supported
 */
RZ_IPI RzILOpEffect *tricore_il_op(RZ_NONNULL RzAsmTriCoreContext *ctx, RZ_NONNULL RzAnalysis *a) {
	/// Whether the lower and the upper product are subtracted
	static const bool add_both[2] = { false, false };
	static const bool subtract_both[2] = { true, true };
	static const bool subtract_lower[2] = { true, false };
	static const bool subtract_upper[2] = { false, true };
	ctx->word = ctx->insn->size == 4 ? rz_read_le32(ctx->insn->bytes) : rz_read_le16(ctx->insn->bytes);
	switch (ctx->insn->id) {
	/// Arithmetic
	case TRICORE_INS_ADD:
	case TRICORE_INS_ADDI: return word_arithmetic(ctx, ALU_ADD, true, false);
	case TRICORE_INS_ADDS: return word_arithmetic(ctx, ALU_ADD, true, true);
	case TRICORE_INS_ADDS_U: return word_arithmetic(ctx, ALU_ADD, false, true);
	case TRICORE_INS_ADD_B: return packed_arithmetic(ctx, ALU_ADD, 8, true, false);
	case TRICORE_INS_ADD_H: return packed_arithmetic(ctx, ALU_ADD, 16, true, false);
	case TRICORE_INS_ADDS_H: return packed_arithmetic(ctx, ALU_ADD, 16, true, true);
	case TRICORE_INS_ADDS_HU: return packed_arithmetic(ctx, ALU_ADD, 16, false, true);
	case TRICORE_INS_SUB: return word_arithmetic(ctx, ALU_SUB, true, false);
	case TRICORE_INS_SUBS: return word_arithmetic(ctx, ALU_SUB, true, true);
	case TRICORE_INS_SUBS_U: return word_arithmetic(ctx, ALU_SUB, false, true);
	case TRICORE_INS_SUB_B: return packed_arithmetic(ctx, ALU_SUB, 8, true, false);
	case TRICORE_INS_SUB_H: return packed_arithmetic(ctx, ALU_SUB, 16, true, false);
	case TRICORE_INS_SUBS_H: return packed_arithmetic(ctx, ALU_SUB, 16, true, true);
	case TRICORE_INS_SUBS_HU: return packed_arithmetic(ctx, ALU_SUB, 16, false, true);
	case TRICORE_INS_ABSDIF: return word_arithmetic(ctx, ALU_ABSDIF, true, false);
	case TRICORE_INS_ABSDIFS: return word_arithmetic(ctx, ALU_ABSDIF, true, true);
	case TRICORE_INS_ABSDIF_B: return packed_arithmetic(ctx, ALU_ABSDIF, 8, true, false);
	case TRICORE_INS_ABSDIF_H: return packed_arithmetic(ctx, ALU_ABSDIF, 16, true, false);
	case TRICORE_INS_ABSDIFS_B: return packed_arithmetic(ctx, ALU_ABSDIF, 8, true, true);
	case TRICORE_INS_ABSDIFS_H: return packed_arithmetic(ctx, ALU_ABSDIF, 16, true, true);
	case TRICORE_INS_ABS: return word_arithmetic(ctx, ALU_ABS, true, false);
	case TRICORE_INS_ABSS: return word_arithmetic(ctx, ALU_ABS, true, true);
	case TRICORE_INS_ABS_B: return packed_arithmetic(ctx, ALU_ABS, 8, true, false);
	case TRICORE_INS_ABS_H: return packed_arithmetic(ctx, ALU_ABS, 16, true, false);
	case TRICORE_INS_ABSS_B: return packed_arithmetic(ctx, ALU_ABS, 8, true, true);
	case TRICORE_INS_ABSS_H: return packed_arithmetic(ctx, ALU_ABS, 16, true, true);
	case TRICORE_INS_RSUB: return operand_count(ctx) == 1 ? negate(ctx) : word_arithmetic(ctx, ALU_RSUB, true, false);
	case TRICORE_INS_RSUBS: return word_arithmetic(ctx, ALU_RSUB, true, true);
	case TRICORE_INS_RSUBS_U: return word_arithmetic(ctx, ALU_RSUB, false, true);
	case TRICORE_INS_ADDX: return add_with_carry(ctx, false, false);
	case TRICORE_INS_ADDC: return add_with_carry(ctx, false, true);
	case TRICORE_INS_SUBX: return add_with_carry(ctx, true, false);
	case TRICORE_INS_SUBC: return add_with_carry(ctx, true, true);
	case TRICORE_INS_ADDIH: return add_high(ctx, false);
	case TRICORE_INS_ADDIH_A: return add_high(ctx, true);
	case TRICORE_INS_CADD: return conditional_arithmetic(ctx, ALU_ADD, false);
	case TRICORE_INS_CADDN: return conditional_arithmetic(ctx, ALU_ADD, true);
	case TRICORE_INS_CSUB: return conditional_arithmetic(ctx, ALU_SUB, false);
	case TRICORE_INS_CSUBN: return conditional_arithmetic(ctx, ALU_SUB, true);
	case TRICORE_INS_ADD_A: return address_arithmetic(ctx, false);
	case TRICORE_INS_SUB_A: return address_arithmetic(ctx, true);
	case TRICORE_INS_ADDSC_A: return add_scaled(ctx);
	case TRICORE_INS_ADDSC_AT: return add_scaled_bit(ctx);
	case TRICORE_INS_MAX: return plain_arithmetic(ctx, ALU_MAX, 32, true);
	case TRICORE_INS_MAX_U: return plain_arithmetic(ctx, ALU_MAX, 32, false);
	case TRICORE_INS_MAX_B: return plain_arithmetic(ctx, ALU_MAX, 8, true);
	case TRICORE_INS_MAX_BU: return plain_arithmetic(ctx, ALU_MAX, 8, false);
	case TRICORE_INS_MAX_H: return plain_arithmetic(ctx, ALU_MAX, 16, true);
	case TRICORE_INS_MAX_HU: return plain_arithmetic(ctx, ALU_MAX, 16, false);
	case TRICORE_INS_MIN: return plain_arithmetic(ctx, ALU_MIN, 32, true);
	case TRICORE_INS_MIN_U: return plain_arithmetic(ctx, ALU_MIN, 32, false);
	case TRICORE_INS_MIN_B: return plain_arithmetic(ctx, ALU_MIN, 8, true);
	case TRICORE_INS_MIN_BU: return plain_arithmetic(ctx, ALU_MIN, 8, false);
	case TRICORE_INS_MIN_H: return plain_arithmetic(ctx, ALU_MIN, 16, true);
	case TRICORE_INS_MIN_HU: return plain_arithmetic(ctx, ALU_MIN, 16, false);
	case TRICORE_INS_SAT_B: return saturate(ctx, 8, true);
	case TRICORE_INS_SAT_BU: return saturate(ctx, 8, false);
	case TRICORE_INS_SAT_H: return saturate(ctx, 16, true);
	case TRICORE_INS_SAT_HU: return saturate(ctx, 16, false);
	/// Comparisons
	case TRICORE_INS_EQ:
	case TRICORE_INS_EQ_A: return comparison(ctx, COMPARE_EQ, ACCUMULATE_NONE);
	case TRICORE_INS_NE:
	case TRICORE_INS_NE_A: return comparison(ctx, COMPARE_NE, ACCUMULATE_NONE);
	case TRICORE_INS_LT: return comparison(ctx, COMPARE_LT, ACCUMULATE_NONE);
	case TRICORE_INS_LT_U:
	case TRICORE_INS_LT_A: return comparison(ctx, COMPARE_LTU, ACCUMULATE_NONE);
	case TRICORE_INS_GE: return comparison(ctx, COMPARE_GE, ACCUMULATE_NONE);
	case TRICORE_INS_GE_U:
	case TRICORE_INS_GE_A: return comparison(ctx, COMPARE_GEU, ACCUMULATE_NONE);
	case TRICORE_INS_EQZ_A: return zero_comparison(ctx, false);
	case TRICORE_INS_NEZ_A: return zero_comparison(ctx, true);
	case TRICORE_INS_AND_EQ: return comparison(ctx, COMPARE_EQ, ACCUMULATE_AND);
	case TRICORE_INS_AND_NE: return comparison(ctx, COMPARE_NE, ACCUMULATE_AND);
	case TRICORE_INS_AND_LT: return comparison(ctx, COMPARE_LT, ACCUMULATE_AND);
	case TRICORE_INS_AND_LT_U: return comparison(ctx, COMPARE_LTU, ACCUMULATE_AND);
	case TRICORE_INS_AND_GE: return comparison(ctx, COMPARE_GE, ACCUMULATE_AND);
	case TRICORE_INS_AND_GE_U: return comparison(ctx, COMPARE_GEU, ACCUMULATE_AND);
	case TRICORE_INS_OR_EQ: return comparison(ctx, COMPARE_EQ, ACCUMULATE_OR);
	case TRICORE_INS_OR_NE: return comparison(ctx, COMPARE_NE, ACCUMULATE_OR);
	case TRICORE_INS_OR_LT: return comparison(ctx, COMPARE_LT, ACCUMULATE_OR);
	case TRICORE_INS_OR_LT_U: return comparison(ctx, COMPARE_LTU, ACCUMULATE_OR);
	case TRICORE_INS_OR_GE: return comparison(ctx, COMPARE_GE, ACCUMULATE_OR);
	case TRICORE_INS_OR_GE_U: return comparison(ctx, COMPARE_GEU, ACCUMULATE_OR);
	case TRICORE_INS_XOR_EQ: return comparison(ctx, COMPARE_EQ, ACCUMULATE_XOR);
	case TRICORE_INS_XOR_NE: return comparison(ctx, COMPARE_NE, ACCUMULATE_XOR);
	case TRICORE_INS_XOR_LT: return comparison(ctx, COMPARE_LT, ACCUMULATE_XOR);
	case TRICORE_INS_XOR_LT_U: return comparison(ctx, COMPARE_LTU, ACCUMULATE_XOR);
	case TRICORE_INS_XOR_GE: return comparison(ctx, COMPARE_GE, ACCUMULATE_XOR);
	case TRICORE_INS_XOR_GE_U: return comparison(ctx, COMPARE_GEU, ACCUMULATE_XOR);
	case TRICORE_INS_SH_EQ: return comparison(ctx, COMPARE_EQ, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_NE: return comparison(ctx, COMPARE_NE, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_LT: return comparison(ctx, COMPARE_LT, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_LT_U: return comparison(ctx, COMPARE_LTU, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_GE: return comparison(ctx, COMPARE_GE, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_GE_U: return comparison(ctx, COMPARE_GEU, ACCUMULATE_SHIFT);
	case TRICORE_INS_EQ_B: return packed_comparison(ctx, COMPARE_EQ, 8);
	case TRICORE_INS_EQ_H: return packed_comparison(ctx, COMPARE_EQ, 16);
	case TRICORE_INS_EQ_W: return packed_comparison(ctx, COMPARE_EQ, 32);
	case TRICORE_INS_LT_B: return packed_comparison(ctx, COMPARE_LT, 8);
	case TRICORE_INS_LT_BU: return packed_comparison(ctx, COMPARE_LTU, 8);
	case TRICORE_INS_LT_H: return packed_comparison(ctx, COMPARE_LT, 16);
	case TRICORE_INS_LT_HU: return packed_comparison(ctx, COMPARE_LTU, 16);
	case TRICORE_INS_LT_W: return packed_comparison(ctx, COMPARE_LT, 32);
	case TRICORE_INS_LT_WU: return packed_comparison(ctx, COMPARE_LTU, 32);
	case TRICORE_INS_EQANY_B: return any_equal(ctx, 8);
	case TRICORE_INS_EQANY_H: return any_equal(ctx, 16);
	/// Logic and shifts
	case TRICORE_INS_AND: return word_logic(ctx, LOGIC_AND);
	case TRICORE_INS_ANDN: return word_logic(ctx, LOGIC_ANDN);
	case TRICORE_INS_NAND: return word_logic(ctx, LOGIC_NAND);
	case TRICORE_INS_NOR: return word_logic(ctx, LOGIC_NOR);
	case TRICORE_INS_OR: return word_logic(ctx, LOGIC_OR);
	case TRICORE_INS_ORN: return word_logic(ctx, LOGIC_ORN);
	case TRICORE_INS_XNOR: return word_logic(ctx, LOGIC_XNOR);
	case TRICORE_INS_XOR: return word_logic(ctx, LOGIC_XOR);
	case TRICORE_INS_NOT: return operands_are(ctx, "r") ? write_operand(ctx, 0, LOGNOT(value(ctx, 0))) : NULL;
	case TRICORE_INS_AND_T: return bit_logic(ctx, LOGIC_AND, ACCUMULATE_NONE);
	case TRICORE_INS_ANDN_T: return bit_logic(ctx, LOGIC_ANDN, ACCUMULATE_NONE);
	case TRICORE_INS_NAND_T: return bit_logic(ctx, LOGIC_NAND, ACCUMULATE_NONE);
	case TRICORE_INS_NOR_T: return bit_logic(ctx, LOGIC_NOR, ACCUMULATE_NONE);
	case TRICORE_INS_OR_T: return bit_logic(ctx, LOGIC_OR, ACCUMULATE_NONE);
	case TRICORE_INS_ORN_T: return bit_logic(ctx, LOGIC_ORN, ACCUMULATE_NONE);
	case TRICORE_INS_XNOR_T: return bit_logic(ctx, LOGIC_XNOR, ACCUMULATE_NONE);
	case TRICORE_INS_XOR_T: return bit_logic(ctx, LOGIC_XOR, ACCUMULATE_NONE);
	case TRICORE_INS_AND_AND_T: return bit_logic(ctx, LOGIC_AND, ACCUMULATE_AND);
	case TRICORE_INS_AND_ANDN_T: return bit_logic(ctx, LOGIC_ANDN, ACCUMULATE_AND);
	case TRICORE_INS_AND_NOR_T: return bit_logic(ctx, LOGIC_NOR, ACCUMULATE_AND);
	case TRICORE_INS_AND_OR_T: return bit_logic(ctx, LOGIC_OR, ACCUMULATE_AND);
	case TRICORE_INS_OR_AND_T: return bit_logic(ctx, LOGIC_AND, ACCUMULATE_OR);
	case TRICORE_INS_OR_ANDN_T: return bit_logic(ctx, LOGIC_ANDN, ACCUMULATE_OR);
	case TRICORE_INS_OR_NOR_T: return bit_logic(ctx, LOGIC_NOR, ACCUMULATE_OR);
	case TRICORE_INS_OR_OR_T: return bit_logic(ctx, LOGIC_OR, ACCUMULATE_OR);
	case TRICORE_INS_SH_AND_T: return bit_logic(ctx, LOGIC_AND, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_ANDN_T: return bit_logic(ctx, LOGIC_ANDN, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_NAND_T: return bit_logic(ctx, LOGIC_NAND, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_NOR_T: return bit_logic(ctx, LOGIC_NOR, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_OR_T: return bit_logic(ctx, LOGIC_OR, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_ORN_T: return bit_logic(ctx, LOGIC_ORN, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_XNOR_T: return bit_logic(ctx, LOGIC_XNOR, ACCUMULATE_SHIFT);
	case TRICORE_INS_SH_XOR_T: return bit_logic(ctx, LOGIC_XOR, ACCUMULATE_SHIFT);
	case TRICORE_INS_INS_T: return insert_bit(ctx, false);
	case TRICORE_INS_INSN_T: return insert_bit(ctx, true);
	case TRICORE_INS_SH: return logical_shift(ctx, 32);
	case TRICORE_INS_SH_H: return logical_shift(ctx, 16);
	case TRICORE_INS_SHA: return arithmetic_shift(ctx, 32, true, false);
	case TRICORE_INS_SHA_H: return arithmetic_shift(ctx, 16, false, false);
	case TRICORE_INS_SHAS: return arithmetic_shift(ctx, 32, true, true);
	/// Bit fields and permutations
	case TRICORE_INS_EXTR: return extract_field(ctx, true);
	case TRICORE_INS_EXTR_U: return extract_field(ctx, false);
	case TRICORE_INS_INSERT: return insert_field(ctx);
	case TRICORE_INS_IMASK: return insert_mask(ctx);
	case TRICORE_INS_DEXTR: return extract_double(ctx);
	case TRICORE_INS_CLO: return count_leading(ctx, COUNT_LEADING_ONES, 32);
	case TRICORE_INS_CLO_H: return count_leading(ctx, COUNT_LEADING_ONES, 16);
	case TRICORE_INS_CLS: return count_leading(ctx, COUNT_LEADING_SIGNS, 32);
	case TRICORE_INS_CLS_H: return count_leading(ctx, COUNT_LEADING_SIGNS, 16);
	case TRICORE_INS_CLZ: return count_leading(ctx, COUNT_LEADING_ZEROS, 32);
	case TRICORE_INS_CLZ_H: return count_leading(ctx, COUNT_LEADING_ZEROS, 16);
	case TRICORE_INS_POPCNT_W: return population_count(ctx);
	case TRICORE_INS_PARITY: return parity(ctx);
	case TRICORE_INS_BMERGE: return merge_bits(ctx);
	case TRICORE_INS_BSPLIT: return split_bits(ctx);
	case TRICORE_INS_SHUFFLE: return shuffle(ctx);
	case TRICORE_INS_CRC32_B: return crc32(ctx, CRC32_BYTE);
	case TRICORE_INS_CRC32B_W: return crc32(ctx, CRC32_BIG);
	case TRICORE_INS_CRC32L_W: return crc32(ctx, CRC32_LITTLE);
	case TRICORE_INS_CRCN: return crcn(ctx);
	/// Moves
	case TRICORE_INS_MOV:
	case TRICORE_INS_MOV_A:
	case TRICORE_INS_MOV_AA:
	case TRICORE_INS_MOV_D:
	case TRICORE_INS_MOV_U: return move(ctx);
	case TRICORE_INS_MOVH:
	case TRICORE_INS_MOVH_A: return move_high(ctx);
	case TRICORE_INS_CMOV:
	case TRICORE_INS_SEL:
	case TRICORE_INS_SEL_A: return select_operand(ctx, false);
	case TRICORE_INS_CMOVN:
	case TRICORE_INS_SELN:
	case TRICORE_INS_SELN_A: return select_operand(ctx, true);
	/// Multiplications and divisions
	case TRICORE_INS_MUL:
	case TRICORE_INS_MULM: return multiply(ctx, false, false, true, false);
	case TRICORE_INS_MULS: return multiply(ctx, false, false, true, true);
	case TRICORE_INS_MUL_U:
	case TRICORE_INS_MULM_U: return multiply(ctx, false, false, false, false);
	case TRICORE_INS_MULS_U: return multiply(ctx, false, false, false, true);
	case TRICORE_INS_MADD:
	case TRICORE_INS_MADDM: return multiply(ctx, true, false, true, false);
	case TRICORE_INS_MADDS:
	case TRICORE_INS_MADDMS: return multiply(ctx, true, false, true, true);
	case TRICORE_INS_MADD_U:
	case TRICORE_INS_MADDM_U: return multiply(ctx, true, false, false, false);
	case TRICORE_INS_MADDS_U:
	case TRICORE_INS_MADDMS_U: return multiply(ctx, true, false, false, true);
	case TRICORE_INS_MSUB:
	case TRICORE_INS_MSUBM: return multiply(ctx, true, true, true, false);
	case TRICORE_INS_MSUBS:
	case TRICORE_INS_MSUBMS: return multiply(ctx, true, true, true, true);
	case TRICORE_INS_MSUB_U:
	case TRICORE_INS_MSUBM_U: return multiply(ctx, true, true, false, false);
	case TRICORE_INS_MSUBS_U:
	case TRICORE_INS_MSUBMS_U: return multiply(ctx, true, true, false, true);
	case TRICORE_INS_MUL_Q:
	case TRICORE_INS_MULR_Q: return multiply_fractions(ctx, false, false);
	case TRICORE_INS_MADD_Q:
	case TRICORE_INS_MADDS_Q:
	case TRICORE_INS_MADDR_Q:
	case TRICORE_INS_MADDRS_Q: return multiply_fractions(ctx, true, false);
	case TRICORE_INS_MSUB_Q:
	case TRICORE_INS_MSUBS_Q:
	case TRICORE_INS_MSUBR_Q:
	case TRICORE_INS_MSUBRS_Q: return multiply_fractions(ctx, true, true);
	case TRICORE_INS_MUL_H:
	case TRICORE_INS_MULM_H:
	case TRICORE_INS_MULR_H: return multiply_half_words(ctx, false, add_both);
	case TRICORE_INS_MADD_H:
	case TRICORE_INS_MADDS_H:
	case TRICORE_INS_MADDM_H:
	case TRICORE_INS_MADDMS_H:
	case TRICORE_INS_MADDR_H:
	case TRICORE_INS_MADDRS_H: return multiply_half_words(ctx, true, add_both);
	case TRICORE_INS_MSUB_H:
	case TRICORE_INS_MSUBS_H:
	case TRICORE_INS_MSUBM_H:
	case TRICORE_INS_MSUBMS_H:
	case TRICORE_INS_MSUBR_H:
	case TRICORE_INS_MSUBRS_H: return multiply_half_words(ctx, true, subtract_both);
	case TRICORE_INS_MADDSU_H:
	case TRICORE_INS_MADDSUS_H:
	case TRICORE_INS_MADDSUM_H:
	case TRICORE_INS_MADDSUMS_H:
	case TRICORE_INS_MADDSUR_H:
	case TRICORE_INS_MADDSURS_H: return multiply_half_words(ctx, true, subtract_lower);
	case TRICORE_INS_MSUBAD_H:
	case TRICORE_INS_MSUBADS_H:
	case TRICORE_INS_MSUBADM_H:
	case TRICORE_INS_MSUBADMS_H:
	case TRICORE_INS_MSUBADR_H:
	case TRICORE_INS_MSUBADRS_H: return multiply_half_words(ctx, true, subtract_upper);
	case TRICORE_INS_DIV: return divide(ctx, true);
	case TRICORE_INS_DIV_U: return divide(ctx, false);
	case TRICORE_INS_DVINIT: return divide_init(ctx, 32, true);
	case TRICORE_INS_DVINIT_H: return divide_init(ctx, 16, true);
	case TRICORE_INS_DVINIT_B: return divide_init(ctx, 8, true);
	case TRICORE_INS_DVINIT_U: return divide_init(ctx, 32, false);
	case TRICORE_INS_DVINIT_HU: return divide_init(ctx, 16, false);
	case TRICORE_INS_DVINIT_BU: return divide_init(ctx, 8, false);
	case TRICORE_INS_DVSTEP: return divide_step(ctx, true);
	case TRICORE_INS_DVSTEP_U: return divide_step(ctx, false);
	case TRICORE_INS_DVADJ: return divide_adjust(ctx);
	case TRICORE_INS_IXMAX: return index_extremum(ctx, true, false);
	case TRICORE_INS_IXMAX_U: return index_extremum(ctx, false, false);
	case TRICORE_INS_IXMIN: return index_extremum(ctx, true, true);
	case TRICORE_INS_IXMIN_U: return index_extremum(ctx, false, true);
	/// Memory
	case TRICORE_INS_LD_B: return load(ctx, &access_byte);
	case TRICORE_INS_LD_BU: return load(ctx, &access_byte_unsigned);
	case TRICORE_INS_LD_H: return load(ctx, &access_half_word);
	case TRICORE_INS_LD_HU: return load(ctx, &access_half_word_unsigned);
	case TRICORE_INS_LD_Q: return load(ctx, &access_fraction);
	case TRICORE_INS_LD_W: return load(ctx, &access_word);
	case TRICORE_INS_LD_D: return load(ctx, &access_double_word);
	case TRICORE_INS_LD_A: return load(ctx, &access_address);
	case TRICORE_INS_LD_DA: return load(ctx, &access_address_pair);
	case TRICORE_INS_ST_B: return store(ctx, &access_byte);
	case TRICORE_INS_ST_H: return store(ctx, &access_half_word);
	case TRICORE_INS_ST_Q: return store(ctx, &access_fraction);
	case TRICORE_INS_ST_W: return store(ctx, &access_word);
	case TRICORE_INS_ST_D: return store(ctx, &access_double_word);
	case TRICORE_INS_ST_A: return store(ctx, &access_address);
	case TRICORE_INS_ST_DA: return store(ctx, &access_address_pair);
	case TRICORE_INS_ST_T: return store_bit(ctx);
	case TRICORE_INS_LEA: return load_address(ctx);
	case TRICORE_INS_LHA: return load_high_address(ctx);
	case TRICORE_INS_SWAP_W:
	case TRICORE_INS_SWAP_A: return exchange(ctx, EXCHANGE_SWAP);
	case TRICORE_INS_CMPSWAP_W: return exchange(ctx, EXCHANGE_COMPARE_SWAP);
	case TRICORE_INS_SWAPMSK_W: return exchange(ctx, EXCHANGE_SWAP_MASK);
	case TRICORE_INS_LDMST: return exchange(ctx, EXCHANGE_MODIFY);
	case TRICORE_INS_CACHEA_I:
	case TRICORE_INS_CACHEA_W:
	case TRICORE_INS_CACHEA_WI:
	case TRICORE_INS_CACHEI_I:
	case TRICORE_INS_CACHEI_W:
	case TRICORE_INS_CACHEI_WI: return cache(ctx);
	case TRICORE_INS_LDLCX: return transfer_context(ctx, false, false);
	case TRICORE_INS_LDUCX: return transfer_context(ctx, true, false);
	case TRICORE_INS_STLCX: return transfer_context(ctx, false, true);
	case TRICORE_INS_STUCX: return transfer_context(ctx, true, true);
	/// Jumps
	case TRICORE_INS_J:
	case TRICORE_INS_JA:
	case TRICORE_INS_JI:
	case TRICORE_INS_LOOPU: return jump(ctx);
	case TRICORE_INS_JL:
	case TRICORE_INS_JLA:
	case TRICORE_INS_JLI: return jump_and_link(ctx);
	case TRICORE_INS_CALL:
	case TRICORE_INS_CALLA:
	case TRICORE_INS_CALLI: return call(ctx);
	case TRICORE_INS_FCALL:
	case TRICORE_INS_FCALLA:
	case TRICORE_INS_FCALLI: return fast_call(ctx);
	case TRICORE_INS_RET: return return_from_call();
	case TRICORE_INS_FRET: return fast_return();
	case TRICORE_INS_JEQ:
	case TRICORE_INS_JEQ_A: return compare_and_jump(ctx, COMPARE_EQ);
	case TRICORE_INS_JNE:
	case TRICORE_INS_JNE_A: return compare_and_jump(ctx, COMPARE_NE);
	case TRICORE_INS_JGE: return compare_and_jump(ctx, COMPARE_GE);
	case TRICORE_INS_JGE_U: return compare_and_jump(ctx, COMPARE_GEU);
	case TRICORE_INS_JLT: return compare_and_jump(ctx, COMPARE_LT);
	case TRICORE_INS_JLT_U: return compare_and_jump(ctx, COMPARE_LTU);
	case TRICORE_INS_JZ:
	case TRICORE_INS_JZ_A: return test_and_jump(ctx, COMPARE_EQ);
	case TRICORE_INS_JNZ:
	case TRICORE_INS_JNZ_A: return test_and_jump(ctx, COMPARE_NE);
	case TRICORE_INS_JGEZ: return test_and_jump(ctx, COMPARE_GE);
	case TRICORE_INS_JGTZ: return test_and_jump(ctx, COMPARE_GT);
	case TRICORE_INS_JLEZ: return test_and_jump(ctx, COMPARE_LE);
	case TRICORE_INS_JLTZ: return test_and_jump(ctx, COMPARE_LT);
	case TRICORE_INS_JZ_T: return test_bit_and_jump(ctx, false);
	case TRICORE_INS_JNZ_T: return test_bit_and_jump(ctx, true);
	case TRICORE_INS_JNED:
	case TRICORE_INS_LOOP: return step_and_jump(ctx, -1);
	case TRICORE_INS_JNEI: return step_and_jump(ctx, 1);
	/// System
	case TRICORE_INS_BISR: return begin_interrupt(ctx);
	case TRICORE_INS_SVLCX: return save_context(ctx, false);
	case TRICORE_INS_RSLCX: return restore_context(false);
	case TRICORE_INS_RFE: return return_from_exception(ctx);
	case TRICORE_INS_RFM: return return_from_monitor(ctx);
	case TRICORE_INS_MFCR: return read_core_register(ctx);
	case TRICORE_INS_MTCR: return write_core_register(ctx);
	case TRICORE_INS_DISABLE: return disable_interrupts(ctx);
	case TRICORE_INS_ENABLE: return enable_interrupts(ctx);
	case TRICORE_INS_RESTORE: return restore_interrupts(ctx);
	case TRICORE_INS_RSTV: return SETG("PSW", LOGAND(VARG("PSW"), U32(~(TRICORE_PSW_V | TRICORE_PSW_SV | TRICORE_PSW_AV | TRICORE_PSW_SAV))));
	/// Traps are not modeled.
	case TRICORE_INS_DEBUG:
	case TRICORE_INS_DSYNC:
	case TRICORE_INS_ISYNC:
	case TRICORE_INS_NOP:
	case TRICORE_INS_SYSCALL:
	case TRICORE_INS_TRAPSV:
	case TRICORE_INS_TRAPV:
	case TRICORE_INS_WAIT: return NOP();
	/// Floating point
	case TRICORE_INS_ADD_F: return float_add(ctx, false);
	case TRICORE_INS_SUB_F: return float_add(ctx, true);
	case TRICORE_INS_MUL_F: return float_multiply(ctx);
	case TRICORE_INS_DIV_F: return float_divide(ctx);
	case TRICORE_INS_MADD_F: return float_multiply_add(ctx, false);
	case TRICORE_INS_MSUB_F: return float_multiply_add(ctx, true);
	case TRICORE_INS_CMP_F: return float_compare(ctx);
	case TRICORE_INS_QSEED_F: return float_inverse_square_root(ctx);
	case TRICORE_INS_FTOI: return float_to_integer(ctx, true, false, false);
	case TRICORE_INS_FTOIZ: return float_to_integer(ctx, true, false, true);
	case TRICORE_INS_FTOU: return float_to_integer(ctx, false, false, false);
	case TRICORE_INS_FTOUZ: return float_to_integer(ctx, false, false, true);
	case TRICORE_INS_FTOQ31: return float_to_integer(ctx, true, true, false);
	case TRICORE_INS_FTOQ31Z: return float_to_integer(ctx, true, true, true);
	case TRICORE_INS_ITOF: return integer_to_float(ctx, true);
	case TRICORE_INS_UTOF: return integer_to_float(ctx, false);
	case TRICORE_INS_Q31TOF: return fraction_to_float(ctx);
	case TRICORE_INS_FTOHP: return float_to_half(ctx);
	case TRICORE_INS_HPTOF: return half_to_float(ctx);
	case TRICORE_INS_PACK: return float_pack(ctx);
	case TRICORE_INS_UNPACK: return float_unpack(ctx);
	case TRICORE_INS_UPDFL: return float_update_flags(ctx);
	default: return NULL;
	}
}

#undef A
#undef D

#include <rz_il/rz_il_opbuilder_end.h>

/**
 * \brief Traps are not modeled, their effect is empty.
 */
static void trap_hook(RzILVM *vm, RzILOpEffect *op) {}

RZ_IPI RzAnalysisILConfig *tricore_il_config(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);
	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(32, false, 32);
	if (!cfg) {
		return NULL;
	}
	cfg->reg_bindings = TriCoreREGs;

	RzILEffectLabel *trap = rz_il_effect_label_new("trap", EFFECT_LABEL_SYSCALL);
	trap->hook = trap_hook;
	rz_analysis_il_config_add_label(cfg, trap);
	return cfg;
}
