// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef MIPS_INTERNAL_H
#define MIPS_INTERNAL_H

#include <rz_arch.h>
#include "analysis_private.h"
#include <capstone/capstone.h>
#include <capstone/mips.h>

#define OPERAND(x)   insn->detail->mips.operands[x]
#define REGID(x)     insn->detail->mips.operands[x].reg
#define IS_REG(x)    (insn->detail->mips.operands[x].type == MIPS_OP_REG)
#define REG(x)       cs_reg_name(*handle, insn->detail->mips.operands[x].reg)
#define IS_IMM(x)    (insn->detail->mips.operands[x].type == MIPS_OP_IMM)
#define IMM(x)       insn->detail->mips.operands[x].imm
#define IS_MEM(x)    (insn->detail->mips.operands[x].type == MIPS_OP_MEM)
#define MEMBASE(x)   cs_reg_name(*handle, insn->detail->mips.operands[x].mem.base)
#define MEMOFFSET(x) (st64) insn->detail->mips.operands[x].mem.disp
#define OPCOUNT()    insn->detail->mips.op_count

/// Tells whether the operand 1 is a memory operand, whose displacement is the id of an index register (nanoMIPS).
static inline bool mips_is_indexed_memory(RZ_NONNULL const cs_insn *insn) {
	switch (insn->id) {
	case MIPS_INS_LBUX:
	case MIPS_INS_LHX:
	case MIPS_INS_LWX:
		return OPCOUNT() > 1 && IS_MEM(1);
	default:
		return false;
	}
}

RZ_IPI RzILOpEffect *mips_il(RZ_NONNULL const csh *handle, RZ_NONNULL const cs_insn *insn, const ut32 gprlen);
RZ_IPI int mips_assemble_opcode(const char *line, ut64 pc, RzStrBuf *out, bool be);
RZ_IPI int analyze_op_esil(RzAnalysisOp *op, csh *handle, cs_insn *insn, const ut32 gprlen, bool big_endian);

#endif /* MIPS_INTERNAL_H */
