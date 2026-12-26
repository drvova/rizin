// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2013-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "arm_it.h"

typedef union arm_cs_itblock_t {
	struct {
		ut8 off[4]; ///< offsets of the up to 4 conditioned instructions from the addr of the it, 0-terminated if less than 4.
		ut32 code; ///< the bytes of the instruction that began the block, to notice when others are at its address
	};
	ut64 packed; ///< for putting into HtUU
} ArmCSITBlock;

typedef union arm_cs_itcond_t {
	struct {
		ut32 cond; ///< arm_cc, or ARMVCC_VPTCodes if vpt is set
		ut8 off; ///< offset of this instruction from the it, for back-referencing to the ArmCSITBlock
		ut8 vpt; ///< >0 if it is a VCC condition. 0 otherwise.
	};
	ut64 packed; ///< for putting into HtUU
} ArmCSITCond;

RZ_API void rz_arm_it_context_init(RzArmITContext *ctx) {
	ctx->ht_itcond = ht_uu_new();
	ctx->ht_itblock = ht_uu_new();
}

RZ_API void rz_arm_it_context_fini(RzArmITContext *ctx) {
	ht_uu_free(ctx->ht_itblock);
	ht_uu_free(ctx->ht_itcond);
}

#if CS_NEXT_VERSION < 6
inline static arm_cc ARMCC_getOppositeCondition(arm_cc cc) {
	switch (cc) {
	default:
		// llvm_unreachable("Unknown condition code");
		rz_warn_if_reached();
		return ARM_CC_INVALID;
	case ARM_CC_EQ:
		return ARM_CC_NE;
	case ARM_CC_NE:
		return ARM_CC_EQ;
	case ARM_CC_HS:
		return ARM_CC_LO;
	case ARM_CC_LO:
		return ARM_CC_HS;
	case ARM_CC_MI:
		return ARM_CC_PL;
	case ARM_CC_PL:
		return ARM_CC_MI;
	case ARM_CC_VS:
		return ARM_CC_VC;
	case ARM_CC_VC:
		return ARM_CC_VS;
	case ARM_CC_HI:
		return ARM_CC_LS;
	case ARM_CC_LS:
		return ARM_CC_HI;
	case ARM_CC_GE:
		return ARM_CC_LT;
	case ARM_CC_LT:
		return ARM_CC_GE;
	case ARM_CC_GT:
		return ARM_CC_LE;
	case ARM_CC_LE:
		return ARM_CC_GT;
	}
}
#endif

/**
 * \brief Remove the block that begins at \p addr
 */
static void remove_block(RzArmITContext *ctx, ut64 addr) {
	bool found;
	ArmCSITBlock block = { .packed = ht_uu_find(ctx->ht_itblock, addr, &found) };
	if (!found) {
		return;
	}
	for (size_t i = 0; i < 4 && block.off[i]; i++) {
		ht_uu_delete(ctx->ht_itcond, addr + block.off[i]);
	}
	ht_uu_delete(ctx->ht_itblock, addr);
}

/**
 * \brief Check if \p insn begins a block of conditioned instructions
 */
RZ_API bool rz_arm_it_is_block(RZ_NONNULL const cs_insn *insn) {
	rz_return_val_if_fail(insn, false);
#if CS_NEXT_VERSION >= 6
	return insn->id == ARM_INS_IT || insn->id == ARM_INS_VPT || insn->id == ARM_INS_VPST;
#else
	return insn->id == ARM_INS_IT;
#endif
}

/**
 * Signal a newly detected IT or VPT block
 * \p insn must be one for which rz_arm_it_is_block() is true
 */
RZ_API void rz_arm_it_update_block(RzArmITContext *ctx, cs_insn *insn) {
	rz_return_if_fail(ctx && insn && rz_arm_it_is_block(insn));
	bool found;
	const ut32 code = rz_read_le16(insn->bytes) | (insn->size > 2 ? (ut32)rz_read_le16(insn->bytes + 2) << 16 : 0);
	ArmCSITBlock block = { .packed = ht_uu_find(ctx->ht_itblock, insn->address, &found) };
	if (found) {
		if (block.code == code) {
			return;
		}
		remove_block(ctx, insn->address);
	}
	block.packed = 0;
	block.code = code;
	const char *conds = insn->mnemonic + 1; // it, itt, ite, ...
	size_t off = 2, step = 2;
	bool is_vpt = insn->id != ARM_INS_IT;
	if (is_vpt) {
		// vpt.i8, vptte.f32, vpst, ... All instructions that can follow have 4 bytes.
		conds = strchr(insn->mnemonic, 't');
		off = step = 4;
	}
	for (size_t i = 0; conds && i < 4; i++, off += step) {
		// At this point, we can't know whether each instruction in an IT block
		// is 2 or 4 bytes. We build up everything for 2 bytes for now and if
		// we later encounter a 4 byte instruction with a condition inside of it,
		// we readjust everything accordingly.
		if (conds[i] != 't' && conds[i] != 'e') {
			break;
		}
		const bool is_else = conds[i] == 'e';
		ArmCSITCond cond = { .off = off, .vpt = is_vpt };
		block.off[i] = off;
#if CS_NEXT_VERSION >= 6
		if (is_vpt) {
			cond.cond = is_else ? ARMVCC_Else : ARMVCC_Then;
		} else if (is_else && insn->detail->arm.cc != ARMCC_AL) {
			cond.cond = ARMCC_getOppositeCondition(insn->detail->arm.cc);
		} else {
			cond.cond = insn->detail->arm.cc;
		}
#else
		if (is_else && insn->detail->arm.cc != ARM_CC_AL) {
			cond.cond = ARMCC_getOppositeCondition(insn->detail->arm.cc);
		} else {
			cond.cond = insn->detail->arm.cc;
		}
#endif
		RZ_STATIC_ASSERT(sizeof(cond) == sizeof(cond.packed));
		ht_uu_update(ctx->ht_itcond, insn->address + cond.off, cond.packed);
	}
	RZ_STATIC_ASSERT(sizeof(block) == sizeof(block.packed));
	ht_uu_update(ctx->ht_itblock, insn->address, block.packed);
}

/**
 * Signal that a non-IT instruction was disassembled and clear any block at the same address.
 */
RZ_API void rz_arm_it_update_nonblock(RzArmITContext *ctx, cs_insn *insn) {
	rz_return_if_fail(ctx && insn);
	remove_block(ctx, insn->address);
}

/**
 * \brief Prepare \p handle for the instruction at \p addr
 *
 * Capstone applies the last block it decoded to the instructions it decodes next, at whatever
 * address they are. Drop that block and, since Capstone 6, let it decode the beginning of
 * a block with the condition that is known for \p addr. Then the mnemonic and the details of
 * the instruction have the condition already.
 *
 * \param handle Handle for Thumb instructions
 * \param mode The mode of \p handle
 */
RZ_API void rz_arm_it_prepare(RzArmITContext *ctx, csh handle, cs_mode mode, ut64 addr) {
	rz_return_if_fail(ctx);
	// The block is only dropped if the mode changes.
	cs_option(handle, CS_OPT_MODE, mode ^ CS_MODE_BIG_ENDIAN);
	cs_option(handle, CS_OPT_MODE, mode);
#if CS_NEXT_VERSION >= 6
	bool found;
	ArmCSITCond cond = { .packed = ht_uu_find(ctx->ht_itcond, addr, &found) };
	if (!found) {
		return;
	}
	ut16 code[4] = { 0 }; // instructions before the one at addr
	size_t count = 0;
	if (!cond.vpt) {
		code[count++] = 0xbf08 | cond.cond << 4; // it <cond>
	} else if (cond.cond == ARMVCC_Then) {
		code[count++] = 0xfe71; // vpst
		code[count++] = 0x0f4d;
	} else {
		code[count++] = 0xfe71; // vpste
		code[count++] = 0x8f4d;
		code[count++] = 0xef00; // vaddt.i8 q0, q0, q0
		code[count++] = 0x0840;
	}
	ut8 bytes[sizeof(code)];
	for (size_t i = 0; i < count; i++) {
		rz_write_ble16(bytes + i * 2, code[i], mode & CS_MODE_BIG_ENDIAN);
	}
	cs_insn *insn = NULL;
	size_t decoded = cs_disasm(handle, bytes, count * 2, addr, 0, &insn);
	if (decoded) {
		cs_free(insn, decoded);
	}
#endif
}

/**
 * Apply any previously tracked condition to \p insn, which was decoded after rz_arm_it_prepare()
 * \return true if a condition was found and applied
 */
RZ_API bool rz_arm_it_apply_cond(RzArmITContext *ctx, cs_insn *insn) {
	const ut64 addr = insn->address;
	bool found;
	ArmCSITCond cond = { .packed = ht_uu_find(ctx->ht_itcond, addr, &found) };
	if (!found) {
		return false;
	}
#if CS_NEXT_VERSION < 6
	insn->detail->arm.cc = cond.cond;
	insn->detail->arm.update_flags = 0;
#endif

	// Readjust if we detected that the previous assumption of all-2-byte instructions in
	// rz_arm_it_update_block() was incorrect. See also the comment there.
	if (insn->size != 4) {
		return true;
	}
	cond.packed = ht_uu_find(ctx->ht_itcond, addr + 2, &found);
	if (!found) {
		// Everything fine, nothing to adjust
		return true;
	}
	// Now readjust everything starting with the addr+2 cond
	ut64 blockaddr = addr + 2 - cond.off;
	ArmCSITBlock itblock = { .packed = ht_uu_find(ctx->ht_itblock, blockaddr, &found) };
	if (!found) {
		return true;
	}
	for (size_t i = 0; i < 4; i++) {
		size_t idx = 3 - i; // Reverse loop so we don't overwrite anything by accident
		if (!itblock.off[idx]) {
			continue;
		}
		if (itblock.off[idx] < cond.off) {
			break;
		}
		ArmCSITCond adjcond = { .packed = ht_uu_find(ctx->ht_itcond, blockaddr + itblock.off[idx], &found) };
		if (!found) {
			continue;
		}
		ht_uu_delete(ctx->ht_itcond, blockaddr + itblock.off[idx]);
		adjcond.off = itblock.off[idx] += 2;
		ht_uu_update(ctx->ht_itcond, blockaddr + itblock.off[idx], adjcond.packed);
	}
	ht_uu_update(ctx->ht_itblock, blockaddr, itblock.packed);
	return true;
}
