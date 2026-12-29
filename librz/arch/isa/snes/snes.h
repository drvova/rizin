// SPDX-FileCopyrightText: 2012-2015 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2012-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef SNES_H
#define SNES_H
#include <rz_asm.h>

#define SNES_WIDTHS_SAVED_MASK 0x7fff ///< 5 levels of php
/// Bits of the packed SnesWidths
#define SNES_WIDTHS_BITS 20

typedef enum {
	SNES_CARRY_UNKNOWN = 0,
	SNES_CARRY_CLEAR,
	SNES_CARRY_SET,
} SnesCarry;

/**
 * \brief The widths of the registers, on which the sizes of the immediates depend.
 */
typedef struct {
	bool M; ///< The accumulator has 8 bits instead of 16
	bool X; ///< The index registers have 8 bits instead of 16
	ut16 saved; ///< The widths which php saved, 3 bits for each: X, M, and 1 for a used one
	bool emulation; ///< The CPU is certainly in emulation mode, where M and X can not be cleared
	SnesCarry carry; ///< Set by the previous instruction for xce, which exchanges it with the emulation mode
} SnesWidths;

RZ_IPI ut64 snes_widths_pack(RZ_NONNULL const SnesWidths *widths);
RZ_IPI SnesWidths snes_widths_unpack(ut64 packed);

RZ_IPI void snes_widths_step(RZ_NONNULL RZ_INOUT SnesWidths *widths, RZ_NONNULL const ut8 *buf);

RZ_IPI int snesDisass(int M_flag, int X_flag, ut64 pc, RzAsmOp *op, const ut8 *buf, int len);

#endif /* SNES_H */
