// SPDX-FileCopyrightText: 2012-2015 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2012-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef SNES_H
#define SNES_H
#include <rz_asm.h>

#define SNES_WIDTHS_SAVED_MASK 0x7fff ///< 5 levels of php
/// Bits of the packed SnesWidths
#define SNES_WIDTHS_BITS 17

/**
 * \brief The widths of the registers, on which the sizes of the immediates depend.
 */
typedef struct {
	bool M; ///< The accumulator has 8 bits instead of 16
	bool X; ///< The index registers have 8 bits instead of 16
	ut16 saved; ///< The widths which php saved, 3 bits for each: X, M, and 1 for a used one
} SnesWidths;

RZ_IPI void snes_widths_step(RZ_NONNULL RZ_INOUT SnesWidths *widths, RZ_NONNULL const ut8 *buf);

RZ_IPI int snesDisass(int M_flag, int X_flag, ut64 pc, RzAsmOp *op, const ut8 *buf, int len);

#endif /* SNES_H */
