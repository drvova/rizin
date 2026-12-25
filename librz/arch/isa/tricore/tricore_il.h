// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RIZIN_TRICORE_IL_H
#define RIZIN_TRICORE_IL_H

#include <rz_analysis.h>
#include "tricore.h"

/// Fields of the program status word (PSW)
#define TRICORE_PSW_C         0x80000000u ///< Carry
#define TRICORE_PSW_V         0x40000000u ///< Overflow
#define TRICORE_PSW_SV        0x20000000u ///< Sticky overflow
#define TRICORE_PSW_AV        0x10000000u ///< Advanced overflow
#define TRICORE_PSW_SAV       0x08000000u ///< Sticky advanced overflow
#define TRICORE_PSW_RM        0x03000000u ///< Rounding mode of the FPU
#define TRICORE_PSW_RM_SHIFT  24
#define TRICORE_PSW_CDE       0x00000080u ///< Call depth count enable
#define TRICORE_PSW_CDC       0x0000007fu ///< Call depth counter
#define TRICORE_PSW_USER_BITS 0xff000000u ///< Bits which are changed by the results of instructions

/// The FPU uses the same bits of the PSW for other flags.
#define TRICORE_PSW_FS 0x80000000u ///< Some exception
#define TRICORE_PSW_FI 0x40000000u ///< Invalid operation
#define TRICORE_PSW_FV 0x20000000u ///< Overflow
#define TRICORE_PSW_FZ 0x10000000u ///< Divide by zero
#define TRICORE_PSW_FU 0x08000000u ///< Underflow
#define TRICORE_PSW_FX 0x04000000u ///< Inexact

/// Address of a context save area in the registers FCX and PCXI
#define TRICORE_CSA_LINK    0x000fffffu ///< Segment and offset
#define TRICORE_CSA_SEGMENT 0x000f0000u
#define TRICORE_CSA_OFFSET  0x0000ffffu

#define TRICORE_ICR_CCPN     0x000000ffu ///< Current CPU priority number
#define TRICORE_DBGSR_DE     0x00000001u ///< Debug enable
#define TRICORE_DBGTCR_DTA   0x00000001u ///< Debug trap active
#define TRICORE_CSFR_PC      0xfe08 ///< Address of the program counter as core register
#define TRICORE_CSFR_ADDRESS 0xffff ///< Bits of a core register address

RZ_IPI RzILOpEffect *tricore_il_op(RZ_NONNULL RzAsmTriCoreContext *ctx, RZ_NONNULL RzAnalysis *a);
RZ_IPI RzAnalysisILConfig *tricore_il_config(RZ_NONNULL RzAnalysis *analysis);

#endif // RIZIN_TRICORE_IL_H
