// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only
package rz_arch

import zydis "rz:arch/odin/zydis"

// A decoded instruction for the RzIL lifter of x86, as `X86ILIns` in `x86_il.h`
X86_Il_Instruction :: struct {
	structure: ^zydis.ZydisDecodedInstruction,
	operands: [^]zydis.ZydisDecodedOperand,
	mnemonic: zydis.ZydisMnemonic,
	size: u8, // in bytes
}
