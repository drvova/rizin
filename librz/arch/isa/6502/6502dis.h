// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DISASSEMBLE_6502_H
#define DISASSEMBLE_6502_H

typedef struct {
	ut8 magic;
} _6502State;

int disass_6502(ut64 pc, RzAsmOp *op, const ut8 *buf, ut64 len);
RZ_IPI const char *format_6502(ut8 opcode);
RZ_IPI int size_6502(ut8 opcode);

#endif /* DISASSEMBLE_6502_H */
