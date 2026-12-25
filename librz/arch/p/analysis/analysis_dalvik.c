// SPDX-FileCopyrightText: 2021-2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2010-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_lib.h>
#include <rz_asm.h>
#include <rz_analysis.h>

#include "dalvik/opcode.h"
#include "../../bin/format/dex/dex.h"

/**
 * \brief Read a whole switch payload, so unmapped bytes cannot become cases.
 *
 * The shared analysis read callback pads gaps, as instruction fetches need, so
 * it is only the fallback for clients without IO.
 */
static bool read_switch_payload(RzAnalysis *analysis, ut64 addr, ut8 *buf, int len) {
	RzIOBind *iob = rz_analysis_get_io_bind(analysis);
	if (iob->nread_at) {
		return iob->nread_at(iob->io, addr, buf, len) == len;
	}
	return analysis->cb.read_at && analysis->cb.read_at(analysis, addr, buf, len);
}

/**
 * \brief Decode signed keys and instruction-relative targets in a packed switch.
 */
static RzAnalysisSwitchOp *parse_packed_switch_payload(RzAnalysis *analysis, ut64 addr, ut64 payload_addr, ut64 default_addr) {
	ut8 payload_header[8];
	if (!read_switch_payload(analysis, payload_addr, payload_header, sizeof(payload_header))) {
		return NULL;
	}

	if (rz_read_at_le16(payload_header, 0) != 0x100) {
		return NULL;
	}

	ut16 size = rz_read_at_le16(payload_header, 2);
	st64 first_key = (st32)rz_read_at_le32(payload_header, 4);
	st64 last_key = first_key + size - 1;
	ut8 *table;

	if (size == 0 || last_key > ST32_MAX || !(table = rz_mem_alloc(size * 4))) {
		return NULL;
	}

	if (!read_switch_payload(analysis, payload_addr + sizeof(payload_header), table, size * 4)) {
		rz_mem_free(table);
		return NULL;
	}

	RzAnalysisSwitchOp *result = rz_analysis_switch_op_new(addr, first_key, last_key, default_addr);

	if (!result) {
		rz_mem_free(table);
		return NULL;
	}

	for (ut16 i = 0; i < size; i++) {
		st64 target = (st32)rz_read_at_le32(table, i * 4);
		if (!rz_analysis_switch_op_add_case(result, addr, first_key + i, addr + target * 2)) {
			goto error;
		}
	}

	rz_mem_free(table);
	return result;

error:
	rz_analysis_switch_op_free(result);
	rz_mem_free(table);
	return NULL;
}

/**
 * \brief Decode sparse keys and targets relative to the switch, not the payload.
 */
static RzAnalysisSwitchOp *parse_sparse_switch_payload(RzAnalysis *analysis, ut64 addr, ut64 payload_addr, ut64 default_addr) {
	ut8 payload_header[4];
	if (!read_switch_payload(analysis, payload_addr, payload_header, sizeof(payload_header))) {
		return NULL;
	}

	if (rz_read_at_le16(payload_header, 0) != 0x200) {
		return NULL;
	}

	ut16 size = rz_read_at_le16(payload_header, 2);
	ut8 *table;

	if (size == 0 || !(table = rz_mem_alloc(size * 8))) {
		return NULL;
	}

	if (!read_switch_payload(analysis, payload_addr + sizeof(payload_header), table, size * 8)) {
		rz_mem_free(table);
		return NULL;
	}

	st64 first_key = (st32)rz_read_at_le32(table, 0);
	st64 last_key = (st32)rz_read_at_le32(table, size * 4 - 4);
	RzAnalysisSwitchOp *result = rz_analysis_switch_op_new(addr, first_key, last_key, default_addr);

	if (!result) {
		rz_mem_free(table);
		return NULL;
	}

	for (ut16 i = 0; i < size; i++) {
		st64 key = (st32)rz_read_at_le32(table, i * 4);
		st64 target = (st32)rz_read_at_le32(table, (size + i) * 4);

		if (!rz_analysis_switch_op_add_case(result, addr, key, addr + target * 2)) {
			goto error;
		}
	}

	rz_mem_free(table);
	return result;

error:
	rz_analysis_switch_op_free(result);
	rz_mem_free(table);
	return NULL;
}

/**
 * \brief Set the type of the binary operations 0x90 to 0xe2
 *
 * There are 11 operations for int and long and the first 5 of them for float and double. These 32 opcodes are followed
 * by the same ones with the suffix `/2addr` and by the ones with a constant, where `rsub` takes the place of `sub`.
 */
static void analyze_arithmetic(RzAnalysisOp *op, ut8 opcode) {
	static const ut32 types[] = {
		RZ_ANALYSIS_OP_TYPE_ADD,
		RZ_ANALYSIS_OP_TYPE_SUB,
		RZ_ANALYSIS_OP_TYPE_MUL,
		RZ_ANALYSIS_OP_TYPE_DIV,
		RZ_ANALYSIS_OP_TYPE_MOD,
		RZ_ANALYSIS_OP_TYPE_AND,
		RZ_ANALYSIS_OP_TYPE_OR,
		RZ_ANALYSIS_OP_TYPE_XOR,
		RZ_ANALYSIS_OP_TYPE_SHL,
		RZ_ANALYSIS_OP_TYPE_SHR,
		RZ_ANALYSIS_OP_TYPE_SHR,
	};
	ut8 index;
	if (opcode >= 0xd8) { // int/lit8
		index = opcode - 0xd8;
	} else if (opcode >= 0xd0) { // int/lit16
		index = opcode - 0xd0;
	} else {
		index = (opcode - 0x90) % 32;
		if (index >= 22) { // float and double
			op->family = RZ_ANALYSIS_OP_FAMILY_FPU;
			index = (index - 22) % 5;
		} else { // int and long
			index %= 11;
		}
	}
	op->type = types[index];
}

static int dalvik_op(RzAnalysis *analysis, RzAnalysisOp *op, ut64 addr, const ut8 *data, int len, RzAnalysisOpMask mask) {
	int sz = len > 0 ? dalvik_opcodes[data[0]].len : 1;
	if (sz > len) {
		if (mask & RZ_ANALYSIS_OP_MASK_DISASM) {
			op->mnemonic = rz_str_dup("invalid");
		}
		return -1;
	}
	op->size = sz;
	op->nopcode = 1; // Necessary??
	op->id = data[0];

	switch (data[0]) {
	case 0x12: // const/4
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		op->val = data[1] >> 4;
		op->nopcode = 2;
		break;
	case 0x14: // const
	case 0x17: // const-wide/32
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		op->val = rz_read_at_le32(data, 2);
		op->nopcode = 2;
		break;
	case 0x15: // const/high16
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		op->val = (ut32)rz_read_at_le16(data, 2) << 16;
		op->nopcode = 2;
		break;
	case 0x16: // const-wide/16
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		op->val = rz_read_at_le16(data, 2);
		op->nopcode = 2;
		break;
	case 0x01: // move
	case 0x07: // move-object
	case 0x04: // mov-wide
	{
		ut32 vB = (data[1] & 0x0f);
		ut32 vA = (data[1] & 0xf0) >> 4;
		if (vA == vB) {
			op->type = RZ_ANALYSIS_OP_TYPE_NOP;
		} else {
			op->type = RZ_ANALYSIS_OP_TYPE_MOV;
			// op->stackop = RZ_ANALYSIS_STACK_SET;
			// op->ptr = -vA;
		}
	} break;
	case 0x02: // move/from16
	case 0x03: // move/16
	case 0x05: // move-wide/from16
	case 0x06: // mov-wide&17
	case 0x08: // move-object/from16
	case 0x09: // move-object/16
	case 0x13: // const/16
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		op->val = rz_read_at_le16(data, 2);
		break;
	case 0x18: // const-wide
	case 0x19: // const-wide
		// 180001000101.  const-wide v0:v1, 0x18201cd01010001
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		break;
	case 0x0a: // move-result
	case 0x0d: // move-exception
	case 0x0c: // move-result-object
	case 0x0b: // move-result-wide
		// TODO: add MOVRET OP TYPE ??
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		break;
	case 0x1a: // const-string
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		op->datatype = RZ_ANALYSIS_DATATYPE_STRING;
		op->ptr = RZ_ANALYSIS_GET_OFFSET(analysis, 's', rz_read_at_le16(data, 2));
		break;
	case 0x1b: // const-string/jumbo
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		op->datatype = RZ_ANALYSIS_DATATYPE_STRING;
		op->ptr = RZ_ANALYSIS_GET_OFFSET(analysis, 's', rz_read_at_le32(data, 2));
		op->nopcode = 2;
		break;
	case 0x1c: // const-class
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		op->datatype = RZ_ANALYSIS_DATATYPE_CLASS;
		break;
	case 0x89: // float-to-double
	case 0x8a: // double-to-int
	case 0x87: // double-to-int
	case 0x8c: // double-to-float
	case 0x8b: // double-to-long
	case 0x88: // float-to-long
	case 0x86: // long-to-double
	case 0x82: // int-to-float
	case 0x83: // int-to-double
	case 0x85: // long-to-float
		op->family = RZ_ANALYSIS_OP_FAMILY_FPU;
		// fallthrough
	case 0x81: // int-to-long
	case 0x8d: // int-to-byte
	case 0x8e: // int-to-char
		op->type = RZ_ANALYSIS_OP_TYPE_CAST;
		break;
	case 0x8f: // int-to-short
		op->type = RZ_ANALYSIS_OP_TYPE_CAST;
		// op->datatype = RZ_ANALYSIS_DATATYPE_INT32 | RZ_ANALYSIS_DATATYPE_INT16;
		break;
	case 0x84: // long-to-int
		op->type = RZ_ANALYSIS_OP_TYPE_CAST;
		break;
	case 0x20: // instance-of
		op->type = RZ_ANALYSIS_OP_TYPE_CMP;
		break;
	case 0x21: // array-length
		op->type = RZ_ANALYSIS_OP_TYPE_LENGTH;
		op->datatype = RZ_ANALYSIS_DATATYPE_ARRAY;
		break;
	case 0x44: // aget
	case 0x45: // aget-bool
	case 0x46:
	case 0x47: // aget-bool
	case 0x48: // aget-byte
	case 0x49: // aget-char
	case 0x4a: // aget-short
	case 0x52: // iget
	case 0x58: // iget-short
	case 0x53: // iget-wide
	case 0x56: // iget-byte
	case 0x57: // iget-char
	case 0xea: // sget-wide-volatile
	case 0xf4: // iget-byte
	case 0x66: // sget-short
	case 0x55: // iget-bool
	case 0x60: // sget
	case 0x61: //
	case 0x64: // sget-byte
	case 0x65: // sget-char
	case 0xe3: // iget-volatile
	case 0xe5: // sget-volatile
	case 0xe7: // iget-object-volatile
	case 0xe8: // iget-bool
	case 0xf3: // iget-bool
	case 0xf2: // iget-quick
		op->type = RZ_ANALYSIS_OP_TYPE_LOAD;
		break;
	case 0x54: // iget-object
		op->type = RZ_ANALYSIS_OP_TYPE_LOAD;
		break;
	case 0x63: // sget-boolean
		op->datatype = RZ_ANALYSIS_DATATYPE_BOOLEAN;
		op->type = RZ_ANALYSIS_OP_TYPE_LOAD;
		break;
	case 0x62: // sget-object
		op->datatype = RZ_ANALYSIS_DATATYPE_OBJECT;
		op->type = RZ_ANALYSIS_OP_TYPE_LOAD;
		op->ptr = RZ_ANALYSIS_GET_OFFSET(analysis, 'f', rz_read_at_le16(data, 2));
		break;
	case 0x4b: // aput
	case 0x4c: // aput-wide
	case 0x4d: // aput-object
	case 0x4e: // aput-boolean
	case 0x4f: // aput-byte
	case 0x50: // aput-char
	case 0x51: // aput-short
	case 0xf5: // iput-quick
	case 0xf6: // iput-wide-quick
	case 0xf7: // iput-object-quick
		// the operands are registers or the offset in the object, not the index of a field
		op->type = RZ_ANALYSIS_OP_TYPE_STORE;
		break;
	case 0x59: // iput
	case 0x5a: // iput-wide
	case 0x5b: // iput-object
	case 0x5c: // iput-boolean
	case 0x5d: // iput-byte
	case 0x5e: // iput-char
	case 0x5f: // iput-short
	case 0x67: // sput
	case 0x68: // sput-wide
	case 0x69: // sput-object
	case 0x6a: // sput-boolean
	case 0x6b: // sput-byte
	case 0x6c: // sput-char
	case 0x6d: // sput-short
	case 0xe4: // iput-volatile
	case 0xe6: // sput-volatile
	case 0xe9: // iput-wide-volatile
	case 0xeb: // sput-wide-volatile
	case 0xfe: // sput-object-volatile
		op->type = RZ_ANALYSIS_OP_TYPE_STORE;
		op->ptr = RZ_ANALYSIS_GET_OFFSET(analysis, 'f', rz_read_at_le16(data, 2));
		break;
	case 0x7c: // not-int
	case 0x7e: // not-long
		op->type = RZ_ANALYSIS_OP_TYPE_NOT;
		break;
	case 0x0e: // return-void
	case 0x0f: // return
	case 0x10: // return-wide
	case 0x11: // return-object
	case 0xf1: // return-void-barrier
		op->type = RZ_ANALYSIS_OP_TYPE_RET;
		op->eob = true;
		break;
	case 0x28: // goto
		op->jump = addr + (st64)(st8)data[1] * 2;
		op->type = RZ_ANALYSIS_OP_TYPE_JMP;
		break;
	case 0x29: // goto/16
		op->jump = addr + (st64)(st16)rz_read_at_le16(data, 2) * 2;
		op->type = RZ_ANALYSIS_OP_TYPE_JMP;
		break;
	case 0x2a: // goto/32
		op->jump = addr + (st64)(st32)rz_read_at_le32(data, 2) * 2;
		op->type = RZ_ANALYSIS_OP_TYPE_JMP;
		break;
	case 0x2b: // packed-switch
	case 0x2c: { // sparse-switch
		// DEX offsets are signed counts of 16-bit code units.
		st64 offset = (st32)rz_read_at_le32(data, 2);
		ut64 payload_addr = addr + offset * 2;
		op->type = RZ_ANALYSIS_OP_TYPE_SWITCH;
		op->fail = addr + sz;
		op->eob = true;
		op->switch_op = data[0] == 0x2b
			? parse_packed_switch_payload(analysis, addr, payload_addr, op->fail)
			: parse_sparse_switch_payload(analysis, addr, payload_addr, op->fail);
		break;
	}
	case 0x3e: // unused opcodes
	case 0x3f:
	case 0x40:
	case 0x41:
	case 0x42:
	case 0x43:
		op->type = RZ_ANALYSIS_OP_TYPE_ILL;
		op->size = 1;
		op->eob = true;
		break;
	case 0x2d: // cmpl-float
	case 0x2e: // cmpg-float
	case 0x2f: // cmpl-double
	case 0x30: // cmlg-double
	case 0x31: // cmp-long
	case 0x1f: // check-cast
		op->type = RZ_ANALYSIS_OP_TYPE_CMP;
		break;
	case 0x32: // if-eq
	case 0x33: // if-ne
	case 0x34: // if-lt
	case 0x35: // if-ge
	case 0x36: // if-gt
	case 0x37: // if-le
	case 0x38: // if-eqz
	case 0x39: // if-nez
	case 0x3a: // if-ltz
	case 0x3b: // if-gez
	case 0x3c: // if-gtz
	case 0x3d: // if-lez
		op->type = RZ_ANALYSIS_OP_TYPE_CJMP;
		op->jump = addr + (st64)(st16)rz_read_at_le16(data, 2) * 2;
		op->fail = addr + sz;
		break;
	case 0xec: // breakpoint
		op->type = RZ_ANALYSIS_OP_TYPE_TRAP;
		break;
	case 0x1d: // monitor-enter
		op->type = RZ_ANALYSIS_OP_TYPE_PUSH;
		op->stackop = RZ_ANALYSIS_STACK_INC;
		op->stackptr = 1;
		break;
	case 0x1e: // monitor-exit /// wrong type?
		op->type = RZ_ANALYSIS_OP_TYPE_POP;
		op->stackop = RZ_ANALYSIS_STACK_INC;
		op->stackptr = -1;
		break;
	case 0x73: // invalid
		break;
	case 0x6e: // invoke-virtual
	case 0x6f: // invoke-super
	case 0x70: // invoke-direct
	case 0x71: // invoke-static
	case 0x72: // invoke-interface
	case 0x74: // invoke-virtual/range
	case 0x75: // invoke-super/range
	case 0x76: // invoke-direct/range
	case 0x77: // invoke-static/range
	case 0x78: // invoke-interface/range
	case 0xf0: // invoke-object-init-range
	case 0xfa: // invoke-polymorphic
	case 0xfb: { // invoke-polymorphic/range
		ut64 dst = RZ_ANALYSIS_GET_OFFSET(analysis, 'm', rz_read_at_le16(data, 2));
		op->type = RZ_ANALYSIS_OP_TYPE_UCALL;
		if (dst != UT64_MAX) {
			op->type = RZ_ANALYSIS_OP_TYPE_CALL;
			op->jump = dst;
		}
		op->fail = addr + sz;
		break;
	}
	case 0xf8: // invoke-virtual-quick
	case 0xf9: // invoke-virtual-quick/range
	case 0xfc: // invoke-custom
	case 0xfd: // invoke-custom/range
		// the operand is an index in the vtable or a call site, not a method
		op->type = RZ_ANALYSIS_OP_TYPE_UCALL;
		op->fail = addr + sz;
		break;
	case 0x27: // throw
	{
		op->type = RZ_ANALYSIS_OP_TYPE_TRAP;
	} break;
	case 0xee: // execute-inline
	case 0xef: // execute-inline/range
		op->type = RZ_ANALYSIS_OP_TYPE_SWI;
		break;
	case 0xed: // throw-verification-error
		op->type = RZ_ANALYSIS_OP_TYPE_TRAP;
		break;
	case 0x22: // new-instance
		op->type = RZ_ANALYSIS_OP_TYPE_NEW;
		// resolve class name for vB
		op->ptr = RZ_ANALYSIS_GET_OFFSET(analysis, 't', rz_read_at_le16(data, 2));
		break;
	case 0x23: // new-array
	case 0x26: // fill-array-data
		op->type = RZ_ANALYSIS_OP_TYPE_NEW;
		// 0x1c, 0x1f, 0x22
		break;
	case 0x24: // filled-new-array
	case 0x25: // filled-new-array/range
		op->type = RZ_ANALYSIS_OP_TYPE_NEW;
		// resolve class name for vB
		op->ptr = RZ_ANALYSIS_GET_OFFSET(analysis, 't', rz_read_at_le16(data, 2));
		break;
	case 0x00: // nop
		op->type = RZ_ANALYSIS_OP_TYPE_NOP;
		break;
	case 0x7b: // neg-int
	case 0x7d: // neg-long
	case 0x7f: // neg-float
	case 0x80: // neg-double
		op->type = RZ_ANALYSIS_OP_TYPE_NOT;
		break;
	default:
		if (data[0] >= 0x90 && data[0] <= 0xe2) {
			analyze_arithmetic(op, data[0]);
		}
		break;
	}

	if ((op->type == RZ_ANALYSIS_OP_TYPE_JMP || op->type == RZ_ANALYSIS_OP_TYPE_RET) &&
		len > op->size && data[op->size] == 0x0d) {
		// if the return/goto is followed by a move-exception then the analysis should keep going.
		// this is because the function is supposed to have a try-catch
		op->eob = false;
		op->cond = RZ_TYPE_COND_EXCEPTION;
	}

	return sz;
}

static char *get_reg_profile(RzAnalysis *analysis) {
	const char *p =
		"=PC	ip\n"
		"=SP	sp\n"
		"=BP	bp\n"
		"=A0	v0\n"
		"=A1	v1\n"
		"=A2	v2\n"
		"=A3	v3\n"
		"=SN	v0\n"
		"gpr	v0	.32	0	0\n"
		"gpr	v1	.32	4	0\n"
		"gpr	v2	.32	8	0\n"
		"gpr	v3	.32	12	0\n"
		"gpr	v4	.32	16	0\n"
		"gpr	v5	.32	20	0\n"
		"gpr	v6	.32	24	0\n"
		"gpr	v7	.32	28	0\n"
		"gpr	v8	.32	32	0\n"
		"gpr	v9	.32	36	0\n"
		"gpr	v10	.32	40	0\n"
		"gpr	v11	.32	44	0\n"
		"gpr	v12	.32	48	0\n"
		"gpr	v13	.32	52	0\n"
		"gpr	v14	.32	56	0\n"
		"gpr	v15	.32	60	0\n"
		"gpr	v16	.32	64	0\n"
		"gpr	v17	.32	68	0\n"
		"gpr	v18	.32	72	0\n"
		"gpr	v19	.32	76	0\n"
		"gpr	v20	.32	80	0\n"
		"gpr	v21	.32	84	0\n"
		"gpr	v22	.32	88	0\n"
		"gpr	v23	.32	92	0\n"
		"gpr	v24	.32	96	0\n"
		"gpr	v25	.32	100	0\n"
		"gpr	v26	.32	104	0\n"
		"gpr	v27	.32	108	0\n"
		"gpr	v28	.32	112	0\n"
		"gpr	v29	.32	116	0\n"
		"gpr	v30	.32	120	0\n"
		"gpr	v31	.32	124	0\n"
		"gpr	v32	.32	128	0\n"
		"gpr	v33	.32	132	0\n"
		"gpr	v34	.32	136	0\n"
		"gpr	ip	.32	140	0\n"
		"gpr	sp	.32	144	0\n"
		"gpr	bp	.32	148	0\n";
	return rz_str_dup(p);
}

static int archinfo(RzAnalysis *a, RzAnalysisInfoType query) {
	switch (query) {
	case RZ_ANALYSIS_ARCHINFO_MIN_OP_SIZE:
		return 1;
	case RZ_ANALYSIS_ARCHINFO_MAX_OP_SIZE:
		return 32;
	case RZ_ANALYSIS_ARCHINFO_TEXT_ALIGN:
		/* fall-thru */
	case RZ_ANALYSIS_ARCHINFO_DATA_ALIGN:
		return -1;
	case RZ_ANALYSIS_ARCHINFO_CAN_USE_POINTERS:
		return false;
	default:
		return -1;
	}
}

RzAnalysisPlugin rz_analysis_plugin_dalvik = {
	.name = "dalvik",
	.arch = "dalvik",
	.get_reg_profile = &get_reg_profile,
	.license = "LGPL3",
	.bits = 32,
	.desc = "Dalvik (Android VM) bytecode analysis plugin",
	.op = &dalvik_op,
	.archinfo = archinfo,
};
