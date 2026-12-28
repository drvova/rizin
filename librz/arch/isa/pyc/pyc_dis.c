// SPDX-FileCopyrightText: 2016-2020 c0riolis
// SPDX-FileCopyrightText: 2016-2020 x0urc3
// SPDX-License-Identifier: LGPL-3.0-only

#include "pyc_dis.h"

static const char *cmp_op[] = { "<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not", "exception match", "BAD" };

#define MAX_CONSTANT_TEXT 0x4000 ///< references can nest a small constant deeply, this also limits the recursion

static const char *parse_arg(const pyc_opcode_object *op, ut32 oparg, const pyc_code_object *cobj, RzList /*<pyc_arg_fmt *>*/ *opcode_arg_fmt);

/**
 * \brief Find an instruction at or before \p pc, to decode the code from there on
 *
 * Instructions of 1 or 3 bytes can only be found from the start of the code, or behind two bytes which are both no
 * instruction with an argument, because no argument can reach over them. Such bytes are usually near, so that only
 * the last ones before \p pc are searched.
 */
static ut64 find_instruction_start(const RzBin *bin, const pyc_code_object *cobj, ut64 pc, const pyc_opcodes *ops) {
	const ut64 code_start = cobj->start_offset;
	ut8 code[128];
	const size_t size = RZ_MIN(pc - code_start, sizeof(code));
	if (!size || !bin->iob.read_at(bin->iob.io, pc - size, code, size)) {
		return code_start;
	}
	for (size_t i = size; i > 1; i--) {
		if (code[i - 1] < ops->have_argument && code[i - 2] < ops->have_argument) {
			return pc - size + i;
		}
	}
	return code_start;
}

/**
 * \brief Check if the EXTENDED_ARG at \p prefix is an instruction and not in the argument of another one
 */
static bool is_instruction_start(const RzBin *bin, const pyc_code_object *cobj, ut64 prefix, const pyc_opcodes *ops) {
	ut8 code[512];
	ut64 pos = find_instruction_start(bin, cobj, prefix, ops);
	while (pos < prefix) {
		const size_t size = RZ_MIN(prefix - pos, sizeof(code));
		if (!bin->iob.read_at(bin->iob.io, pos, code, size)) {
			return false;
		}
		size_t i = 0;
		while (i < size) {
			i += code[i] >= ops->have_argument ? 3 : 1;
		}
		pos += i;
	}
	return pos == prefix;
}

/**
 * \brief Returns the upper bits of the argument of the instruction at \p pc, which are in the EXTENDED_ARG before it
 */
ut32 rz_pyc_extended_arg(const RzBin *bin, const pyc_code_object *cobj, ut64 pc, const pyc_opcodes *ops) {
	if (!bin || !bin->iob.read_at || pc < cobj->start_offset) {
		return 0;
	}
	const ut64 offset = pc - cobj->start_offset;
	if (ops->bits == 16) {
		ut8 prefix[3];
		if (offset < sizeof(prefix) ||
			!bin->iob.read_at(bin->iob.io, pc - sizeof(prefix), prefix, sizeof(prefix)) ||
			prefix[0] != ops->extended_arg || !is_instruction_start(bin, cobj, pc - sizeof(prefix), ops)) {
			return 0;
		}
		return (ut32)rz_read_le16(prefix + 1) << 16;
	}
	if (offset % 2) {
		return 0;
	}
	ut8 prefixes[6]; // an argument has up to 32 bits
	const size_t size = RZ_MIN(offset, sizeof(prefixes));
	if (!size || !bin->iob.read_at(bin->iob.io, pc - size, prefixes, size)) {
		return 0;
	}
	size_t first = size;
	while (first && prefixes[first - 2] == ops->extended_arg) {
		first -= 2;
	}
	ut32 arg = 0;
	for (size_t i = first; i < size; i += 2) {
		arg = (arg | prefixes[i + 1]) << 8;
	}
	return arg;
}

int rz_pyc_disasm(RzAsmOp *opstruct, const ut8 *code, int len, const RzBin *bin, RzList /*<pyc_code_object *>*/ *cobjs, ut64 pc, pyc_opcodes *ops) {
	pyc_code_object *cobj = NULL, *t = NULL;
	ut32 i = 0, oparg;
	st64 start_offset, end_offset;
	RzListIter *iter = NULL;

	rz_list_foreach (cobjs, iter, t) {
		start_offset = t->start_offset;
		end_offset = t->end_offset;
		if (start_offset <= pc && pc < end_offset) { // pc in [start_offset, end_offset)
			cobj = t;
			break;
		}
	}

	if (cobj) {

		/* TODO: adding line number and offset and exception table*/
		if (len < 1) {
			return 0;
		}
		ut8 op = code[i];
		i++;
		char *name = ops->opcodes[op].op_name;
		rz_strbuf_set(&opstruct->buf_asm, name);
		if (!name) {
			return 0;
		}
		if (op >= ops->have_argument) {
			if (len < (ops->bits == 16 ? 3 : 2)) {
				return 0;
			}
			if (ops->bits == 16) {
				oparg = code[i] + code[i + 1] * 256;
				i += 2;
			} else {
				oparg = code[i];
				i += 1;
			}
			oparg |= rz_pyc_extended_arg(bin, cobj, pc, ops);
			const char *arg = parse_arg(&ops->opcodes[op], oparg, cobj, ops->opcode_arg_fmt);
			if (arg != NULL) {
				rz_strbuf_setf(&opstruct->buf_asm, "%-21s %s", name, arg);
				free((char *)arg);
			}
		} else if (ops->bits == 8) {
			if (len < 2) {
				return 0;
			}
			i += 1;
		}

		return i;
	}
	return 0;
}

static void append_constant(RzStrBuf *sb, const pyc_object *object);

/**
 * \brief Returns the text of the name at \p index, NULL if there is none
 */
static const char *get_name(const pyc_object *names, ut32 index) {
	const pyc_object *name = rz_list_get_n(names->data, index);
	return name ? name->data : NULL;
}

/**
 * \brief Returns the name at \p index in the list of all variables of a function
 *
 * This is the index of local, cell and free variables since Python 3.11.
 */
static const char *get_localsplus_name(const pyc_code_object *cobj, ut32 index) {
	const pyc_object *name = rz_list_get_n(cobj->localsplusnames->data, index);
	switch (name ? name->type : TYPE_UNKNOWN) {
	case TYPE_ASCII:
	case TYPE_INTERNED:
	case TYPE_STRING:
	case TYPE_STRINGREF:
	case TYPE_UNICODE:
		return name->data;
	default:
		return NULL;
	}
}

static const char *get_local_name(const pyc_code_object *cobj, ut32 index) {
	return cobj->localsplusnames ? get_localsplus_name(cobj, index) : get_name(cobj->varnames, index);
}

/**
 * \brief Returns the name of the cell or free variable at \p index, NULL if there is none
 */
static const char *get_cell_name(const pyc_code_object *cobj, ut32 index) {
	if (cobj->localsplusnames) {
		return get_localsplus_name(cobj, index);
	}
	const ut32 cells = rz_list_length(cobj->cellvars->data);
	return index < cells ? get_name(cobj->cellvars, index) : get_name(cobj->freevars, index - cells);
}

static const char *parse_arg(const pyc_opcode_object *op, ut32 oparg, const pyc_code_object *cobj, RzList /*<pyc_arg_fmt *>*/ *opcode_arg_fmt) {
	pyc_object *t = NULL;
	const char *arg = NULL;
	pyc_arg_fmt *fmt;
	RzListIter *i = NULL;

	// version-specific formatter for certain opcodes
	rz_list_foreach (opcode_arg_fmt, i, fmt)
		if (!strcmp(fmt->op_name, op->op_name)) {
			return fmt->formatter(oparg);
		}

	if (op->type & HASCONST) {
		t = (pyc_object *)rz_list_get_n(cobj->consts->data, oparg);
		if (t == NULL) {
			return NULL;
		}
		if (t->type == TYPE_STRING || t->type == TYPE_INTERNED || t->type == TYPE_STRINGREF) {
			arg = rz_str_newf("'%s'", (char *)t->data);
		} else {
			RzStrBuf sb;
			rz_strbuf_init(&sb);
			append_constant(&sb, t);
			arg = rz_strbuf_drain_nofree(&sb);
		}
	}
	if (op->type & HASNAME) {
		arg = rz_str_dup(get_name(cobj->names, oparg >> op->arg_shift));
	}
	if ((op->type & HASJREL) || (op->type & HASJABS)) {
		arg = rz_str_newf("%u", oparg);
	}
	if (op->type & HASLOCAL) {
		arg = rz_str_dup(get_local_name(cobj, oparg));
	}
	if (op->type & HASLOCALPAIR) {
		const char *first = get_local_name(cobj, oparg >> 4);
		const char *second = get_local_name(cobj, oparg & 0xf);
		arg = first && second ? rz_str_newf("%s, %s", first, second) : NULL;
	}
	if (op->type & HASCOMPARE) {
		arg = oparg < RZ_ARRAY_SIZE(cmp_op) ? rz_str_dup(cmp_op[oparg]) : rz_str_newf("%u", oparg);
	}
	if (op->type & HASFREE) {
		const char *name = get_cell_name(cobj, oparg);
		arg = name ? rz_str_dup(name) : rz_str_newf("%u", oparg);
	}
	if (op->type & HASNARGS) {
		arg = rz_str_newf("%u", oparg);
	}
	if (op->type & HASVARGS) {
		arg = rz_str_newf("%u", oparg);
	}

	return arg;
}

static void append_elements(RzStrBuf *sb, const RzList /*<pyc_object *>*/ *elements) {
	RzListIter *iter;
	const pyc_object *element;
	rz_strbuf_append(sb, "(");
	rz_list_foreach (elements, iter, element) {
		if (rz_strbuf_length(sb) > MAX_CONSTANT_TEXT) {
			rz_strbuf_append(sb, "...");
			break;
		}
		append_constant(sb, element);
		if (rz_list_has_next(iter)) {
			rz_strbuf_append(sb, ",");
		}
	}
	rz_strbuf_append(sb, ")");
}

static void append_constant(RzStrBuf *sb, const pyc_object *object) {
	switch (object->type) {
	case TYPE_CODE_v0:
	case TYPE_CODE_v1: {
		const pyc_code_object *cobj = object->data;
		rz_strbuf_appendf(sb, "CodeObject(%s) from %s", (char *)cobj->name->data, (char *)cobj->filename->data);
		break;
	}
	case TYPE_TUPLE:
	case TYPE_SMALL_TUPLE:
	case TYPE_SET:
	case TYPE_FROZENSET:
	case TYPE_LIST:
	case TYPE_DICT:
	case TYPE_SLICE:
		append_elements(sb, object->data);
		break;
	default:
		rz_strbuf_append(sb, object->data);
		break;
	}
}
