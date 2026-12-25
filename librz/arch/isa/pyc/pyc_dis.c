// SPDX-FileCopyrightText: 2016-2020 c0riolis
// SPDX-FileCopyrightText: 2016-2020 x0urc3
// SPDX-License-Identifier: LGPL-3.0-only

#include "pyc_dis.h"

static const char *cmp_op[] = { "<", "<=", "==", "!=", ">", ">=", "in", "not in", "is", "is not", "exception match", "BAD" };

#define MAX_CONSTANT_TEXT 0x4000 ///< references can nest a small constant deeply, this also limits the recursion

static const char *parse_arg(const pyc_opcode_object *op, ut32 oparg, const pyc_code_object *cobj, RzList /*<pyc_arg_fmt *>*/ *opcode_arg_fmt);

int rz_pyc_disasm(RzAsmOp *opstruct, const ut8 *code, int len, RzList /*<pyc_code_object *>*/ *cobjs, ut64 pc, pyc_opcodes *ops) {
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
