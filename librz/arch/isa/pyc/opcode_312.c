// SPDX-FileCopyrightText: 2025 well-mannered-goat <takshformal@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "opcode.h"

pyc_opcodes *opcode_312(void) {
	pyc_opcodes *ret = opcode_311();
	if (!ret) {
		return NULL;
	}

	rm_op(.op_obj = ret->opcodes, .op_name = "LOAD_METHOD", .op_code = 160);
	rm_op(.op_obj = ret->opcodes, .op_name = "JUMP_IF_FALSE_OR_POP", .op_code = 111);
	rm_op(.op_obj = ret->opcodes, .op_name = "JUMP_IF_TRUE_OR_POP", .op_code = 112);
	rm_op(.op_obj = ret->opcodes, .op_name = "PRECALL", .op_code = 166);
	rm_op(.op_obj = ret->opcodes, .op_name = "LOAD_CLASSDEREF", .op_code = 148);
	rm_op(.op_obj = ret->opcodes, .op_name = "YIELD_VALUE", .op_code = 86);
	rm_op(.op_obj = ret->opcodes, .op_name = "LIST_TO_TUPLE", .op_code = 82);
	rm_op(.op_obj = ret->opcodes, .op_name = "UNARY_POSITIVE", .op_code = 10);
	rm_op(.op_obj = ret->opcodes, .op_name = "PRINT_EXPR", .op_code = 70);
	rm_op(.op_obj = ret->opcodes, .op_name = "IMPORT_STAR", .op_code = 84);
	rm_op(.op_obj = ret->opcodes, .op_name = "PREP_RERAISE_STAR", .op_code = 88);
	rm_op(.op_obj = ret->opcodes, .op_name = "ASYNC_GEN_WRAP", .op_code = 87);

	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_OP_ADAPTIVE", .op_code = 3);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_OP_ADD_FLOAT", .op_code = 4);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_OP_ADD_INT", .op_code = 5);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_OP_ADD_UNICODE", .op_code = 6);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_OP_INPLACE_ADD_UNICODE", .op_code = 7);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_OP_MULTIPLY_FLOAT", .op_code = 8);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_OP_MULTIPLY_INT", .op_code = 13);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_OP_SUBTRACT_FLOAT", .op_code = 14);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_OP_SUBTRACT_INT", .op_code = 16);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_SUBSCR_ADAPTIVE", .op_code = 17);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_SUBSCR_DICT", .op_code = 18);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_SUBSCR_GETITEM", .op_code = 19);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_SUBSCR_LIST_INT", .op_code = 20);
	rm_op(.op_obj = ret->opcodes, .op_name = "BINARY_SUBSCR_TUPLE_INT", .op_code = 21);

	rm_op(.op_obj = ret->opcodes, .op_name = "POP_JUMP_FORWARD_IF_TRUE", .op_code = 115);
	rm_op(.op_obj = ret->opcodes, .op_name = "POP_JUMP_FORWARD_IF_FALSE", .op_code = 114);
	rm_op(.op_obj = ret->opcodes, .op_name = "POP_JUMP_FORWARD_IF_NOT_NONE", .op_code = 128);
	rm_op(.op_obj = ret->opcodes, .op_name = "POP_JUMP_FORWARD_IF_NONE", .op_code = 129);

	jrel_op(.op_obj = ret->opcodes, .op_name = "POP_JUMP_IF_FALSE", .op_code = 114, .conditional = true);
	jrel_op(.op_obj = ret->opcodes, .op_name = "POP_JUMP_IF_TRUE", .op_code = 115, .conditional = true);
	jrel_op(.op_obj = ret->opcodes, .op_name = "POP_JUMP_IF_NOT_NONE", .op_code = 128, .conditional = true);
	jrel_op(.op_obj = ret->opcodes, .op_name = "POP_JUMP_IF_NONE", .op_code = 129, .conditional = true);

	nargs_op(.op_obj = ret->opcodes, .op_name = "YIELD_VALUE", .op_code = 150, .pop = 1, .push = 1);
	def_op(.op_obj = ret->opcodes, .op_name = "INTERPRETER_EXIT", .op_code = 3, .pop = 1, .push = 0);
	def_op(.op_obj = ret->opcodes, .op_name = "BINARY_SLICE", .op_code = 26, .pop = 3, .push = 1);
	def_op(.op_obj = ret->opcodes, .op_name = "STORE_SLICE", .op_code = 27, .pop = 4, .push = 0);

	nargs_op(.op_obj = ret->opcodes, .op_name = "CALL_INTRINSIC_1", .op_code = 173, .pop = 0, .push = 0);
	nargs_op(.op_obj = ret->opcodes, .op_name = "CALL_INTRINSIC_2", .op_code = 174, .pop = 2, .push = 1);

	def_op(.op_obj = ret->opcodes, .op_name = "CLEANUP_THROW", .op_code = 55, .pop = 3, .push = 1);
	def_op(.op_obj = ret->opcodes, .op_name = "END_SEND", .op_code = 5, .pop = 0, .push = 0);
	def_op(.op_obj = ret->opcodes, .op_name = "END_FOR", .op_code = 4, .pop = 0, .push = 0);

	local_op(.op_obj = ret->opcodes, .op_name = "LOAD_FAST_AND_CLEAR", .op_code = 143, .pop = 0, .push = 1);
	local_op(.op_obj = ret->opcodes, .op_name = "LOAD_FAST_CHECK", .op_code = 127, .pop = 0, .push = 1);

	free_op(.op_obj = ret->opcodes, .op_name = "LOAD_FROM_DICT_OR_DEREF", .op_code = 176, .pop = 1, .push = 0);
	name_op(.op_obj = ret->opcodes, .op_name = "LOAD_FROM_DICT_OR_GLOBALS", .op_code = 175, .pop = 1, .push = 1);
	def_op(.op_obj = ret->opcodes, .op_name = "LOAD_LOCALS", .op_code = 87, .pop = 0, .push = 1);

	name_op(.op_obj = ret->opcodes, .op_name = "LOAD_SUPER_ATTR", .op_code = 141, .pop = 3, .push = 0);
	const_op00(.op_obj = ret->opcodes, .op_name = "RETURN_CONST", .op_code = 121, .pop = 0, .push = 0);

	set_arg_shift(ret, 106, 1); // LOAD_ATTR
	set_arg_shift(ret, 141, 2); // LOAD_SUPER_ATTR
	set_caches(ret, 93, 1); // FOR_ITER
	set_caches(ret, 123, 1); // SEND

	add_arg_fmt(ret, "COMPARE_OP", format_COMPARE_OP_312);

	ret->version_sig = (opcode_func)opcode_312;

	return ret;
}
