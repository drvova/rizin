// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Types, functions and variables which rz_analysis makes of DWARF information, valid and damaged one.
 */

#include <rz_core.h>
#include <rz_bin_dwarf.h>
#include "analysis_private.h"
#include "minunit.h"

/// Content of a section
typedef struct {
	ut8 *data;
	size_t size;
	size_t capacity;
} Section;

/// An attribute. The value of a reference is the label of the DIE.
typedef struct {
	DW_AT at;
	DW_FORM form;
	ut64 value;
	const char *data; ///< a string or an expression of `value` bytes
} At;

#define NAME(name)      { DW_AT_name, DW_FORM_string, 0, name }
#define LINK_NAME(name) { DW_AT_linkage_name, DW_FORM_string, 0, name }
#define STRX(at, index) { at, DW_FORM_strx, index, NULL }
#define REF(at, label)  { at, DW_FORM_ref_addr, label, NULL }
#define TYPE(label)     REF(DW_AT_type, label)
#define NUM(at, value)  { at, DW_FORM_udata, value, NULL }
#define ADDR(at, value) { at, DW_FORM_addr, value, NULL }
#define EXPR(at, expr)  { at, DW_FORM_exprloc, sizeof(expr) - 1, expr }
#define SIBLING(label)  REF(DW_AT_sibling, label)
#define DIE(label, tag, children, ...) \
	do { \
		const At ats_[] = { __VA_ARGS__ }; \
		put_die(label, tag, children, ats_, RZ_ARRAY_SIZE(ats_)); \
	} while (0)

enum { LABELS = 32,
	FIXUPS = 256 };

static struct {
	Section abbrev;
	Section info;
	Section str; ///< optional, with the offsets of its strings in str_offsets
	Section str_offsets;
	ut64 code;
	size_t unit;
	ut64 labels[LABELS]; ///< offsets of the DIEs
	struct {
		size_t position;
		ut64 label;
	} fixups[FIXUPS];
	size_t fixups_count;
	RzCore *core;
	RzAnalysis *analysis;
	RzBinDWARF *dw;
	bool no_types; ///< the database has no types before the units are processed
} t;

static void put(Section *s, const void *data, size_t size) {
	if (s->size + size > s->capacity) {
		s->capacity = 2 * (s->size + size) + 256;
		s->data = realloc(s->data, s->capacity);
	}
	memcpy(s->data + s->size, data, size);
	s->size += size;
}

static void put_num(Section *s, ut64 value, size_t size) {
	ut8 bytes[8];
	rz_write_le64(bytes, value);
	put(s, bytes, size);
}

static void put_uleb(Section *s, ut64 value) {
	do {
		put_num(s, (value & 0x7f) | (value > 0x7f ? 0x80 : 0), 1);
		value >>= 7;
	} while (value);
}

/** Every DIE has an abbreviation of its own */
static void put_die(ut64 label, DW_TAG tag, bool children, const At *ats, size_t count) {
	if (label) {
		t.labels[label] = t.info.size;
	}
	put_uleb(&t.abbrev, ++t.code);
	put_uleb(&t.abbrev, tag);
	put_num(&t.abbrev, children, 1);
	put_uleb(&t.info, t.code);
	for (size_t i = 0; i < count; i++) {
		const At *at = &ats[i];
		put_uleb(&t.abbrev, at->at);
		put_uleb(&t.abbrev, at->form);
		switch (at->form) {
		case DW_FORM_string:
			put(&t.info, at->data, strlen(at->data) + 1);
			break;
		case DW_FORM_ref_addr:
			t.fixups[t.fixups_count].position = t.info.size;
			t.fixups[t.fixups_count++].label = at->value;
			put_num(&t.info, 0, 4);
			break;
		case DW_FORM_addr:
			put_num(&t.info, at->value, 8);
			break;
		case DW_FORM_exprloc:
			put_uleb(&t.info, at->value);
			put(&t.info, at->data, at->value);
			break;
		default:
			put_uleb(&t.info, at->value);
			break;
		}
	}
	put_num(&t.abbrev, 0, 2);
}

/** Ends the children of a DIE */
static void end(void) {
	put_num(&t.info, 0, 1);
}

/// Adds a string to the ones which STRX refers to
static void put_str(const char *text) {
	put_num(&t.str_offsets, t.str.size, 4);
	put(&t.str, text, strlen(text) + 1);
}

static void begin_unit_with_strings(ut64 str_offsets_base) {
	t.unit = t.info.size;
	put_num(&t.info, 0, 4);
	put_num(&t.info, 4, 2);
	put_num(&t.info, 0, 4);
	put_num(&t.info, 8, 1);
	DIE(0, DW_TAG_compile_unit, true, NUM(DW_AT_language, DW_LANG_C99), NUM(DW_AT_str_offsets_base, str_offsets_base));
}

static void begin_unit(void) {
	begin_unit_with_strings(0);
}

static void end_unit(void) {
	end();
	rz_write_le32(t.info.data + t.unit, t.info.size - t.unit - 4);
}

/// The copy is not larger than the content, so that ASAN finds every access outside of it
static RzBinEndianReader *reader(Section *s) {
	RzBinEndianReader *R = RZ_NEW0(RzBinEndianReader);
	R->data = rz_mem_dup(s->data, s->size);
	R->owned = true;
	R->length = s->size;
	free(s->data);
	return R;
}

/** Process the units, the types are in the database then */
static void process_with(const char *arch, int bits) {
	put_num(&t.abbrev, 0, 1);
	for (size_t i = 0; i < t.fixups_count; i++) {
		rz_write_le32(t.info.data + t.fixups[i].position, t.labels[t.fixups[i].label]);
	}
	t.core = rz_core_new();
	rz_config_set(t.core->config, "asm.arch", arch);
	rz_config_set_i(t.core->config, "asm.bits", bits);
	t.analysis = t.core->analysis;
	if (t.no_types) {
		rz_type_db_purge(t.analysis->typedb);
	}
	t.dw = RZ_NEW0(RzBinDWARF);
	if (t.str.size) {
		t.dw->str = rz_bin_dwarf_str_new(reader(&t.str));
		t.dw->str_offsets = RZ_NEW0(RzBinDwarfStrOffsets);
		t.dw->str_offsets->R = reader(&t.str_offsets);
	}
	t.dw->abbrev = rz_bin_dwarf_abbrev_new(reader(&t.abbrev));
	t.dw->info = rz_bin_dwarf_info_from_buf(reader(&t.info), t.dw);
	RzAnalysisDebugInfo *debug_info = rz_analysis_get_debug_info(t.analysis);
	debug_info->dw = t.dw;
	rz_analysis_dwarf_process_info(t.analysis, t.dw);
}

static void process(void) {
	process_with("x86", 64);
}

static void done(void) {
	rz_core_free(t.core);
	memset(&t, 0, sizeof(t));
}

static RzAnalysisDebugInfo *info(void) {
	return rz_analysis_get_debug_info(t.analysis);
}

static const RzBaseType *base_type(const char *name) {
	return rz_type_db_get_base_type(t.analysis->typedb, name);
}

static const char *type_string(const RzType *type) {
	static char text[256];
	char *s = type ? rz_type_as_string(t.analysis->typedb, type) : NULL;
	rz_str_ncpy(text, s ? s : "(none)", sizeof(text));
	free(s);
	return text;
}

static const char *type_at(ut64 label) {
	return type_string(ht_up_find(info()->type_by_offset, t.labels[label], NULL));
}

/** Create the function at the address and give it the variables of the debug information */
static RzAnalysisFunction *integrate(ut64 addr) {
	RzAnalysisFunction *fcn = rz_analysis_create_function(t.analysis, "fcn", addr, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_dwarf_integrate_functions(t.analysis, t.core->flags);
	return fcn;
}

#define INT 1

static void put_int(void) {
	DIE(INT, DW_TAG_base_type, false, NAME("int"), NUM(DW_AT_byte_size, 4), NUM(DW_AT_encoding, DW_ATE_signed));
}

static bool test_dwarf_types(void) {
	begin_unit();
	put_int();
	DIE(2, DW_TAG_structure_type, true, NAME("node"), NUM(DW_AT_byte_size, 16));
	DIE(0, DW_TAG_member, false, NAME("value"), TYPE(INT), NUM(DW_AT_data_member_location, 0));
	DIE(0, DW_TAG_member, false, NAME("bits"), TYPE(INT), NUM(DW_AT_data_member_location, 4), NUM(DW_AT_bit_size, 3));
	DIE(0, DW_TAG_member, false, NAME("next"), TYPE(3), NUM(DW_AT_data_member_location, 8));
	end();
	DIE(3, DW_TAG_pointer_type, false, TYPE(2), NUM(DW_AT_byte_size, 8));
	DIE(4, DW_TAG_enumeration_type, true, NAME("color"), NUM(DW_AT_byte_size, 4), TYPE(INT));
	DIE(0, DW_TAG_enumerator, false, NAME("RED"), NUM(DW_AT_const_value, 7));
	end();
	DIE(5, DW_TAG_typedef, false, NAME("list"), TYPE(3));
	DIE(6, DW_TAG_const_type, false, TYPE(INT));
	DIE(7, DW_TAG_pointer_type, false, TYPE(6));
	DIE(8, DW_TAG_union_type, true, NAME("either"), NUM(DW_AT_byte_size, 8));
	DIE(0, DW_TAG_member, false, NAME("p"), TYPE(7));
	end();
	end_unit();
	process();
	const RzBaseType *node = base_type("node");
	mu_assert_notnull(node, "structure");
	mu_assert_eq(node->size, 128, "size of the structure");
	mu_assert_eq(rz_vector_len(&node->struct_data.members), 3, "members");
	const RzTypeStructMember *member = rz_vector_index_ptr(&node->struct_data.members, 1);
	mu_assert_streq(member->name, "bits", "name of the member");
	mu_assert_eq(member->offset, 4, "offset of the member");
	mu_assert_eq(member->size, 3, "bits of the member");
	member = rz_vector_index_ptr(&node->struct_data.members, 2);
	mu_assert_streq(type_string(member->type), "struct node *", "type of the member");
	const RzBaseType *color = base_type("color");
	mu_assert_notnull(color, "enumeration");
	const RzTypeEnumCase *cas = rz_vector_index_ptr(&color->enum_data.cases, 0);
	mu_assert_streq(cas->name, "RED", "name of the case");
	mu_assert_eq(cas->val, 7, "value of the case");
	mu_assert_streq(type_string(base_type("list")->type), "struct node *", "type definition");
	mu_assert_streq(type_at(7), "const int *", "pointer to a constant");
	mu_assert_eq(base_type("either")->kind, RZ_BASE_TYPE_KIND_UNION, "union");
	done();
	mu_end;
}

// DW_AT_count is the number of elements, DW_AT_upper_bound the last index.
static bool test_dwarf_array_count(void) {
	begin_unit();
	put_int();
	DIE(2, DW_TAG_array_type, true, TYPE(INT));
	DIE(0, DW_TAG_subrange_type, false, NUM(DW_AT_count, 5));
	end();
	DIE(3, DW_TAG_array_type, true, TYPE(INT));
	DIE(0, DW_TAG_subrange_type, false, NUM(DW_AT_upper_bound, 5));
	end();
	DIE(4, DW_TAG_structure_type, true, NAME("arrays"));
	DIE(0, DW_TAG_member, false, NAME("a"), TYPE(2));
	DIE(0, DW_TAG_member, false, NAME("b"), TYPE(3));
	end();
	end_unit();
	process();
	mu_assert_streq(type_at(2), "int [5]", "array with a number of elements");
	mu_assert_streq(type_at(3), "int [6]", "array with an upper bound");
	done();
	mu_end;
}

// A number can also be an expression or the value of a variable, which is only known at
// runtime. DWARF 2 describes the constant offset of a member with an expression.
static bool test_dwarf_expression_numbers(void) {
	begin_unit();
	put_int();
	DIE(2, DW_TAG_array_type, true, TYPE(INT));
	DIE(0, DW_TAG_subrange_type, false, EXPR(DW_AT_upper_bound, "\x91\x10\x06"));
	end();
	DIE(3, DW_TAG_array_type, true, TYPE(INT));
	DIE(0, DW_TAG_subrange_type, false, EXPR(DW_AT_count, "\x91\x10\x06"));
	end();
	DIE(4, DW_TAG_array_type, true, TYPE(INT));
	DIE(0, DW_TAG_subrange_type, false, REF(DW_AT_upper_bound, INT));
	end();
	DIE(5, DW_TAG_structure_type, true, NAME("dynamic"), EXPR(DW_AT_byte_size, "\x91\x10\x06"));
	DIE(0, DW_TAG_member, false, NAME("a"), TYPE(INT), EXPR(DW_AT_data_member_location, "\x23\x88\x01"));
	DIE(0, DW_TAG_member, false, NAME("b"), TYPE(INT), EXPR(DW_AT_data_member_location, "\x91\x10\x06"));
	DIE(0, DW_TAG_member, false, NAME("c"), TYPE(INT), EXPR(DW_AT_data_member_location, "\x23\x88"));
	DIE(0, DW_TAG_member, false, NAME("d"), TYPE(INT), EXPR(DW_AT_bit_size, "\x91\x10\x06"));
	end();
	DIE(0, DW_TAG_structure_type, true, NAME("arrays"));
	DIE(0, DW_TAG_member, false, NAME("a"), TYPE(2));
	DIE(0, DW_TAG_member, false, NAME("b"), TYPE(3));
	DIE(0, DW_TAG_member, false, NAME("c"), TYPE(4));
	end();
	DIE(0, DW_TAG_enumeration_type, true, NAME("texts"), NUM(DW_AT_byte_size, 4), TYPE(INT));
	DIE(0, DW_TAG_enumerator, false, NAME("TEXT"), { DW_AT_const_value, DW_FORM_string, 0, "text" });
	end();
	DIE(6, DW_TAG_subprogram, false, NAME("f"), ADDR(DW_AT_low_pc, 0x1000), EXPR(DW_AT_high_pc, "\x91\x10\x06"));
	end_unit();
	process();
	mu_assert_streq(type_at(2), "int [0]", "array with an expression as upper bound");
	mu_assert_streq(type_at(3), "int [0]", "array with an expression as count");
	mu_assert_streq(type_at(4), "int [0]", "array with a variable as upper bound");
	const RzBaseType *type = base_type("dynamic");
	mu_assert_notnull(type, "structure");
	mu_assert_eq(type->size, 0, "unknown size");
	const ut64 offsets[] = { 0x88, 0, 0, 0 };
	mu_assert_eq(rz_vector_len(&type->struct_data.members), RZ_ARRAY_SIZE(offsets), "members");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(offsets); i++) {
		const RzTypeStructMember *member = rz_vector_index_ptr(&type->struct_data.members, i);
		mu_assert_eq(member->offset, offsets[i], "offset of the member");
		mu_assert_eq(member->size, 0, "not a bit field");
	}
	type = base_type("texts");
	mu_assert_notnull(type, "enumeration");
	const RzTypeEnumCase *cas = rz_vector_index_ptr(&type->enum_data.cases, 0);
	mu_assert_eq(cas->val, 0, "case without a number");
	const RzAnalysisDwarfFunction *fn = ht_up_find(info()->function_by_offset, t.labels[6], NULL);
	mu_assert_notnull(fn, "function");
	mu_assert_eq(fn->high_pc, 0, "end without an address");
	done();
	mu_end;
}

static bool test_dwarf_variables(void) {
	enum { VARS = 9 };
	begin_unit();
	put_int();
	DIE(2, DW_TAG_subprogram, true, NAME("f"), ADDR(DW_AT_low_pc, 0x1000), ADDR(DW_AT_high_pc, 0x1080), TYPE(INT));
	for (int i = 0; i < VARS; i++) {
		char name[] = { 'a' + i, 0 };
		const char expr[] = { DW_OP_reg0 + i };
		DIE(10 + i, i < 2 ? DW_TAG_formal_parameter : DW_TAG_variable, false, NAME(name), TYPE(INT),
			{ DW_AT_location, DW_FORM_exprloc, 1, expr });
	}
	end();
	end_unit();
	process();
	const RzAnalysisDwarfFunction *fn = ht_up_find(info()->function_by_offset, t.labels[2], NULL);
	mu_assert_notnull(fn, "function");
	mu_assert_ptreq(ht_up_find(info()->function_by_addr, 0x1000, NULL), fn, "function by its address");
	mu_assert_eq(rz_vector_len(&fn->variables), VARS, "variables");
	for (int i = 0; i < VARS; i++) {
		const RzAnalysisDwarfVariable *var = ht_up_find(info()->variable_by_offset, t.labels[10 + i], NULL);
		mu_assert_ptreq(var, rz_vector_index_ptr(&fn->variables, i), "variable by its offset");
	}
	const RzCallable *callable = rz_type_func_get(t.analysis->typedb, "f");
	mu_assert_notnull(callable, "callable");
	mu_assert_eq(rz_pvector_len(callable->args), 2, "arguments");
	RzAnalysisFunction *fcn = integrate(0x1000);
	mu_assert_streq(fcn->name, "dbg.f", "name of the function");
	mu_assert_eq(rz_pvector_len(&fcn->vars), VARS, "variables of the function");
	const RzAnalysisVar *var = rz_analysis_function_get_var_byname(fcn, "b");
	mu_assert_notnull(var, "variable of the function");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "storage");
	mu_assert_streq(var->storage.reg, "rdx", "register");
	done();
	mu_end;
}

// A piece at a fixed address does not make the variable a global one, and does not free the pieces before it.
static bool test_dwarf_composite_address(void) {
	begin_unit();
	put_int();
	DIE(2, DW_TAG_subprogram, true, NAME("f"), ADDR(DW_AT_low_pc, 0x1000));
	// DW_OP_reg0, 4 bytes, DW_OP_addr 0x4000, 4 bytes, DW_OP_reg1, 4 bytes
	DIE(3, DW_TAG_variable, false, NAME("v"), TYPE(INT),
		EXPR(DW_AT_location, "\x50\x93\x04\x03\x00\x40\x00\x00\x00\x00\x00\x00\x93\x04\x51\x93\x04"));
	end();
	end_unit();
	process();
	RzAnalysisFunction *fcn = integrate(0x1000);
	const RzAnalysisVar *var = rz_analysis_function_get_var_byname(fcn, "v");
	mu_assert_notnull(var, "variable");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage");
	mu_assert_notnull(var->storage.composite, "pieces");
	mu_assert_eq(rz_vector_len(var->storage.composite), 3, "number of pieces");
	const RzAnalysisVarStoragePiece *piece = rz_vector_index_ptr(var->storage.composite, 0);
	mu_assert_streq(piece->storage->reg, "rax", "register of the first piece");
	piece = rz_vector_index_ptr(var->storage.composite, 1);
	mu_assert_eq(piece->storage->type, RZ_ANALYSIS_VAR_STORAGE_EVAL_PENDING, "storage of the piece in memory");
	piece = rz_vector_index_ptr(var->storage.composite, 2);
	mu_assert_streq(piece->storage->reg, "rdx", "register of the last piece");
	mu_assert_notnull(var->type, "type of the variable");
	mu_assert_null(rz_analysis_var_global_get_byname(t.analysis, "v"), "global variable");
	done();
	mu_end;
}

// Some architectures have no name for a register number.
static bool test_dwarf_register_without_name(void) {
	begin_unit();
	put_int();
	DIE(2, DW_TAG_subprogram, true, NAME("f"), ADDR(DW_AT_low_pc, 0x1000));
	DIE(0, DW_TAG_variable, false, NAME("a"), TYPE(INT), EXPR(DW_AT_location, "\x90\xe7\x07"));
	DIE(0, DW_TAG_variable, false, NAME("b"), TYPE(INT), EXPR(DW_AT_location, "\x90\xe6\x07"));
	DIE(0, DW_TAG_variable, false, NAME("c"), TYPE(INT), EXPR(DW_AT_location, "\x52"));
	end();
	end_unit();
	process_with("xtensa", 32);
	RzAnalysisFunction *fcn = integrate(0x1000);
	const RzAnalysisVar *var = rz_analysis_function_get_var_byname(fcn, "a");
	mu_assert_notnull(var, "variable");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_EVAL_PENDING, "storage without a register");
	var = rz_analysis_function_get_var_byname(fcn, "c");
	mu_assert_notnull(var, "variable");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "storage with a register");
	mu_assert_notnull(var->storage.reg, "register");
	done();
	mu_end;
}

static bool test_dwarf_type_cycles(void) {
	begin_unit();
	put_int();
	// a function whose parameter is a pointer to itself
	DIE(2, DW_TAG_pointer_type, false, TYPE(3));
	DIE(3, DW_TAG_subroutine_type, true, TYPE(INT));
	DIE(0, DW_TAG_formal_parameter, false, TYPE(2));
	end();
	// a function which returns itself
	DIE(4, DW_TAG_subroutine_type, true, TYPE(4));
	DIE(0, DW_TAG_formal_parameter, false, TYPE(INT));
	end();
	DIE(5, DW_TAG_pointer_type, false, TYPE(6));
	DIE(6, DW_TAG_const_type, false, TYPE(5));
	DIE(7, DW_TAG_array_type, false, TYPE(7));
	for (int i = 2; i < 8; i++) {
		DIE(8 + i, DW_TAG_typedef, false, NAME("name"), TYPE(i));
	}
	end_unit();
	process();
	mu_assert_notnull(base_type("int"), "type before the cycles");
	mu_assert_streq(type_at(5), "(none)", "pointer to itself");
	done();
	mu_end;
}

static bool test_dwarf_type_chain(void) {
	enum { COUNT = 100000 };
	begin_unit();
	put_int();
	DIE(2, DW_TAG_typedef, false, NAME("chain"), TYPE(3));
	t.labels[3] = t.info.size;
	put_uleb(&t.abbrev, ++t.code);
	put_uleb(&t.abbrev, DW_TAG_pointer_type);
	put_num(&t.abbrev, 0, 1);
	put_uleb(&t.abbrev, DW_AT_type);
	put_uleb(&t.abbrev, DW_FORM_ref_addr);
	put_num(&t.abbrev, 0, 2);
	for (int i = 0; i < COUNT; i++) {
		put_uleb(&t.info, t.code);
		put_num(&t.info, t.info.size + 4, 4);
	}
	DIE(4, DW_TAG_base_type, false, NAME("last"));
	end_unit();
	process();
	mu_assert_notnull(base_type("last"), "type behind the chain");
	done();
	mu_end;
}

static bool test_dwarf_nested_types(void) {
	enum { COUNT = 20000 };
	begin_unit();
	put_uleb(&t.abbrev, ++t.code);
	put_uleb(&t.abbrev, DW_TAG_structure_type);
	put_num(&t.abbrev, 1, 1);
	put_num(&t.abbrev, 0, 2);
	for (int i = 0; i < COUNT; i++) {
		put_uleb(&t.info, t.code);
	}
	put_int();
	for (int i = 0; i < COUNT; i++) {
		end();
	}
	end_unit();
	process();
	mu_assert_notnull(base_type("int"), "innermost type");
	done();
	mu_end;
}

// The sibling of a DIE can only be in the same unit.
static bool test_dwarf_sibling_in_other_unit(void) {
	for (int target = 2; target < 4; target++) {
		begin_unit();
		// the DIEs of the units are at very different addresses
		for (int i = 0; i < 5000; i++) {
			DIE(0, DW_TAG_label, false, NUM(DW_AT_decl_line, i));
		}
		DIE(0, DW_TAG_base_type, false, NAME("first"), SIBLING(target));
		DIE(0, DW_TAG_base_type, false, NAME("skipped"));
		end_unit();
		begin_unit();
		DIE(2, DW_TAG_base_type, false, NAME("second"));
		DIE(3, DW_TAG_base_type, false, NAME("third"));
		end_unit();
		process();
		mu_assert_notnull(base_type("first"), "type of the first unit");
		mu_assert_notnull(base_type("second"), "type of the second unit");
		mu_assert_notnull(base_type("third"), "last type");
		done();
	}
	mu_end;
}

// A reference can lead to another unit, whose strings are in another part of the table.
static bool test_dwarf_strings_of_other_unit(void) {
	put_str("wrong0");
	put_str("wrong1");
	put_str("wrong2");
	put_str("wrong3");
	put_str("type");
	put_str("function");
	put_str("variable");
	put_str("structure");
	begin_unit_with_strings(0);
	DIE(2, DW_TAG_typedef, false, NAME("alias"), TYPE(6));
	DIE(3, DW_TAG_subprogram, true, REF(DW_AT_specification, 7), ADDR(DW_AT_low_pc, 0x1000));
	DIE(4, DW_TAG_variable, false, REF(DW_AT_abstract_origin, 8), EXPR(DW_AT_location, "\x50"));
	end();
	DIE(5, DW_TAG_structure_type, false, REF(DW_AT_specification, 9));
	end_unit();
	begin_unit_with_strings(16);
	DIE(6, DW_TAG_base_type, false, STRX(DW_AT_name, 0), NUM(DW_AT_byte_size, 4));
	DIE(7, DW_TAG_subprogram, false, STRX(DW_AT_name, 1), TYPE(6), NUM(DW_AT_declaration, 1));
	DIE(8, DW_TAG_variable, false, STRX(DW_AT_name, 2), TYPE(6));
	DIE(9, DW_TAG_structure_type, false, STRX(DW_AT_name, 3));
	end_unit();
	process();
	mu_assert_streq(type_string(base_type("alias")->type), "type", "target of the type definition");
	mu_assert_notnull(base_type("type"), "type of the other unit");
	mu_assert_null(base_type("wrong0"), "string of the first unit");
	const RzAnalysisDwarfFunction *fn = ht_up_find(info()->function_by_offset, t.labels[3], NULL);
	mu_assert_notnull(fn, "function");
	mu_assert_streq(fn->name, "function", "name of the function");
	const RzAnalysisDwarfVariable *var = ht_up_find(info()->variable_by_offset, t.labels[4], NULL);
	mu_assert_notnull(var, "variable");
	mu_assert_streq(var->name, "variable", "name of the variable");
	const RzBaseType *type = ht_up_find(info()->base_type_by_offset, t.labels[5], NULL);
	mu_assert_notnull(type, "structure");
	mu_assert_streq(type->name, "structure", "name of the structure");
	done();
	mu_end;
}

// The last attribute counts, nothing of the others stays allocated.
static bool test_dwarf_repeated_attributes(void) {
	begin_unit();
	put_int();
	DIE(2, DW_TAG_base_type, false, NAME("char"), NAME("chars"), NUM(DW_AT_byte_size, 1));
	DIE(3, DW_TAG_typedef, false, NAME("first"), TYPE(INT), NAME("last"), TYPE(2));
	DIE(4, DW_TAG_structure_type, true, NAME("s"));
	DIE(0, DW_TAG_member, false, NAME("a"), TYPE(INT), NAME("b"), TYPE(2));
	end();
	DIE(5, DW_TAG_subprogram, false, NAME("declared"), LINK_NAME("linked"), TYPE(INT), NUM(DW_AT_declaration, 1));
	DIE(6, DW_TAG_subprogram, true, REF(DW_AT_specification, 5), NAME("f"), LINK_NAME("g"), LINK_NAME("h"),
		TYPE(INT), ADDR(DW_AT_low_pc, 0x1000));
	DIE(7, DW_TAG_variable, false, NAME("origin"), LINK_NAME("x"), LINK_NAME("y"), NAME("origin2"), TYPE(INT), TYPE(2));
	DIE(8, DW_TAG_variable, false, NAME("v"), REF(DW_AT_abstract_origin, 7), LINK_NAME("w"), LINK_NAME("v2"),
		EXPR(DW_AT_location, "\x50"), EXPR(DW_AT_location, "\x51"));
	end();
	end_unit();
	process();
	mu_assert_null(base_type("first"), "first name of the type definition");
	mu_assert_streq(type_string(base_type("last")->type), "chars", "last type of the type definition");
	const RzTypeStructMember *member = rz_vector_index_ptr(&base_type("s")->struct_data.members, 0);
	mu_assert_streq(member->name, "b", "last name of the member");
	const RzAnalysisDwarfFunction *fn = ht_up_find(info()->function_by_offset, t.labels[6], NULL);
	mu_assert_streq(fn->name, "f", "name of the function");
	mu_assert_streq(fn->link_name, "h", "last linkage name of the function");
	const RzAnalysisDwarfVariable *var = ht_up_find(info()->variable_by_offset, t.labels[8], NULL);
	mu_assert_streq(var->name, "y", "name of the variable");
	mu_assert_streq(var->link_name, "v2", "last linkage name of the variable");
	mu_assert_eq(var->location->register_number, 1, "last location of the variable");
	done();
	mu_end;
}

// A type definition and a type with the same name, which is not the target of it
static bool test_dwarf_same_name(void) {
	begin_unit();
	put_int();
	DIE(2, DW_TAG_typedef, false, NAME("same"), TYPE(INT));
	DIE(3, DW_TAG_structure_type, false, NAME("same"), NUM(DW_AT_byte_size, 4));
	DIE(4, DW_TAG_typedef, false, NAME("self"), TYPE(5));
	DIE(5, DW_TAG_structure_type, false, NAME("self"), NUM(DW_AT_byte_size, 4));
	end_unit();
	process();
	const RzBaseType *type = base_type("self");
	mu_assert_notnull(type, "type definition of the structure");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_TYPEDEF, "kind of the type definition of the structure");
	mu_assert_streq(type_string(type->type), "struct self_0", "target of the type definition");
	mu_assert_notnull(base_type("self_0"), "renamed target");
	type = base_type("same_0");
	mu_assert_notnull(type, "renamed structure");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_STRUCT, "kind of the renamed structure");
	type = base_type("same");
	mu_assert_notnull(type, "type definition");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_TYPEDEF, "kind of the type definition");
	done();
	mu_end;
}

// The type definition has no type, not even "void".
static bool test_dwarf_same_name_without_type(void) {
	t.no_types = true;
	begin_unit();
	DIE(0, DW_TAG_typedef, false, NAME("same"));
	DIE(0, DW_TAG_structure_type, false, NAME("same"));
	DIE(0, DW_TAG_structure_type, false, NAME("other"));
	end_unit();
	process();
	mu_assert_notnull(base_type("other"), "type behind the type definition");
	done();
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_dwarf_types);
	mu_run_test(test_dwarf_array_count);
	mu_run_test(test_dwarf_expression_numbers);
	mu_run_test(test_dwarf_variables);
	mu_run_test(test_dwarf_composite_address);
	mu_run_test(test_dwarf_register_without_name);
	mu_run_test(test_dwarf_type_cycles);
	mu_run_test(test_dwarf_type_chain);
	mu_run_test(test_dwarf_nested_types);
	mu_run_test(test_dwarf_sibling_in_other_unit);
	mu_run_test(test_dwarf_strings_of_other_unit);
	mu_run_test(test_dwarf_repeated_attributes);
	mu_run_test(test_dwarf_same_name);
	mu_run_test(test_dwarf_same_name_without_type);
	return tests_passed != tests_run;
}

mu_main(all_tests)
