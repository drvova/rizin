// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * What the core imports from the debug information of OMF and Lua files: types,
 * functions, variables and lines. The tests write the files themselves.
 */

#include <rz_core.h>
#include "analysis_private.h"
#include "librz/bin/format/luac/luac_common.h"
#include "minunit.h"

#define KEIL166 "\xff\x1e" \
		"C166 COMPILER V7.00, FILE.C"
#define KEIL51 "\xff\x1e" \
	       "CX51 COMPILER V7.00, FILE.C"

RZ_API bool rz_core_bin_apply_omf_debug(const RzCore *core, const RzBinFile *binfile);

typedef struct {
	ut8 *data;
	size_t size;
	size_t capacity;
	size_t record; ///< start of the current record
	RzCore *core;
	RzTypeDB *typedb;
	RzBinFile *bf;
} File;

static File file;

static void put(const void *data, size_t size) {
	if (file.size + size > file.capacity) {
		file.capacity = (file.size + size) * 2;
		file.data = realloc(file.data, file.capacity);
	}
	memcpy(file.data + file.size, data, size);
	file.size += size;
}

#define PUT(literal) put(literal, sizeof(literal) - 1)

static void put8(ut8 value) {
	put(&value, 1);
}

static void put16(ut16 value) {
	put8(value & 0xff);
	put8(value >> 8);
}

static void put32(ut32 value) {
	put16(value & 0xffff);
	put16(value >> 16);
}

static void put64(ut64 value) {
	put32((ut32)value);
	put32(value >> 32);
}

static void put_name(const char *name) {
	put8(strlen(name));
	put(name, strlen(name));
}

static void begin(ut8 type) {
	file.record = file.size;
	put8(type);
	put16(0);
}

/** Add the checksum and set the length */
static void end(void) {
	const size_t length = file.size - file.record - 2;
	file.data[file.record + 1] = length & 0xff;
	file.data[file.record + 2] = length >> 8;
	ut8 sum = 0;
	for (size_t i = file.record; i < file.size; i++) {
		sum += file.data[i];
	}
	put8(-sum);
}

#define RECORD(type, literal) \
	do { \
		begin(type); \
		PUT(literal); \
		end(); \
	} while (0)

static RzBinFile *open_with(const char *plugin) {
	RzBuffer *buf = rz_buf_new_with_bytes(file.data, file.size);
	RzBinOptions opt;
	rz_bin_options_init(&opt, file.core->bin->file ? 1 : 0, 0, 0, false);
	opt.pluginname = plugin;
	opt.filename = "file";
	RzBinFile *bf = rz_bin_open_buf(file.core->bin, buf, &opt);
	rz_buf_free(buf);
	file.size = 0;
	return bf && bf->o && bf->o->bin_obj ? bf : NULL;
}

static bool open_file(const char *plugin, const char *arch) {
	file.core = rz_core_new();
	file.typedb = file.core->analysis->typedb;
	rz_config_set(file.core->config, "asm.arch", arch);
	rz_config_set(file.core->config, "analysis.arch", arch);
	file.bf = open_with(plugin);
	return file.bf;
}

static void close_file(void) {
	rz_core_free(file.core);
	free(file.data);
	memset(&file, 0, sizeof(file));
}

static bool apply_omf(void) {
	return rz_core_bin_apply_omf_debug(file.core, file.bf);
}

static const RzBaseType *base_type(const char *name, RzBaseTypeKind kind) {
	const RzBaseType *type = rz_type_db_get_base_type(file.typedb, name);
	return type && type->kind == kind ? type : NULL;
}

static bool check_member(const RzBaseType *type, size_t index, const char *name, const char *text) {
	mu_assert_notnull(type, "structure");
	const RzTypeStructMember *member = rz_vector_index_ptr(&type->struct_data.members, index);
	mu_assert_streq(member->name, name, "name of the member");
	mu_assert_notnull(member->type, "type of the member");
	char *str = rz_type_as_string(file.typedb, member->type);
	mu_assert_streq_free(str, text, "type of the member as text");
	mu_assert_eq(member->size, 0, "not a bit field");
	return true;
}

/// Type records, they get the indices 0x80, 0x81, ...
static void pointer_to(ut8 ti) {
	begin(0xf0);
	PUT("\x21\x02\x01\x00\x00");
	put16(ti);
	end();
}

static void array_of(ut8 ti, ut32 count) {
	begin(0xf0);
	PUT("\x22\x01\x00");
	put16(ti);
	put32(count);
	end();
}

static void component(ut16 ti, ut16 offset, const char *name) {
	put16(ti);
	put32(offset);
	put16(0);
	put_name(name);
}

static void components(ut16 count) {
	begin(0xf0);
	put8(0x20);
	put16(count);
}

static void composite(bool is_struct, ut32 size, ut16 members, const char *name) {
	begin(0xf0);
	put8(0x24);
	put8(is_struct ? 1 : 2);
	put32(size);
	put16(members);
	put_name(name);
	end();
}

static void function(ut16 ret, ut16 args) {
	begin(0xf0);
	PUT("\x23\x01");
	put16(ret);
	put16(args);
	end();
}

static void block(ut16 frame, const char *name, ut16 offset, ut16 length) {
	begin(0xb7);
	PUT("\x00\x00");
	put16(frame);
	put_name(name);
	put16(offset);
	put16(length);
	PUT("\x80\x00\x00\x4b");
	end();
}

static bool test_omf166_types(void) {
	RECORD(0x70, KEIL166);
	pointer_to(0x44); // 0x80
	pointer_to(0x80); // 0x81
	array_of(0x42, 5); // 0x82
	array_of(0x80, 3); // 0x83
	array_of(0x42, UT32_MAX); // 0x84
	pointer_to(0x8b); // 0x85
	pointer_to(0xff); // 0x86, there is no such type
	pointer_to(0x88); // 0x87, a function
	function(0x44, 0x4a); // 0x88
	components(10); // 0x89
	component(0x44, 0, "number");
	component(0x80, 4, "pointer");
	component(0x81, 8, "pointer2");
	component(0x82, 12, "text");
	component(0x83, 20, "pointers");
	component(0x84, 32, "open");
	component(0x85, 32, "other");
	component(0x86, 36, "nothing");
	component(0x87, 40, "function");
	component(0x8b, 44, "nested");
	end();
	composite(true, 48, 0x89, "all"); // 0x8a
	composite(true, 1, 0x8c, "later"); // 0x8b
	components(1); // 0x8c
	component(0x42, 0, "letter");
	end();
	composite(false, 4, 0x89, "either"); // 0x8d
	composite(true, 4, 0x4a, "empty"); // 0x8e, without members
	mu_assert_true(open_file("omf", "c166"), "loaded");
	mu_assert_true(apply_omf(), "applied");
	const RzBaseType *type = base_type("all", RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_notnull(type, "structure");
	mu_assert_eq(rz_vector_len(&type->struct_data.members), 10, "members");
	mu_assert_true(check_member(type, 0, "number", "int"), "number");
	mu_assert_true(check_member(type, 1, "pointer", "int * const "), "pointer");
	mu_assert_true(check_member(type, 2, "pointer2", "int * const * const "), "pointer to a pointer");
	mu_assert_true(check_member(type, 3, "text", "char [5]"), "array");
	mu_assert_true(check_member(type, 4, "pointers", "int * const [3]"), "array of pointers");
	mu_assert_true(check_member(type, 5, "open", "char [0]"), "array of unknown size");
	mu_assert_true(check_member(type, 6, "other", "struct later * const "), "pointer to a structure");
	mu_assert_true(check_member(type, 7, "nothing", "unknown_t * const "), "pointer to an unknown type");
	mu_assert_true(check_member(type, 8, "function", "unknown_t * const "), "pointer to a function");
	mu_assert_true(check_member(type, 9, "nested", "struct later"), "structure");
	type = base_type("later", RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_true(check_member(type, 0, "letter", "char"), "member of the other structure");
	type = base_type("either", RZ_BASE_TYPE_KIND_UNION);
	mu_assert_notnull(type, "union");
	mu_assert_eq(rz_vector_len(&type->union_data.members), 10, "members of the union");
	mu_assert_null(rz_type_db_get_base_type(file.typedb, "empty"), "structure without members");
	close_file();
	mu_end;
}

// The types stay when the file is closed, and the information can be applied again.
static bool test_omf166_functions(void) {
	RECORD(0x70, KEIL166);
	components(2); // 0x80
	component(0x44, 0, "first");
	component(0x81, 0, "second");
	end();
	pointer_to(0x42); // 0x81
	function(0x44, 0x80); // 0x82
	mu_assert_true(open_file("omf", "c166"), "loaded");
	mu_assert_true(apply_omf(), "applied");
	mu_assert_true(apply_omf(), "applied again");
	rz_bin_file_delete(file.core->bin, file.bf);
	const RzBaseType *type = base_type("some", RZ_BASE_TYPE_KIND_TYPEDEF);
	mu_assert_notnull(type, "function type");
	mu_assert_eq(type->type->kind, RZ_TYPE_KIND_CALLABLE, "kind of the type");
	const RzCallable *callable = type->type->callable;
	mu_assert_streq(callable->name, "function", "name of the function");
	mu_assert_eq(rz_pvector_len(callable->args), 2, "arguments");
	const RzCallableArg *arg = rz_pvector_at(callable->args, 1);
	mu_assert_streq(arg->name, "second", "name of the argument");
	mu_assert_streq_free(rz_type_as_string(file.typedb, arg->type), "char * const ", "type of the argument");
	mu_assert_streq_free(rz_type_as_string(file.typedb, callable->ret), "int", "returned type");
	close_file();
	mu_end;
}

static const RzAnalysisBlock *first_block(const RzAnalysisFunction *fcn) {
	return fcn && rz_pvector_len(fcn->bbs) ? rz_pvector_at(fcn->bbs, 0) : NULL;
}

static bool test_omf166_blocks(void) {
	RECORD(0x70, KEIL166);
	block(0xc0, "normal", 0x100, 0x20);
	block(0xc0, "shared", 0x200, 0x20);
	block(0xc0, "normal", 0x300, 0x20); // there is a function with this name
	block(0x8000, "high", 0x10, 0x20);
	mu_assert_true(open_file("omf", "c166"), "loaded");
	RzAnalysis *analysis = file.core->analysis;
	RzAnalysisFunction *other = rz_analysis_create_function(analysis, "other", 0xc001f0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(analysis, 0xc00200, 8);
	rz_analysis_function_add_block(other, bb);
	rz_analysis_block_unref(bb);
	mu_assert_true(apply_omf(), "applied");
	const RzAnalysisBlock *found = first_block(rz_analysis_get_function_at(analysis, 0xc00100));
	mu_assert_notnull(found, "function with a new block");
	mu_assert_eq(found->size, 0x20, "size of the block");
	mu_assert_eq(found->ref, 1, "only the function refers to the block");
	found = first_block(rz_analysis_get_function_at(analysis, 0xc00200));
	mu_assert_ptreq(found, bb, "function with the block of another one");
	mu_assert_eq(found->ref, 2, "both functions refer to the block");
	mu_assert_null(rz_analysis_get_function_at(analysis, 0xc00300), "function with the name of another one");
	mu_assert_notnull(rz_analysis_get_function_at(analysis, 0x80000010), "function in a high frame");
	close_file();
	mu_end;
}

static bool test_omf166_lines(void) {
	const size_t count = 0x10010;
	RECORD(0x70, KEIL166);
	for (size_t i = 0; i < count;) {
		begin(0x94);
		PUT("\x00\x00\xc0\x00");
		for (size_t n = 0; n < 0x100 && i < count; n++, i++) {
			put16(1 + i / 0x8000);
			put16(i & 0xffff);
		}
		end();
	}
	mu_assert_true(open_file("omf", "c166"), "loaded");
	mu_assert_true(apply_omf(), "applied");
	const RzBinSourceLineInfo *lines = file.bf->o->lines;
	mu_assert_notnull(lines, "lines");
	mu_assert_eq(lines->samples_count, count, "number of lines");
	for (size_t i = 0; i < count; i++) {
		mu_assert_neq(lines->samples[i].line, 0, "line of the sample");
	}
	close_file();
	mu_end;
}

// The file whose information is applied does not have to be the current one.
static bool test_omf_other_file(void) {
	RECORD(0x70, KEIL51);
	mu_assert_true(open_file("omf", "8051"), "OMF51 file");
	RECORD(0x70, KEIL166);
	components(1); // 0x80
	component(0x44, 0, "member");
	end();
	composite(true, 4, 0x80, "structure"); // 0x81
	RzBinFile *other = open_with("omf");
	mu_assert_notnull(other, "OMF166 file");
	mu_assert_ptrneq(other, file.bf, "two files");
	RzBinFile *first = file.bf;
	rz_bin_set_cur_binfile(file.core->bin, first);
	file.bf = other;
	rz_config_set(file.core->config, "asm.arch", "c166");
	mu_assert_true(apply_omf(), "applied");
	mu_assert_notnull(base_type("structure", RZ_BASE_TYPE_KIND_STRUCT), "structure of the OMF166 file");
	close_file();
	mu_end;
}

/// Lua 5.1
static void put_lua_string(const char *text) {
	if (!text) {
		put64(0);
		return;
	}
	put64(strlen(text) + 1);
	put(text, strlen(text) + 1);
}

/** Everything until the inner functions */
static void lua_function(const char *name, ut32 code_size, ut32 inner) {
	put_lua_string(name);
	put32(0);
	put32(5);
	PUT("\x00\x01\x00\x07"); // upvalues, parameters, variadic, stack
	put32(code_size);
	for (ut32 i = 0; i < code_size; i++) {
		put32(0);
	}
	put32(0); // constants
	put32(inner);
}

static void lua_debug(ut32 lines, ut32 locals) {
	put32(lines);
	for (ut32 i = 0; i < lines; i++) {
		put32(i + 1);
	}
	put32(locals);
	for (ut32 i = 0; i < locals; i++) {
		char name[32];
		put_lua_string(rz_strf(name, "local%" PFMT32d, i));
		put32(1);
		put32(2);
	}
	put32(0); // names of upvalues
}

static void lua_start(void) {
	PUT("\x1bLua\x51\x00\x01\x04\x08\x04\x08\x00");
}

static bool apply_luac(void) {
	return rz_core_bin_apply_luac_debug(file.core, file.bf);
}

static bool test_luac_locals(void) {
	lua_start();
	lua_function("@main.lua", 4, 1);
	lua_function(NULL, 2, 0);
	lua_debug(2, 2);
	lua_debug(4, 300);
	mu_assert_true(open_file("luac", "luac"), "loaded");
	mu_assert_true(apply_luac(), "applied");
	RzAnalysis *analysis = file.core->analysis;
	const RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, 0);
	mu_assert_notnull(fcn, "main function");
	mu_assert_eq(rz_pvector_len(&fcn->vars), 255, "variables, one for each register behind the parameter");
	const RzAnalysisBlock *bb = first_block(fcn);
	mu_assert_notnull(bb, "block of the main function");
	mu_assert_eq(bb->ref, 1, "only the function refers to the block");
	fcn = rz_analysis_get_function_at(analysis, 0x1000);
	mu_assert_notnull(fcn, "inner function");
	mu_assert_eq(rz_pvector_len(&fcn->vars), 2, "variables of the inner function");
	const RzAnalysisVar *var = rz_pvector_at(&fcn->vars, 0);
	mu_assert_streq(var->name, "local0", "name of the variable");
	mu_assert_eq(var->kind, RZ_ANALYSIS_VAR_KIND_FORMAL_PARAMETER, "parameter");
	const RzBinSourceLineInfo *lines = file.bf->o->lines;
	mu_assert_notnull(lines, "lines");
	mu_assert_eq(lines->samples_count, 6, "number of lines");
	close_file();
	mu_end;
}

static bool test_luac_blocks(void) {
	lua_start();
	lua_function("@main.lua", 4, 2);
	lua_function(NULL, 2, 0);
	lua_debug(2, 1);
	lua_function(NULL, 2, 0);
	lua_debug(2, 1);
	lua_debug(4, 1);
	mu_assert_true(open_file("luac", "luac"), "loaded");
	RzAnalysis *analysis = file.core->analysis;
	// the block of a function and the name of another one are in use
	RzAnalysisFunction *other = rz_analysis_create_function(analysis, "proto2", 0xff0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *bb = rz_analysis_create_block(analysis, 0x1000, 4);
	rz_analysis_function_add_block(other, bb);
	rz_analysis_block_unref(bb);
	mu_assert_true(apply_luac(), "applied");
	const RzAnalysisFunction *fcn = rz_analysis_get_function_at(analysis, 0x1000);
	mu_assert_ptreq(first_block(fcn), bb, "function with the block of another one");
	mu_assert_eq(bb->ref, 2, "both functions refer to the block");
	mu_assert_null(rz_analysis_get_function_at(analysis, 0x2000), "function with the name of another one");
	mu_assert_notnull(file.bf->o->lines, "lines");
	close_file();
	mu_end;
}

static bool test_luac_lines(void) {
	const ut32 count = 0x10010;
	lua_start();
	lua_function(NULL, 1, 0);
	lua_debug(count, 0);
	mu_assert_true(open_file("luac", "luac"), "loaded");
	mu_assert_true(apply_luac(), "applied");
	const RzBinSourceLineInfo *lines = file.bf->o->lines;
	mu_assert_notnull(lines, "lines");
	mu_assert_eq(lines->samples_count, count, "number of lines");
	for (size_t i = 0; i < count; i++) {
		mu_assert_neq(lines->samples[i].line, 0, "line of the sample");
	}
	close_file();
	mu_end;
}

static bool test_luac_position(void) {
	lua_start();
	lua_function("@main.lua", 1, 0);
	put32(0); // lines
	put32(1); // locals
	put_lua_string("local0");
	put32(0x40000001);
	put32(0x40000002);
	put32(0); // names of upvalues
	mu_assert_true(open_file("luac", "luac"), "loaded");
	mu_assert_true(apply_luac(), "applied");
	const RzAnalysisFunction *fcn = rz_analysis_get_function_at(file.core->analysis, 0);
	mu_assert_notnull(fcn, "main function");
	mu_assert_eq(rz_pvector_len(&fcn->vars), 1, "variables");
	const RzAnalysisVar *var = rz_pvector_at(&fcn->vars, 0);
	mu_assert_eq(rz_vector_len(&var->accesses), 1, "accesses");
	const RzAnalysisVarAccess *access = rz_vector_index_ptr(&var->accesses, 0);
	mu_assert_eq(access->offset, 0x100000004, "position beyond 32 bits");
	close_file();
	mu_end;
}

/// debug_core.odin reads these members
static bool test_debug_formats_core_layout(void) {
#if UINTPTR_MAX == UINT64_MAX
	mu_assert_eq(offsetof(RzCore, rasm), 0, "RzCore.rasm");
	mu_assert_eq(offsetof(RzCore, analysis), 16, "RzCore.analysis");
	mu_assert_eq(offsetof(RzCore, bin), 32, "RzCore.bin");
	mu_assert_eq(offsetof(RzCore, config), 72, "RzCore.config");
	mu_assert_eq(offsetof(RzCore, flags), 1296, "RzCore.flags");
	mu_assert_eq(offsetof(RzCore, sys_path), 1872, "RzCore.sys_path");
#endif
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_debug_formats_core_layout);
	mu_run_test(test_omf166_types);
	mu_run_test(test_omf166_functions);
	mu_run_test(test_omf166_blocks);
	mu_run_test(test_omf166_lines);
	mu_run_test(test_omf_other_file);
	mu_run_test(test_luac_locals);
	mu_run_test(test_luac_blocks);
	mu_run_test(test_luac_lines);
	mu_run_test(test_luac_position);
	return tests_passed != tests_run;
}

mu_main(all_tests)
