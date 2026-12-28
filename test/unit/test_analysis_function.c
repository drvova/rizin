// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include <rz_util.h>
#include "minunit.h"
#include "test_config.h"
#include "analysis_private.h"

#include "test_analysis_block_invars.inl"

static void setup_types_db(RzTypeDB *typedb) {
	RzBaseType *b_int_t = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
	if (!b_int_t) {
		return;
	}
	b_int_t->name = strdup("int");
	b_int_t->size = 32;
	rz_type_db_save_base_type(typedb, b_int_t);
}

static void setup_sdb_for_function(Sdb *res) {
	sdb_set(res, "ExitProcess", "func");
	sdb_num_set(res, "func.ExitProcess.args", 0);
	sdb_set(res, "func.ExitProcess.ret", "void");
	sdb_set(res, "ReadFile", "func");
	sdb_num_set(res, "func.ReadFile.args", 0);
	sdb_set(res, "func.ReadFile.ret", "void");
	sdb_set(res, "memcpy", "func");
	sdb_num_set(res, "func.memcpy.args", 0);
	sdb_set(res, "func.memcpy.ret", "void");
	sdb_set(res, "strchr", "func");
	sdb_num_set(res, "func.strchr.args", 0);
	sdb_set(res, "func.strchr.ret", "void");
	sdb_set(res, "__stack_chk_fail", "func");
	sdb_num_set(res, "func.__stack_chk_fail.args", 0);
	sdb_set(res, "func.__stack_chk_fail.ret", "void");
	sdb_set(res, "WSAStartup", "func");
	sdb_num_set(res, "func.WSAStartup.args", 0);
	sdb_set(res, "func.WSAStartup.ret", "void");
}

bool ht_up_count(void *user, const ut64 k, const void *v) {
	size_t *count = user;
	(*count)++;
	return true;
}

bool ht_sp_count(void *user, const char *k, const void *v) {
	size_t *count = user;
	(*count)++;
	return true;
}

static bool function_check_invariants(RzAnalysis *analysis) {
	if (!block_check_invariants(analysis)) {
		return false;
	}

	RzListIter *it;
	RzAnalysisFunction *fcn;
	rz_list_foreach (analysis->fcns, it, fcn) {
		mu_assert_ptreq(ht_up_find(analysis->ht_addr_fun, fcn->addr, NULL), fcn, "function in addr ht");
		mu_assert_ptreq(ht_sp_find(analysis->ht_name_fun, fcn->name, NULL), fcn, "function in name ht");
	}

	size_t addr_count = 0;
	ht_up_foreach(analysis->ht_addr_fun, ht_up_count, &addr_count);
	mu_assert_eq(addr_count, rz_list_length(analysis->fcns), "function addr ht count");

	size_t name_count = 0;
	ht_sp_foreach(analysis->ht_name_fun, ht_sp_count, &name_count);
	mu_assert_eq(name_count, rz_list_length(analysis->fcns), "function name ht count");

	return true;
}

#define check_invariants function_check_invariants
#define check_leaks      block_check_leaks

#define assert_invariants(analysis) \
	do { \
		if (!check_invariants(analysis)) { \
			return false; \
		} \
	} while (0)
#define assert_leaks(analysis) \
	do { \
		if (!check_leaks(analysis)) { \
			return false; \
		} \
	} while (0)

bool test_rz_analysis_function_relocate() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	assert_invariants(analysis);

	RzAnalysisFunction *fa = rz_analysis_create_function(analysis, "do_something", 0x1337, RZ_ANALYSIS_FCN_TYPE_NULL);
	assert_invariants(analysis);
	RzAnalysisFunction *fb = rz_analysis_create_function(analysis, "do_something_else", 0xdeadbeef, RZ_ANALYSIS_FCN_TYPE_NULL);
	assert_invariants(analysis);
	rz_analysis_create_function(analysis, "do_something_different", 0xc0ffee, RZ_ANALYSIS_FCN_TYPE_NULL);
	assert_invariants(analysis);

	bool success = rz_analysis_function_relocate(fa, fb->addr);
	assert_invariants(analysis);
	mu_assert_false(success, "failed relocate");
	mu_assert_eq(fa->addr, 0x1337, "failed relocate addr");

	success = rz_analysis_function_relocate(fa, 0x1234);
	assert_invariants(analysis);
	mu_assert_true(success, "successful relocate");
	mu_assert_eq(fa->addr, 0x1234, "successful relocate addr");

	assert_leaks(analysis);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_function_labels() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "do_something", 0x1337, RZ_ANALYSIS_FCN_TYPE_NULL);

	bool s = rz_analysis_function_set_label(f, "smartfriend", 0x1339);
	mu_assert_true(s, "set label");
	s = rz_analysis_function_set_label(f, "stray", 0x133c);
	mu_assert_true(s, "set label");
	s = rz_analysis_function_set_label(f, "the", 0x1340);
	mu_assert_true(s, "set label");
	s = rz_analysis_function_set_label(f, "stray", 0x1234);
	mu_assert_false(s, "set label (existing name)");
	s = rz_analysis_function_set_label(f, "henlo", 0x133c);
	mu_assert_false(s, "set label (existing addr)");

	ut64 addr = rz_analysis_function_get_label(f, "smartfriend");
	mu_assert_eq(addr, 0x1339, "get label");
	addr = rz_analysis_function_get_label(f, "stray");
	mu_assert_eq(addr, 0x133c, "get label");
	addr = rz_analysis_function_get_label(f, "skies");
	mu_assert_eq(addr, UT64_MAX, "get label (unknown)");

	const char *name = rz_analysis_function_get_label_at(f, 0x1339);
	mu_assert_streq(name, "smartfriend", "get label at");
	name = rz_analysis_function_get_label_at(f, 0x133c);
	mu_assert_streq(name, "stray", "get label at");
	name = rz_analysis_function_get_label_at(f, 0x1234);
	mu_assert_null(name, "get label at (unknown)");

	rz_analysis_function_delete_label(f, "stray");
	addr = rz_analysis_function_get_label(f, "stray");
	mu_assert_eq(addr, UT64_MAX, "get label (deleted)");
	name = rz_analysis_function_get_label_at(f, 0x133c);
	mu_assert_null(name, "get label at (deleted)");
	addr = rz_analysis_function_get_label(f, "smartfriend");
	mu_assert_eq(addr, 0x1339, "get label (unaffected by delete)");
	name = rz_analysis_function_get_label_at(f, 0x1339);
	mu_assert_streq(name, "smartfriend", "get label at (unaffected by delete)");

	rz_analysis_function_delete_label_at(f, 0x1340);
	addr = rz_analysis_function_get_label(f, "the");
	mu_assert_eq(addr, UT64_MAX, "get label (deleted)");
	name = rz_analysis_function_get_label_at(f, 0x340);
	mu_assert_null(name, "get label at (deleted)");
	addr = rz_analysis_function_get_label(f, "smartfriend");
	mu_assert_eq(addr, 0x1339, "get label (unaffected by delete)");
	name = rz_analysis_function_get_label_at(f, 0x1339);
	mu_assert_streq(name, "smartfriend", "get label at (unaffected by delete)");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_dll_names(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sub.KERNEL32.dll_ExitProcess");
	mu_assert_notnull(s, "dll_ should be ignored");
	mu_assert_streq(s, "ExitProcess", "dll_ should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.dll_ExitProcess_32");
	mu_assert_notnull(s, "number should be ignored");
	mu_assert_streq(s, "ExitProcess", "number should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sym.imp.KERNEL32.dll_ReadFile");
	mu_assert_notnull(s, "dll_ and number should be ignored case 1");
	mu_assert_streq(s, "ReadFile", "dll_ and number should be ignored case 1");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.VCRUNTIME14.dll_memcpy");
	mu_assert_notnull(s, "dll_ and number should be ignored case 2");
	mu_assert_streq(s, "memcpy", "dll_ and number should be ignored case 2");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.KERNEL32.dll_ExitProcess_32");
	mu_assert_notnull(s, "dll_ and number should be ignored case 3");
	mu_assert_streq(s, "ExitProcess", "dll_ and number should be ignored case 3");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "WS2_32.dll_WSAStartup");
	mu_assert_notnull(s, "dll_ and number should be ignored case 4");
	mu_assert_streq(s, "WSAStartup", "dll_ and number should be ignored case 4");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_ignore_prefixes(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "fcn.KERNEL32.dll_ExitProcess_32");
	mu_assert_null(s, "fcn. names should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "loc.KERNEL32.dll_ExitProcess_32");
	mu_assert_null(s, "loc. names should be ignored");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_remove_rz_prefixes(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sym.imp.ExitProcess");
	mu_assert_notnull(s, "sym.imp should be ignored");
	mu_assert_streq(s, "ExitProcess", "sym.imp should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sym.imp.fcn.ExitProcess");
	mu_assert_notnull(s, "sym.imp.fcn should be ignored");
	mu_assert_streq(s, "ExitProcess", "sym.imp.fcn should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "longprefix.ExitProcess");
	mu_assert_null(s, "prefixes longer than 3 should not be ignored");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_autonames(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sub.strchr_123");
	mu_assert_null(s, "function that calls common fcns shouldn't be identified as such");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.__strchr_123");
	mu_assert_null(s, "initial _ should not confuse the api");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.__stack_chk_fail_740");
	mu_assert_null(s, "initial _ should not confuse the api");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sym.imp.strchr");
	mu_assert_notnull(s, "sym.imp. should be ignored");
	mu_assert_streq(s, "strchr", "strchr should be identified");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_initial_underscore(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sym._strchr");
	mu_assert_notnull(s, "sym._ should be ignored");
	mu_assert_streq(s, "strchr", "strchr should be identified");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_rz_analysis_function_set_type() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 32);
	rz_analysis_cc_set(analysis, "eax sectarian(ecx, edx, stack)");
	rz_type_db_purge(analysis->typedb);
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(analysis->typedb, types_dir, "x86", 32, "linux");

	// Only setup here
	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "postcard", 0x100, RZ_ANALYSIS_FCN_TYPE_NULL);
	RzAnalysisVarStorage stor = { 0 };
	stor.type = RZ_ANALYSIS_VAR_STORAGE_REG;
	stor.reg = "edx";
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldarg0");
	stor.type = RZ_ANALYSIS_VAR_STORAGE_REG;
	stor.reg = "ecx";
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldarg1");
	stor.type = RZ_ANALYSIS_VAR_STORAGE_STACK;
	stor.stack_off = 1000;
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldarg2");
	stor.type = RZ_ANALYSIS_VAR_STORAGE_STACK;
	stor.stack_off = -8;
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldvar");
	mu_assert_eq(rz_pvector_len(&f->vars), 4, "initial vars");
	// The order in the vars vector is allowed to be different. It is only assumed here because
	// it is currently deterministic and this simplifies the test code.
	RzAnalysisVar *var = rz_pvector_at(&f->vars, 0);
	mu_assert_streq(var->name, "oldarg0", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "edx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 1);
	mu_assert_streq(var->name, "oldarg1", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "ecx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 2);
	mu_assert_streq(var->name, "oldarg2", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, 1000, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 3);
	mu_assert_streq(var->name, "oldvar", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, -8, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	f->is_noreturn = true;

	RzCallable *c = rz_type_callable_new("nopartofme");
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg0", rz_type_identifier_of_base_type_str(analysis->typedb, "uint8_t")));
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg1", rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t")));
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg2", rz_type_identifier_of_base_type_str(analysis->typedb, "int64_t")));
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg3", rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t")));
	c->noret = false;
	c->ret = rz_type_identifier_of_base_type_str(analysis->typedb, "uint16_t");
	c->cc = rz_str_constpool_get(&analysis->constpool, "sectarian");

	// Actual testing
	rz_analysis_function_set_type(analysis, f, c);
	rz_type_callable_free(c);
	mu_assert_streq(f->cc, "sectarian", "cc");
	mu_assert_eq(rz_pvector_len(&f->vars), 5, "initial vars");
	// Expected: only the var that was not an arg from before still exists, all
	// args have been replaced by the ones from the callable.
	// See note about the ordering above
	var = rz_pvector_at(&f->vars, 0);
	mu_assert_streq(var->name, "oldvar", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, -8, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 1);
	mu_assert_streq(var->name, "arg0", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "ecx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "uint8_t", "var type");
	var = rz_pvector_at(&f->vars, 2);
	mu_assert_streq(var->name, "arg1", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "edx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "uint32_t", "var type");
	var = rz_pvector_at(&f->vars, 3);
	mu_assert_streq(var->name, "arg2", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, 4, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int64_t", "var type");
	var = rz_pvector_at(&f->vars, 4);
	mu_assert_streq(var->name, "arg3", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, 12, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "uint32_t", "var type");

	mu_assert_notnull(f->ret_type, "ret type");
	mu_assert_eq(f->ret_type->kind, RZ_TYPE_KIND_IDENTIFIER, "ret type kind");
	mu_assert_streq(f->ret_type->identifier.name, "uint16_t", "ret type");

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_rz_analysis_function_set_type_str(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis should be created");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86");
	mu_assert_true(rz_analysis_set_bits(analysis, 32), "set 32 bits");
	rz_analysis_cc_set(analysis, "eax sectarian(ecx, edx, stack)");
	rz_type_db_purge(analysis->typedb);
	rz_type_db_init(analysis->typedb, TEST_BUILD_TYPES_DIR, "x86", 32, "linux");

	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "str_fn", 0x200, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(f, "function should be created");

	mu_assert_true(rz_analysis_function_set_type_str(analysis, f, "uint32_t str_fn(uint8_t a, uint32_t b);"),
		"valid signature sets callable type");
	mu_assert_notnull(f->ret_type, "ret type set");
	mu_assert_eq(rz_pvector_len(&f->vars), 2, "two typed arguments");

	mu_assert_false(rz_analysis_function_set_type_str(analysis, f, "int not_a_callable;"),
		"non-callable declaration rejected cleanly");
	mu_assert_false(rz_analysis_function_set_type_str(analysis, f, "int broken_fn(struct );"),
		"malformed signature rejected cleanly");

	RzAnalysisFunction *dot_fn = rz_analysis_create_function(analysis, "foo.bar", 0x300, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(dot_fn, "dotted function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, dot_fn, "void foo.bar();"),
		"dotted empty-param signature accepted");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, dot_fn, "char foo.bar(int a, ...);"),
		"dotted signature can be updated");
	mu_assert_false(rz_type_func_exist(analysis->typedb, "bar"),
		"dotted function name does not leak truncated callable");

	// Dotted function whose trailing suffix collides with an existing callable in typedb
	rz_type_func_delete(analysis->typedb, "strlen");
	RzCallable *orig_strlen = rz_type_func_new(analysis->typedb, "strlen",
		rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t"));
	mu_assert_notnull(orig_strlen, "orig strlen callable created");
	mu_assert_true(rz_type_callable_arg_add(orig_strlen,
			       rz_type_callable_arg_new(analysis->typedb, "s",
				       rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t"))),
		"orig strlen arg added");
	mu_assert_true(rz_type_func_save(analysis->typedb, orig_strlen), "orig strlen saved in typedb");

	RzAnalysisFunction *sym_strlen = rz_analysis_create_function(analysis, "sym.strlen", 0x400, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(sym_strlen, "sym.strlen function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, sym_strlen, "int sym.strlen(int custom_arg);"),
		"dotted function colliding with existing callable succeeds");
	mu_assert_notnull(sym_strlen->ret_type, "sym.strlen ret type set");
	mu_assert_eq(sym_strlen->ret_type->kind, RZ_TYPE_KIND_IDENTIFIER, "sym.strlen ret type is identifier");
	mu_assert_streq(sym_strlen->ret_type->identifier.name, "int", "sym.strlen ret type is int");
	mu_assert_eq(rz_pvector_len(&sym_strlen->vars), 1, "sym.strlen has one typed argument");
	RzAnalysisVar *custom_var = rz_pvector_at(&sym_strlen->vars, 0);
	mu_assert_notnull(custom_var, "sym.strlen custom_arg var exists");
	mu_assert_streq(custom_var->name, "custom_arg", "sym.strlen arg name applied");
	RzCallable *after_strlen = rz_type_func_get(analysis->typedb, "strlen");
	mu_assert_ptreq(after_strlen, orig_strlen, "existing strlen callable preserved intact");
	mu_assert_eq(rz_pvector_len(after_strlen->args), 1, "existing strlen arg count preserved");
	RzCallableArg *orig_arg = rz_pvector_at(after_strlen->args, 0);
	mu_assert_streq(orig_arg->name, "s", "existing strlen arg name preserved");

	// Failing and non-callable parses on colliding dotted names also preserve the original callable
	mu_assert_false(rz_analysis_function_set_type_str(analysis, sym_strlen, "int sym.strlen(struct );"),
		"malformed colliding dotted signature fails cleanly");
	mu_assert_ptreq(rz_type_func_get(analysis->typedb, "strlen"), orig_strlen,
		"existing strlen callable preserved after parse error");
	mu_assert_false(rz_analysis_function_set_type_str(analysis, sym_strlen, "int (*sym.strlen)(int a);"),
		"non-callable colliding dotted signature fails cleanly");
	mu_assert_ptreq(rz_type_func_get(analysis->typedb, "strlen"), orig_strlen,
		"existing strlen callable preserved after non-callable declaration");

	// Multi-dot name (e.g. sym.imp.printf) colliding with pre-existing callable
	rz_type_func_delete(analysis->typedb, "printf");
	RzCallable *orig_printf = rz_type_func_new(analysis->typedb, "printf",
		rz_type_identifier_of_base_type_str(analysis->typedb, "int32_t"));
	mu_assert_notnull(orig_printf, "orig printf callable created");
	mu_assert_true(rz_type_func_save(analysis->typedb, orig_printf), "orig printf saved in typedb");
	RzAnalysisFunction *imp_printf = rz_analysis_create_function(analysis, "sym.imp.printf", 0x500, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(imp_printf, "sym.imp.printf function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, imp_printf, "int sym.imp.printf(int fmt, int val);"),
		"multi-dot colliding function signature succeeds");
	mu_assert_eq(rz_pvector_len(&imp_printf->vars), 2, "sym.imp.printf has two typed arguments");
	mu_assert_ptreq(rz_type_func_get(analysis->typedb, "printf"), orig_printf,
		"existing printf callable preserved intact");

	// Function with NULL name must not crash
	RzAnalysisFunction *unnamed = rz_analysis_function_new(analysis);
	mu_assert_notnull(unnamed, "unnamed function created");
	mu_assert_null(unnamed->name, "unnamed function has NULL name");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, unnamed, "int anon_sig(int x);"),
		"NULL function name signature succeeds");
	mu_assert_notnull(unnamed->ret_type, "unnamed ret type set");
	mu_assert_eq(rz_pvector_len(&unnamed->vars), 1, "unnamed has one typed argument");
	unnamed->name = rz_str_dup("unnamed_tmp");
	rz_analysis_function_free(unnamed);

	// Duplicate callable key created during signature parse must not leak saved_callable
	rz_type_func_delete(analysis->typedb, "dup_cb");
	RzCallable *orig_dup_cb = rz_type_func_new(analysis->typedb, "dup_cb",
		rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t"));
	mu_assert_notnull(orig_dup_cb, "orig dup_cb callable created");
	mu_assert_true(rz_type_func_save(analysis->typedb, orig_dup_cb), "orig dup_cb saved in typedb");
	RzAnalysisFunction *sym_dup = rz_analysis_create_function(analysis, "sym.dup_cb", 0x600, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(sym_dup, "sym.dup_cb function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, sym_dup, "int other_fn(int (*dup_cb)(int a));"),
		"duplicate callable key during signature parse succeeds without leak");
	RzCallable *after_dup_cb = rz_type_func_get(analysis->typedb, "dup_cb");
	mu_assert_notnull(after_dup_cb, "dup_cb callable exists after parse");
	mu_assert_notnull(after_dup_cb->ret, "dup_cb ret type set");
	mu_assert_streq(after_dup_cb->ret->identifier.name, "int",
		"dup_cb entry came from parsed parameter declarator");

	// Trailing dot (empty suffix) must not detach or delete any callable
	RzAnalysisFunction *trailing_dot = rz_analysis_create_function(analysis, "trailing.", 0x700, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(trailing_dot, "trailing dot function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, trailing_dot, "int trailing_sig(int x);"),
		"trailing dot function signature succeeds");
	mu_assert_notnull(trailing_dot->ret_type, "trailing dot ret type set");

	// Pre-existing NULL-valued entry under dotted suffix is skipped safely
	mu_assert_true(ht_sp_insert(analysis->typedb->callables, "nullval", NULL),
		"insert NULL-valued callable placeholder");
	RzAnalysisFunction *sym_nullval = rz_analysis_create_function(analysis, "sym.nullval", 0x800, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(sym_nullval, "sym.nullval function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, sym_nullval, "int nullval_sig(int x);"),
		"dotted function with NULL-valued suffix entry succeeds");
	ht_sp_delete(analysis->typedb->callables, "nullval");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_noreturn_functions_list() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	rz_analysis_noreturn_add(analysis, NULL, 0x800800);

	RzList *noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 1, "Num functions");
	mu_assert_streq(rz_list_first_val(noret), "0x800800", "Addr");
	rz_list_free(noret);

	rz_analysis_noreturn_drop(analysis, "0x800800");
	rz_analysis_noreturn_add(analysis, NULL, 0xdeadbeeff000bad1);

	noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 1, "Num functions");
	mu_assert_streq(rz_list_first_val(noret), "0xdeadbeeff000bad1", "Long addr");
	rz_list_free(noret);

	rz_analysis_noreturn_drop(analysis, "0xdeadbeeff000bad1");
	rz_analysis_noreturn_add(analysis, "foobar", UT64_MAX);

	noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 1, "Num functions");
	mu_assert_streq(rz_list_first_val(noret), "foobar", "Name");
	rz_list_free(noret);

	rz_analysis_noreturn_drop(analysis, "foobar");

	noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 0, "Num functions");
	rz_list_free(noret);

	rz_analysis_free(analysis);
	mu_end;
}

bool test_analysis_function_rename() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	// we know b does not exist, rename a to b
	RzAnalysisFunction *a = rz_analysis_create_function(analysis, "a", 0xcafe, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_true(rz_analysis_function_rename(a, "b"), "rename a to b");
	mu_assert_streq(a->name, "b", "rename a to b failed");

	// we know b does exist, so rename must fail
	RzAnalysisFunction *c = rz_analysis_create_function(analysis, "c", 0xbbbb, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_false(rz_analysis_function_rename(c, "b"), "rename c to b"); // try renaming
	mu_assert_streq(c->name, "c", "c rename succeded"); // whether it actually failed

	rz_analysis_free(analysis);

	mu_end;
}

bool test_analysis_function_force_rename() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	RzAnalysisFunction *a = rz_analysis_create_function(analysis, "a", 0xcafe, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_create_function(analysis, "b", 0xbabe, RZ_ANALYSIS_FCN_TYPE_FCN);

	// rename a to b, but b already exists, so we force rename
	const char *expected_name = "b_cafe";
	const char *new_name = rz_analysis_function_force_rename(a, "b");
	mu_assert_notnull(new_name, "function force rename");
	mu_assert_streq(new_name, expected_name, "incorrect force rename result");
	mu_assert_streq(a->name, expected_name, "incorrenct force rename");

	rz_analysis_free(analysis);

	mu_end;
}

bool test_rz_analysis_function_set_cc() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 32);

	rz_analysis_cc_set(analysis, "eax testcc(ecx, edx, stack)");
	mu_assert_true(rz_analysis_cc_exist(analysis, "testcc"), "testcc should exist");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "testfunc", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function should be created");

	bool ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting valid cc should succeed");
	mu_assert_streq(fcn->cc, "testcc", "cc should be set to testcc");

	ret = rz_analysis_function_set_cc(analysis, fcn, "nonexistent");
	mu_assert_false(ret, "setting invalid cc should fail");
	mu_assert_streq(fcn->cc, "testcc", "cc should remain unchanged after failed set");

	ret = rz_analysis_function_set_cc(analysis, fcn, NULL);
	mu_assert_true(ret, "setting NULL cc should succeed");
	mu_assert_null(fcn->cc, "cc should be NULL after clearing");

	ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting cc back to testcc should succeed");
	ret = rz_analysis_function_set_cc(analysis, fcn, "");
	mu_assert_true(ret, "setting empty string cc should succeed");
	mu_assert_null(fcn->cc, "cc should be NULL after setting empty string");

	ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting cc to testcc should succeed");
	ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting same cc again should succeed");
	mu_assert_streq(fcn->cc, "testcc", "cc should still be testcc");

	rz_analysis_cc_set(analysis, "eax anothercc(edx, stack)");
	mu_assert_true(rz_analysis_cc_exist(analysis, "anothercc"), "anothercc should exist");
	ret = rz_analysis_function_set_cc(analysis, fcn, "anothercc");
	mu_assert_true(ret, "setting cc to anothercc should succeed");
	mu_assert_streq(fcn->cc, "anothercc", "cc should be set to anothercc");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_function_get_ret_var() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 32);

	// x86 standard cases
	rz_analysis_cc_set(analysis, "eax test_reg()");
	rz_analysis_cc_set(analysis, "stack+8 test_stack()");
	rz_analysis_cc_set(analysis, "eax,edx,stack+8 test_comp()");

	// ARM64
	rz_analysis_cc_set(analysis, "x0 test_arm64()");

	// fcn Return multiple locations
	rz_analysis_cc_set(analysis, "eax,ebx test_mul_reg()");
	rz_analysis_cc_set(analysis, "stack+8,stack+16 test_mul_stack()");

	// Register pairs
	rz_analysis_cc_set(analysis, "d2,d3 test_tricore()");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "testfunc", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function should be created");

	bool cc_set1 = rz_analysis_function_set_cc(analysis, fcn, "test_reg");
	mu_assert_true(cc_set1, "failed to set test_reg cc");
	RzAnalysisVar *var_reg_ret = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_reg_ret, "should get ret var for reg cc");
	mu_assert_eq(var_reg_ret->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "storage type should be REG");
	mu_assert_streq(var_reg_ret->storage.reg, "eax", "reg should be eax");
	rz_analysis_var_free(var_reg_ret);

	bool cc_set2 = rz_analysis_function_set_cc(analysis, fcn, "test_stack");
	mu_assert_true(cc_set2, "failed to set test_stack cc");
	RzAnalysisVar *var_stack = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_stack, "should get ret var for stack cc");
	mu_assert_eq(var_stack->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "storage type should be STACK");
	mu_assert_eq(var_stack->storage.stack_off, 8, "stack offset should be 8");
	rz_analysis_var_free(var_stack);

	bool cc_set3 = rz_analysis_function_set_cc(analysis, fcn, "test_comp");
	mu_assert_true(cc_set3, "failed to set test_comp cc");
	RzAnalysisVar *var_comp = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_comp, "should get ret var for composite cc");
	mu_assert_eq(var_comp->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type should be COMPOSITE");
	mu_assert_eq((int)rz_vector_len(var_comp->storage.composite), 3, "composite should have 3 pieces");

	RzAnalysisVarStoragePiece *p0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_comp->storage.composite, 0);
	mu_assert_eq(p0->storage->type, RZ_ANALYSIS_VAR_STORAGE_REG, "piece 0 storage should be REG");
	mu_assert_streq(p0->storage->reg, "eax", "piece 0 reg should be eax");

	RzAnalysisVarStoragePiece *p1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_comp->storage.composite, 1);
	mu_assert_eq(p1->storage->type, RZ_ANALYSIS_VAR_STORAGE_REG, "piece 1 storage should be REG");
	mu_assert_streq(p1->storage->reg, "edx", "piece 1 reg should be edx");

	RzAnalysisVarStoragePiece *p2 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_comp->storage.composite, 2);
	mu_assert_eq(p2->storage->type, RZ_ANALYSIS_VAR_STORAGE_STACK, "piece 2 storage should be STACK");
	mu_assert_eq(p2->storage->stack_off, 8, "piece 2 stack offset should be 8");
	rz_analysis_var_free(var_comp);

	bool cc_set4 = rz_analysis_function_set_cc(analysis, fcn, "test_arm64");
	mu_assert_true(cc_set4, "failed to set test_arm64 cc");
	RzAnalysisVar *var_arm64 = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_arm64, "should get ret var for arm64 cc");
	mu_assert_streq(var_arm64->storage.reg, "x0", "reg should be x0");
	rz_analysis_var_free(var_arm64);

	bool cc_set5 = rz_analysis_function_set_cc(analysis, fcn, "test_mul_reg");
	mu_assert_true(cc_set5, "failed to set test_mul_reg cc");
	RzAnalysisVar *var_mul_reg = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_mul_reg, "should get ret var for mul reg cc");
	mu_assert_eq(var_mul_reg->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type should be COMPOSITE");
	mu_assert_eq((int)rz_vector_len(var_mul_reg->storage.composite), 2, "reg should have 2 pieces");

	RzAnalysisVarStoragePiece *p_r0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_reg->storage.composite, 0);
	mu_assert_streq(p_r0->storage->reg, "eax", "piece 0 should be eax");
	mu_assert_eq(p_r0->offset_in_bits, 0, "piece 0 offset should be 0");

	RzAnalysisVarStoragePiece *p_r1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_reg->storage.composite, 1);
	mu_assert_streq(p_r1->storage->reg, "ebx", "piece 1 should be ebx");
	mu_assert_eq(p_r1->offset_in_bits, 32, "piece 1 offset should be 32"); // Assuming 32-bit fallback
	rz_analysis_var_free(var_mul_reg);

	bool cc_set6 = rz_analysis_function_set_cc(analysis, fcn, "test_mul_stack");
	mu_assert_true(cc_set6, "failed to set test_mul_stack cc");
	RzAnalysisVar *var_mul_stack = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_mul_stack, "should get ret var for stack cc");
	mu_assert_eq((int)rz_vector_len(var_mul_stack->storage.composite), 2, "stack should have 2 pieces");

	RzAnalysisVarStoragePiece *p_mul_s0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_stack->storage.composite, 0);
	mu_assert_eq(p_mul_s0->storage->stack_off, 8, "stack piece 0 offset 8");

	RzAnalysisVarStoragePiece *p_mul_s1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_stack->storage.composite, 1);
	mu_assert_eq(p_mul_s1->storage->stack_off, 16, "stack piece 1 offset 16");
	rz_analysis_var_free(var_mul_stack);

	bool cc_set7 = rz_analysis_function_set_cc(analysis, fcn, "test_tricore");
	mu_assert_true(cc_set7, "failed to set test_tricore cc");
	RzAnalysisVar *var_tricore = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_tricore, "should get ret var for tricore cc");
	mu_assert_eq(var_tricore->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type should be COMPOSITE");

	RzAnalysisVarStoragePiece *p_tri0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_tricore->storage.composite, 0);
	mu_assert_streq(p_tri0->storage->reg, "d2", "tricore piece 0 should be d2");

	RzAnalysisVarStoragePiece *p_tri1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_tricore->storage.composite, 1);
	mu_assert_streq(p_tri1->storage->reg, "d3", "tricore piece 1 should be d3");
	rz_analysis_var_free(var_tricore);

	rz_analysis_function_set_cc(analysis, fcn, NULL);
	RzAnalysisVar *var_null = rz_analysis_function_get_ret_var(fcn);
	mu_assert_null(var_null, "should safely return NULL when CC is not set");

	rz_analysis_free(analysis);
	mu_end;
}

static bool run_delta_jmptbl_case(st32 e0, st32 e1, st32 e2, bool expect_switch) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	core->analysis->opt.jmptbl = true;

	ut8 img[0x200];
	memset(img, 0x90, sizeof(img));
	// 0x1000: cmp ecx, 2; ja 0x101c
	// 0x1005: lea rax, [rip + 0x34]  -> 0x1040
	// 0x100c: lea rdx, [rax + rcx*4]
	// 0x1010: movsxd rdx, dword [rdx]
	// 0x1013: add rdx, rax
	// 0x1016: jmp rdx
	// 0x101c: ret
	const ut8 code[] = {
		0x83, 0xf9, 0x02,
		0x77, 0x17,
		0x48, 0x8d, 0x05, 0x34, 0x00, 0x00, 0x00,
		0x48, 0x8d, 0x14, 0x88,
		0x48, 0x63, 0x12,
		0x48, 0x01, 0xc2,
		0xff, 0xe2
	};
	memcpy(img, code, sizeof(code));
	img[0x1c] = 0xc3;
	rz_write_at_le32(img, (ut32)e0, 0x40);
	rz_write_at_le32(img, (ut32)e1, 0x44);
	rz_write_at_le32(img, (ut32)e2, 0x48);
	img[0x80] = 0xc3;
	img[0x84] = 0xc3;
	img[0x88] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)),
		"write synthetic switch");

	RzAnalysisFunction *fcn = rz_analysis_create_function(
		core->analysis, "fcn_delta", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzAnalysisBlock *dispatch = rz_analysis_get_block_at(core->analysis, 0x1005);
	mu_assert_notnull(dispatch, "dispatch block exists");
	if (expect_switch) {
		mu_assert_notnull(dispatch->switch_op,
			"valid 3-entry delta table creates switch_op");
		mu_assert_eq(rz_list_length(dispatch->switch_op->cases), 3,
			"expected 3 switch cases");
	} else {
		mu_assert_null(dispatch->switch_op, "corrupt entry must reject delta table");
	}

	rz_core_free(core);
	return true;
}

bool test_delta_jmptbl_validates_all_entries(void) {
	mu_assert_true(run_delta_jmptbl_case(0x40, 0x44, 0x48, true), "valid delta table");
	mu_assert_true(run_delta_jmptbl_case(0x40, 0x70000000, 0x48, false),
		"invalid entry 1 rejected");
	mu_assert_true(run_delta_jmptbl_case(0x40, 0x44, 0x70000000, false),
		"invalid entry 2 rejected");
	mu_end;
}

typedef struct {
	RzCore *core;
	RzAnalysis *analysis;
} CodeFixture;

/**
 * Map \p code at 0x1000, followed by \p fill.
 */
static bool code_fixture_init(CodeFixture *f, const char *arch, int bits, const ut8 *code, size_t code_size, size_t size, ut8 fill) {
	f->core = rz_core_new();
	mu_assert_notnull(f->core, "core");
	f->analysis = f->core->analysis;
	char *uri = rz_str_newf("malloc://0x%" PFMTSZx, size);
	RzCoreFile *file = rz_core_file_open(f->core, uri, RZ_PERM_RWX, 0x1000);
	free(uri);
	mu_assert_notnull(file, "open the memory");
	rz_io_map_add(f->core->io, file->fd, RZ_PERM_RWX, 0, 0x1000, size);
	rz_config_set(f->core->config, "asm.arch", arch);
	rz_config_set_i(f->core->config, "asm.bits", bits);
	ut8 *image = malloc(size);
	mu_assert_notnull(image, "image");
	memset(image, fill, size);
	memcpy(image, code, code_size);
	bool written = rz_io_write_at(f->core->io, 0x1000, image, size);
	free(image);
	mu_assert_true(written, "write the code");
	return true;
}

static RzAnalysisFunction *code_fixture_analyze(CodeFixture *f, const char *name, ut64 addr) {
	RzAnalysisFunction *fcn = rz_analysis_create_function(f->analysis, name, addr, RZ_ANALYSIS_FCN_TYPE_FCN);
	if (fcn) {
		rz_analysis_fcn(f->analysis, fcn, addr, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL);
	}
	return fcn;
}

bool test_analysis_function_split_large_block(void) {
	const ut8 code[] = { 0x31, 0xc0 };
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0x90), "fixture");
	rz_config_set_i(f.core->config, "analysis.bb.maxsize", 0x20);
	RzAnalysisFunction *fcn = code_fixture_analyze(&f, "large", 0x1000);
	mu_assert_notnull(fcn, "function");
	mu_assert_true(rz_pvector_len(fcn->bbs) > 2, "code is split into several blocks");
	mu_assert_false(rz_analysis_function_was_modified(fcn), "code was not modified");
	void **it;
	rz_pvector_foreach (fcn->bbs, it) {
		mu_assert_false(rz_analysis_block_was_modified(*it), "block was not modified");
	}
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_function_takeover_references(void) {
	const ut8 code[] = {
		0x31, 0xc0, // 0x1000: xor eax, eax
		0xeb, 0x04, // 0x1002: jmp 0x1008
		0x90, 0x90, 0x90, 0x90,
		0xc3 // 0x1008: ret
	};
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0xcc), "fixture");
	RzAnalysisFunction *outer = code_fixture_analyze(&f, "outer", 0x1000);
	RzAnalysisFunction *tail = code_fixture_analyze(&f, "tail", 0x1008);
	RzAnalysisFunction *middle = code_fixture_analyze(&f, "middle", 0x1002);
	mu_assert_true(outer && tail && middle, "functions");
	RzAnalysisBlock *block = rz_analysis_get_block_at(f.analysis, 0x1008);
	mu_assert_notnull(block, "block at the entry of the last function");
	mu_assert_true(rz_list_contains(block->fcns, tail), "a function keeps the block at its entry");
	assert_block_invariants(f.analysis);
	assert_block_leaks(f.analysis);
	rz_analysis_function_delete_all(f.analysis);
	mu_assert_null(rz_analysis_get_block_at(f.analysis, 0x1008), "block is freed with its functions");
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_function_takeover_composite_var(void) {
	const ut8 code[] = {
		0xeb, 0x02, // 0x1000: jmp 0x1004
		0x90, 0x90,
		0x31, 0xc0, // 0x1004: xor eax, eax
		0xc3 // 0x1006: ret
	};
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0xcc), "fixture");
	RzAnalysisFunction *outer = code_fixture_analyze(&f, "outer", 0x1000);
	mu_assert_notnull(outer, "outer function");
	RzAnalysisVarStorage storage;
	rz_analysis_var_storage_init_composite(&storage);
	for (int i = 0; i < 2; i++) {
		RzAnalysisVarStoragePiece piece = { .offset_in_bits = i * 32, .size_in_bits = 32, .storage = RZ_NEW0(RzAnalysisVarStorage) };
		if (i) {
			rz_analysis_var_storage_init_stack(piece.storage, -0x10);
		} else {
			rz_analysis_var_storage_init_reg(piece.storage, "rbx");
		}
		rz_vector_push(storage.composite, &piece);
	}
	RzAnalysisVar *var = rz_analysis_function_set_var(outer, &storage, NULL, 8, "pieces");
	mu_assert_notnull(var, "variable");
	rz_analysis_var_set_access(var, "rbx", 0x1004, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 0);

	RzAnalysisFunction *tail = code_fixture_analyze(&f, "tail", 0x1004);
	mu_assert_notnull(tail, "tail function");
	mu_assert_null(rz_analysis_function_get_var_byname(outer, "pieces"), "variable without accesses is deleted");
	var = rz_analysis_function_get_var_byname(tail, "pieces");
	mu_assert_notnull(var, "variable is taken over");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type");
	mu_assert_eq(rz_vector_len(var->storage.composite), 2, "pieces");
	RzAnalysisVarStoragePiece *piece = rz_vector_index_ptr(var->storage.composite, 0);
	mu_assert_streq(piece->storage->reg, "rbx", "register");
	piece = rz_vector_index_ptr(var->storage.composite, 1);
	mu_assert_eq(piece->offset_in_bits, 32, "offset");
	mu_assert_eq(piece->storage->stack_off, -0x10, "stack offset");
	mu_assert_notnull(rz_analysis_var_get_access_at(var, 0x1004), "access");
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_function_rename_before_adding(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	RzAnalysisFunction *known = rz_analysis_create_function(analysis, "taken", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(known, "function");
	RzAnalysisFunction *fcn = rz_analysis_function_new(analysis);
	fcn->addr = 0x2000;
	fcn->name = rz_str_dup("taken");
	mu_assert_true(rz_analysis_function_rename(fcn, "other"), "rename");
	mu_assert_ptreq(rz_analysis_get_function_byname(analysis, "taken"), known, "the other function keeps its name");
	mu_assert_null(rz_analysis_get_function_byname(analysis, "other"), "not added");
	mu_assert_true(rz_analysis_add_function(analysis, fcn), "add");
	mu_assert_ptreq(rz_analysis_get_function_byname(analysis, "other"), fcn, "added");
	rz_analysis_free(analysis);
	mu_end;
}

bool test_analysis_function_rename_without_name(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	RzAnalysisFunction *fcn = rz_analysis_function_new(analysis);
	mu_assert_null(fcn->name, "new function has no name");
	mu_assert_true(rz_analysis_function_rename(fcn, "named"), "rename");
	mu_assert_streq(fcn->name, "named", "name");
	mu_assert_null(rz_analysis_get_function_byname(analysis, "named"), "function is not added");
	rz_analysis_function_free(fcn);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_analysis_jmptbl_entry_size(void) {
	const ut8 code[] = { 0xc3 };
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x200, 0), "fixture");
	RzAnalysisFunction *fcn = code_fixture_analyze(&f, "switch", 0x1000);
	RzAnalysisBlock *block = rz_analysis_get_block_at(f.analysis, 0x1000);
	mu_assert_true(fcn && block, "function");
	for (ut64 size = 3; size < 8; size++) {
		if (size == 4) {
			continue;
		}
		ut8 table[0x40];
		memset(table, 0, sizeof(table));
		for (size_t i = 0; i + 1 < sizeof(table); i += size) {
			table[i] = 0x80;
			table[i + 1] = 0x10;
		}
		mu_assert_true(rz_io_write_at(f.core->io, 0x1100, table, sizeof(table)), "write the table");
		RzVector tasks;
		rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
		RzAnalysisJmpTableParams params = {
			.jmp_address = 0x1000,
			.jmptbl_loc = 0x1100,
			.jmptbl_off = 0x1100,
			.casetbl_loc = 0x1180,
			.entry_size = size,
			.table_count = 3,
			.default_case = UT64_MAX,
			.tasks = &tasks
		};
		mu_assert_false(rz_analysis_walkthrough_jmptbl(f.analysis, fcn, block, &params), "size of the entries is invalid");
		mu_assert_false(rz_analysis_walkthrough_casetbl(f.analysis, fcn, block, &params), "size of the entries is invalid");
		mu_assert_true(rz_vector_empty(&tasks), "no tasks");
		rz_vector_fini(&tasks);
	}
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_jmptbl_command(void) {
	const ut8 code[] = { 0xff, 0xe0 }; // jmp rax
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x200, 0xc3), "fixture");
	RzAnalysisFunction *fcn = code_fixture_analyze(&f, "switch", 0x1000);
	RzAnalysisBlock *block = rz_analysis_get_block_at(f.analysis, 0x1000);
	mu_assert_true(fcn && block, "function");
	ut8 table[4 * 8];
	for (size_t i = 0; i < 4; i++) {
		rz_write_at_le64(table, 0x1040 + i * 0x10, i * 8);
	}
	mu_assert_true(rz_io_write_at(f.core->io, 0x1100, table, sizeof(table)), "write the table");
	mu_assert_true(rz_analysis_jmptbl(f.analysis, fcn, block, 0x1000, 0x1100, 3, UT64_MAX, 0), "jump table with 3 elements");
	mu_assert_notnull(block->switch_op, "switch");
	mu_assert_eq(rz_list_length(block->switch_op->cases), 3, "cases");
	for (size_t i = 0; i < 3; i++) {
		RzAnalysisCaseOp *op = rz_list_get_n(block->switch_op->cases, i);
		mu_assert_eq(op->value, i, "value of the case");
		mu_assert_eq(op->jump, 0x1040 + i * 0x10, "address of the case");
		mu_assert_notnull(rz_analysis_fcn_bbget_in(f.analysis, fcn, op->jump), "block of the case");
	}
	assert_block_invariants(f.analysis);
	assert_block_leaks(f.analysis);
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_jmptbl_count_hint(void) {
	const ut8 code[] = {
		0x83, 0xf8, 0x05, // cmp eax, 5
		0x77, 0x02, // ja 0x1007
		0xff, 0xe0, // jmp rax
		0xc3 // ret
	};
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0xcc), "fixture");
	RzAnalysisFunction *fcn = code_fixture_analyze(&f, "switch", 0x1000);
	RzAnalysisBlock *block = rz_analysis_get_block_at(f.analysis, 0x1005);
	mu_assert_true(fcn && block, "function");
	RzAnalysisJmpTableParams params = { 0 };
	mu_assert_true(rz_analysis_get_jmptbl_info(f.analysis, fcn, block, 0x1005, &params), "count from the comparison");
	mu_assert_eq(params.table_count, 6, "count from the comparison");
	rz_analysis_hint_set_val(f.analysis, 0x1005, 4);
	mu_assert_true(rz_analysis_get_jmptbl_info(f.analysis, fcn, block, 0x1005, &params), "count from the hint");
	mu_assert_eq(params.table_count, 4, "count from the hint");
	mu_assert_eq(params.default_case, 0x1007, "default case");
	rz_core_free(f.core);
	mu_end;
}

/**
 * One byte per instruction: 'c' compares eax with 5, 'm' writes eax without a known source,
 * 't' tests ecx without a destination and 'j' is a conditional jump by 4 bytes.
 * The operands are set for every mask, as some plugins do.
 */
static int plain_op(RzAnalysis *a, RzAnalysisOp *op, ut64 addr, const ut8 *data, int len, RzAnalysisOpMask mask) {
	op->addr = addr;
	op->size = 1;
	switch (*data) {
	case 'c':
		op->type = RZ_ANALYSIS_OP_TYPE_CMP;
		op->val = 5;
		op->src[0] = rz_analysis_value_new();
		op->src[0]->reg = rz_reg_get(a->reg, "eax", RZ_REG_TYPE_GPR);
		break;
	case 'j':
		op->type = RZ_ANALYSIS_OP_TYPE_CJMP;
		op->jump = addr + 4;
		op->fail = addr + 1;
		op->src[0] = rz_analysis_value_new();
		break;
	case 'm':
		op->type = RZ_ANALYSIS_OP_TYPE_MOV;
		op->dst = rz_analysis_value_new();
		op->dst->reg = rz_reg_get(a->reg, "eax", RZ_REG_TYPE_GPR);
		break;
	case 't':
		op->type = RZ_ANALYSIS_OP_TYPE_ACMP;
		op->src[0] = rz_analysis_value_new();
		op->src[0]->reg = rz_reg_get(a->reg, "ecx", RZ_REG_TYPE_GPR);
		break;
	case 'r':
		op->type = RZ_ANALYSIS_OP_TYPE_RET;
		op->cond = RZ_TYPE_COND_AL;
		break;
	default:
		op->type = RZ_ANALYSIS_OP_TYPE_NOP;
		break;
	}
	return 1;
}

static char *plain_reg_profile(RzAnalysis *a) {
	return rz_str_dup("=PC\teip\n=SP\tesp\n=BP\tebp\n"
			  "gpr\teip\t.32\t0\t0\ngpr\tesp\t.32\t4\t0\ngpr\tebp\t.32\t8\t0\n"
			  "gpr\teax\t.32\t12\t0\ngpr\tecx\t.32\t16\t0\ngpr\trax\t.32\t12\t0\n");
}

static RzAnalysisPlugin plain_plugin = {
	.name = "plain",
	.arch = "x86",
	.bits = 32,
	.op = plain_op,
	.get_reg_profile = plain_reg_profile
};

bool test_analysis_op_without_operands(void) {
	const ut8 code[] = "nmcnnrttrrrrmcj";
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 32, code, sizeof(code) - 1, 0x100, 'r'), "fixture");
	rz_analysis_plugin_add(f.analysis, &plain_plugin);
	mu_assert_true(rz_analysis_use(f.analysis, "plain"), "use the plugin");

	RzAnalysisFunction *fcn = rz_analysis_create_function(f.analysis, "switch", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_true(rz_analysis_fcn_add_bb(f.analysis, fcn, 0x1000, 4, 0x1005, 0x1004), "first block");
	mu_assert_true(rz_analysis_fcn_add_bb(f.analysis, fcn, 0x1004, 1, UT64_MAX, UT64_MAX), "second block");
	RzAnalysisJmpTableParams params = { 0 };
	mu_assert_true(rz_analysis_get_jmptbl_info(f.analysis, fcn, rz_analysis_get_block_at(f.analysis, 0x1004), 0x1004, &params), "count");
	mu_assert_eq(params.table_count, 6, "count");
	mu_assert_eq(params.case_shift, 0, "no shift of the cases");

	mu_assert_true(rz_analysis_get_delta_jmptbl_info(f.analysis, fcn, 0x101c, 0x100c, &params), "count behind the address of the table");
	mu_assert_eq(params.table_count, 6, "count behind the address of the table");
	mu_assert_eq(params.default_case, 0x1012, "default case");

	fcn = rz_analysis_function_new(f.analysis);
	fcn->cc = rz_str_constpool_get(&f.analysis->constpool, "amd64");
	rz_analysis_fcn(f.analysis, fcn, 0x1006, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_eq(rz_analysis_function_linear_size(fcn), 3, "size of the function");
	mu_assert_false(fcn->is_variadic, "not variadic");
	rz_analysis_function_free(fcn);

	rz_analysis_plugin_del(f.analysis, &plain_plugin);
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_function_args_are_stable(void) {
	const ut8 code[] = { 0xc3 };
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 32, code, sizeof(code), 0x100, 0xcc), "fixture");
	rz_type_db_init(f.analysis->typedb, TEST_BUILD_TYPES_DIR, "x86", 32, "linux");
	RzAnalysisFunction *fcn = code_fixture_analyze(&f, "args", 0x1000);
	mu_assert_notnull(fcn, "function");
	RzType *type = rz_type_identifier_of_base_type_str(f.analysis->typedb, "int32_t");
	mu_assert_notnull(type, "type");
	RzAnalysisVar *vars[3];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(vars); i++) {
		RzAnalysisVarStorage storage = { .type = RZ_ANALYSIS_VAR_STORAGE_STACK, .stack_off = 4 + i * 4 };
		char name[8];
		rz_strf(name, "arg%d", (int)i);
		vars[i] = rz_analysis_function_set_var(fcn, &storage, type, 4, name);
		mu_assert_notnull(vars[i], "argument");
	}
	rz_type_free(type);
	for (size_t round = 0; round < 3; round++) {
		RzPVector *args = rz_analysis_function_args(f.analysis, fcn);
		mu_assert_eq(rz_pvector_len(args), RZ_ARRAY_SIZE(vars), "number of arguments");
		for (size_t i = 0; i < RZ_ARRAY_SIZE(vars); i++) {
			mu_assert_ptreq(rz_pvector_at(args, i), vars[i], "argument");
			mu_assert_ptreq(rz_analysis_function_get_arg_idx(f.analysis, fcn, i), vars[i], "argument by index");
		}
		rz_pvector_free(args);
		mu_assert_null(rz_analysis_function_get_arg_idx(f.analysis, fcn, RZ_ARRAY_SIZE(vars)), "index behind the last argument");
		mu_assert_eq(fcn->argnum, RZ_ARRAY_SIZE(vars), "number of arguments");
	}
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_function_args_with_missing_register(void) {
	const ut8 code[] = { 0xc3 };
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0xcc), "fixture");
	rz_core_analysis_cc_init_by_path(f.core, TEST_BUILD_TYPES_DIR, NULL);
	RzAnalysisFunction *fcn = code_fixture_analyze(&f, "args", 0x1000);
	mu_assert_notnull(fcn, "function");
	fcn->cc = rz_str_constpool_get(&f.analysis->constpool, "amd64");
	RzAnalysisVarStorage storages[] = {
		{ .type = RZ_ANALYSIS_VAR_STORAGE_STACK, .stack_off = 8 },
		{ .type = RZ_ANALYSIS_VAR_STORAGE_REG, .reg = rz_str_constpool_get(&f.analysis->constpool, "rsi") },
		{ .type = RZ_ANALYSIS_VAR_STORAGE_REG, .reg = rz_str_constpool_get(&f.analysis->constpool, "rdx") }
	};
	RzAnalysisVar *on_stack = rz_analysis_function_set_var(fcn, &storages[0], NULL, 8, "on_stack");
	RzAnalysisVar *second = rz_analysis_function_set_var(fcn, &storages[1], NULL, 8, "second");
	RzAnalysisVar *third = rz_analysis_function_set_var(fcn, &storages[2], NULL, 8, "third");
	mu_assert_true(on_stack && second && third, "arguments");
	RzPVector *args = rz_analysis_function_args(f.analysis, fcn);
	mu_assert_eq(rz_pvector_len(args), 4, "positions of the arguments");
	mu_assert_null(rz_pvector_at(args, 0), "first register is not used");
	mu_assert_ptreq(rz_pvector_at(args, 1), second, "second register");
	mu_assert_ptreq(rz_pvector_at(args, 2), third, "third register");
	mu_assert_ptreq(rz_pvector_at(args, 3), on_stack, "argument on the stack is behind all registers");
	rz_pvector_free(args);
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_update_keeps_vars(void) {
	const ut8 code[] = {
		0xff, 0x83, 0x00, 0xd1, // 0x1000: sub sp, sp, 0x20
		0xe0, 0x0f, 0x40, 0xb9, // 0x1004: ldr w0, [sp, 0xc]
		0xe1, 0x0b, 0x40, 0xb9, // 0x1008: ldr w1, [sp, 8]
		0xe0, 0x0f, 0x40, 0xb9, // 0x100c: ldr w0, [sp, 0xc]
		0xff, 0x83, 0x00, 0x91, // 0x1010: add sp, sp, 0x20
		0xc0, 0x03, 0x5f, 0xd6 // 0x1014: ret
	};
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "arm", 64, code, sizeof(code), 0x100, 0), "fixture");
	RzAnalysisFunction *fcn = code_fixture_analyze(&f, "vars", 0x1000);
	mu_assert_notnull(fcn, "function");
	mu_assert_eq(rz_analysis_function_linear_size(fcn), sizeof(code), "size of the function");
	RzPVector *used = rz_analysis_function_get_vars_used_at(fcn, 0x100c);
	mu_assert_true(used && rz_pvector_len(used) == 1, "variable of the last load");
	RzAnalysisVar *var = rz_pvector_at(used, 0);

	// Two instructions, which swap the variables
	const ut8 patch[] = {
		0xe0, 0x0b, 0x40, 0xb9, // 0x1004: ldr w0, [sp, 8]
		0xe1, 0x0f, 0x40, 0xb9 // 0x1008: ldr w1, [sp, 0xc]
	};
	mu_assert_true(rz_io_write_at(f.core->io, 0x1004, patch, sizeof(patch)), "write the patch");
	rz_analysis_update_analysis_range(f.analysis, 0x1004, sizeof(patch));
	assert_block_invariants(f.analysis);
	used = rz_analysis_function_get_vars_used_at(fcn, 0x1008);
	mu_assert_true(used && rz_pvector_len(used) == 1, "variable of the second load");
	mu_assert_ptreq(rz_pvector_at(used, 0), var, "second load reads the variable of the last one");
	used = rz_analysis_function_get_vars_used_at(fcn, 0x1004);
	mu_assert_true(used && rz_pvector_len(used) == 1, "variable of the first load");
	mu_assert_ptrneq(rz_pvector_at(used, 0), var, "first load reads the other variable");
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_update_function_without_entry(void) {
	const ut8 code[] = { 0x31, 0xc0, 0xc3, 0x31, 0xc9, 0xc3 };
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0xcc), "fixture");
	RzAnalysisFunction *fcn = rz_analysis_create_function(f.analysis, "manual", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_true(rz_analysis_fcn_add_bb(f.analysis, fcn, 0x1003, 3, UT64_MAX, UT64_MAX), "block behind the entry");
	const ut8 patch[] = { 0x90 };
	mu_assert_true(rz_io_write_at(f.core->io, 0x1003, patch, sizeof(patch)), "write the patch");
	rz_analysis_update_analysis_range(f.analysis, 0x1003, sizeof(patch));
	assert_block_invariants(f.analysis);
	assert_block_leaks(f.analysis);
	mu_assert_notnull(rz_analysis_get_block_at(f.analysis, 0x1000), "the entry is analyzed");
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_update_moves_entry(void) {
	const ut8 code[] = {
		0x74, 0x05, // 0x1000: je 0x1007
		0x31, 0xc0, // 0x1002: xor eax, eax
		0x31, 0xc0, // 0x1004: xor eax, eax
		0xc3, // 0x1006: ret
		0x31, 0xc9, // 0x1007: xor ecx, ecx
		0xc3 // 0x1009: ret
	};
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0xcc), "fixture");
	RzAnalysisFunction *fcn = code_fixture_analyze(&f, "moved", 0x1000);
	mu_assert_notnull(fcn, "function");
	mu_assert_eq(rz_pvector_len(fcn->bbs), 3, "blocks");
	const ut8 patch[] = { 0x90, 0x90 };
	mu_assert_true(rz_io_write_at(f.core->io, 0x1000, patch, sizeof(patch)), "write nops at the entry");
	rz_analysis_update_analysis_range(f.analysis, 0x1000, sizeof(patch));
	mu_assert_ptreq(rz_analysis_get_function_at(f.analysis, fcn->addr), fcn, "function is registered at its address");
	mu_assert_true(function_check_invariants(f.analysis), "invariants");
	mu_assert_null(rz_analysis_get_block_at(f.analysis, 0x1007), "unreachable block is removed");
	const ut64 addr = fcn->addr;
	rz_analysis_function_delete(fcn);
	mu_assert_null(rz_analysis_get_function_at(f.analysis, 0x1000), "function is deleted");
	mu_assert_null(rz_analysis_get_function_at(f.analysis, addr), "function is deleted");
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_function_zero_area_after_overlap(void) {
	const ut8 code[] = {
		0x31, 0xc9, // 0x1000: xor ecx, ecx
		0x31, 0xc0, // 0x1002: xor eax, eax
		0x05, 0x01, 0x00, 0x00, 0x00 // 0x1004: add eax, 1, and zeros behind it
	};
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0), "fixture");
	rz_config_set_b(f.core->config, "analysis.jmp.indir", true);
	RzAnalysisFunction *inner = code_fixture_analyze(&f, "inner", 0x1002);
	RzAnalysisFunction *outer = code_fixture_analyze(&f, "outer", 0x1000);
	mu_assert_true(inner && outer, "functions");
	// The instruction before the zeros belongs to the other block, and must not
	// be subtracted from the one which leads there.
	RzAnalysisBlock *block = rz_analysis_get_block_at(f.analysis, 0x1000);
	mu_assert_notnull(block, "first block");
	mu_assert_eq(block->size, 2, "size of the first block");
	mu_assert_eq(block->jump, 0x1002, "successor of the first block");
	assert_block_invariants(f.analysis);
	rz_core_free(f.core);
	mu_end;
}

static RzPVector update_trycatch;

static RzPVector /*<RzBinTrycatch *>*/ *update_get_trycatch(RzBin *bin) {
	return &update_trycatch;
}

bool test_analysis_update_successor_without_block(void) {
	const ut8 code[] = {
		0xeb, 0x0e, // 0x1000: jmp 0x1010
		[0x10] = 0xc3, // 0x1010: ret
		[0x20] = 0x31, 0xc0, 0xc3 // 0x1020: xor eax, eax; ret
	};
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0), "fixture");
	rz_config_set_b(f.core->config, "analysis.jmp.indir", true);
	f.analysis->opt.trycatch = true;
	RzBinTrycatch trycatch = { .from = 0x1010, .to = 0x1016, .handler = 0x1020 };
	rz_pvector_init(&update_trycatch, NULL);
	rz_pvector_push(&update_trycatch, &trycatch);
	f.analysis->binb.get_trycatch = update_get_trycatch;
	RzAnalysisFunction *fcn = code_fixture_analyze(&f, "fcn", 0x1000);
	mu_assert_notnull(fcn, "function");
	mu_assert_notnull(rz_analysis_get_block_at(f.analysis, 0x1010), "successor");
	const ut8 patch[] = { 0x04, 0x01, 0x00, 0x00, 0x00, 0x00 }; // add al, 1, and zeros behind it
	rz_analysis_function_remove_block(fcn, rz_analysis_get_block_at(f.analysis, 0x1020));
	mu_assert_true(rz_io_write_at(f.core->io, 0x1010, patch, sizeof(patch)), "write");
	rz_analysis_update_analysis_range(f.analysis, 0x1010, sizeof(patch));
	// The successor gets no block any more, but its handler does.
	mu_assert_null(rz_analysis_get_block_at(f.analysis, 0x1010), "no block of the successor");
	mu_assert_notnull(rz_analysis_get_block_at(f.analysis, 0x1000), "entry");
	assert_block_invariants(f.analysis);
	rz_core_free(f.core);
	rz_pvector_clear(&update_trycatch);
	mu_end;
}

bool test_analysis_ops_at_end_of_address_space(void) {
	const ut8 code[] = { 0 };
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "arm", 64, code, sizeof(code), 0x10, 0), "fixture");
	RzAnalysisFunction *fcn = rz_analysis_create_function(f.analysis, "last", UT64_MAX - 5, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisBlock *block = rz_analysis_create_block(f.analysis, UT64_MAX - 5, 5);
	mu_assert_true(fcn && block, "function and block");
	rz_analysis_function_add_block(fcn, block);
	// The size of the second instruction leads to an address behind the last one,
	// which must not restart at 0.
	rz_analysis_function_cost(fcn);
	rz_analysis_function_check_bp_use(fcn);
	mu_assert_true(fcn->bp_frame, "no use of the frame pointer");
	rz_analysis_block_analyze_ops(block);
	mu_assert_true(block->ninstr <= 2, "instructions");
	rz_analysis_block_unref(block);
	assert_block_invariants(f.analysis);
	rz_core_free(f.core);
	mu_end;
}

static RzInterrupt *interrupted;

static bool interrupt_is_valid_offset(RzIO *io, ut64 offset, int hasperm) {
	rz_interrupt_set_breaked(interrupted, true);
	return rz_io_is_valid_offset(io, offset, hasperm);
}

static bool interrupt_read_at(RzIO *io, ut64 addr, ut8 *buf, size_t len) {
	rz_interrupt_set_breaked(interrupted, true);
	return rz_io_read_at_mapped(io, addr, buf, len);
}

/**
 * Interrupts the analysis before the first instruction (\p has_block is false)
 * or after it, and checks that the tasks which are left can be continued.
 */
static bool check_interrupted_analysis(bool has_block) {
	const ut8 code[] = {
		0x31, 0xc0, // 0x1000: xor eax, eax
		0xff, 0xc0, // 0x1002: inc eax
		0xc3 // 0x1004: ret
	};
	CodeFixture f;
	mu_assert_true(code_fixture_init(&f, "x86", 64, code, sizeof(code), 0x100, 0), "fixture");
	RzAnalysis *analysis = f.analysis;
	interrupted = analysis->intr;
	mu_assert_notnull(interrupted, "interrupt");
	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "fcn", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function");
	RzVector tasks;
	rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
	mu_assert_true(rz_analysis_task_item_new(analysis, &tasks, fcn, NULL, 0x1000, 0), "task");

	RzIOIsValidOff is_valid_offset = analysis->iob.is_valid_offset;
	RzIOReadAt read_at = analysis->iob.read_at;
	if (has_block) {
		analysis->iob.read_at = interrupt_read_at;
	} else {
		analysis->iob.is_valid_offset = interrupt_is_valid_offset;
	}
	rz_analysis_run_tasks(&tasks);
	analysis->iob.is_valid_offset = is_valid_offset;
	analysis->iob.read_at = read_at;
	RzAnalysisBlock *block = rz_analysis_get_block_at(analysis, 0x1000);
	mu_assert_eq(block ? block->size : 0, has_block ? 2 : 0, "analyzed before the interruption");
	mu_assert_eq(rz_vector_len(&tasks), 1, "task to continue with");
	assert_block_invariants(analysis);

	rz_interrupt_set_breaked(interrupted, false);
	mu_assert_eq(rz_analysis_run_tasks(&tasks), RZ_ANALYSIS_RET_END, "continue");
	mu_assert_true(rz_vector_empty(&tasks), "all tasks are done");
	mu_assert_eq(rz_analysis_function_linear_size(fcn), 5, "size");
	mu_assert_eq(fcn->ninstr, 3, "instructions");
	block = rz_analysis_get_block_at(analysis, 0x1000);
	mu_assert_notnull(block, "entry");
	mu_assert_eq(block->jump, has_block ? 0x1002 : UT64_MAX, "successor of the entry");
	assert_block_invariants(analysis);
	rz_vector_fini(&tasks);
	rz_core_free(f.core);
	mu_end;
}

bool test_analysis_interrupted_without_block(void) {
	return check_interrupted_analysis(false);
}

bool test_analysis_interrupted_in_block(void) {
	return check_interrupted_analysis(true);
}

bool test_analysis_function_delete_label_by_own_name(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "do_something", 0x1337, 0);
	mu_assert_notnull(f, "function");
	mu_assert_true(rz_analysis_function_set_label(f, "beach", 0x1340), "set label");
	const char *name = rz_analysis_function_get_label_at(f, 0x1340);
	mu_assert_true(rz_analysis_function_delete_label(f, name), "delete label by the name of the function");
	mu_assert_null(rz_analysis_function_get_label_at(f, 0x1340), "label is gone");
	mu_assert_eq(rz_analysis_function_get_label(f, "beach"), UT64_MAX, "address is gone");
	rz_analysis_free(analysis);
	mu_end;
}

bool test_analysis_noreturn_follows_jumps(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzAnalysis *analysis = core->analysis;
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://0x100", RZ_PERM_RX, 0644, 0x1000, NULL), "map");
	mu_assert_true(rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL), "x86");
	// 0x1000 -> 0x1002 -> 0x1004 -> 0x1006 -> 0x1002, 0x1010 -> 0x1012 -> 0x1014
	mu_assert_true(rz_io_write_at(core->io, 0x1000, (const ut8 *)"\xeb\x00\xeb\x00\xeb\x00\xeb\xfa", 8), "loop");
	mu_assert_true(rz_io_write_at(core->io, 0x1010, (const ut8 *)"\xeb\x00\xe8\xfd\xff\xff\xff", 7), "chain");
	mu_assert_true(rz_io_write_at(core->io, 0x1020, (const ut8 *)"\xeb\xee", 2), "jump to the chain");
	mu_assert_true(rz_io_write_at(core->io, 0x1030, (const ut8 *)"\xeb\xfe", 2), "jump to itself");
	mu_assert_true(rz_analysis_noreturn_add(analysis, NULL, 0x1014), "no return");

	mu_assert_false(rz_analysis_noreturn_at(analysis, 0x1010), "jumps are not followed by default");
	rz_analysis_set_recursive_noreturn(analysis, true);
	mu_assert_true(rz_analysis_noreturn_at(analysis, 0x1010), "two steps");
	mu_assert_true(rz_analysis_noreturn_at(analysis, 0x1020), "three steps");
	mu_assert_false(rz_analysis_noreturn_at(analysis, 0x1000), "a loop ends");
	mu_assert_false(rz_analysis_noreturn_at(analysis, 0x1030), "a jump to itself ends");
	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_analysis_function_delete_label_by_own_name);
	mu_run_test(test_analysis_noreturn_follows_jumps);
	mu_run_test(test_rz_analysis_function_relocate);
	mu_run_test(test_rz_analysis_function_labels);
	mu_run_test(test_ignore_prefixes);
	mu_run_test(test_remove_rz_prefixes);
	mu_run_test(test_dll_names);
	mu_run_test(test_autonames);
	mu_run_test(test_initial_underscore);
	mu_run_test(test_rz_analysis_function_set_type);
	mu_run_test(test_rz_analysis_function_set_type_str);
	mu_run_test(test_rz_analysis_function_set_cc);
	mu_run_test(test_noreturn_functions_list);
	mu_run_test(test_analysis_function_rename);
	mu_run_test(test_analysis_function_force_rename);
	mu_run_test(test_rz_analysis_function_get_ret_var);
	mu_run_test(test_delta_jmptbl_validates_all_entries);
	mu_run_test(test_analysis_function_split_large_block);
	mu_run_test(test_analysis_function_takeover_references);
	mu_run_test(test_analysis_function_takeover_composite_var);
	mu_run_test(test_analysis_function_rename_without_name);
	mu_run_test(test_analysis_function_rename_before_adding);
	mu_run_test(test_analysis_jmptbl_entry_size);
	mu_run_test(test_analysis_jmptbl_command);
	mu_run_test(test_analysis_jmptbl_count_hint);
	mu_run_test(test_analysis_op_without_operands);
	mu_run_test(test_analysis_function_args_are_stable);
	mu_run_test(test_analysis_function_args_with_missing_register);
	mu_run_test(test_analysis_update_keeps_vars);
	mu_run_test(test_analysis_update_function_without_entry);
	mu_run_test(test_analysis_update_moves_entry);
	mu_run_test(test_analysis_function_zero_area_after_overlap);
	mu_run_test(test_analysis_update_successor_without_block);
	mu_run_test(test_analysis_ops_at_end_of_address_space);
	mu_run_test(test_analysis_interrupted_without_block);
	mu_run_test(test_analysis_interrupted_in_block);
	return tests_passed != tests_run;
}

mu_main(all_tests)
