// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_list.h>
#include <rz_vector.h>
#include <rz_util/rz_serialize.h>
#include <rz_type.h>
#include <rz_util/rz_path.h>
#include "test_config.h"
#include "minunit.h"
#include "test_sdb.h"

Sdb *types_ref_db() {
	Sdb *db = sdb_new0();
	sdb_set(db, "junker", "struct");
	sdb_set(db, "struct.junker", "gillian,seed");
	sdb_set(db, "struct.junker.gillian", "char *,0,0");
	sdb_set(db, "struct.junker.seed", "uint64_t,8,0");
	sdb_set(db, "snatcher", "union");
	sdb_set(db, "union.snatcher", "random,hajile");
	sdb_set(db, "union.snatcher.random", "int,0,0");
	sdb_set(db, "union.snatcher.hajile", "uint32_t,0,0");
	sdb_set(db, "human", "typedef");
	sdb_set(db, "typedef.human", "union snatcher");
	sdb_set(db, "mika", "enum");
	sdb_set(db, "enum.mika", "ELIJAH,MODNAR");
	sdb_set(db, "enum.mika.MODNAR", "0x539");
	sdb_set(db, "enum.mika.ELIJAH", "0x2a");
	sdb_set(db, "enum.mika.0x2a", "ELIJAH");
	sdb_set(db, "enum.mika.0x539", "MODNAR");
	sdb_set(db, "my_sint_t", "type");
	sdb_set(db, "type.my_sint_t", "d");
	sdb_set(db, "type.my_sint_t.size", "32");
	sdb_set(db, "type.my_sint_t.typeclass", "Signed Integral");
	sdb_set(db, "my_float_t", "type");
	sdb_set(db, "type.my_float_t.size", "16");
	sdb_set(db, "type.my_float_t.typeclass", "Floating");
	return db;
}

bool sdb_has_record(Sdb *db, const char *key, const char *value) {
	const char *result = sdb_const_get(db, key);
	if (!result) {
		return false;
	}
	return !strcmp(result, value);
}

bool test_types_save() {
	char *error_msg;
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_cpu(typedb, "x86");
	rz_type_db_set_bits(typedb, 64);
	rz_type_db_set_os(typedb, "linux");
	// Load predefined types
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	// struct.junker
	RzBaseType *type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	type->name = strdup("junker");

	// struct.junker.gillian
	RzTypeStructMember member;
	member.name = strdup("gillian");
	member.offset = 0;
	RzType *mtype = rz_type_parse_string_single(typedb->parser, "char *", &error_msg);
	mu_assert_notnull(mtype, "member type parsing");
	member.type = mtype;
	ut64 gillian_bitsize = rz_type_db_get_bitsize(typedb, mtype);
	mu_assert_eq(gillian_bitsize, 64, "member type size");
	member.size = 0;
	rz_vector_push(&type->struct_data.members, &member);

	// struct.junker.seed
	member.name = strdup("seed");
	member.offset = gillian_bitsize / 8;
	mtype = rz_type_parse_string_single(typedb->parser, "uint64_t", &error_msg);
	mu_assert_notnull(mtype, "member type parsing");
	member.type = mtype;
	mu_assert_eq(rz_type_db_get_bitsize(typedb, mtype), 64, "member type size");
	member.size = 0;
	rz_vector_push(&type->struct_data.members, &member);

	rz_type_db_save_base_type(typedb, type);

	// union.snatcher
	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_UNION);
	type->name = strdup("snatcher");

	// union.snatcher.random
	RzTypeUnionMember mumber;
	mumber.name = strdup("random");
	mumber.offset = 0;
	mtype = rz_type_parse_string_single(typedb->parser, "int", &error_msg);
	mu_assert_notnull(mtype, "\"random\" member type parsing");
	mumber.type = mtype;
	mumber.size = 0;
	rz_vector_push(&type->union_data.members, &mumber);

	// union.snatcher.hajile
	mumber.name = strdup("hajile");
	mumber.offset = 0;
	mtype = rz_type_parse_string_single(typedb->parser, "uint32_t", &error_msg);
	mu_assert_notnull(mtype, "\"hajile\" member type parsing");
	mumber.type = mtype;
	mumber.size = 0;
	rz_vector_push(&type->union_data.members, &mumber);

	rz_type_db_save_base_type(typedb, type);

	// enum
	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ENUM);
	type->name = strdup("mika");

	RzTypeEnumCase cas;
	cas.name = strdup("ELIJAH");
	cas.val = 42;
	rz_vector_push(&type->enum_data.cases, &cas);

	cas.name = strdup("MODNAR");
	cas.val = 1337;
	rz_vector_push(&type->enum_data.cases, &cas);

	rz_type_db_save_base_type(typedb, type);

	// typedef
	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	type->name = strdup("human");
	mtype = rz_type_parse_string_single(typedb->parser, "union snatcher", &error_msg);
	mu_assert_notnull(mtype, "typedef type parsing");
	type->type = mtype;
	rz_type_db_save_base_type(typedb, type);

	// atomic
	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
	type->name = strdup("my_sint_t");
	type->attrs = RZ_TYPE_TYPECLASS_INTEGRAL_SIGNED;
	type->size = 32;
	rz_type_db_save_base_type(typedb, type);
	rz_type_db_format_set(typedb, "my_sint_t", "d");

	type = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
	type->name = strdup("my_float_t");
	type->attrs = RZ_TYPE_TYPECLASS_FLOATING;
	type->size = 16;
	rz_type_db_save_base_type(typedb, type);

	Sdb *db = sdb_new0();
	rz_serialize_types_save(db, typedb);

	mu_assert_true(sdb_has_record(db, "snatcher", "union"), "snatcher union");
	mu_assert_true(sdb_has_record(db, "junker", "struct"), "junker struct");
	mu_assert_true(sdb_has_record(db, "struct.junker.gillian", "char *,0,0"), "junker.gillian");
	mu_assert_true(sdb_has_record(db, "typedef.human", "union snatcher"), "typedef human");
	mu_assert_true(sdb_has_record(db, "union.snatcher.random", "int,0,0"), "snatcher.random");
	mu_assert_true(sdb_has_record(db, "human", "typedef"), "human typedef");
	mu_assert_true(sdb_has_record(db, "struct.junker.seed", "uint64_t,8,0"), "junker.seed");
	mu_assert_true(sdb_has_record(db, "union.snatcher", "random,hajile"), "random,hajile");
	mu_assert_true(sdb_has_record(db, "struct.junker", "gillian,seed"), "gillian,seed");
	mu_assert_true(sdb_has_record(db, "union.snatcher.hajile", "uint32_t,0,0"), "snatcher.hajile");
	mu_assert_true(sdb_has_record(db, "mika", "enum"), "mika enum");
	mu_assert_true(sdb_has_record(db, "enum.mika", "ELIJAH,MODNAR"), "enum.mika");
	mu_assert_true(sdb_has_record(db, "enum.mika.MODNAR", "0x539"), "mika.MODNAR");
	mu_assert_true(sdb_has_record(db, "enum.mika.ELIJAH", "0x2a"), "mika.ELIJAH");
	mu_assert_true(sdb_has_record(db, "enum.mika.0x2a", "ELIJAH"), "mika.0x2a");
	mu_assert_true(sdb_has_record(db, "enum.mika.0x539", "MODNAR"), "mika.0x539");
	mu_assert_true(sdb_has_record(db, "my_sint_t", "type"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_sint_t", "d"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_sint_t.size", "32"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_sint_t.typeclass", "Signed Integral"), "atomic type");
	mu_assert_true(sdb_has_record(db, "my_float_t", "type"), "atomic type");
	mu_assert_null(sdb_get(db, "type.my_float_t"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_float_t.size", "16"), "atomic type");
	mu_assert_true(sdb_has_record(db, "type.my_float_t.typeclass", "Floating"), "atomic type");

	sdb_free(db);
	rz_type_db_free(typedb);
	mu_end;
}

bool test_types_load() {
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_cpu(typedb, "x86");
	rz_type_db_set_bits(typedb, 64);
	rz_type_db_set_os(typedb, "linux");
	// Load predefined types
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	Sdb *db = types_ref_db();
	bool succ = rz_serialize_types_load(db, typedb, NULL);
	sdb_free(db);
	mu_assert("load success", succ);

	// struct
	RzBaseType *type = rz_type_db_get_base_type(typedb, "junker");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_STRUCT, "type kind");
	mu_assert_eq(type->struct_data.members.len, 2, "members count");

	RzTypeStructMember *member = rz_vector_index_ptr(&type->struct_data.members, 0);
	mu_assert_streq(member->name, "gillian", "member name");
	mu_assert_eq(member->offset, 0, "member offset");
	mu_assert_eq(member->type->kind, RZ_TYPE_KIND_POINTER, "member type pointer");
	mu_assert_eq(member->type->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "member type pointer kind");
	mu_assert_streq(member->type->pointer.type->identifier.name, "char", "member type");

	member = rz_vector_index_ptr(&type->struct_data.members, 1);
	mu_assert_streq(member->name, "seed", "member name");
	mu_assert_eq(member->offset, 8, "member offset");
	mu_assert_eq(member->type->kind, RZ_TYPE_KIND_IDENTIFIER, "member type");
	mu_assert_streq(member->type->identifier.name, "uint64_t", "member type");

	// union
	type = rz_type_db_get_base_type(typedb, "snatcher");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_UNION, "type kind");
	mu_assert_eq(type->union_data.members.len, 2, "members count");

	RzTypeUnionMember *mumber = rz_vector_index_ptr(&type->union_data.members, 0);
	mu_assert_streq(mumber->name, "random", "member name");
	mu_assert_eq(mumber->type->kind, RZ_TYPE_KIND_IDENTIFIER, "member type");
	mu_assert_streq(mumber->type->identifier.name, "int", "member type");

	mumber = rz_vector_index_ptr(&type->union_data.members, 1);
	mu_assert_streq(mumber->name, "hajile", "member name");
	mu_assert_eq(mumber->type->kind, RZ_TYPE_KIND_IDENTIFIER, "member type");
	mu_assert_streq(mumber->type->identifier.name, "uint32_t", "member type");

	// enum
	type = rz_type_db_get_base_type(typedb, "mika");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_ENUM, "type kind");
	mu_assert_eq(type->enum_data.cases.len, 2, "cases count");

	RzTypeEnumCase *cas = rz_vector_index_ptr(&type->enum_data.cases, 0);
	mu_assert_streq(cas->name, "ELIJAH", "case name");
	mu_assert_eq(cas->val, 42, "case value");

	cas = rz_vector_index_ptr(&type->enum_data.cases, 1);
	mu_assert_streq(cas->name, "MODNAR", "case name");
	mu_assert_eq(cas->val, 1337, "case value");

	// typedef
	type = rz_type_db_get_base_type(typedb, "human");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_TYPEDEF, "type kind");
	mu_assert_eq(type->type->kind, RZ_TYPE_KIND_IDENTIFIER, "type identifier kind");
	RzBaseType *btype = rz_type_db_get_base_type(typedb, type->type->identifier.name);
	mu_assert_notnull(btype, "get union type");
	mu_assert_eq(btype->kind, RZ_BASE_TYPE_KIND_UNION, "union type kind");

	// atomic
	type = rz_type_db_get_base_type(typedb, "my_sint_t");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_ATOMIC, "type kind");
	mu_assert_eq(type->size, 32, "type size");
	mu_assert_eq(rz_base_type_typeclass(typedb, type), RZ_TYPE_TYPECLASS_INTEGRAL_SIGNED, "type typeclass");

	type = rz_type_db_get_base_type(typedb, "my_float_t");
	mu_assert_notnull(type, "get type");
	mu_assert_eq(type->kind, RZ_BASE_TYPE_KIND_ATOMIC, "type kind");
	mu_assert_eq(type->size, 16, "type size");
	mu_assert_eq(rz_base_type_typeclass(typedb, type), RZ_TYPE_TYPECLASS_FLOATING, "type typeclass");

	rz_type_db_free(typedb);
	mu_end;
}

bool test_types_load_enum_underlying_forward() {
	// Regression test for the PR #6433 review concern: an enum may fix its
	// underlying type ("enum E : T"), serialized as "enum.<name>.@type". Base
	// types are read from the sdb in an arbitrary (hash) order, so T may not have
	// been loaded yet when the enum is deserialized. The underlying type must be
	// kept as a lazily-resolved identifier (not dropped) and must resolve once the
	// referenced type is available.
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_cpu(typedb, "x86");
	rz_type_db_set_bits(typedb, 64);
	rz_type_db_set_os(typedb, "linux");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	Sdb *db = sdb_new0();
	// An enum whose underlying type is a user typedef defined in the same sdb.
	// Whichever of the two records is deserialized first, the underlying type must
	// end up resolved to the typedef's width.
	sdb_set(db, "narciso", "enum");
	sdb_set(db, "enum.narciso", "GILLIAN,JAMIE");
	sdb_set(db, "enum.narciso.GILLIAN", "0x1");
	sdb_set(db, "enum.narciso.JAMIE", "0x2");
	sdb_set(db, "enum.narciso.0x1", "GILLIAN");
	sdb_set(db, "enum.narciso.0x2", "JAMIE");
	sdb_set(db, "enum.narciso.@type", "metal_gear_t");
	sdb_set(db, "metal_gear_t", "typedef");
	sdb_set(db, "typedef.metal_gear_t", "int64_t");
	// An enum whose underlying type is absent from the sdb entirely: the strongest
	// form of "not loaded yet". The underlying must still be kept as an identifier.
	sdb_set(db, "raiden", "enum");
	sdb_set(db, "enum.raiden", "SNAKE");
	sdb_set(db, "enum.raiden.SNAKE", "0x0");
	sdb_set(db, "enum.raiden.0x0", "SNAKE");
	sdb_set(db, "enum.raiden.@type", "ghost_t");

	mu_assert_true(rz_serialize_types_load(db, typedb, NULL), "types load");

	// enum referencing a typedef present in the same sdb: underlying kept and
	// resolved, independent of the deserialization order of the two records.
	RzBaseType *narciso = rz_type_db_get_base_type(typedb, "narciso");
	mu_assert_notnull(narciso, "narciso loaded");
	mu_assert_eq(narciso->kind, RZ_BASE_TYPE_KIND_ENUM, "narciso is an enum");
	mu_assert_notnull(narciso->type, "narciso keeps its underlying type");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, narciso->type), 64, "underlying resolves to 64-bit");
	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, narciso), 64, "enum sized from its underlying type");

	// enum referencing a type that is not in the sdb at all: the underlying type is
	// still kept as an (as-yet-unresolved) identifier, not dropped.
	RzBaseType *raiden = rz_type_db_get_base_type(typedb, "raiden");
	mu_assert_notnull(raiden, "raiden loaded");
	mu_assert_eq(raiden->kind, RZ_BASE_TYPE_KIND_ENUM, "raiden is an enum");
	mu_assert_notnull(raiden->type, "raiden keeps its underlying type even when unresolved");
	mu_assert_eq(raiden->type->kind, RZ_TYPE_KIND_IDENTIFIER, "underlying kept as identifier");
	mu_assert_streq(raiden->type->identifier.name, "ghost_t", "underlying identifier name kept");

	sdb_free(db);
	rz_type_db_free(typedb);
	mu_end;
}

static RzTypeDB *atomic_typedb(void) {
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_bits(typedb, 64);
	rz_type_db_load_sdb_str(typedb,
		"char=type\ntype.char=c\ntype.char.size=8\n"
		"int=type\ntype.int=d\ntype.int.size=32\n");
	return typedb;
}

bool test_callables_save_load(void) {
	RzTypeDB *typedb = atomic_typedb();
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "int kojima(int a, char b, int *c);", &error_msg), 0, "parse");
	RzCallable *callable = rz_type_callable_new("silent");
	callable->noret = true;
	RzCallableArg *arg = RZ_NEW0(RzCallableArg); // the name is optional
	arg->type = rz_type_parse_string_single(typedb->parser, "char", &error_msg);
	rz_pvector_push(callable->args, arg);
	mu_assert_true(rz_type_func_save(typedb, callable), "save callable");

	Sdb *db = sdb_new0();
	rz_serialize_callables_save(db, typedb);
	rz_type_db_free(typedb);
	mu_assert_streq(sdb_const_get(db, "kojima"), "func", "kind");
	mu_assert_streq(sdb_const_get(db, "func.kojima.args"), "0x3", "arguments");
	mu_assert_streq(sdb_const_get(db, "func.kojima.arg.0"), "int,a", "argument 0");
	mu_assert_streq(sdb_const_get(db, "func.kojima.arg.1"), "char,b", "argument 1");
	mu_assert_streq(sdb_const_get(db, "func.kojima.arg.2"), "int *,c", "argument 2");
	mu_assert_streq(sdb_const_get(db, "func.kojima.ret"), "int", "return type");
	mu_assert_streq(sdb_const_get(db, "func.silent.arg.0"), "char", "unnamed argument");
	mu_assert_streq(sdb_const_get(db, "func.silent.noreturn"), "true", "noreturn");

	typedb = atomic_typedb();
	mu_assert_true(rz_serialize_callables_load(db, typedb, NULL), "load");
	sdb_free(db);
	mu_assert_eq(rz_type_func_args_count(typedb, "kojima"), 3, "arguments count");
	mu_assert_streq(rz_type_func_args_name(typedb, "kojima", 1), "b", "argument name");
	mu_assert_eq(rz_type_func_args_type(typedb, "kojima", 2)->kind, RZ_TYPE_KIND_POINTER, "argument type");
	mu_assert_eq(rz_type_func_args_count(typedb, "silent"), 1, "arguments count");
	mu_assert_streq(rz_type_func_args_name(typedb, "silent", 0), "arg0", "automatic name");
	rz_type_db_free(typedb);
	mu_end;
}

bool test_callables_load_function_pointer(void) {
	RzTypeDB *typedb = atomic_typedb();
	mu_assert_true(rz_type_db_load_callables_sdb_str(typedb,
			       "ocelot=func\nfunc.ocelot.args=2\nfunc.ocelot.ret=int\n"
			       "func.ocelot.arg.0=int (*)(int, char),callback\n"
			       "func.ocelot.arg.1=char,x\n"),
		"load");
	mu_assert_eq(rz_type_func_args_count(typedb, "ocelot"), 2, "arguments count");
	mu_assert_streq(rz_type_func_args_name(typedb, "ocelot", 0), "callback", "name after a type with commas");
	mu_assert_streq(rz_type_func_args_name(typedb, "ocelot", 1), "x", "argument name");
	rz_type_db_free(typedb);
	mu_end;
}

bool test_callables_load_replace(void) {
	// The type of the member refers to the stored callable "fn"
	RzTypeDB *typedb = atomic_typedb();
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "struct cb { int (*fn)(int a, char b); };", &error_msg), 0, "parse");
	mu_assert_true(rz_type_db_load_callables_sdb_str(typedb,
			       "fn=func\nfunc.fn.args=1\nfunc.fn.arg.0=char,c\nfunc.fn.ret=char\n"),
		"load");
	mu_assert_eq(rz_type_func_args_count(typedb, "fn"), 1, "arguments count");
	RzBaseType *btype = rz_type_db_get_struct(typedb, "cb");
	mu_assert_notnull(btype, "struct");
	RzTypeStructMember *member = rz_vector_index_ptr(&btype->struct_data.members, 0);
	char *str = rz_type_as_string(typedb, member->type);
	mu_assert_streq_free(str, "char (*fn)(char c)", "function pointer");
	rz_type_db_free(typedb);
	mu_end;
}

bool test_callables_load_duplicate(void) {
	// A damaged file can have the same key twice
	const char *path = ".tmp_callables_duplicate.sdb";
	Sdb *db = sdb_new(NULL, path, 0);
	mu_assert_true(sdb_disk_create(db), "create file");
	const char *names[] = { "first", "first", "second" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		sdb_disk_insert(db, names[i], "func");
	}
	sdb_disk_insert(db, "func.first.args", "1");
	sdb_disk_insert(db, "func.first.arg.0", "int *,x");
	sdb_disk_insert(db, "func.second.ret", "int *");
	mu_assert_true(sdb_disk_finish(db), "finish file");
	sdb_free(db);

	RzTypeDB *typedb = atomic_typedb();
	bool loaded = rz_type_db_load_callables_sdb(typedb, path);
	rz_file_rm(path);
	mu_assert_true(loaded, "load");
	mu_assert_eq(rz_type_func_args_count(typedb, "first"), 1, "arguments count");
	char *str = rz_type_as_string(typedb, rz_type_func_ret(typedb, "second"));
	mu_assert_streq_free(str, "int *", "return type after a duplicate");
	rz_type_db_free(typedb);
	mu_end;
}

bool test_types_save_load_values(void) {
	RzTypeDB *typedb = atomic_typedb();
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb,
			     "enum liquid { MINUS = -1, HIGH = 0x8000000000000001, na$ke = 3 };"
			     "struct sol$id { int fir$t; int (*fn)(int a, char b); };"
			     "union solidus { int a$b; };",
			     &error_msg),
		0, "parse");
	RzBaseType *btype = rz_type_db_get_struct(typedb, "sol$id");
	mu_assert_notnull(btype, "struct");
	RzTypeStructMember *member = rz_vector_index_ptr(&btype->struct_data.members, 1);
	member->offset = 8;

	Sdb *db = sdb_new0();
	rz_serialize_types_save(db, typedb);
	rz_type_db_free(typedb);
	mu_assert_streq(sdb_const_get(db, "enum.liquid.MINUS"), "0xffffffffffffffff", "negative value");
	typedb = atomic_typedb();
	mu_assert_true(rz_serialize_types_load(db, typedb, NULL), "load");
	sdb_free(db);

	btype = rz_type_db_get_enum(typedb, "liquid");
	mu_assert_notnull(btype, "enum with sanitized keys");
	mu_assert_eq(btype->enum_data.cases.len, 3, "cases");
	RzTypeEnumCase *cas = rz_vector_index_ptr(&btype->enum_data.cases, 0);
	mu_assert_eq(cas->val, -1, "negative value");
	cas = rz_vector_index_ptr(&btype->enum_data.cases, 1);
	mu_assert_eq((ut64)cas->val, 0x8000000000000001ULL, "high bit");
	cas = rz_vector_index_ptr(&btype->enum_data.cases, 2);
	mu_assert_streq(cas->name, "na$ke", "original name");
	mu_assert_eq(cas->val, 3, "value");

	btype = rz_type_db_get_struct(typedb, "sol$id");
	mu_assert_notnull(btype, "struct with sanitized keys");
	mu_assert_eq(btype->struct_data.members.len, 2, "members");
	member = rz_vector_index_ptr(&btype->struct_data.members, 0);
	mu_assert_streq(member->name, "fir$t", "original name");
	member = rz_vector_index_ptr(&btype->struct_data.members, 1);
	mu_assert_eq(member->offset, 8, "offset after a type with commas");
	mu_assert_eq(member->size, 0, "not a bitfield");
	mu_assert_notnull(rz_type_db_get_union(typedb, "solidus"), "union with sanitized keys");
	rz_type_db_free(typedb);
	mu_end;
}

bool test_types_load_malformed(void) {
	RzTypeDB *typedb = atomic_typedb();
	// A struct format is owned by the database, a typedef needs a type
	mu_assert_true(rz_type_db_load_sdb_str(typedb,
			       "s=struct\nstruct.s=a\nstruct.s.a=int,0,0\ntype.s=d a\n"
			       "u=union\nunion.u=a\nunion.u.a=int,0,0\ntype.u=0d a\n"
			       "t=typedef\n"
			       "m=struct\nstruct.m=a,b\nstruct.m.a=int,0,0\n"),
		"load");
	mu_assert_streq(rz_type_db_format_get(typedb, "s"), "d a", "struct format");
	mu_assert_streq(rz_type_db_format_get(typedb, "u"), "0d a", "union format");
	mu_assert_null(rz_type_db_get_base_type(typedb, "t"), "typedef without type");
	mu_assert_null(rz_type_db_get_base_type(typedb, "m"), "member without type");
	rz_type_db_free(typedb);
	mu_end;
}

int all_tests() {
	mu_run_test(test_types_save);
	mu_run_test(test_types_load);
	mu_run_test(test_types_load_enum_underlying_forward);
	mu_run_test(test_callables_save_load);
	mu_run_test(test_callables_load_function_pointer);
	mu_run_test(test_callables_load_replace);
	mu_run_test(test_callables_load_duplicate);
	mu_run_test(test_types_save_load_values);
	mu_run_test(test_types_load_malformed);
	return tests_passed != tests_run;
}

mu_main(all_tests)
