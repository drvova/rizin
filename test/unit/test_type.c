// SPDX-FileCopyrightText: 2018 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2020 HoundThe <cgkajm@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_type.h>

#include "test_config.h"
#include "minunit.h"
#include "test_sdb.h"

// types_parser.h only needs the type for prototypes, and tests have no tree_sitter/api.h.
typedef struct TSNode TSNode;
#include "types_parser.h"

static void setup_sdb_for_struct(Sdb *res) {
	// td "struct kappa {int bar;int cow;};"
	sdb_set(res, "kappa", "struct");
	sdb_set(res, "struct.kappa", "bar,cow");
	sdb_set(res, "struct.kappa.bar", "int32_t,0,0");
	sdb_set(res, "struct.kappa.cow", "int32_t,4,0");

	sdb_set(res, "lappa", "struct");
	sdb_set(res, "struct.lappa", "bar,cow");
	sdb_set(res, "struct.lappa.bar", "int32_t,0,0");
	sdb_set(res, "struct.lappa.cow", "struct kappa,4,0");
}

static void setup_sdb_for_union(Sdb *res) {
	// td "union kappa {int bar;int cow;};"
	sdb_set(res, "kappa", "union");
	sdb_set(res, "union.kappa", "bar,cow");
	sdb_set(res, "union.kappa.bar", "int32_t,0,0");
	sdb_set(res, "union.kappa.cow", "int32_t,0,0");

	sdb_set(res, "lappa", "union");
	sdb_set(res, "union.lappa", "bar,cow");
	sdb_set(res, "union.lappa.bar", "int32_t,0,0");
	sdb_set(res, "union.lappa.cow", "union kappa,0,0");
}

static void setup_sdb_for_enum(Sdb *res) {
	// td "enum foo { firstCase=1, secondCase=2,};"
	sdb_set(res, "foo", "enum");
	sdb_set(res, "enum.foo", "firstCase,secondCase");
	sdb_set(res, "enum.foo.firstCase", "0x1");
	sdb_set(res, "enum.foo.secondCase", "0x2");
	sdb_set(res, "enum.foo.0x1", "firstCase");
	sdb_set(res, "enum.foo.0x2", "secondCase");
}

static void setup_sdb_for_typedef(Sdb *res) {
	// td "typedef char *string;"
	sdb_set(res, "string", "typedef");
	sdb_set(res, "typedef.string", "char *");
}

static void setup_sdb_for_atomic(Sdb *res) {
	sdb_set(res, "char", "type");
	sdb_set(res, "type.char.size", "8");
	sdb_set(res, "type.char", "c");
}

static void setup_sdb_for_not_found(Sdb *res) {
	// malformed type states
	sdb_set(res, "foo", "enum");
	sdb_set(res, "bar", "struct");
	sdb_set(res, "quax", "union");
	sdb_set(res, "enum.foo", "aa,bb");
	sdb_set(res, "struct.bar", "cc,dd");
	sdb_set(res, "union.quax", "ee,ff");

	sdb_set(res, "omega", "struct");
	sdb_set(res, "struct.omega", "ee,ff,gg");
	sdb_set(res, "struct.omega.ee", "0,1");
	sdb_set(res, "struct.omega.ff", "");
}

static bool test_types_get_base_type_struct(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");

	Sdb *sdb = sdb_new0();
	setup_sdb_for_struct(sdb);
	rz_serialize_types_load(sdb, typedb, NULL);
	sdb_free(sdb);

	RzBaseType *base = rz_type_db_get_base_type(typedb, "kappa");
	mu_assert_notnull(base, "Couldn't create get base type of struct \"kappa\"");

	mu_assert_eq(RZ_BASE_TYPE_KIND_STRUCT, base->kind, "Wrong base type");
	mu_assert_streq(base->name, "kappa", "type name");

	RzTypeStructMember *member;

	member = rz_vector_index_ptr(&base->struct_data.members, 0);
	mu_assert_eq(member->offset, 0, "Incorrect offset for struct member");
	mu_assert_true(rz_type_atomic_str_eq(typedb, member->type, "int32_t"), "Incorrect type for struct member");
	mu_assert_streq(member->name, "bar", "Incorrect name for struct member");

	member = rz_vector_index_ptr(&base->struct_data.members, 1);
	mu_assert_eq(member->offset, 4, "Incorrect offset for struct member");
	mu_assert_true(rz_type_atomic_str_eq(typedb, member->type, "int32_t"), "Incorrect type for struct member");
	mu_assert_streq(member->name, "cow", "Incorrect name for struct member");

	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base), "struct kappa { int32_t bar; int32_t cow; }", "Incorrect conversion of struct to string");

	RzBaseType *base2 = rz_type_db_get_base_type(typedb, "lappa");
	mu_assert_notnull(base2, "Couldn't create get base type of struct \"lappa\"");

	mu_assert_eq(RZ_BASE_TYPE_KIND_STRUCT, base2->kind, "Wrong base type");
	mu_assert_streq(base2->name, "lappa", "type name");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base2), "struct lappa { int32_t bar; struct kappa cow; }", "Incorrect conversion of struct to string");

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_types_get_base_type_union(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");

	Sdb *sdb = sdb_new0();
	setup_sdb_for_union(sdb);
	rz_serialize_types_load(sdb, typedb, NULL);
	sdb_free(sdb);

	RzBaseType *base = rz_type_db_get_base_type(typedb, "kappa");
	mu_assert_notnull(base, "Couldn't create get base type of union \"kappa\"");

	mu_assert_eq(RZ_BASE_TYPE_KIND_UNION, base->kind, "Wrong base type");
	mu_assert_streq(base->name, "kappa", "type name");

	RzTypeUnionMember *member;

	member = rz_vector_index_ptr(&base->union_data.members, 0);
	mu_assert_true(rz_type_atomic_str_eq(typedb, member->type, "int32_t"), "Incorrect type for union member");
	mu_assert_streq(member->name, "bar", "Incorrect name for union member");

	member = rz_vector_index_ptr(&base->union_data.members, 1);
	mu_assert_true(rz_type_atomic_str_eq(typedb, member->type, "int32_t"), "Incorrect type for union member");
	mu_assert_streq(member->name, "cow", "Incorrect name for union member");

	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base), "union kappa { int32_t bar; int32_t cow; }", "Incorrect conversion of union to string");

	RzBaseType *base2 = rz_type_db_get_base_type(typedb, "lappa");
	mu_assert_notnull(base2, "Couldn't create get base type of union \"lappa\"");
	mu_assert_eq(RZ_BASE_TYPE_KIND_UNION, base2->kind, "Wrong base type");
	mu_assert_streq(base2->name, "lappa", "type name");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base2), "union lappa { int32_t bar; union kappa cow; }", "Incorrect conversion of union to string");

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_types_get_base_type_enum(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");

	Sdb *sdb = sdb_new0();
	setup_sdb_for_enum(sdb);
	rz_serialize_types_load(sdb, typedb, NULL);
	sdb_free(sdb);

	RzBaseType *base = rz_type_db_get_base_type(typedb, "foo");
	mu_assert_notnull(base, "Couldn't create get base type of enum \"foo\"");

	mu_assert_eq(RZ_BASE_TYPE_KIND_ENUM, base->kind, "Wrong base type");
	mu_assert_streq(base->name, "foo", "type name");

	RzTypeEnumCase *cas = rz_vector_index_ptr(&base->enum_data.cases, 0);
	mu_assert_eq(cas->val, 1, "Incorrect value for enum case");
	mu_assert_streq(cas->name, "firstCase", "Incorrect name for enum case");

	cas = rz_vector_index_ptr(&base->enum_data.cases, 1);
	mu_assert_eq(cas->val, 2, "Incorrect value for enum case");
	mu_assert_streq(cas->name, "secondCase", "Incorrect name for enum case");

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_types_get_base_type_typedef(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");

	Sdb *sdb = sdb_new0();
	setup_sdb_for_typedef(sdb);
	rz_serialize_types_load(sdb, typedb, NULL);
	sdb_free(sdb);

	RzBaseType *base = rz_type_db_get_base_type(typedb, "string");
	mu_assert_notnull(base, "Couldn't create get base type of typedef \"string\"");

	mu_assert_eq(RZ_BASE_TYPE_KIND_TYPEDEF, base->kind, "Wrong base type");
	mu_assert_streq(base->name, "string", "type name");
	mu_assert_eq(base->type->kind, RZ_TYPE_KIND_POINTER, "typedefd type");
	mu_assert_false(base->type->pointer.is_const, "typedefd type");
	mu_assert_true(rz_type_atomic_str_eq(typedb, base->type->pointer.type, "char"), "typedefd type");

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_types_get_base_type_atomic(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");

	Sdb *sdb = sdb_new0();
	setup_sdb_for_atomic(sdb);
	rz_serialize_types_load(sdb, typedb, NULL);
	sdb_free(sdb);

	RzBaseType *base = rz_type_db_get_base_type(typedb, "char");
	mu_assert_notnull(base, "Couldn't create get base type of atomic type \"char\"");

	mu_assert_eq(RZ_BASE_TYPE_KIND_ATOMIC, base->kind, "Wrong base type");
	mu_assert_streq(base->name, "char", "type name");
	mu_assert_eq(base->size, 8, "atomic type size");

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_types_get_base_type_not_found(void) {
	RzTypeDB *typedb = rz_type_db_new();

	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");

	Sdb *sdb = sdb_new0();
	setup_sdb_for_not_found(sdb);
	rz_serialize_types_load(sdb, typedb, NULL);
	sdb_free(sdb);

	RzBaseType *base = rz_type_db_get_base_type(typedb, "non_existant23321312___");
	mu_assert_null(base, "Should find nothing");
	base = rz_type_db_get_base_type(typedb, "foo");
	mu_assert_null(base, "Should find nothing");
	base = rz_type_db_get_base_type(typedb, "bar");
	mu_assert_null(base, "Should find nothing");
	base = rz_type_db_get_base_type(typedb, "quax");
	mu_assert_null(base, "Should find nothing");
	base = rz_type_db_get_base_type(typedb, "omega");
	mu_assert_null(base, "Should find nothing");

	rz_type_db_free(typedb);
	mu_end;
}

static void setup_sdb_for_base_types_all(Sdb *res) {
	// td "struct kappa {int bar;int cow;};"
	sdb_set(res, "kappa", "struct");
	sdb_set(res, "struct.kappa", "bar,cow");
	sdb_set(res, "struct.kappa.bar", "int32_t,0,0");
	sdb_set(res, "struct.kappa.cow", "int32_t,4,0");
	// td "struct theta {long foo;double *bar[5];};"
	sdb_set(res, "theta", "struct");
	sdb_set(res, "struct.theta", "foo,bar");
	sdb_set(res, "struct.theta.foo", "int64_t,0,0");
	sdb_set(res, "struct.theta.bar", "double *,8,5");
	// td "union omega {int bar;int cow;};"
	sdb_set(res, "omega", "union");
	sdb_set(res, "union.omega", "bar,cow");
	sdb_set(res, "union.omega.bar", "int32_t,0,0");
	sdb_set(res, "union.omega.cow", "int32_t,0,0");
	// td "union omicron {char foo;float bar;};"
	sdb_set(res, "omicron", "union");
	sdb_set(res, "union.omicron", "foo,bar");
	sdb_set(res, "union.omicron.bar", "float,0,0");
	sdb_set(res, "union.omicron.foo", "char,0,0");
	// td "enum foo { firstCase=1, secondCase=2,};"
	sdb_set(res, "foo", "enum");
	sdb_set(res, "enum.foo", "firstCase,secondCase");
	sdb_set(res, "enum.foo.firstCase", "0x1");
	sdb_set(res, "enum.foo.secondCase", "0x2");
	sdb_set(res, "enum.foo.0x1", "firstCase");
	sdb_set(res, "enum.foo.0x2", "secondCase");
	// td "enum bla { minusFirstCase=0x100, minusSecondCase=0xf000,};"
	sdb_set(res, "bla", "enum");
	sdb_set(res, "enum.bla", "minusFirstCase,minusSecondCase");
	sdb_set(res, "enum.bla.minusFirstCase", "0x100");
	sdb_set(res, "enum.bla.minusSecondCase", "0xf000");
	sdb_set(res, "enum.bla.0x100", "minusFirstCase");
	sdb_set(res, "enum.bla.0xf000", "minusSecondCase");
	// td typedef char *string;
	sdb_set(res, "char", "type");
	sdb_set(res, "type.char.size", "8");
	sdb_set(res, "type.char", "c");
	sdb_set(res, "string", "typedef");
	sdb_set(res, "typedef.string", "char *");
}

// RzBaseType name comparator
static int basetypenamecmp(const void *a, const void *b, void *user) {
	const char *name = (const char *)a;
	const RzBaseType *btype = (const RzBaseType *)b;
	return !(btype->name && !strcmp(name, btype->name));
}

static bool typelist_has(RzList *types, const char *name) {
	return (rz_list_find(types, name, basetypenamecmp, NULL) != NULL);
}

static bool test_types_get_base_types(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");

	Sdb *sdb = sdb_new0();
	setup_sdb_for_base_types_all(sdb);
	rz_serialize_types_load(sdb, typedb, NULL);
	sdb_free(sdb);

	RzList *types = rz_type_db_get_base_types(typedb);
	mu_assert_notnull(types, "Couldn't get list of all base types");
	// Additional are `char`, `int32_t`, `int` as a target for `string` typedef
	mu_assert_eq(rz_list_length(types), 12, "get all base types");
	mu_assert_true(typelist_has(types, "kappa"), "has kappa");
	mu_assert_true(typelist_has(types, "theta"), "has theta");
	mu_assert_true(typelist_has(types, "omega"), "has omega");
	mu_assert_true(typelist_has(types, "omicron"), "has omicron");
	mu_assert_true(typelist_has(types, "foo"), "has foo");
	mu_assert_true(typelist_has(types, "bla"), "has bla");
	mu_assert_true(typelist_has(types, "string"), "has string");

	mu_assert_false(typelist_has(types, "dsgdfg"), "has dsgdfg");

	rz_list_free(types);
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_types_get_base_types_of_kind(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");

	Sdb *sdb = sdb_new0();
	setup_sdb_for_base_types_all(sdb);
	rz_serialize_types_load(sdb, typedb, NULL);
	sdb_free(sdb);

	RzList *structs = rz_type_db_get_base_types_of_kind(typedb, RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_notnull(structs, "Couldn't get list of all struct types");
	mu_assert_eq(rz_list_length(structs), 2, "get all struct types");
	mu_assert_true(typelist_has(structs, "kappa"), "has kappa");
	mu_assert_true(typelist_has(structs, "theta"), "has theta");
	rz_list_free(structs);

	RzList *unions = rz_type_db_get_base_types_of_kind(typedb, RZ_BASE_TYPE_KIND_UNION);
	mu_assert_notnull(unions, "Couldn't get list of all union types");
	mu_assert_eq(rz_list_length(unions), 2, "get all union types");
	mu_assert_true(typelist_has(unions, "omega"), "has omega");
	mu_assert_true(typelist_has(unions, "omicron"), "has omicron");
	rz_list_free(unions);

	RzList *enums = rz_type_db_get_base_types_of_kind(typedb, RZ_BASE_TYPE_KIND_ENUM);
	mu_assert_notnull(enums, "Couldn't get list of all enum types");
	mu_assert_eq(rz_list_length(enums), 2, "get all enum types");
	mu_assert_true(typelist_has(enums, "foo"), "has foo");
	mu_assert_true(typelist_has(enums, "bla"), "has bla");
	rz_list_free(enums);

	RzList *typedefs = rz_type_db_get_base_types_of_kind(typedb, RZ_BASE_TYPE_KIND_TYPEDEF);
	mu_assert_notnull(typedefs, "Couldn't get list of all typedefs");
	mu_assert_eq(rz_list_length(typedefs), 1, "get all typedefs");
	mu_assert_true(typelist_has(typedefs, "string"), "has string");
	rz_list_free(typedefs);

	rz_type_db_free(typedb);
	mu_end;
}

static char *test_enum = "enum BLA { FOO = 0x1, BOO, GOO = 0xFFFF }";
static char *test_enum_output = "enum BLA { FOO = 0x1, BOO = 0x2, GOO = 0xffff }";

static bool test_enum_types(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, test_enum, &error_msg);
	mu_assert_notnull(ttype, "type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_IDENTIFIER, "is identifier");
	mu_assert_false(ttype->identifier.is_const, "identifier not const");
	mu_assert_streq(ttype->identifier.name, "BLA", "BLA enum");

	RzBaseType *base = rz_type_db_get_base_type(typedb, "BLA");
	mu_assert_eq(RZ_BASE_TYPE_KIND_ENUM, base->kind, "not enum");
	mu_assert_streq(base->name, "BLA", "type name");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base), test_enum_output, "enum type as string");

	RzTypeEnumCase *cas;

	cas = rz_vector_index_ptr(&base->enum_data.cases, 0);
	mu_assert_streq(cas->name, "FOO", "Incorrect name for enum case 0");
	mu_assert_eq(cas->val, 1, "Incorrect value for enum case 0");

	cas = rz_vector_index_ptr(&base->enum_data.cases, 1);
	mu_assert_streq(cas->name, "BOO", "Incorrect name for enum case 1");
	mu_assert_eq(cas->val, 2, "Incorrect value for enum case 1");

	cas = rz_vector_index_ptr(&base->enum_data.cases, 2);
	mu_assert_streq(cas->name, "GOO", "Incorrect name for enum case 2");
	mu_assert_eq(cas->val, 0xFFFF, "Incorrect value for enum case 2");

	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, base), 32, "bitsize");

	rz_type_free(ttype);
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_enum_get_bitfield(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	// A flag enum modeled on access(2)'s mode argument, plus a member above bit
	// 32 to exercise 64-bit handling.
	RzBaseType *e = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ENUM);
	mu_assert_notnull(e, "new enum base type");
	e->name = strdup("access_def");
	RzTypeEnumCase cases[] = {
		{ .name = strdup("F_OK"), .val = 0x0 },
		{ .name = strdup("X_OK"), .val = 0x1 },
		{ .name = strdup("W_OK"), .val = 0x2 },
		{ .name = strdup("R_OK"), .val = 0x4 },
		{ .name = strdup("HIGH"), .val = 0x100000000LL },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_vector_push(&e->enum_data.cases, &cases[i]);
	}
	mu_assert_true(rz_type_db_save_base_type(typedb, e), "register enum");

	// The issue #2344 case: access(2) mode 6 == R_OK | W_OK decomposes to the OR
	// of its flag members (bits are visited low-to-high).
	mu_assert_streq_free(rz_type_db_enum_get_bitfield(typedb, "access_def", 6),
		"access_def.W_OK | access_def.R_OK", "OR of two flag members");
	// A single set bit still resolves to that one (qualified) member.
	mu_assert_streq_free(rz_type_db_enum_get_bitfield(typedb, "access_def", 4),
		"access_def.R_OK", "single flag member");
	// 64-bit: a member above bit 32 is matched (regression for the old 32-bit cap).
	mu_assert_streq_free(rz_type_db_enum_get_bitfield(typedb, "access_def", 0x100000004LL),
		"access_def.R_OK | access_def.HIGH", "64-bit flag member");
	// A value with a set bit that has no matching member does not decompose.
	mu_assert_null(rz_type_db_enum_get_bitfield(typedb, "access_def", 8), "no member for bit 3");
	// Zero never decomposes (the exact F_OK=0 case belongs to enum_member_by_val).
	mu_assert_null(rz_type_db_enum_get_bitfield(typedb, "access_def", 0), "zero value");
	// A non-enum type, and an unknown type, both yield NULL.
	mu_assert_null(rz_type_db_enum_get_bitfield(typedb, "int", 6), "non-enum type");
	mu_assert_null(rz_type_db_enum_get_bitfield(typedb, "no_such_type", 6), "unknown type");

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_enum_underlying_type(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	// C23 enum with a fixed underlying type. A single-token primitive type is
	// used here since that is what the bundled grammar revision already parses.
	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, "enum EU : uint64_t { A = 1, B = 2 };", &error_msg);
	mu_assert_notnull(ttype, "enum with underlying type parses");
	mu_assert_null(error_msg, "no parse error");

	RzBaseType *base = rz_type_db_get_base_type(typedb, "EU");
	mu_assert_notnull(base, "EU base type exists");
	mu_assert_eq(RZ_BASE_TYPE_KIND_ENUM, base->kind, "EU is an enum");
	mu_assert_notnull(base->type, "underlying type stored on the base type");
	mu_assert_streq_free(rz_type_as_string(typedb, base->type), "uint64_t", "underlying type is uint64_t");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base), "enum EU : uint64_t { A = 0x1, B = 0x2 }", "enum renders its underlying type");
	// enum_bitsize() now derives the width from the underlying type via
	// rz_type_db_base_get_bitsize(); the concrete value is exercised in the
	// integration tests since this unit harness does not load atomic widths.
	rz_type_free(ttype);

	// A classic enum keeps a NULL underlying type and the default int width
	error_msg = NULL;
	RzType *plain = rz_type_parse_string_single(typedb->parser, "enum EC { X = 7 };", &error_msg);
	mu_assert_notnull(plain, "classic enum parses");
	RzBaseType *bc = rz_type_db_get_base_type(typedb, "EC");
	mu_assert_notnull(bc, "EC base type exists");
	mu_assert_null(bc->type, "classic enum has no underlying type");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, bc), "enum EC { X = 0x7 }", "classic enum renders without an underlying type");
	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, bc), 32, "classic enum defaults to 32 bits");
	rz_type_free(plain);

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_const_types(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	char *error_msg = NULL;
	// Const identifier but not pointer
	RzType *ttype = rz_type_parse_string_single(typedb->parser, "const char*", &error_msg);
	mu_assert_notnull(ttype, "\"const char*\" type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_POINTER, "is pointer");
	mu_assert_false(ttype->pointer.is_const, "pointer not const");
	mu_assert_notnull(ttype->pointer.type, "pointer type is not null");
	mu_assert_true(ttype->pointer.type->kind == RZ_TYPE_KIND_IDENTIFIER, "pointer type is identifier");
	mu_assert_true(ttype->pointer.type->identifier.is_const, "identifer is const");
	rz_type_free(ttype);

	// Const pointer but not identifier
	ttype = rz_type_parse_string_single(typedb->parser, "char* const", &error_msg);
	mu_assert_notnull(ttype, "\"const char*\" type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_POINTER, "is pointer");
	mu_assert_true(ttype->pointer.is_const, "pointer is const");
	mu_assert_notnull(ttype->pointer.type, "pointer type is not null");
	mu_assert_true(ttype->pointer.type->kind == RZ_TYPE_KIND_IDENTIFIER, "pointer type is identifier");
	mu_assert_false(ttype->pointer.type->identifier.is_const, "identifier is not const");
	rz_type_free(ttype);

	// Const pointer and identifier
	ttype = rz_type_parse_string_single(typedb->parser, "const char* const", &error_msg);
	mu_assert_notnull(ttype, "\"const char*\" type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_POINTER, "is pointer");
	mu_assert_true(ttype->pointer.is_const, "pointer is const");
	mu_assert_notnull(ttype->pointer.type, "pointer type is not null");
	mu_assert_true(ttype->pointer.type->kind == RZ_TYPE_KIND_IDENTIFIER, "pointer type is identifier");
	mu_assert_true(ttype->pointer.type->identifier.is_const, "identifier is const");
	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

static char *array = "int a[65][5][0]";
static char *array_exp1 = "int [65][5][0]";
static char *array_ptr = "int * const *a[][][][9]";
static char *array_ptr_exp1 = "int * const *[0][0][0][9]";
static char *array_ptr_exp2 = "int * const *a[0][0][0][9]";
static char *struct_array_ptr = "struct alb { const char *b; int * const *a[][][][9]; }";
static char *struct_array_ptr_exp1 = "struct alb";
static char *struct_array_ptr_exp2 = "struct alb { const char *b; int * const *a[0][0][0][9]; }";
static char *struct_array_ptr_exp3 = "struct alb a";

static bool test_type_as_string(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, array, &error_msg);
	mu_assert_notnull(ttype, "array type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_ARRAY, "is array");

	char *array_str1 = rz_type_as_string(typedb, ttype);
	char *array_str2 = rz_type_declaration_as_string(typedb, ttype);
	char *array_str3 = rz_type_identifier_declaration_as_string(typedb, ttype, "a");
	mu_assert_streq_free(array_str1, array_exp1, "rz_type_as_string");
	mu_assert_streq_free(array_str2, array_exp1, "rz_type_declaration_as_string");
	mu_assert_streq_free(array_str3, array, "rz_type_identifier_declaration_as_string");
	rz_type_free(ttype);

	ttype = rz_type_parse_string_single(typedb->parser, array_ptr, &error_msg);
	mu_assert_notnull(ttype, "array type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_ARRAY, "is array");

	array_str1 = rz_type_as_string(typedb, ttype);
	array_str2 = rz_type_declaration_as_string(typedb, ttype);
	array_str3 = rz_type_identifier_declaration_as_string(typedb, ttype, "a");
	mu_assert_streq_free(array_str1, array_ptr_exp1, "rz_type_as_string");
	mu_assert_streq_free(array_str2, array_ptr_exp1, "rz_type_declaration_as_string");
	mu_assert_streq_free(array_str3, array_ptr_exp2, "rz_type_identifier_declaration_as_string");
	rz_type_free(ttype);

	ttype = rz_type_parse_string_single(typedb->parser, struct_array_ptr, &error_msg);
	mu_assert_notnull(ttype, "struct type parse successfull");

	array_str1 = rz_type_as_string(typedb, ttype);
	array_str2 = rz_type_declaration_as_string(typedb, ttype);
	array_str3 = rz_type_identifier_declaration_as_string(typedb, ttype, "a");
	mu_assert_streq_free(array_str1, struct_array_ptr_exp1, "rz_type_as_string");
	mu_assert_streq_free(array_str2, struct_array_ptr_exp2, "rz_type_declaration_as_string");
	mu_assert_streq_free(array_str3, struct_array_ptr_exp3, "rz_type_identifier_declaration_as_string");
	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

static char *pretty_complex_const_pointer = "const char ** const * const c[4];";
static char *pretty_struct_array_ptr_func_ptr = "struct alb { const char *b; int * const *a[][][][9]; wchar_t (*funk)(int a, const char *b); time_t t; };";
static char *pretty_struct_array_ptr_func_ptr_multiline = "struct alb {\n"
							  "\tconst char *b;\n"
							  "\tint * const *a[][][][9];\n"
							  "\twchar_t (*funk)(int a, const char *b);\n"
							  "\ttime_t t;\n"
							  "} leet;";
static char *pretty_struct_in_struct = "struct joy { int a; char c; struct alb ania; int j; };";
static char *pretty_struct_in_struct_multiline = "struct joy {\n"
						 "\tint a;\n"
						 "\tchar c;\n"
						 "\tstruct alb ania;\n"
						 "\tint j;\n"
						 "} mult;";
static char *pretty_struct_in_struct_multiline_unfold = "struct joy {\n"
							"\tint a;\n"
							"\tchar c;\n"
							"\tstruct alb {\n"
							"\t\tconst char *b;\n"
							"\t\tint * const *a[][][][9];\n"
							"\t\twchar_t (*funk)(int a, const char *b);\n"
							"\t\ttime_t t;\n"
							"\t} ania;\n"
							"\tint j;\n"
							"} multunfold;";
static char *pretty_union_of_struct = "union alpha { struct joy bla; struct { int foo; char bar; } baz; };";
static char *pretty_union_of_struct_multiline1 = "union alpha {\n"
						 "\tstruct joy {\n"
						 "\t\tint a;\n"
						 "\t\tchar c;\n"
						 "\t\tstruct alb ania;\n"
						 "\t\tint j;\n"
						 "\t} bla;\n"
						 "\tstruct {\n"
						 "\t\tint foo;\n"
						 "\t\tchar bar;\n"
						 "\t} baz;\n"
						 "} mult1;";
static char *pretty_union_of_struct_anon_multiline = "union alpha {\n"
						     "\tstruct joy bla;\n"
						     "\tstruct {\n"
						     "\t\tint foo;\n"
						     "\t\tchar bar;\n"
						     "\t} baz;\n"
						     "} anonmult;";
static char *pretty_union_of_struct_max_multiline = "union alpha {\n"
						    "\tstruct joy {\n"
						    "\t\tint a;\n"
						    "\t\tchar c;\n"
						    "\t\tstruct alb {\n"
						    "\t\t\tconst char *b;\n"
						    "\t\t\tint * const *a[][][][9];\n"
						    "\t\t\twchar_t (*funk)(int a, const char *b);\n"
						    "\t\t\ttime_t t;\n"
						    "\t\t} ania;\n"
						    "\t\tint j;\n"
						    "\t} bla;\n"
						    "\tstruct {\n"
						    "\t\tint foo;\n"
						    "\t\tchar bar;\n"
						    "\t} baz;\n"
						    "} maxmult;";
static char *pretty_enum = "enum MCU { IRON = 0x1001, HAWK = 0x337, DOCS = 0x1337, CAPM = 0x2077 };";
static char *pretty_enum_multiline = "enum MCU {\n"
				     "\tIRON = 0x1001,\n"
				     "\tHAWK = 0x337,\n"
				     "\tDOCS = 0x1337,\n"
				     "\tCAPM = 0x2077\n"
				     "} enumult;";
static char *pretty_simple_typedef = "typedef long time_t;";
static char *pretty_nested_callable = "struct xyz { wchar_t (*((***abc)[7][5]))(int foo, const char *bar); } lmn;";

static bool test_type_as_pretty_string(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, pretty_complex_const_pointer, &error_msg);
	mu_assert_notnull(ttype, "complex const pointer type parse unsuccessfull");
	mu_assert_null(error_msg, "parsing errors");
	char *pretty_str = rz_type_as_pretty_string(typedb, ttype, "c", RZ_TYPE_PRINT_NO_OPTS, 1);
	mu_assert_streq(pretty_str, pretty_complex_const_pointer, "complex const pointer type is ugly");
	free(pretty_str);
	rz_type_free(ttype);

	error_msg = NULL;
	ttype = rz_type_parse_string_single(typedb->parser, pretty_struct_array_ptr_func_ptr, &error_msg);
	mu_assert_notnull(ttype, "struct array ptr func ptr type parse unsuccessfull");
	mu_assert_null(error_msg, "parsing errors");
	pretty_str = rz_type_as_pretty_string(typedb, ttype, NULL, RZ_TYPE_PRINT_NO_OPTS, 2); // use unfold level 2 to check whether "over-unfolding" is handled without any problems
	mu_assert_streq(pretty_str, pretty_struct_array_ptr_func_ptr, "struct array ptr func ptr type is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "leet", RZ_TYPE_PRINT_MULTILINE, 1);
	mu_assert_streq(pretty_str, pretty_struct_array_ptr_func_ptr_multiline, "struct array ptr func ptr type multiline is ugly");
	free(pretty_str);
	rz_type_free(ttype);

	error_msg = NULL;
	ttype = rz_type_parse_string_single(typedb->parser, pretty_struct_in_struct, &error_msg);
	mu_assert_notnull(ttype, "struct in struct type parse unsuccessfull");
	mu_assert_null(error_msg, "parsing errors");
	pretty_str = rz_type_as_pretty_string(typedb, ttype, NULL, RZ_TYPE_PRINT_NO_OPTS, 1);
	mu_assert_streq(pretty_str, pretty_struct_in_struct, "struct in struct type is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "mult", RZ_TYPE_PRINT_MULTILINE, 1);
	mu_assert_streq(pretty_str, pretty_struct_in_struct_multiline, "struct in struct type multiline is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "multunfold", RZ_TYPE_PRINT_MULTILINE, 2);
	mu_assert_streq(pretty_str, pretty_struct_in_struct_multiline_unfold, "struct in struct type multiline unfold is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "multunfold", RZ_TYPE_PRINT_MULTILINE, 7);
	mu_assert_streq(pretty_str, pretty_struct_in_struct_multiline_unfold, "struct in struct type multiline 7 unfold is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "multunfold", RZ_TYPE_PRINT_MULTILINE, -1);
	mu_assert_streq(pretty_str, pretty_struct_in_struct_multiline_unfold, "struct in struct type multiline max unfold is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "mult", RZ_TYPE_PRINT_MULTILINE | RZ_TYPE_PRINT_UNFOLD_ANON_ONLY, 5);
	mu_assert_streq(pretty_str, pretty_struct_in_struct_multiline, "struct in struct type multiline anon unfold is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, NULL, RZ_TYPE_PRINT_UNFOLD_ANON_ONLY, -1);
	mu_assert_streq(pretty_str, pretty_struct_in_struct, "struct in struct type anon unfold is ugly");
	free(pretty_str);
	rz_type_free(ttype);

	error_msg = NULL;
	ttype = rz_type_parse_string_single(typedb->parser, pretty_union_of_struct, &error_msg);
	mu_assert_notnull(ttype, "union of struct type parse unsuccessfull");
	mu_assert_null(error_msg, "parsing errors");
	pretty_str = rz_type_as_pretty_string(typedb, ttype, NULL, RZ_TYPE_PRINT_UNFOLD_ANON_ONLY, 2);
	mu_assert_streq(pretty_str, pretty_union_of_struct, "union of struct type is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "mult1", RZ_TYPE_PRINT_MULTILINE, 2);
	mu_assert_streq(pretty_str, pretty_union_of_struct_multiline1, "union of struct type multiline 1 is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "anonmult", RZ_TYPE_PRINT_MULTILINE | RZ_TYPE_PRINT_UNFOLD_ANON_ONLY, 10);
	mu_assert_streq(pretty_str, pretty_union_of_struct_anon_multiline, "union of struct type anon multiline is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "maxmult", RZ_TYPE_PRINT_MULTILINE, -3);
	mu_assert_streq(pretty_str, pretty_union_of_struct_max_multiline, "union of struct type max multiline is ugly");
	free(pretty_str);
	rz_type_free(ttype);

	error_msg = NULL;
	ttype = rz_type_parse_string_single(typedb->parser, pretty_enum, &error_msg);
	mu_assert_notnull(ttype, "enum type parse unsuccessfull");
	mu_assert_null(error_msg, "parsing errors");
	pretty_str = rz_type_as_pretty_string(typedb, ttype, NULL, RZ_TYPE_PRINT_NO_OPTS, 10);
	mu_assert_streq(pretty_str, pretty_enum, "enum type is ugly");
	free(pretty_str);
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "enumult", RZ_TYPE_PRINT_MULTILINE, -2);
	mu_assert_streq(pretty_str, pretty_enum_multiline, "enum type multiline is ugly");
	free(pretty_str);
	rz_type_free(ttype);

	error_msg = NULL;
	ttype = rz_type_parse_string_single(typedb->parser, "time_t;", &error_msg);
	mu_assert_notnull(ttype, "simple typedef type parse unsuccessfull");
	mu_assert_null(error_msg, "parsing errors");
	pretty_str = rz_type_as_pretty_string(typedb, ttype, NULL, RZ_TYPE_PRINT_SHOW_TYPEDEF, 10);
	mu_assert_streq(pretty_str, pretty_simple_typedef, "simple typedef type is ugly");
	free(pretty_str);
	rz_type_free(ttype);

	error_msg = NULL;
	ttype = rz_type_parse_string_single(typedb->parser, "non_t existent;", &error_msg);
	mu_assert_notnull(ttype, "unknown type parse unsuccessfull");
	mu_assert_null(error_msg, "parsing errors");
	pretty_str = rz_type_as_pretty_string(typedb, ttype, NULL, RZ_TYPE_PRINT_SHOW_TYPEDEF, 10);
	mu_assert_streq_free(pretty_str, "unknown_t;", "non-existent type in database");
	pretty_str = rz_type_as_pretty_string(typedb, ttype, NULL, RZ_TYPE_PRINT_SHOW_TYPEDEF | RZ_TYPE_PRINT_ALLOW_NON_EXISTENT_BASE_TYPE, 10);
	mu_assert_streq_free(pretty_str, "non_t;", "non-existent type in database");
	rz_type_free(ttype);

	error_msg = NULL;
	ttype = rz_type_parse_string_single(typedb->parser, pretty_nested_callable, &error_msg);
	mu_assert_notnull(ttype, "nested callable type parse unsuccessful");
	mu_assert_null(error_msg, "parsing errors");
	/* identifier should be ignored. */
	pretty_str = rz_type_as_pretty_string(typedb, ttype, "lmn", RZ_TYPE_PRINT_NO_OPTS, 1);
	mu_assert_streq(pretty_str, pretty_nested_callable, "could not pretty print nested callable type");
	free(pretty_str);
	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_array_types(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");
	rz_type_db_set_bits(typedb, 64);

	char *error_msg = NULL;
	// Zero-sized array
	RzType *ttype = rz_type_parse_string_single(typedb->parser, "int32_t arr[]", &error_msg);
	mu_assert_notnull(ttype, "\"int32 arr[]\" type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_ARRAY, "is array");
	mu_assert_eq(ttype->array.count, 0, "zero-sized array");
	mu_assert_notnull(ttype->array.type, "array type is not null");
	mu_assert_true(ttype->array.type->kind == RZ_TYPE_KIND_IDENTIFIER, "array type is identifier");
	mu_assert_streq("int32_t", ttype->array.type->identifier.name, "identifer is \"int32_t\"");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), 0, "bitsize");
	rz_type_free(ttype);

	// Real-sized array of arrays
	ttype = rz_type_parse_string_single(typedb->parser, "unsigned short [6][7]", &error_msg);
	mu_assert_notnull(ttype, "\"unsigned short arr[6][7]\" type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_ARRAY, "is array");
	mu_assert_eq(ttype->array.count, 6, "6-sized array");
	mu_assert_notnull(ttype->array.type, "array type is not null");
	mu_assert_true(ttype->array.type->kind == RZ_TYPE_KIND_ARRAY, "array type is array");
	mu_assert_eq(ttype->array.type->array.count, 7, "7-sized array");
	mu_assert_notnull(ttype->array.type->array.type, "array's array type is not null");
	mu_assert_true(ttype->array.type->array.type->kind == RZ_TYPE_KIND_IDENTIFIER, "array's array type is identifier");
	mu_assert_streq("unsigned short", ttype->array.type->array.type->identifier.name, "identifer is \"unsigned short\"");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), 6 * 7 * 2 * 8, "bitsize");
	rz_type_free(ttype);

	// Real-sized array of pointers
	ttype = rz_type_parse_string_single(typedb->parser, "float * arr[5]", &error_msg);
	mu_assert_notnull(ttype, "\"float * arr[5]\" type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_ARRAY, "is array");
	mu_assert_eq(ttype->array.count, 5, "real-sized array");
	mu_assert_notnull(ttype->array.type, "array type is not null");
	mu_assert_true(ttype->array.type->kind == RZ_TYPE_KIND_POINTER, "array type is pointer");
	mu_assert_false(ttype->array.type->pointer.is_const, "pointer is not const");
	mu_assert_notnull(ttype->array.type->pointer.type, "pointer type is not null");
	mu_assert_true(ttype->array.type->pointer.type->kind == RZ_TYPE_KIND_IDENTIFIER, "pointer type is identifier");
	mu_assert_false(ttype->array.type->pointer.type->identifier.is_const, "identifer is not const");

	int sz = rz_type_db_get_bitsize(typedb, ttype);
	mu_assert_eq(sz, 8 * 5 * 8, "bitsize");

	mu_assert_streq("float", ttype->array.type->pointer.type->identifier.name, "identifer is \"float\"");
	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_single_typedef_aliases(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	const char *src[] = { "size_t", "uint32_t", "uint64_t", "const size_t" };
	const char *name[] = { "size_t", "uint32_t", "uint64_t", "size_t" };
	const bool cnst[] = { false, false, false, true };
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");
	rz_type_db_set_bits(typedb, 64);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(src); i++) {
		char *error_msg = NULL;
		RzType *ttype = rz_type_parse_string_single(typedb->parser, src[i], &error_msg);
		mu_assert_notnull(ttype, "typedef alias parse successful");
		mu_assert_null(error_msg, "parsing errors");
		mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
		mu_assert_streq(ttype->identifier.name, name[i], "parsed type");
		mu_assert_eq(ttype->identifier.is_const, cnst[i], "parsed const");
		rz_type_free(ttype);
	}

	rz_type_db_free(typedb);
	mu_end;
}

static char *func_ptr_struct = "struct bla { int a; wchar_t (*func)(int a, const char *b); }";
static char *func_double_ptr_struct = "struct blabla { int a; wchar_t (**funk)(int a, const char *b); }";

static bool test_struct_func_types(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");
	rz_type_db_set_bits(typedb, 64);

	char *error_msg = NULL;
	// Sturcture type with a function pointer
	RzType *ttype = rz_type_parse_string_single(typedb->parser, func_ptr_struct, &error_msg);
	mu_assert_notnull(ttype, "type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_IDENTIFIER, "is identifier");
	mu_assert_false(ttype->identifier.is_const, "identifier not const");
	mu_assert_streq(ttype->identifier.name, "bla", "bla struct");

	RzBaseType *base = rz_type_db_get_base_type(typedb, "bla");
	mu_assert_eq(RZ_BASE_TYPE_KIND_STRUCT, base->kind, "not struct");
	mu_assert_streq(base->name, "bla", "type name");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base), func_ptr_struct, "type as string with fcn ptr string");

	RzTypeStructMember *member;

	member = rz_vector_index_ptr(&base->struct_data.members, 0);
	mu_assert_true(rz_type_atomic_str_eq(typedb, member->type, "int"), "Incorrect type for struct member");
	mu_assert_streq(member->name, "a", "Incorrect name for struct member");
	mu_assert_eq(RZ_TYPE_KIND_IDENTIFIER, member->type->kind, "not struct");

	member = rz_vector_index_ptr(&base->struct_data.members, 1);
	mu_assert_streq(member->name, "func", "Incorrect name for struct member");
	mu_assert_eq(RZ_TYPE_KIND_POINTER, member->type->kind, "not function pointer");
	mu_assert_eq(RZ_TYPE_KIND_CALLABLE, member->type->pointer.type->kind, "not function pointer");

	RzCallable *call = member->type->pointer.type->callable;
	mu_assert_streq_free(rz_type_as_string(typedb, call->ret), "wchar_t", "function return type");

	RzCallableArg *arg;
	arg = rz_pvector_at(call->args, 0);
	mu_assert_streq(arg->name, "a", "argument \"a\"");
	mu_assert_streq_free(rz_type_as_string(typedb, arg->type), "int", "argument \"a\" type");

	arg = rz_pvector_at(call->args, 1);
	mu_assert_streq(arg->name, "b", "argument \"b\"");
	mu_assert_streq_free(rz_type_as_string(typedb, arg->type), "const char *", "argument \"b\" type");

	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), (4 + 8) * 8, "bitsize");

	rz_type_free(ttype);

	// Structure type with a pointer to a function pointer
	ttype = rz_type_parse_string_single(typedb->parser, func_double_ptr_struct, &error_msg);
	mu_assert_notnull(ttype, "type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_IDENTIFIER, "is identifier");
	mu_assert_false(ttype->identifier.is_const, "identifier not const");
	mu_assert_streq(ttype->identifier.name, "blabla", "blabla struct");

	base = rz_type_db_get_base_type(typedb, "blabla");
	mu_assert_eq(RZ_BASE_TYPE_KIND_STRUCT, base->kind, "not struct");
	mu_assert_streq(base->name, "blabla", "type name");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base), func_double_ptr_struct, "type as string with fcn ptr string");

	member = rz_vector_index_ptr(&base->struct_data.members, 0);
	mu_assert_true(rz_type_atomic_str_eq(typedb, member->type, "int"), "Incorrect type for struct member");
	mu_assert_streq(member->name, "a", "Incorrect name for struct member");
	mu_assert_eq(RZ_TYPE_KIND_IDENTIFIER, member->type->kind, "not integer");

	member = rz_vector_index_ptr(&base->struct_data.members, 1);
	mu_assert_streq(member->name, "funk", "Incorrect name for struct member");
	mu_assert_eq(RZ_TYPE_KIND_POINTER, member->type->kind, "not function pointer's pointer");
	mu_assert_eq(RZ_TYPE_KIND_POINTER, member->type->pointer.type->kind, "not function pointer's pointer");
	mu_assert_eq(RZ_TYPE_KIND_CALLABLE, member->type->pointer.type->pointer.type->kind, "not function pointer's pointer");

	call = member->type->pointer.type->pointer.type->callable;
	mu_assert_streq_free(rz_type_as_string(typedb, call->ret), "wchar_t", "function return type");

	arg = rz_pvector_at(call->args, 0);
	mu_assert_streq(arg->name, "a", "argument \"a\"");
	mu_assert_streq_free(rz_type_as_string(typedb, arg->type), "int", "argument \"a\" type");

	arg = rz_pvector_at(call->args, 1);
	mu_assert_streq(arg->name, "b", "argument \"b\"");
	mu_assert_streq_free(rz_type_as_string(typedb, arg->type), "const char *", "argument \"b\" type");

	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), (4 + 8) * 8, "bitsize");

	rz_type_free(ttype);
	rz_type_db_free(typedb);
	mu_end;
}

static char *array_struct = "struct albalb { int a[65][5][]; }";
static char *array_struct_test = "struct albalb { int a[65][5][0]; }";
static char *array_ptr_struct = "struct alb { const char *b; int * const *a[][][][9]; }";
static char *array_ptr_struct_test = "struct alb { const char *b; int * const *a[0][0][0][9]; }";

static bool test_struct_array_types(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");
	rz_type_db_set_bits(typedb, 64);

	char *error_msg = NULL;
	// Structure type with a pointer to a function pointer and array
	RzType *ttype = rz_type_parse_string_single(typedb->parser, array_struct, &error_msg);
	mu_assert_notnull(ttype, "type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_IDENTIFIER, "is identifier");
	mu_assert_false(ttype->identifier.is_const, "identifier not const");
	mu_assert_streq(ttype->identifier.name, "albalb", "albalb struct");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), 0, "bitsize");
	rz_type_free(ttype);

	RzBaseType *base = rz_type_db_get_base_type(typedb, "albalb");
	mu_assert_eq(RZ_BASE_TYPE_KIND_STRUCT, base->kind, "not struct");
	mu_assert_streq(base->name, "albalb", "type name");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base), array_struct_test, "type as string with an array");

	RzTypeStructMember *member = rz_vector_index_ptr(&base->struct_data.members, 0);
	mu_assert_streq(member->name, "a", "Incorrect name for struct member");
	mu_assert_eq(RZ_TYPE_KIND_ARRAY, member->type->kind, "not array level 0");
	mu_assert_eq(65, member->type->array.count, "array level 0 size");
	mu_assert_eq(RZ_TYPE_KIND_ARRAY, member->type->array.type->kind, "not array level 1");
	mu_assert_eq(5, member->type->array.type->array.count, "array level 1 size");
	mu_assert_eq(RZ_TYPE_KIND_ARRAY, member->type->array.type->array.type->kind, "not array level 2");
	mu_assert_eq(0, member->type->array.type->array.type->array.count, "array level 2 size");
	mu_assert_eq(RZ_TYPE_KIND_IDENTIFIER, member->type->array.type->array.type->array.type->kind, "not integer");
	mu_assert_true(rz_type_atomic_str_eq(typedb, member->type->array.type->array.type->array.type, "int"), "Incorrect type for struct member");

	// Structure type with a multidimensional array of pointers
	ttype = rz_type_parse_string_single(typedb->parser, array_ptr_struct, &error_msg);
	mu_assert_notnull(ttype, "type parse successfull");
	mu_assert_true(ttype->kind == RZ_TYPE_KIND_IDENTIFIER, "is identifier");
	mu_assert_false(ttype->identifier.is_const, "identifier not const");
	mu_assert_streq(ttype->identifier.name, "alb", "albalb struct");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), 8 * 8, "bitsize");
	rz_type_free(ttype);

	base = rz_type_db_get_base_type(typedb, "alb");
	mu_assert_eq(RZ_BASE_TYPE_KIND_STRUCT, base->kind, "not struct");
	mu_assert_streq(base->name, "alb", "type name");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base), array_ptr_struct_test, "type as string with multidimensional array of pointers");

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_struct_union_bitfield(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");
	rz_type_db_set_bits(typedb, 64);

	char *error_msg = NULL;

	// Struct with C bitfields: the widths must be kept on the members (#1240)
	RzType *ttype = rz_type_parse_string_single(typedb->parser, "struct qwe { int a : 4; int b : 16; int c : 3; };", &error_msg);
	mu_assert_notnull(ttype, "bitfield struct parses");
	mu_assert_null(error_msg, "no parse error");
	mu_assert_streq(ttype->identifier.name, "qwe", "qwe struct");
	rz_type_free(ttype);

	RzBaseType *base = rz_type_db_get_base_type(typedb, "qwe");
	mu_assert_notnull(base, "qwe base type");
	mu_assert_eq(RZ_BASE_TYPE_KIND_STRUCT, base->kind, "not struct");
	mu_assert_eq(3, rz_vector_len(&base->struct_data.members), "three members");
	RzTypeStructMember *sm0 = rz_vector_index_ptr(&base->struct_data.members, 0);
	RzTypeStructMember *sm1 = rz_vector_index_ptr(&base->struct_data.members, 1);
	RzTypeStructMember *sm2 = rz_vector_index_ptr(&base->struct_data.members, 2);
	mu_assert_streq(sm0->name, "a", "struct member 0 name");
	mu_assert_eq(sm0->size, 4, "struct member a bitfield width");
	mu_assert_streq(sm1->name, "b", "struct member 1 name");
	mu_assert_eq(sm1->size, 16, "struct member b bitfield width");
	mu_assert_streq(sm2->name, "c", "struct member 2 name");
	mu_assert_eq(sm2->size, 3, "struct member c bitfield width");
	// the renderer prints the widths back as " : N" (#1240)
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, base),
		"struct qwe { int a : 4; int b : 16; int c : 3; }", "struct bitfields rendered");
	// the pf format uses the packed ":N" bits spec, little-endian order (#314)
	mu_assert_streq_free(rz_base_type_as_format(typedb, base),
		":4<:16<:3< a b c", "struct bitfield pf format (little-endian)");

	// Union with C bitfields
	ttype = rz_type_parse_string_single(typedb->parser, "union uu { int a : 4; int b : 16; };", &error_msg);
	mu_assert_notnull(ttype, "bitfield union parses");
	mu_assert_null(error_msg, "no parse error");
	rz_type_free(ttype);

	base = rz_type_db_get_base_type(typedb, "uu");
	mu_assert_notnull(base, "uu base type");
	mu_assert_eq(RZ_BASE_TYPE_KIND_UNION, base->kind, "not union");
	mu_assert_eq(2, rz_vector_len(&base->union_data.members), "two members");
	RzTypeUnionMember *um0 = rz_vector_index_ptr(&base->union_data.members, 0);
	RzTypeUnionMember *um1 = rz_vector_index_ptr(&base->union_data.members, 1);
	mu_assert_eq(um0->size, 4, "union member a bitfield width");
	mu_assert_eq(um1->size, 16, "union member b bitfield width");
	mu_assert_streq_free(rz_base_type_as_format(typedb, base),
		"0:4<:16< a b", "union bitfield pf format (little-endian)");

	// Regression (#1240): loaders record a member's bitfield width in `size` and
	// leave it 0 for a plain member (e.g. the DWARF reader for "int a"). A size of
	// 0 must render as a plain member, a non-zero size as a bitfield.
	RzBaseType *sr = rz_type_base_type_new(RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_notnull(sr, "new struct base type");
	sr->name = strdup("selfref");
	RzTypeStructMember sm;
	sm.name = strdup("full");
	sm.offset = 0;
	sm.type = rz_type_parse_string_single(typedb->parser, "int", &error_msg);
	mu_assert_notnull(sm.type, "int type parses");
	sm.size = 0; // plain member, as a loader such as DWARF records it
	mu_assert_false(rz_type_struct_member_is_bitfield(&sm), "size 0 is not a bitfield");
	rz_vector_push(&sr->struct_data.members, &sm);
	sm.name = strdup("bits");
	sm.offset = 4;
	sm.type = rz_type_parse_string_single(typedb->parser, "int", &error_msg);
	mu_assert_notnull(sm.type, "int type parses");
	sm.size = 4; // a real bitfield
	mu_assert_true(rz_type_struct_member_is_bitfield(&sm), "non-zero size is a bitfield");
	rz_vector_push(&sr->struct_data.members, &sm);
	mu_assert_true(rz_type_db_save_base_type(typedb, sr), "register selfref");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, sr),
		"struct selfref { int full; int bits : 4; }", "plain member is not a bitfield, narrow member is");
	mu_assert_streq_free(rz_base_type_as_format(typedb, sr),
		"d4:4< full bits", "plain member keeps its normal pf, bitfield uses :N");

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_struct_identifier_without_specifier(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");
	rz_type_db_set_bits(typedb, 64);

	char *error_msg = NULL;
	int r = rz_type_parse_string(typedb, "struct bla { int a; };", &error_msg);
	mu_assert_eq(r, 0, "parse struct definition");

	// After defining a struct `struct bla` we also want to be able to refer to
	// it by just `bla` rather than `struct bla`

	RzType *ttype = rz_type_parse_string_single(typedb->parser, "bla *", &error_msg);
	mu_assert_notnull(ttype, "type parse successfull");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_POINTER, "is pointer");
	mu_assert_notnull(ttype->pointer.type, "pointed type");
	mu_assert_eq(ttype->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "pointing to identifier");
	mu_assert_false(ttype->pointer.type->identifier.is_const, "identifier not const");
	mu_assert_streq(ttype->pointer.type->identifier.name, "bla", "bla struct");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), 8 * 8, "bitsize");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype->pointer.type), 4 * 8, "bitsize of struct");
	ttype->pointer.type->identifier.kind = RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED; // operations should still work without the specifier
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), 8 * 8, "bitsize");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype->pointer.type), 4 * 8, "bitsize of struct");

	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_union_identifier_without_specifier(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");
	rz_type_db_set_bits(typedb, 64);

	char *error_msg = NULL;
	int r = rz_type_parse_string(typedb, "union bla { int a; };", &error_msg);
	mu_assert_eq(r, 0, "parse union definition");

	// After defining a union `union bla` we also want to be able to refer to
	// it by just `bla` rather than `union bla`

	RzType *ttype = rz_type_parse_string_single(typedb->parser, "bla *", &error_msg);
	mu_assert_notnull(ttype, "type parse successfull");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_POINTER, "is pointer");
	mu_assert_notnull(ttype->pointer.type, "pointed type");
	mu_assert_eq(ttype->pointer.type->kind, RZ_TYPE_KIND_IDENTIFIER, "pointing to identifier");
	mu_assert_false(ttype->pointer.type->identifier.is_const, "identifier not const");
	mu_assert_streq(ttype->pointer.type->identifier.name, "bla", "bla union");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), 8 * 8, "bitsize");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype->pointer.type), 4 * 8, "bitsize of struct");
	ttype->pointer.type->identifier.kind = RZ_TYPE_IDENTIFIER_KIND_UNSPECIFIED; // operations should still work without the specifier
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype), 8 * 8, "bitsize");
	mu_assert_eq(rz_type_db_get_bitsize(typedb, ttype->pointer.type), 4 * 8, "bitsize of struct");

	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

static char *edit_array_old = "int a[65][5][0]";
static char *edit_struct_array_ptr_old = "struct alb { const char *b; int * const *a[0][0][0][9]; }";
static char *edit_struct_array_ptr_new = "struct alb { wchar_t * const b; int ***a[8][8][8]; float c; }";

static bool test_edit_types(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	mu_assert_notnull(typedb->types, "Couldn't create new types hashtable");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, edit_array_old, &error_msg);
	mu_assert_notnull(ttype, "array type parse successfull");
	const char *id1 = rz_type_identifier(ttype);
	mu_assert_false(rz_type_db_edit_base_type(typedb, id1, edit_array_old), "edit atomic base type");
	rz_type_free(ttype);

	ttype = rz_type_parse_string_single(typedb->parser, edit_struct_array_ptr_old, &error_msg);
	mu_assert_notnull(ttype, "struct type parse successfull");
	char *struct_str1 = rz_type_declaration_as_string(typedb, ttype);
	mu_assert_streq_free(struct_str1, edit_struct_array_ptr_old, "rz_type_declaration_as_string");
	const char *id2 = rz_type_identifier(ttype);
	mu_assert_true(rz_type_db_edit_base_type(typedb, id2, edit_struct_array_ptr_new), "edit struct base type");
	char *struct_str2 = rz_type_declaration_as_string(typedb, ttype);
	mu_assert_streq_free(struct_str2, edit_struct_array_ptr_new, "rz_type_declaration_as_string (new)");

	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

/* references */
typedef struct {
	const char *name;
	RZ_REF_TYPE;
} TypeTest;

static TypeTest *rz_type_test_new(const char *name) {
	TypeTest *tt = RZ_NEW0(TypeTest);
	if (tt) {
		rz_ref_init(tt);
		tt->name = name;
	}
	return tt;
}

static void rz_type_test_free(TypeTest *tt) {
	tt->name = "";
}

RZ_REF_FUNCTIONS(TypeTest, rz_type_test);

bool test_references(void) {
	TypeTest *tt = rz_type_test_new("foo");
	mu_assert_eq(tt->refcount, 1, "reference count issue");
	rz_type_test_ref(tt);
	mu_assert_eq(tt->refcount, 2, "reference count issue");
	rz_type_test_unref(tt);
	mu_assert_streq(tt->name, "foo", "typetest name should be foo");
	mu_assert_eq(tt->refcount, 1, "reference count issue");
	rz_type_test_unref(tt); // tt becomes invalid
	mu_assert_eq(tt->refcount, 0, "reference count issue");
	mu_assert_streq(tt->name, "", "typetest name should be foo");
	free(tt);
	mu_end;
}

bool test_addr_bits(void) {
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_bits(typedb, 32);
	mu_assert_eq(rz_type_db_pointer_size(typedb), 32, "ptr size");
	rz_type_db_set_bits(typedb, 64);
	mu_assert_eq(rz_type_db_pointer_size(typedb), 64, "ptr size");
	rz_type_db_set_address_bits(typedb, 32); // overrided bits
	mu_assert_eq(rz_type_db_pointer_size(typedb), 32, "ptr size");
	rz_type_db_set_bits(typedb, 16);
	mu_assert_eq(rz_type_db_pointer_size(typedb), 32, "ptr size");
	rz_type_db_free(typedb);
	mu_end;
}

bool test_typedef_loop(void) {
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	// Test typedefs with loops. This makes no sense in practice, but
	// it is hard to guarantee that it will never happen.
	//
	// Test case:
	//
	// La --> Te --> Ra --> Lus
	//        ^               |
	//        |               |
	//        \_______________/

	RzBaseType *btype = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	btype->name = strdup("Lus");
	btype->type = RZ_NEW0(RzType);
	btype->type->kind = RZ_TYPE_KIND_IDENTIFIER;
	btype->type->identifier.name = strdup("Te");
	rz_type_db_save_base_type(typedb, btype);
	RzBaseType *prev = btype;

	btype = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	btype->name = strdup("Ra");
	btype->type = rz_type_identifier_of_base_type(typedb, prev, false);
	rz_type_db_save_base_type(typedb, btype);
	prev = btype;

	btype = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	btype->name = strdup("Te");
	btype->type = rz_type_identifier_of_base_type(typedb, prev, false);
	rz_type_db_save_base_type(typedb, btype);
	prev = btype;

	btype = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	btype->name = strdup("La");
	btype->type = rz_type_identifier_of_base_type(typedb, prev, false);
	rz_type_db_save_base_type(typedb, btype);

	RzType *ttype = rz_type_identifier_of_base_type(typedb, btype, false);
	mu_assert_notnull(ttype, "identifier");

	// -- try all kinds of operations that may have issues with the loop created above

	ut64 sz = rz_type_db_base_get_bitsize(typedb, btype);
	mu_assert_eq(sz, 0, "no size");

	char *str = rz_type_as_pretty_string(typedb, ttype, NULL, RZ_TYPE_PRINT_SHOW_TYPEDEF, -1);
	mu_assert_streq_free(str, "typedef Te La;", "pretty str");

	str = rz_base_type_as_format(typedb, btype);
	mu_assert_streq_free(str, "", "format");

	RzList *paths = rz_type_path_by_offset(typedb, ttype, 0, INT_MAX);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

static void struct_union_add_member(RzTypeDB *typedb, RzBaseType *btype, const char *member_name, RzType *member_type) {
	if (btype->kind == RZ_BASE_TYPE_KIND_STRUCT) {
		RzTypeStructMember *memb = rz_vector_push(&btype->struct_data.members, NULL);
		memb->type = member_type;
		memb->name = strdup(member_name);
		memb->offset = 0;
		memb->size = 0;
	} else { // if (btype->kind == RZ_BASE_TYPE_KIND_UNION)
		RzTypeUnionMember *memb = rz_vector_push(&btype->union_data.members, NULL);
		memb->type = member_type;
		memb->name = strdup(member_name);
		memb->offset = 0;
		memb->size = 0;
	}
}

bool test_struct_union_loop(RzBaseTypeKind kind) {
	mu_assert_true(kind == RZ_BASE_TYPE_KIND_STRUCT || kind == RZ_BASE_TYPE_KIND_UNION, "test param");
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	// Test structs or unions with loops in their members. This makes no sense in practice, but
	// it is hard to guarantee that it will never happen.
	//
	// Test case:
	//
	// La --> Te -typedef+array-> Ra --> Lus
	//        ^                            |
	//        |                            |
	//        \____________________________/

	RzBaseType *la = rz_type_base_type_new(kind);
	la->name = strdup("La");
	rz_type_db_save_base_type(typedb, la);
	RzBaseType *te = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	te->name = strdup("Te");
	te->type = RZ_NEW0(RzType);
	te->type->kind = RZ_TYPE_KIND_ARRAY;
	te->type->array.count = 3;
	te->type->array.type = RZ_NEW0(RzType);
	te->type->array.type->kind = RZ_TYPE_KIND_IDENTIFIER;
	te->type->array.type->identifier.name = strdup("Ra");
	rz_type_db_save_base_type(typedb, te);
	RzBaseType *ra = rz_type_base_type_new(kind);
	ra->name = strdup("Ra");
	rz_type_db_save_base_type(typedb, ra);
	RzBaseType *lus = rz_type_base_type_new(kind);
	lus->name = strdup("Lus");
	rz_type_db_save_base_type(typedb, lus);

	struct_union_add_member(typedb, la, "member", rz_type_identifier_of_base_type_str(typedb, "Te"));
	struct_union_add_member(typedb, ra, "member", rz_type_identifier_of_base_type_str(typedb, "Lus"));
	struct_union_add_member(typedb, lus, "member", rz_type_identifier_of_base_type_str(typedb, "int"));

	// No loop at this point, still ok

	ut64 sz = rz_type_db_base_get_bitsize(typedb, la);
	mu_assert_eq(sz, 3 * 4 * 8, "size");

	// Now close the loop
	struct_union_add_member(typedb, lus, "closure", rz_type_identifier_of_base_type_str(typedb, "Te"));

	// -- try all kinds of operations that may have issues with the loop created above

	sz = rz_type_db_base_get_bitsize(typedb, la);
	// the actual size returned here is less important than the fact that it does not
	// recurse infinitely.
	mu_assert_eq(sz, 3 * 4 * 8, "size");

	rz_type_db_free(typedb);
	mu_end;
}

bool test_path_by_offset_struct(void) {
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	// -- simple

	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, "struct Hello { int a; uint32_t b; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "Hello", "parsed type");

	RzList *paths = rz_type_path_by_offset(typedb, ttype, 0, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	RzTypePath *path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".a", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 2, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 4, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".b", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint32_t", "paths");
	rz_list_free(paths);

	rz_type_free(ttype);

	// -- recursive

	ttype = rz_type_parse_string_single(typedb->parser, "struct World { uint64_t ulu; Hello mulu; int32_t urshak; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "World", "parsed type");

	paths = rz_type_path_by_offset(typedb, ttype, 0, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".ulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint64_t", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 8, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 2, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, ".mulu.a", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 10, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 12, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".mulu.b", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint32_t", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 8, 2);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 2, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, ".mulu.a", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 8, 1);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 8, 0);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	rz_type_free(ttype);

	// -- base type

	RzBaseType *btype = rz_type_db_get_base_type(typedb, "World");
	mu_assert_notnull(btype, "get base type");

	paths = rz_base_type_path_by_offset(typedb, btype, 8, 2);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 2, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, ".mulu.a", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_base_type_path_by_offset(typedb, btype, 8, 1);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	rz_list_free(paths);

	paths = rz_base_type_path_by_offset(typedb, btype, 8, 0);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_path_by_offset_union(void) {
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	// -- simple

	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, "union Card { int fish; uint32_t senf; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "Card", "parsed type");

	RzList *paths = rz_type_path_by_offset(typedb, ttype, 0, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 2, "paths");
	RzTypePath *path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".fish", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, ".senf", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint32_t", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 2, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 4, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	rz_type_free(ttype);

	// -- recursive

	ttype = rz_type_parse_string_single(typedb->parser, "struct Hello { int a; uint32_t b; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "Hello", "parsed type");
	rz_type_free(ttype);
	ttype = rz_type_parse_string_single(typedb->parser, "union World { uint64_t ulu; Hello mulu; int32_t urshak; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "World", "parsed type");

	paths = rz_type_path_by_offset(typedb, ttype, 0, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 4, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".ulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint64_t", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 2);
	mu_assert_streq(path->path, ".mulu.a", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	path = rz_list_get_n(paths, 3);
	mu_assert_streq(path->path, ".urshak", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int32_t", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 8, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 4, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".mulu.b", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint32_t", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 0, 2);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 4, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".ulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint64_t", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 2);
	mu_assert_streq(path->path, ".mulu.a", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	path = rz_list_get_n(paths, 3);
	mu_assert_streq(path->path, ".urshak", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int32_t", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 0, 1);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 3, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".ulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint64_t", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 2);
	mu_assert_streq(path->path, ".urshak", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int32_t", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 0, 0);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	rz_type_free(ttype);

	// -- base type

	RzBaseType *btype = rz_type_db_get_base_type(typedb, "World");
	mu_assert_notnull(btype, "get base type");

	paths = rz_base_type_path_by_offset(typedb, btype, 0, 2);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 4, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".ulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint64_t", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 2);
	mu_assert_streq(path->path, ".mulu.a", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	path = rz_list_get_n(paths, 3);
	mu_assert_streq(path->path, ".urshak", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int32_t", "paths");
	rz_list_free(paths);

	paths = rz_base_type_path_by_offset(typedb, btype, 0, 1);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 3, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".ulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint64_t", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, ".mulu", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 2);
	mu_assert_streq(path->path, ".urshak", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int32_t", "paths");
	rz_list_free(paths);

	paths = rz_base_type_path_by_offset(typedb, btype, 0, 0);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_path_by_offset_array(void) {
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	// -- simple

	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, "int [5]", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_ARRAY, "parsed type");

	RzList *paths = rz_type_path_by_offset(typedb, ttype, 0, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	RzTypePath *path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, "[0]", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 1, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 4, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, "[1]", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 16, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, "[4]", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 19, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 20, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	rz_type_free(ttype);

	// -- recursive

	ttype = rz_type_parse_string_single(typedb->parser, "struct Hello { int a; uint32_t b; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "Hello", "parsed type");
	rz_type_free(ttype);

	ttype = rz_type_parse_string_single(typedb->parser, "Hello [5]", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_ARRAY, "parsed type");

	paths = rz_type_path_by_offset(typedb, ttype, 0, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 2, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, "[0]", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, "[0].a", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 12, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, "[1].b", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint32_t", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 0, 2);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 2, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, "[0]", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	path = rz_list_get_n(paths, 1);
	mu_assert_streq(path->path, "[0].a", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 0, 1);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, "[0]", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "Hello", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 0, 0);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_path_by_offset_typedef(void) {
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, "struct Card { int fish; uint32_t senf; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "Card", "parsed type");

	RzBaseType *btype = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	btype->name = strdup("Alias");
	btype->type = RZ_NEW0(RzType);
	btype->type->kind = RZ_TYPE_KIND_IDENTIFIER;
	btype->type->identifier.name = strdup("Card");
	rz_type_db_save_base_type(typedb, btype);

	RzList *paths = rz_type_path_by_offset(typedb, ttype, 0, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	RzTypePath *path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".fish", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "int", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 1, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 4, 5);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".senf", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint32_t", "paths");
	rz_list_free(paths);

	// Resolving a typedef should not count as a depth step as we
	// can't observe it in the path.
	paths = rz_type_path_by_offset(typedb, ttype, 4, 1);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	path = rz_list_get_n(paths, 0);
	mu_assert_streq(path->path, ".senf", "paths");
	mu_assert_eq(path->typ->kind, RZ_TYPE_KIND_IDENTIFIER, "paths");
	mu_assert_streq(path->typ->identifier.name, "uint32_t", "paths");
	rz_list_free(paths);

	paths = rz_type_path_by_offset(typedb, ttype, 4, 0);
	mu_assert_notnull(paths, "paths");
	mu_assert_eq(rz_list_length(paths), 0, "paths");
	rz_list_free(paths);

	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_offset_by_path_struct(void) {
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	char *error_msg = NULL;
	RzType *ttype = rz_type_parse_string_single(typedb->parser, "struct Hello { int32_t a; uint32_t b; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "Hello", "parsed type");

	RzBaseType *btype = rz_type_get_base_type(typedb, ttype);
	mu_assert_notnull(btype, "btype get successful");
	RzTypeStructMember *memb_it;
	rz_vector_foreach (&btype->struct_data.members, memb_it) {
		if (!strcmp(memb_it->name, "a")) {
			memb_it->offset = 0;
		} else if (!strcmp(memb_it->name, "b")) {
			memb_it->offset = 4;
		}
	}

	long long offset;
	offset = rz_type_offset_by_path(typedb, "Hello.a");
	mu_assert_eq(offset, 0, "offset");
	offset = rz_type_offset_by_path(typedb, "Hello.b");
	mu_assert_eq(offset, 32, "offset");
	rz_type_free(ttype);

	ttype = rz_type_parse_string_single(typedb->parser, "union World { uint64_t ulu; Hello mulu; int32_t urshak; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "World", "parsed type");

	btype = rz_type_get_base_type(typedb, ttype);
	mu_assert_notnull(btype, "btype get successful");

	offset = rz_type_offset_by_path(typedb, "World.ulu");
	mu_assert_eq(offset, 0, "offset");
	offset = rz_type_offset_by_path(typedb, "World.mulu");
	mu_assert_eq(offset, 0, "offset");
	offset = rz_type_offset_by_path(typedb, "World.urshak");
	mu_assert_eq(offset, 0, "offset");

	offset = rz_type_offset_by_path(typedb, "World.mulu.a");
	mu_assert_eq(offset, 0, "offset");
	offset = rz_type_offset_by_path(typedb, "World.mulu.b");
	mu_assert_eq(offset, 32, "offset");
	rz_type_free(ttype);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_offset_by_path_array(void) {
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");
	RzBaseType *btype;
	RzType *ttype;

	char *error_msg = NULL;
	ttype = rz_type_parse_string_single(typedb->parser, "struct Hello { int32_t a; uint32_t b; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "Hello", "parsed type");

	btype = rz_type_get_base_type(typedb, ttype);
	mu_assert_notnull(btype, "btype get successful");
	RzTypeStructMember *memb_it;
	rz_vector_foreach (&btype->struct_data.members, memb_it) {
		if (!strcmp(memb_it->name, "b")) {
			memb_it->offset = 4;
		}
	}
	btype->size = 64;
	rz_type_free(ttype);

	ttype = rz_type_parse_string_single(typedb->parser, "struct HelloWrap { int32_t a; Hello harr[20]; };", &error_msg);
	mu_assert_notnull(ttype, "type parse successful");
	mu_assert_eq(ttype->kind, RZ_TYPE_KIND_IDENTIFIER, "parsed type");
	mu_assert_streq(ttype->identifier.name, "HelloWrap", "parsed type");

	btype = rz_type_get_base_type(typedb, ttype);
	mu_assert_notnull(btype, "btype get successful");
	rz_vector_foreach (&btype->struct_data.members, memb_it) {
		if (!strcmp(memb_it->name, "harr")) {
			memb_it->offset = 4;
		}
	}

	long long offset;
	offset = rz_type_offset_by_path(typedb, "HelloWrap.harr");
	mu_assert_eq(offset, 4 * 8, "offset HelloWrap.harr");

	eprintf("===\n");
	offset = rz_type_offset_by_path(typedb, "HelloWrap.harr[3]");
	mu_assert_eq(offset, 28 * 8, "offset HelloWrap.harr[3]");

	offset = rz_type_offset_by_path(typedb, "HelloWrap.harr[3].a");
	mu_assert_eq(offset, 28 * 8, "offset HelloWrap.harr[3].a");

	offset = rz_type_offset_by_path(typedb, "HelloWrap.harr[3].b");
	mu_assert_eq(offset, 32 * 8, "offset HelloWrap.harr[3].b");
	rz_type_free(ttype);

	rz_type_db_free(typedb);

	mu_end;
}

static RzTypeDB *typedb_from_sdb_str(const char *str) {
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_set_bits(typedb, 64);
	rz_type_db_load_sdb_str(typedb, "int=type\ntype.int=d\ntype.int.size=32\n");
	rz_type_db_load_sdb_str(typedb, str);
	return typedb;
}

bool test_offset_by_path_elements(void) {
	RzTypeDB *typedb = typedb_from_sdb_str(
		"in_ner=struct\nstruct.in_ner=x_,y\nstruct.in_ner.x_=int,0,0\nstruct.in_ner.y=int,4,0\n"
		"s=struct\nstruct.s=ptrs,inners,grid,unknown,tail\n"
		"struct.s.ptrs=int *[4],8,0\n"
		"struct.s.inners=struct in_ner [3],40,0\n"
		"struct.s.grid=int [2][3],64,0\n"
		"struct.s.unknown=nosuch [2],88,0\n"
		"struct.s.tail=int [0],88,0\n");
	mu_assert_eq(rz_type_offset_by_path(typedb, "in_ner.x_"), 0, "underscore");
	mu_assert_eq(rz_type_offset_by_path(typedb, "s.ptrs[2]"), (8 + 2 * 8) * 8, "pointers");
	mu_assert_eq(rz_type_offset_by_path(typedb, "s.inners[2].y"), (40 + 2 * 8 + 4) * 8, "structs");
	mu_assert_eq(rz_type_offset_by_path(typedb, "s.grid[1][2]"), (64 + (3 + 2) * 4) * 8, "two dimensions");
	mu_assert_eq(rz_type_offset_by_path(typedb, "s.grid[1]"), -1, "missing dimension");
	mu_assert_eq(rz_type_offset_by_path(typedb, "s.unknown[1]"), -1, "unknown element type");
	mu_assert_eq(rz_type_offset_by_path(typedb, "s.tail[3]"), (88 + 3 * 4) * 8, "zero-length array");
	mu_assert_eq(rz_type_offset_by_path(typedb, "nosuch.a"), -1, "unknown type");
	rz_type_db_free(typedb);

	// The identifier says struct, but the type is an enum
	typedb = typedb_from_sdb_str("s=struct\nstruct.s=m\nstruct.s.m=struct foo,0,0\n");
	rz_type_db_load_sdb_str(typedb, "foo=enum\nenum.foo=A\nenum.foo.A=0x41414141\n");
	mu_assert_eq(rz_type_offset_by_path(typedb, "s.m.A"), -1, "enum used as struct");
	rz_type_db_free(typedb);
	mu_end;
}

bool test_path_by_offset_loop(void) {
	RzTypeDB *typedb = typedb_from_sdb_str(
		"A=struct\nstruct.A=x,n\nstruct.A.x=struct A,0,0\nstruct.A.n=int,0,0\n"
		"U=union\nunion.U=u,v\nunion.U.u=T,0,0\nunion.U.v=int,0,0\n"
		"T=typedef\ntypedef.T=union U\n");
	RzList *paths = rz_base_type_path_by_offset(typedb, rz_type_db_get_struct(typedb, "A"), 0, INT_MAX);
	mu_assert_notnull(paths, "struct in itself");
	mu_assert_eq(rz_list_length(paths), 1, "paths");
	mu_assert_streq(((RzTypePath *)rz_list_first_val(paths))->path, ".x", "path");
	rz_list_free(paths);
	paths = rz_base_type_path_by_offset(typedb, rz_type_db_get_union(typedb, "U"), 0, INT_MAX);
	mu_assert_notnull(paths, "union in itself");
	mu_assert_eq(rz_list_length(paths), 2, "paths");
	rz_list_free(paths);
	rz_type_db_free(typedb);
	mu_end;
}

bool test_format_typedef_loop(void) {
	RzTypeDB *typedb = typedb_from_sdb_str(
		"A=typedef\ntypedef.A=B\nB=typedef\ntypedef.B=A\n"
		"P=typedef\ntypedef.P=Q *\nQ=typedef\ntypedef.Q=P *\n"
		"S=typedef\ntypedef.S=S *\n"
		"s=struct\nstruct.s=a,p,n\nstruct.s.a=A,0,0\nstruct.s.p=P,8,0\nstruct.s.n=int,16,0\n");
	mu_assert_streq_free(rz_type_format(typedb, "s"), "p**pd (A)a (P)p n", "loops as members");
	mu_assert_streq_free(rz_type_format(typedb, "A"), "", "loop without a pointer");
	mu_assert_streq_free(rz_type_format(typedb, "S"), "*p", "pointer to itself");
	mu_assert_streq_free(rz_type_format(typedb, "P"), "**p", "loop through pointers");
	char *error_msg = NULL;
	RzType *type = rz_type_parse_string_single(typedb->parser, "A", &error_msg);
	mu_assert_notnull(type, "type");
	mu_assert_streq_free(rz_type_as_format(typedb, type), "p", "type of a loop");
	rz_type_free(type);
	rz_type_db_free(typedb);
	mu_end;
}

bool test_format_set_replaces(void) {
	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_format_set(typedb, "fmt", "x4 a");
	rz_type_db_format_set(typedb, "fmt", "d4 b");
	mu_assert_streq(rz_type_db_format_get(typedb, "fmt"), "d4 b", "replaced format");
	rz_type_db_free(typedb);
	mu_end;
}

bool test_callable_unspecified_parameters(void) {
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	RzCallable *callable = NULL;

	callable = rz_type_func_new(typedb, "test_fn", NULL);
	mu_assert_streq_free(rz_type_callable_as_string(typedb, callable), "void test_fn()", "callable as string");
	callable->has_unspecified_parameters = true;
	mu_assert_streq_free(rz_type_callable_as_string(typedb, callable), "void test_fn(...)", "callable with unspecified_parameters as string");

	callable->has_unspecified_parameters = false;
	RzType *type = rz_type_identifier_of_base_type_str(typedb, "void *");
	RzCallableArg *arg = rz_type_callable_arg_new(typedb, "a", type);
	rz_type_callable_arg_add(callable, arg);
	mu_assert_streq_free(rz_type_callable_as_string(typedb, callable), "void test_fn(void * a)", "callable a arg as string");
	callable->has_unspecified_parameters = true;
	mu_assert_streq_free(rz_type_callable_as_string(typedb, callable), "void test_fn(void * a, ...)", "callable with unspecified_parameters and arg as string");

	rz_type_callable_free(callable);
	rz_type_db_free(typedb);
	mu_end;
}

static void arg_suffix_cb(RzStrBuf *sb, const RzCallableArg *arg, void *user) {
	int *calls = user;
	(*calls)++;
	rz_strbuf_appendf(sb, " @ %s", arg->name ? arg->name : "?");
}

bool test_callable_as_string_with_suffix(void) {
	RzTypeDB *typedb = rz_type_db_new();
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	RzCallable *callable = rz_type_func_new(typedb, "f", rz_type_identifier_of_base_type_str(typedb, "int"));
	RzType *type = rz_type_array_of_base_type_str(typedb, "char", 4);
	rz_type_callable_arg_add(callable, rz_type_callable_arg_new(typedb, "a", type));
	type = rz_type_identifier_of_base_type_str(typedb, "void *");
	rz_type_callable_arg_add(callable, rz_type_callable_arg_new(typedb, "p", type));
	callable->has_unspecified_parameters = true;

	int calls = 0;
	mu_assert_streq_free(rz_type_callable_as_string_with_suffix(typedb, callable, arg_suffix_cb, &calls),
		"int f(char a[4] @ a, void * p @ p, ...)", "suffix after each argument, before the varargs");
	mu_assert_eq(calls, 2, "called once per argument");
	mu_assert_streq_free(rz_type_callable_as_string_with_suffix(typedb, callable, NULL, NULL),
		"int f(char a[4], void * p, ...)", "no suffix");
	mu_assert_streq_free(rz_type_callable_as_string(typedb, callable),
		"int f(char a[4], void * p, ...)", "same as without a callback");

	rz_type_callable_free(callable);
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_type_format_to_c_declaration_struct(void) {
	char *s = rz_type_format_to_c_declaration("rgba", "x1x1x1x1 r g b a", NULL);
	mu_assert_streq_free(s,
		"struct rgba {\n\tuint8_t r;\n\tuint8_t g;\n\tuint8_t b;\n\tuint8_t a;\n};",
		"struct from inline pf format");
	mu_end;
}

static bool test_type_format_to_c_declaration_union(void) {
	char *s = rz_type_format_to_c_declaration("onion", "0d4d4d4 a b c", NULL);
	mu_assert_streq_free(s,
		"union onion {\n\tint32_t a;\n\tint32_t b;\n\tint32_t c;\n};",
		"union from leading-0 pf format");
	mu_end;
}

static bool test_type_format_to_c_declaration_pointers_and_strings(void) {
	char *s = rz_type_format_to_c_declaration("ps", "ps ptr str", NULL);
	mu_assert_streq_free(s,
		"struct ps {\n\tvoid *ptr;\n\tchar *str;\n};",
		"pointer and string fields");
	mu_end;
}

static bool test_type_format_to_c_declaration_array(void) {
	char *s = rz_type_format_to_c_declaration("arr", "[4]d4 vals", NULL);
	mu_assert_streq_free(s,
		"struct arr {\n\tint32_t vals[4];\n};",
		"fixed-size array field");
	mu_end;
}

static bool test_type_format_to_c_declaration_invalid(void) {
	char *err = NULL;
	char *s = rz_type_format_to_c_declaration("", "x4 a", &err);
	mu_assert_null(s, "empty name rejected");
	free(err);
	err = NULL;
	s = rz_type_format_to_c_declaration("foo", "", &err);
	mu_assert_null(s, "empty format rejected");
	free(err);
	mu_end;
}

static bool test_type_format_to_c_declaration_registers_base_type(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	char *decl = rz_type_format_to_c_declaration("point", "d4d4 x y", NULL);
	mu_assert_notnull(decl, "converted format to declaration");

	char *error_msg = NULL;
	rz_type_parse_string_stateless(typedb->parser, decl, &error_msg);
	free(decl);

	RzBaseType *base = rz_type_db_get_base_type(typedb, "point");
	mu_assert_notnull(base, "type registered in the database");
	mu_assert_eq(RZ_BASE_TYPE_KIND_STRUCT, base->kind, "registered as struct");
	mu_assert_eq(rz_vector_len(&base->struct_data.members), 2, "two members");

	RzTypeStructMember *m = rz_vector_index_ptr(&base->struct_data.members, 0);
	mu_assert_true(rz_type_atomic_str_eq(typedb, m->type, "int32_t"), "first member type");
	mu_assert_streq(m->name, "x", "first member name");
	m = rz_vector_index_ptr(&base->struct_data.members, 1);
	mu_assert_true(rz_type_atomic_str_eq(typedb, m->type, "int32_t"), "second member type");
	mu_assert_streq(m->name, "y", "second member name");

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_typedef_parse_error_and_multi_declarator(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(typedb, types_dir, "x86", 64, "linux");

	char *error_msg = NULL;
	int r = rz_type_parse_string(typedb, "typedef int my_base_t;\ntypedef my_base_t my_dup_t;\n", &error_msg);
	mu_assert_eq(r, 0, "initial typedefs parsed");
	mu_assert_null(error_msg, "no error on initial typedefs");

	// Duplicate typedef targeting an existing typedef (exercises c_parser_get_typedef + c_parser_new_typedef failure)
	r = rz_type_parse_string(typedb, "typedef my_base_t my_dup_t;\n", &error_msg);
	mu_assert_neq(r, 0, "duplicate typedef should fail");
	free(error_msg);
	error_msg = NULL;

	// Multi-declarator typedef (exercises releasing previous ParserTypePair across iterations)
	r = rz_type_parse_string(typedb, "typedef int my_multi_a, my_multi_b;\n", &error_msg);
	mu_assert_eq(r, 0, "multi-declarator typedef parsed");
	mu_assert_null(error_msg, "no error on multi-declarator typedef");
	mu_assert_notnull(rz_type_db_get_base_type(typedb, "my_multi_a"), "first declarator registered");
	mu_assert_notnull(rz_type_db_get_base_type(typedb, "my_multi_b"), "second declarator registered");

	// Multi-declarator typedef failing on the second declarator (exercises cleanup of last_typedef on error)
	r = rz_type_parse_string(typedb, "typedef int my_multi_c, my_multi_a;\n", &error_msg);
	mu_assert_neq(r, 0, "multi-declarator duplicate typedef should fail");
	free(error_msg);
	error_msg = NULL;

	// Malformed typedef declarator (exercises parse_type_declarator_node failure cleanup)
	r = rz_type_parse_string(typedb, "typedef int my_bad_fn(int)(int);\n", &error_msg);
	mu_assert_neq(r, 0, "malformed typedef declarator should fail");
	free(error_msg);
	error_msg = NULL;

	rz_type_db_free(typedb);
	mu_end;
}

static bool test_c_highlight(void) {
	const char *source = "/* caf\xc3\xa9 */\n"
			     "typedef unsigned long size_t;\n"
			     "struct Point { const char *name; size_t count; int (*callback)(int); };\n"
			     "enum Mode { READ = 1, WRITE = 0x20 };\n"
			     "int process(const struct Point *p);\n";
	RzAnnotatedCode *code = rz_type_c_highlight(source);
	mu_assert_notnull(code, "C annotations");
	mu_assert_streq(code->code, source, "source is preserved");
	const struct {
		const char *text;
		RSyntaxHighlightType type;
	} expected[] = {
		{ "/* caf\xc3\xa9 */", RZ_SYNTAX_HIGHLIGHT_TYPE_COMMENT },
		{ "typedef", RZ_SYNTAX_HIGHLIGHT_TYPE_KEYWORD },
		{ "unsigned long", RZ_SYNTAX_HIGHLIGHT_TYPE_DATATYPE },
		{ "struct", RZ_SYNTAX_HIGHLIGHT_TYPE_KEYWORD },
		{ "const", RZ_SYNTAX_HIGHLIGHT_TYPE_KEYWORD },
		{ "char", RZ_SYNTAX_HIGHLIGHT_TYPE_DATATYPE },
		{ "callback", RZ_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME },
		{ "enum", RZ_SYNTAX_HIGHLIGHT_TYPE_KEYWORD },
		{ "READ", RZ_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE },
		{ "0x20", RZ_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE },
		{ "process", RZ_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(expected); i++) {
		size_t start = strstr(source, expected[i].text) - source;
		size_t end = start + strlen(expected[i].text);
		bool found = false;
		RzCodeAnnotation *annotation;
		rz_vector_foreach (&code->annotations, annotation) {
			if (annotation->start == start && annotation->end == end &&
				annotation->syntax_highlight.type == expected[i].type) {
				found = true;
				break;
			}
		}
		mu_assert_true(found, expected[i].text);
	}
	size_t previous_end = 0;
	RzCodeAnnotation *annotation;
	rz_vector_foreach (&code->annotations, annotation) {
		mu_assert_eq(annotation->type, RZ_CODE_ANNOTATION_TYPE_SYNTAX_HIGHLIGHT, "syntax annotation");
		mu_assert_true(annotation->start >= previous_end, "sorted, non-overlapping spans");
		mu_assert_true(annotation->end > annotation->start, "non-empty span");
		mu_assert_true(annotation->end <= strlen(source), "span within source");
		previous_end = annotation->end;
	}
	rz_annotated_code_free(code);

	const char *fragments[] = { "", " \n", "int *", "struct Broken { int member;", "/* unfinished" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(fragments); i++) {
		code = rz_type_c_highlight(fragments[i]);
		mu_assert_notnull(code, "partial C annotations");
		mu_assert_streq(code->code, fragments[i], "partial source is preserved");
		if (i < 2) {
			mu_assert_true(rz_vector_empty(&code->annotations), "empty source has no highlights");
		}
		rz_annotated_code_free(code);
	}
	mu_end;
}

static bool test_atomic_is_void_typedef(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");
	rz_type_db_init(typedb, TEST_BUILD_TYPES_DIR, "x86", 64, "windows");

	char *err = NULL;
	RzType *t_void = rz_type_parse_string_single(typedb->parser, "void", &err);
	RzType *t_win_void = rz_type_parse_string_single(typedb->parser, "VOID", &err);
	RzType *t_void_ptr = rz_type_parse_string_single(typedb->parser, "void *", &err);
	RzType *t_pvoid = rz_type_parse_string_single(typedb->parser, "PVOID", &err);
	RzType *t_int = rz_type_parse_string_single(typedb->parser, "int", &err);
	RzType *t_unknown = rz_type_parse_string_single(typedb->parser, "UnknownVoidAlias", &err);
	mu_assert_notnull(t_void, "parse void");
	mu_assert_notnull(t_win_void, "parse VOID");
	mu_assert_notnull(t_void_ptr, "parse void *");
	mu_assert_notnull(t_pvoid, "parse PVOID");
	mu_assert_notnull(t_int, "parse int");
	mu_assert_notnull(t_unknown, "parse UnknownVoidAlias");

	// Direct void works with and without typedb
	mu_assert_true(rz_type_atomic_is_void(typedb, t_void), "void is void");
	mu_assert_true(rz_type_atomic_is_void(NULL, t_void), "void is void without typedb");
	// Windows VOID typedef resolves to void when typedb is provided
	mu_assert_true(rz_type_atomic_is_void(typedb, t_win_void), "VOID typedef is void");
	mu_assert_false(rz_type_atomic_is_void(NULL, t_win_void), "VOID without typedb is not void");
	// Pointers to void, non-void types, and unknown identifiers are not atomic void
	mu_assert_false(rz_type_atomic_is_void(typedb, t_void_ptr), "void * is not atomic void");
	mu_assert_false(rz_type_atomic_is_void(typedb, t_pvoid), "PVOID is not atomic void");
	mu_assert_false(rz_type_atomic_is_void(typedb, t_int), "int is not atomic void");
	mu_assert_false(rz_type_atomic_is_void(typedb, t_unknown), "unknown identifier is not void");

	// Cyclic typedef does not infinite-loop and returns false
	RzBaseType *cyc = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	cyc->name = rz_str_dup("VoidCycle");
	cyc->type = RZ_NEW0(RzType);
	cyc->type->kind = RZ_TYPE_KIND_IDENTIFIER;
	cyc->type->identifier.name = rz_str_dup("VoidCycle");
	rz_type_db_save_base_type(typedb, cyc);
	RzType *t_cyc = rz_type_identifier_of_base_type(typedb, cyc, false);
	mu_assert_false(rz_type_atomic_is_void(typedb, t_cyc), "cyclic typedef is not void");

	rz_type_free(t_cyc);
	rz_type_free(t_unknown);
	rz_type_free(t_int);
	rz_type_free(t_pvoid);
	rz_type_free(t_void_ptr);
	rz_type_free(t_win_void);
	rz_type_free(t_void);
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_type_parser_leaks_and_errors(void) {
	// 1. Standalone parser should release its private hash tables on free
	RzTypeParser *standalone = rz_type_parser_new();
	mu_assert_notnull(standalone, "standalone parser created");
	char *errmsg = NULL;
	RzType *standalone_type = rz_type_parse_string_single(standalone, "int *", &errmsg);
	mu_assert_notnull(standalone_type, "standalone parser parses pointer type");
	free(errmsg);
	rz_type_free(standalone_type);
	rz_type_parser_free(standalone);

	// Parser initialized with NULL external tables allocates internal ones and frees them on purge
	RzTypeParser *init_null = rz_type_parser_init(NULL, NULL);
	mu_assert_notnull(init_null, "parser initialized with NULL tables");
	rz_type_parser_free_purge(init_null);

	RzTypeDB *typedb = rz_type_db_new();
	rz_type_db_init(typedb, TEST_BUILD_TYPES_DIR, "x86", 64, "linux");

	// 2. rz_type_parse_reset should keep typedb tables bound instead of allocating orphaned ones
	rz_type_parse_reset(typedb);
	errmsg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "struct ResetS { int x; };", &errmsg), 0, "parse after reset");
	free(errmsg);
	mu_assert_notnull(rz_type_db_get_struct(typedb, "ResetS"), "parsed struct registered in typedb");

	// 3. Function pointers inside structs, unions, and typedefs must not clone orphaned callables
	errmsg = NULL;
	const char *fp_defs =
		"struct FpStruct { int (*cb)(int a, const char *b); };\n"
		"union FpUnion { void (*ucb)(int x); };\n"
		"typedef int (*FpTypedef)(int a, const char *b);\n"
		"typedef struct MultiTdS { char *a; void *b; } MultiTd, *PMultiTd;\n";
	mu_assert_eq(rz_type_parse_string(typedb, fp_defs, &errmsg), 0, "parse function pointer definitions");
	free(errmsg);
	RzBaseType *fp_struct = rz_type_db_get_struct(typedb, "FpStruct");
	mu_assert_notnull(fp_struct, "FpStruct registered");
	mu_assert_notnull(rz_type_db_get_union(typedb, "FpUnion"), "FpUnion registered");
	mu_assert_notnull(rz_type_db_get_typedef(typedb, "FpTypedef"), "FpTypedef registered");
	mu_assert_notnull(rz_type_db_get_typedef(typedb, "MultiTd"), "MultiTd registered");
	mu_assert_notnull(rz_type_db_get_typedef(typedb, "PMultiTd"), "PMultiTd registered");

	RzTypeStructMember *memb = rz_vector_index_ptr(&fp_struct->struct_data.members, 0);
	char *pretty = rz_type_as_pretty_string(typedb, memb->type, memb->name, RZ_TYPE_PRINT_NO_OPTS, 0);
	mu_assert_streq_free(pretty, "int (*cb)(int a, const char *b);", "struct function pointer member pretty print");

	// 4. Multi-declarator typedef resolves each declarator and invalid abstract declarators fail cleanly
	RzBaseType *pmulti = rz_type_db_get_typedef(typedb, "PMultiTd");
	mu_assert_notnull(pmulti, "PMultiTd typedef exists");
	mu_assert_eq(RZ_BASE_TYPE_KIND_TYPEDEF, pmulti->kind, "PMultiTd is typedef");
	mu_assert_streq_free(rz_type_as_string(typedb, pmulti->type), "struct MultiTdS *", "PMultiTd points to MultiTdS");

	// 5. Declaration single parser frees temporary pair/identifiers on both valid and failing paths
	errmsg = NULL;
	RzType *decl_ok = rz_type_parse_string_declaration_single(typedb->parser, "int decl_fn(int a, const char *b);", &errmsg);
	mu_assert_notnull(decl_ok, "valid declaration parsed");
	mu_assert_eq(decl_ok->kind, RZ_TYPE_KIND_CALLABLE, "declaration parsed as callable");
	free(errmsg);
	rz_type_free(decl_ok);

	errmsg = NULL;
	RzType *decl_dup = rz_type_parse_string_declaration_single(typedb->parser, "int decl_fn(int a);", &errmsg);
	mu_assert_null(decl_dup, "duplicate callable declaration fails cleanly");
	free(errmsg);

	errmsg = NULL;
	RzType *decl_bad = rz_type_parse_string_declaration_single(typedb->parser, "int (*decl_bad)(struct );", &errmsg);
	mu_assert_null(decl_bad, "malformed function declarator fails cleanly");
	free(errmsg);

	// 6. Malformed definitions clean up partial parser pairs, identifiers, and base types
	static const char *const bad_inputs[] = {
		"struct BadS { int (*f)(struct ); };",
		"struct BadBit { int (*f)(struct ) : 4; };",
		"union BadU { int (*f)(struct ); };",
		"union BadBit { int (*f)(struct ) : 4; };",
		"union DupU { int a; }; union DupU { int b; };",
		"enum BadE { OK_CASE = 1, 123 };",
		"typedef struct { struct S a : 4; } BadTd;",
		"typedef struct { int a; };",
		"typedef int (*BadTypedef)(struct );",
		"typedef int dup_td; typedef char dup_td;",
		"int bad_decl(struct );",
		"void fn_bad_param(int (*p)(struct ));",
		"int (fn_err(struct ))(int);",
		"int (*(*bad_ptr)(struct ))(int);",
		"int (*bad_arr[2])(struct );",
		"void (*my_signal(int sig))(int);",
		"int (*(*fp)(int a))(int b);",
		"int (*foo(int a))(struct );",
		"void (*(*deep_fn(int a))(int b))(int c);",
		"int fn_unclosed(;",
		"int (__cdecl *bad_cc)(int);",
		"void bad_abs_ptr(int * __unaligned);",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_inputs); i++) {
		errmsg = NULL;
		mu_assert_neq(rz_type_parse_string(typedb, bad_inputs[i], &errmsg), 0, "malformed definition fails");
		free(errmsg);
	}
	mu_assert_false(rz_type_func_exist(typedb, "my_signal"), "failed nested callable does not leak my_signal");
	mu_assert_false(rz_type_func_exist(typedb, "fp"), "failed nested callable does not leak fp");
	mu_assert_false(rz_type_func_exist(typedb, "foo"), "failed nested callable does not leak foo");
	mu_assert_false(rz_type_func_exist(typedb, "deep_fn"), "failed nested callable does not leak deep_fn");

	// Failing nested function declarator must not remove a pre-existing callable with the same name
	errmsg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "int keep_sig(int x);", &errmsg), 0, "register keep_sig");
	free(errmsg);
	RzCallable *keep_sig = rz_type_func_get(typedb, "keep_sig");
	mu_assert_notnull(keep_sig, "keep_sig exists before nested failure");
	errmsg = NULL;
	mu_assert_neq(rz_type_parse_string(typedb, "void (*keep_sig(int sig))(int);", &errmsg), 0,
		"nested declarator colliding with existing callable fails");
	free(errmsg);
	mu_assert_ptreq(rz_type_func_get(typedb, "keep_sig"), keep_sig,
		"pre-existing callable preserved after nested declarator failure");

	errmsg = NULL;
	RzType *partial_anon = rz_type_parse_string_single(typedb->parser, "int (*)(struct )", &errmsg);
	rz_type_free(partial_anon);
	free(errmsg);

	errmsg = NULL;
	RzType *bad_single = rz_type_parse_string_single(typedb->parser, "struct )", &errmsg);
	mu_assert_null(bad_single, "malformed single type fails cleanly");
	mu_assert_notnull(errmsg, "malformed single type sets error message");
	free(errmsg);

	rz_type_db_free(typedb);
	mu_end;
}

static const char *basic_types =
	"int=type\n"
	"type.int=d\n"
	"type.int.size=32\n"
	"type.int.typeclass=Signed Integral\n"
	"uint32_t=type\n"
	"type.uint32_t=u\n"
	"type.uint32_t.size=32\n"
	"type.uint32_t.typeclass=Unsigned Integral\n"
	"unsized=type\n"
	"type.unsized.typeclass=Signed Integral\n"
	"float=type\n"
	"type.float.size=32\n"
	"type.float.typeclass=Floating\n";

static bool test_types_containing_themselves(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_true(rz_type_db_load_sdb_str(typedb, basic_types), "load basic types");
	mu_assert_true(rz_type_db_load_sdb_str(typedb,
			       "S=struct\nstruct.S=x,y\nstruct.S.x=struct S,0,0\nstruct.S.y=int,0,0\n"
			       "U=union\nunion.U=v\nunion.U.v=struct V,0,0\n"
			       "V=struct\nstruct.V=u,u2\nstruct.V.u=union U,0,0\nstruct.V.u2=union U,0,0\n"
			       "E=enum\nenum.E=a\nenum.E.a=0x1\nenum.E.0x1=a\nenum.E.@type=enum E\n"
			       "F=enum\nenum.F=b\nenum.F.b=0x1\nenum.F.0x1=b\nenum.F.@type=G\n"
			       "G=typedef\ntypedef.G=enum F\n"
			       "H=typedef\ntypedef.H=H[3]\n"
			       "I=typedef\ntypedef.I=struct S[2]\n"),
		"load recursive types");
	static const struct {
		const char *name;
		int unfold_level;
		const char *expect;
	} cases[] = {
		{ "S", -1, "struct S { struct S x; int y; };" },
		{ "S", 3, "struct S { struct S x; int y; };" },
		{ "S", 0, "struct S;" },
		{ "U", -1, "union U { struct V { union U u; union U u2; } v; };" },
		{ "V", -1, "struct V { union U { struct V v; } u; union U { struct V v; } u2; };" },
		{ "E", -1, "enum E : enum E { a = 0x1 };" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzBaseType *btype = rz_type_db_get_base_type(typedb, cases[i].name);
		mu_assert_notnull(btype, "base type");
		char *str = rz_type_db_base_type_as_pretty_string(typedb, btype, RZ_TYPE_PRINT_NO_OPTS, cases[i].unfold_level);
		mu_assert_streq_free(str, cases[i].expect, "recursive type");
	}
	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, rz_type_db_get_base_type(typedb, "E")), 0, "size of enum of itself");
	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, rz_type_db_get_base_type(typedb, "F")), 0, "size of enum of typedef of itself");
	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, rz_type_db_get_base_type(typedb, "G")), 0, "size of typedef of enum of itself");
	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, rz_type_db_get_base_type(typedb, "H")), 0, "size of typedef of array of itself");
	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, rz_type_db_get_base_type(typedb, "I")), 64, "size of typedef of array");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_size_of_nested_unions(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_true(rz_type_db_load_sdb_str(typedb, basic_types), "load basic types");
	// The time must not double with every level
	const int levels = 64;
	char name[16];
	for (int i = 0; i < levels; i++) {
		RzBaseType *btype = rz_type_base_type_new(RZ_BASE_TYPE_KIND_UNION);
		btype->name = rz_str_newf("U%d", i);
		RzTypeUnionMember member = { .name = rz_str_dup("a") };
		member.type = rz_type_identifier_of_base_type_str(typedb, i ? rz_strf(name, "U%d", i - 1) : "int");
		rz_vector_push(&btype->union_data.members, &member);
		mu_assert_true(rz_type_db_save_base_type(typedb, btype), "save");
	}
	RzBaseType *outer = rz_type_db_get_base_type(typedb, rz_strf(name, "U%d", levels - 1));
	mu_assert_eq(rz_type_db_base_get_bitsize(typedb, outer), 32, "size of the innermost member");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_unwrap_typedef_without_type(void) {
	RzTypeDB *typedb = rz_type_db_new();
	RzBaseType *inner = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	inner->name = rz_str_dup("inner");
	RzBaseType *outer = rz_type_base_type_new(RZ_BASE_TYPE_KIND_TYPEDEF);
	outer->name = rz_str_dup("outer");
	outer->type = rz_type_identifier_of_base_type(typedb, inner, false);
	mu_assert_true(rz_type_db_save_base_type(typedb, inner), "save inner");
	mu_assert_true(rz_type_db_save_base_type(typedb, outer), "save outer");
	mu_assert_null(rz_type_db_base_type_unwrap_typedef(typedb, outer), "no type at the end");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_edit_types_restores_on_late_error(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_true(rz_type_db_load_sdb_str(typedb, basic_types), "load basic types");
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "struct foo { int a; int b; };", &error_msg), 0, "parse struct");
	RzBaseType *original = rz_type_db_get_base_type(typedb, "foo");
	mu_assert_notnull(original, "original type");
	// The new definition is stored before the parser finds the error
	mu_assert_false(rz_type_db_edit_base_type(typedb, "foo", "struct foo { int c; }; struct ) {"), "edit fails");
	mu_assert_ptreq(rz_type_db_get_base_type(typedb, "foo"), original, "original type is restored");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, original), "struct foo { int a; int b; }", "original members");
	mu_assert_true(rz_type_db_edit_base_type(typedb, "foo", "struct foo { int c; };"), "edit succeeds");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, rz_type_db_get_base_type(typedb, "foo")),
		"struct foo { int c; }", "new members");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_rename_base_type(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_true(rz_type_db_load_sdb_str(typedb, basic_types), "load basic types");
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "struct foo { struct foo *next; int b; }; int use(struct foo *f);", &error_msg), 0, "parse");
	// The old name may be the one that the renamed type owns
	RzBaseType *btype = rz_type_db_get_base_type(typedb, "foo");
	mu_assert_true(rz_type_db_rename_base_type(typedb, btype->name, "bar"), "rename");
	mu_assert_null(rz_type_db_get_base_type(typedb, "foo"), "old name is gone");
	btype = rz_type_db_get_base_type(typedb, "bar");
	mu_assert_notnull(btype, "new name");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, btype), "struct bar { struct bar *next; int b; }", "reference to itself");
	RzCallable *callable = rz_type_func_get(typedb, "use");
	mu_assert_streq_free(rz_type_callable_as_string(typedb, callable), "int use(struct bar *f)", "argument");

	// Both names may be owned by types and callables which the renaming changes
	mu_assert_eq(rz_type_parse_string(typedb, "struct A { int x; }; struct A *two(struct A *p, struct A *q);", &error_msg), 0, "parse");
	callable = rz_type_func_get(typedb, "two");
	mu_assert_true(rz_type_db_rename_base_type(typedb, callable->ret->pointer.type->identifier.name, "B"), "name from a reference");
	mu_assert_streq_free(rz_type_callable_as_string(typedb, callable), "struct B * two(struct B *p, struct B *q)", "result and arguments");
	btype = rz_type_db_get_base_type(typedb, "B");
	RzTypeStructMember *member = rz_vector_index_ptr(&btype->struct_data.members, 0);
	mu_assert_true(rz_type_db_rename_base_type(typedb, "B", member->name), "name of a member");
	mu_assert_streq_free(rz_type_callable_as_string(typedb, callable), "struct x * two(struct x *p, struct x *q)", "result and arguments");

	// Formats of types whose long name starts like the renamed one are not changed
	char name[300];
	memset(name, 'a', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	char *code = rz_str_newf("struct %s { int a; };", name);
	mu_assert_eq(rz_type_parse_string(typedb, code, &error_msg), 0, "parse long name");
	free(code);
	char *own = rz_str_newf("?d (%s)x y", name);
	char *other = rz_str_newf("?d (%sb)x y", name);
	rz_type_db_format_set(typedb, "own", own);
	rz_type_db_format_set(typedb, "other", other);
	mu_assert_true(rz_type_db_rename_base_type(typedb, name, "short"), "rename long name");
	mu_assert_streq(rz_type_db_format_get(typedb, "own"), "?d (short)x y", "format of the renamed type");
	mu_assert_streq(rz_type_db_format_get(typedb, "other"), other, "format of another type");
	free(own);
	free(other);
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_rename_in_recursive_callables(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_true(rz_type_db_load_sdb_str(typedb, basic_types), "load basic types");
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "struct foo { int a; }; struct foo *first(int n); int second(struct foo *f);", &error_msg), 0, "parse");
	RzCallable *first = rz_type_func_get(typedb, "first");
	RzCallable *second = rz_type_func_get(typedb, "second");
	mu_assert_true(rz_type_callable_arg_add(first, rz_type_callable_arg_new(typedb, "self", rz_type_callable(first))), "itself");
	mu_assert_true(rz_type_callable_arg_add(first, rz_type_callable_arg_new(typedb, "other", rz_type_pointer_of_type(typedb, rz_type_callable(second), false))), "each other");
	mu_assert_true(rz_type_callable_arg_add(second, rz_type_callable_arg_new(typedb, "other", rz_type_pointer_of_type(typedb, rz_type_callable(first), false))), "each other");

	mu_assert_true(rz_type_db_rename_base_type(typedb, "foo", "bar"), "rename");
	RzCallableArg *arg = rz_pvector_at(second->args, 0);
	mu_assert_streq(first->ret->pointer.type->identifier.name, "bar", "result");
	mu_assert_streq(arg->type->pointer.type->identifier.name, "bar", "argument");

	RzType *type = rz_type_callable(first);
	rz_type_rename_references(type, "bar", "baz");
	mu_assert_streq(first->ret->pointer.type->identifier.name, "baz", "result");
	mu_assert_streq(arg->type->pointer.type->identifier.name, "baz", "argument of a callable in an argument");
	rz_type_free(type);
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_bitfield_without_representation(void) {
	RzTypeDB *typedb = rz_type_db_new();
	RzBaseTypeKind kinds[] = { RZ_BASE_TYPE_KIND_STRUCT, RZ_BASE_TYPE_KIND_UNION };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(kinds); i++) {
		RzBaseType *btype = rz_type_base_type_new(kinds[i]);
		mu_assert_notnull(btype, "base type");
		btype->name = rz_str_dup(rz_type_base_type_kind_as_string(kinds[i]));
		RzType *type = RZ_NEW0(RzType);
		mu_assert_notnull(type, "type without a name");
		if (kinds[i] == RZ_BASE_TYPE_KIND_STRUCT) {
			RzTypeStructMember member = { .name = rz_str_dup("a"), .type = type, .size = 3 };
			rz_vector_push(&btype->struct_data.members, &member);
		} else {
			RzTypeUnionMember member = { .name = rz_str_dup("a"), .type = type, .size = 3 };
			rz_vector_push(&btype->union_data.members, &member);
		}
		mu_assert_true(rz_type_db_save_base_type(typedb, btype), "save");
		char *str = rz_type_db_base_type_as_string(typedb, btype);
		mu_assert_notnull(str, "the type itself has a representation");
		free(str);
	}
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_func_delete_all(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_true(rz_type_db_load_sdb_str(typedb, basic_types), "load basic types");
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string_stateless(typedb->parser, "int foo(int a);", &error_msg), 0, "parse foo");
	mu_assert_true(rz_type_func_exist(typedb, "foo"), "foo exists");
	rz_type_func_delete_all(typedb);
	mu_assert_false(rz_type_func_exist(typedb, "foo"), "foo is deleted");
	// The parser has to store new functions in the same database
	mu_assert_eq(rz_type_parse_string_stateless(typedb->parser, "int bar(int a);", &error_msg), 0, "parse bar");
	mu_assert_true(rz_type_func_exist(typedb, "bar"), "bar exists");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_removed_callables_in_members(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_true(rz_type_db_load_sdb_str(typedb, basic_types), "load basic types");
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "struct S { int (*f)(int a); int (*g)(int b); int (*h)(int c); };", &error_msg), 0, "parse");
	RzBaseType *btype = rz_type_db_get_base_type(typedb, "S");
	mu_assert_notnull(btype, "struct");
	const char *expect = "struct S { int (*f)(int a); int (*g)(int b); int (*h)(int c); }";
	mu_assert_true(rz_type_func_delete(typedb, "f"), "delete");
	mu_assert_false(rz_type_func_exist(typedb, "f"), "deleted");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, btype), expect, "after delete");
	RzCallable *callable = rz_type_callable_new("g");
	mu_assert_true(rz_type_func_update(typedb, callable), "update");
	mu_assert_ptreq(rz_type_func_get(typedb, "g"), callable, "new callable");
	mu_assert_true(rz_type_func_update(typedb, callable), "update with the stored callable");
	mu_assert_ptreq(rz_type_func_get(typedb, "g"), callable, "same callable");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, btype), expect, "after update");
	rz_type_func_delete_all(typedb);
	mu_assert_false(rz_type_func_exist(typedb, "h"), "all deleted");
	mu_assert_streq_free(rz_type_db_base_type_as_string(typedb, btype), expect, "after deletion of all");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_func_cc(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_true(rz_type_db_load_sdb_str(typedb, basic_types), "load basic types");
	mu_assert_false(rz_type_func_cc_set(typedb, "foo", "cdecl"), "unknown function");
	char *error_msg = NULL;
	mu_assert_eq(rz_type_parse_string(typedb, "int foo(int a);", &error_msg), 0, "parse foo");
	mu_assert_null(rz_type_func_cc(typedb, "foo"), "no calling convention");
	char cc[] = "cdecl";
	mu_assert_true(rz_type_func_cc_set(typedb, "foo", cc), "set");
	cc[0] = 'x';
	mu_assert_streq(rz_type_func_cc(typedb, "foo"), "cdecl", "calling convention is copied");
	mu_assert_true(rz_type_func_cc_set(typedb, "foo", "ms"), "set again");
	mu_assert_streq(rz_type_func_cc(typedb, "foo"), "ms", "new calling convention");
	mu_assert_true(rz_type_func_cc_set(typedb, "foo", NULL), "reset");
	mu_assert_null(rz_type_func_cc(typedb, "foo"), "no calling convention");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_integral_set_sign(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_true(rz_type_db_load_sdb_str(typedb, basic_types), "load basic types");
	RzType *type = rz_type_identifier_of_base_type_str(typedb, "int");
	mu_assert_true(rz_type_integral_set_sign(typedb, &type, true), "already signed");
	mu_assert_streq(type->identifier.name, "int", "same type");
	mu_assert_true(rz_type_integral_set_sign(typedb, &type, false), "make unsigned");
	mu_assert_streq(type->identifier.name, "uint32_t", "unsigned type");
	rz_type_free(type);
	type = rz_type_identifier_of_base_type_str(typedb, "unsized");
	mu_assert_false(rz_type_integral_set_sign(typedb, &type, false), "type without size");
	mu_assert_streq(type->identifier.name, "unsized", "same type");
	rz_type_free(type);
	type = rz_type_identifier_of_base_type_str(typedb, "float");
	mu_assert_false(rz_type_integral_set_sign(typedb, &type, false), "not integral");
	rz_type_free(type);
	mu_assert_null(rz_type_typeclass_get_default_sized(typedb, RZ_TYPE_TYPECLASS_FLOATING, 80), "no type of this size");
	mu_assert_ptreq(rz_type_typeclass_get_default_sized(typedb, RZ_TYPE_TYPECLASS_FLOATING, 32),
		rz_type_db_get_base_type(typedb, "float"), "type of this size");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_cond_invert(void) {
	static const RzTypeCond pairs[][2] = {
		{ RZ_TYPE_COND_AL, RZ_TYPE_COND_NV },
		{ RZ_TYPE_COND_EQ, RZ_TYPE_COND_NE },
		{ RZ_TYPE_COND_GE, RZ_TYPE_COND_LT },
		{ RZ_TYPE_COND_GT, RZ_TYPE_COND_LE },
		{ RZ_TYPE_COND_HS, RZ_TYPE_COND_LO },
		{ RZ_TYPE_COND_MI, RZ_TYPE_COND_PL },
		{ RZ_TYPE_COND_VS, RZ_TYPE_COND_VC },
		{ RZ_TYPE_COND_HI, RZ_TYPE_COND_LS },
		{ RZ_TYPE_COND_HEX_SCL_TRUE, RZ_TYPE_COND_HEX_SCL_FALSE },
		{ RZ_TYPE_COND_HEX_VEC_TRUE, RZ_TYPE_COND_HEX_VEC_FALSE },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(pairs); i++) {
		mu_assert_eq(rz_type_cond_invert(pairs[i][0]), pairs[i][1], rz_type_cond_tostring(pairs[i][0]));
		mu_assert_eq(rz_type_cond_invert(pairs[i][1]), pairs[i][0], rz_type_cond_tostring(pairs[i][1]));
	}
	mu_end;
}

static size_t assertion_count;

static void count_assertions(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	if (strstr(output, "assertion")) {
		assertion_count++;
	}
}

static bool test_constraints_without_operator(void) {
	RzVector constraints;
	rz_vector_init(&constraints, sizeof(RzTypeConstraint), NULL, NULL);
	assertion_count = 0;
	rz_log_add_callback(count_assertions);
	bool parsed = rz_type_interval_constraints_from_string(">1,5", &constraints);
	rz_log_del_callback(count_assertions);
	mu_assert_false(parsed, "value without operator");
	mu_assert_eq(rz_vector_len(&constraints), 1, "constraint before the error");
	mu_assert_eq(assertion_count, 0, "input does not violate a precondition");
	rz_vector_fini(&constraints);
	mu_end;
}

// The Odin version relies on this layout, see librz/type/odin/abi.odin.
static bool test_type_layout(void) {
	const size_t ptr = sizeof(void *);
	mu_assert_eq(rz_offsetof(RzTypeTarget, bits), ptr, "RzTypeTarget.bits");
	mu_assert_eq(rz_offsetof(RzTypeTarget, addr_bits), ptr + 4, "RzTypeTarget.addr_bits");
	mu_assert_eq(rz_offsetof(RzTypeTarget, os), ptr + 8, "RzTypeTarget.os");
	mu_assert_eq(rz_offsetof(RzTypeTarget, big_endian), 2 * ptr + 8, "RzTypeTarget.big_endian");
	mu_assert_eq(rz_offsetof(RzTypeTarget, default_type), 3 * ptr + 8, "RzTypeTarget.default_type");
	mu_assert_eq(sizeof(RzTypeTarget), 4 * ptr + 8, "RzTypeTarget");

	mu_assert_eq(rz_offsetof(RzFormatDataInternal, oldslide), 4, "RzFormatDataInternal.oldslide");
	mu_assert_eq(rz_offsetof(RzFormatDataInternal, ident), 8, "RzFormatDataInternal.ident");
	mu_assert_eq(sizeof(RzFormatDataInternal), 12, "RzFormatDataInternal");

	mu_assert_eq(rz_offsetof(RzTypeDB, types), ptr, "RzTypeDB.types");
	mu_assert_eq(rz_offsetof(RzTypeDB, formats), 2 * ptr, "RzTypeDB.formats");
	mu_assert_eq(rz_offsetof(RzTypeDB, callables), 3 * ptr, "RzTypeDB.callables");
	mu_assert_eq(rz_offsetof(RzTypeDB, target), 4 * ptr, "RzTypeDB.target");
	mu_assert_eq(rz_offsetof(RzTypeDB, parser), 5 * ptr, "RzTypeDB.parser");
	mu_assert_eq(rz_offsetof(RzTypeDB, num), 6 * ptr, "RzTypeDB.num");
	mu_assert_eq(rz_offsetof(RzTypeDB, iob), 7 * ptr, "RzTypeDB.iob");
	mu_assert_eq(rz_offsetof(RzTypeDB, format_internal_data), 7 * ptr + sizeof(RzIOBind), "RzTypeDB.format_internal_data");
	mu_assert_eq(rz_offsetof(RzTypeDB, pending_loads), 8 * ptr + sizeof(RzIOBind), "RzTypeDB.pending_loads");
	mu_assert_eq(rz_offsetof(RzTypeDB, cc_names), 9 * ptr + sizeof(RzIOBind), "RzTypeDB.cc_names");
	mu_assert_eq(rz_offsetof(RzTypeDB, removed_callables), 10 * ptr + sizeof(RzIOBind), "RzTypeDB.removed_callables");
	mu_assert_eq(sizeof(RzTypeDB), 11 * ptr + sizeof(RzIOBind), "RzTypeDB");

	mu_assert_eq(rz_offsetof(RzTypeStructMember, type), ptr, "RzTypeStructMember.type");
	mu_assert_eq(rz_offsetof(RzTypeStructMember, offset), 2 * ptr, "RzTypeStructMember.offset");
	mu_assert_eq(rz_offsetof(RzTypeStructMember, size), 3 * ptr, "RzTypeStructMember.size");
	mu_assert_eq(sizeof(RzTypeStructMember), 4 * ptr, "RzTypeStructMember");
	mu_assert_eq(rz_offsetof(RzTypeUnionMember, type), ptr, "RzTypeUnionMember.type");
	mu_assert_eq(rz_offsetof(RzTypeUnionMember, offset), 2 * ptr, "RzTypeUnionMember.offset");
	mu_assert_eq(rz_offsetof(RzTypeUnionMember, size), 3 * ptr, "RzTypeUnionMember.size");
	mu_assert_eq(sizeof(RzTypeUnionMember), 4 * ptr, "RzTypeUnionMember");

	mu_assert_eq(rz_offsetof(RzCallable, ret), ptr, "RzCallable.ret");
	mu_assert_eq(rz_offsetof(RzCallable, args), 2 * ptr, "RzCallable.args");
	mu_assert_eq(rz_offsetof(RzCallable, cc), 3 * ptr, "RzCallable.cc");
	mu_assert_eq(sizeof(RzCallable), 5 * ptr, "RzCallable");
	RzCallable callable = { 0 };
	const ut8 *flags = (const ut8 *)&callable + 4 * ptr;
	callable.noret = true;
	mu_assert_eq(*flags, 1, "RzCallable.noret");
	callable.has_unspecified_parameters = true;
	mu_assert_eq(*flags, 3, "RzCallable.has_unspecified_parameters");

	mu_assert_eq(rz_offsetof(RzCallableArg, type), ptr, "RzCallableArg.type");
	mu_assert_eq(sizeof(RzCallableArg), 2 * ptr, "RzCallableArg");
	mu_assert_eq(rz_offsetof(RzTypePath, path), ptr, "RzTypePath.path");
	mu_assert_eq(sizeof(RzTypePath), 2 * ptr, "RzTypePath");
	mu_assert_eq(rz_offsetof(RzTypePathTuple, root), ptr, "RzTypePathTuple.root");
	mu_assert_eq(sizeof(RzTypePathTuple), 2 * ptr, "RzTypePathTuple");
	mu_assert_eq(rz_offsetof(RzTypeFormat, body), ptr, "RzTypeFormat.body");
	mu_assert_eq(sizeof(RzTypeFormat), 2 * ptr, "RzTypeFormat");

	mu_assert_eq(rz_offsetof(CParserAnonymousTypesState, structs), ptr, "CParserAnonymousTypesState.structs");
	mu_assert_eq(rz_offsetof(CParserAnonymousTypesState, enums), 2 * ptr, "CParserAnonymousTypesState.enums");
	mu_assert_eq(rz_offsetof(CParserAnonymousTypesState, callables), 3 * ptr, "CParserAnonymousTypesState.callables");
	mu_assert_eq(rz_offsetof(CParserState, types), ptr, "CParserState.types");
	mu_assert_eq(rz_offsetof(CParserState, callables), 2 * ptr, "CParserState.callables");
	mu_assert_eq(rz_offsetof(CParserState, forward), 3 * ptr, "CParserState.forward");
	mu_assert_eq(rz_offsetof(CParserState, errors), 4 * ptr, "CParserState.errors");
	mu_assert_eq(rz_offsetof(CParserState, warnings), 5 * ptr, "CParserState.warnings");
	mu_assert_eq(rz_offsetof(CParserState, debug), 6 * ptr, "CParserState.debug");
	mu_assert_eq(rz_offsetof(CParserState, anon), 7 * ptr, "CParserState.anon");
	mu_assert_eq(sizeof(CParserState), 11 * ptr, "CParserState");
	mu_assert_eq(rz_offsetof(ParserTypePair, type), ptr, "ParserTypePair.type");
	mu_assert_eq(sizeof(ParserTypePair), 2 * ptr, "ParserTypePair");

	if (sizeof(void *) == 8) {
		mu_assert_eq(rz_offsetof(RzTypeEnumCase, val), 8, "RzTypeEnumCase.val");
		mu_assert_eq(sizeof(RzTypeEnumCase), 16, "RzTypeEnumCase");
		mu_assert_eq(rz_offsetof(RzTypeConstraint, val), 8, "RzTypeConstraint.val");
		mu_assert_eq(sizeof(RzTypeConstraint), 16, "RzTypeConstraint");
		mu_assert_eq(rz_offsetof(RzBaseType, type), 8, "RzBaseType.type");
		mu_assert_eq(rz_offsetof(RzBaseType, size), 16, "RzBaseType.size");
		mu_assert_eq(rz_offsetof(RzBaseType, kind), 24, "RzBaseType.kind");
		mu_assert_eq(rz_offsetof(RzBaseType, attrs), 32, "RzBaseType.attrs");
		mu_assert_eq(rz_offsetof(RzBaseType, struct_data.members), 40, "RzBaseType.struct_data");
		mu_assert_eq(rz_offsetof(RzBaseType, union_data.members), 40, "RzBaseType.union_data");
		mu_assert_eq(rz_offsetof(RzBaseType, enum_data.cases), 40, "RzBaseType.enum_data");
		mu_assert_eq(sizeof(RzBaseType), 96, "RzBaseType");
		mu_assert_eq(rz_offsetof(RzType, identifier.kind), 8, "RzType.identifier.kind");
		mu_assert_eq(rz_offsetof(RzType, identifier.name), 16, "RzType.identifier.name");
		mu_assert_eq(rz_offsetof(RzType, identifier.is_const), 24, "RzType.identifier.is_const");
		mu_assert_eq(rz_offsetof(RzType, pointer.type), 8, "RzType.pointer.type");
		mu_assert_eq(rz_offsetof(RzType, pointer.is_const), 16, "RzType.pointer.is_const");
		mu_assert_eq(rz_offsetof(RzType, array.type), 8, "RzType.array.type");
		mu_assert_eq(rz_offsetof(RzType, array.count), 16, "RzType.array.count");
		mu_assert_eq(rz_offsetof(RzType, callable), 8, "RzType.callable");
		mu_assert_eq(sizeof(RzType), 32, "RzType");
	}

	mu_assert_eq(RZ_TYPE_TYPECLASS_INVALID, 7, "RzTypeTypeclass");
	mu_assert_eq(RZ_BASE_TYPE_KIND_ATOMIC, 4, "RzBaseTypeKind");
	mu_assert_eq(RZ_TYPE_KIND_CALLABLE, 3, "RzTypeKind");
	mu_assert_eq(RZ_TYPE_IDENTIFIER_KIND_ENUM, 3, "RzTypeIdentifierKind");
	mu_assert_eq(RZ_TYPE_COND_LS, 15, "RzTypeCond");
	mu_assert_eq(RZ_TYPE_COND_EXCEPTION, 20, "RzTypeCond");
	mu_assert_eq(RZ_TYPE_PRINT_ALLOW_NON_EXISTENT_BASE_TYPE, 1 << 8, "RzTypePrintOpts");
	mu_end;
}

static char *member_type(RzTypeDB *typedb, const char *name, size_t index) {
	RzBaseType *btype = rz_type_db_get_struct(typedb, name);
	if (!btype || index >= rz_vector_len(&btype->struct_data.members)) {
		return NULL;
	}
	RzTypeStructMember *member = rz_vector_index_ptr(&btype->struct_data.members, index);
	char *type = rz_type_as_string(typedb, member->type);
	char *r = rz_str_newf("%s: %s", member->name, type);
	free(type);
	return r;
}

static bool test_type_parser_declarator_lists(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_eq(rz_type_parse_string(typedb,
			     "struct S { int *a, b; char c[3], d; int *e : 2, f : 4; };\n"
			     "typedef struct S *PS, SS;\n"
			     "typedef int A[3], (*F)(int), I, (*P);\n",
			     NULL),
		0, "parse");
	mu_assert_streq_free(member_type(typedb, "S", 0), "a: int *", "pointer");
	mu_assert_streq_free(member_type(typedb, "S", 1), "b: int", "after a pointer");
	mu_assert_streq_free(member_type(typedb, "S", 2), "c: char [3]", "array");
	mu_assert_streq_free(member_type(typedb, "S", 3), "d: char", "after an array");
	mu_assert_streq_free(member_type(typedb, "S", 5), "f: int", "bitfield after a pointer");
	mu_assert_streq_free(rz_type_as_string(typedb, rz_type_db_get_typedef(typedb, "PS")->type), "struct S *", "first alias");
	mu_assert_streq_free(rz_type_as_string(typedb, rz_type_db_get_typedef(typedb, "SS")->type), "struct S", "second alias");
	mu_assert_streq_free(rz_type_as_string(typedb, rz_type_db_get_typedef(typedb, "I")->type), "int", "after a function pointer");
	mu_assert_streq_free(rz_type_as_string(typedb, rz_type_func_get(typedb, "F")->ret), "int", "return type after an array");
	RzBaseType *parenthesized = rz_type_db_get_typedef(typedb, "P");
	mu_assert_notnull(parenthesized, "parenthesized declarator which is not the first one");
	mu_assert_streq_free(rz_type_as_string(typedb, parenthesized->type), "int *", "parenthesized declarator");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_type_parser_attributed_declarators(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_eq(rz_type_parse_string(typedb,
			     "struct S { int a [[x]]; int *b [[x]]; int c; };\n"
			     "typedef int *T [[x]];\n"
			     "int (*f [[x]])(int);\n",
			     NULL),
		0, "parse");
	mu_assert_streq_free(member_type(typedb, "S", 0), "a: int", "member");
	mu_assert_streq_free(member_type(typedb, "S", 1), "b: int *", "pointer member");
	mu_assert_streq_free(member_type(typedb, "S", 2), "c: int", "following member");
	mu_assert_notnull(rz_type_db_get_typedef(typedb, "T"), "typedef");
	mu_assert_true(rz_type_func_exist(typedb, "f"), "function pointer");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_type_parser_name_conflicts(void) {
	RzTypeDB *typedb = rz_type_db_new();
	// Each call starts with a new parser state, but with the same types
	mu_assert_eq(rz_type_parse_string(typedb, "typedef struct { int a; } A; typedef union { int a; } UA; typedef enum { EA } NA;", NULL), 0, "anonymous types");
	mu_assert_eq(rz_type_parse_string(typedb, "typedef struct { char b; } B; typedef union { char b; } UB; typedef enum { EB } NB;", NULL), 0, "more anonymous types");
	mu_assert_streq_free(member_type(typedb, "anonymous struct 0", 0), "a: int", "first struct");
	mu_assert_streq_free(member_type(typedb, "anonymous struct 1", 0), "b: char", "second struct");
	mu_assert_notnull(rz_type_db_get_union(typedb, "anonymous union 1"), "second union");
	mu_assert_notnull(rz_type_db_get_enum(typedb, "anonymous enum 1"), "second enum");

	// The body defines the type first
	char *error = NULL;
	mu_assert_neq(rz_type_parse_string(typedb, "struct S { struct S { int a; } b; };", &error), 0, "nested struct with the same name");
	mu_assert_streq_free(error, "Structure type \"S\" already exists\n", "error");
	error = NULL;
	mu_assert_neq(rz_type_parse_string(typedb, "union U { struct U { int a; } b; };", &error), 0, "nested union with the same name");
	mu_assert_streq_free(error, "Union type \"U\" already exists\n", "error");
	error = NULL;
	mu_assert_neq(rz_type_parse_string(typedb, "enum size_t : size_t { A };", &error), 0, "underlying type with the same name");
	mu_assert_streq_free(error, "Enum type \"size_t\" already exists\n", "error");

	// A forward definition ends with the definition
	mu_assert_eq(rz_type_parse_string_stateless(typedb->parser, "typedef fwd fwd_alias;", NULL), 0, "forward definition");
	mu_assert_eq(rz_type_parse_string_stateless(typedb->parser, "struct fwd { int a; }; struct user { fwd x; };", NULL), 0, "definition");
	RzTypeStructMember *member = rz_vector_index_ptr(&rz_type_db_get_struct(typedb, "user")->struct_data.members, 0);
	mu_assert_eq(member->type->identifier.kind, RZ_TYPE_IDENTIFIER_KIND_STRUCT, "kind of the defined type");
	rz_type_db_free(typedb);

	// Tables which were not given belong to the parser
	RzTypeParser *parser = rz_type_parser_init(NULL, NULL);
	mu_assert_eq(rz_type_parse_string_stateless(parser, "struct S { int a; }; int f(int);", NULL), 0, "own tables");
	rz_type_parser_free(parser);
	mu_end;
}

static bool test_type_parser_abstract_declarators(void) {
	RzTypeDB *typedb = rz_type_db_new();
	char *error = NULL;
	RzType *type = rz_type_parse_string_single(typedb->parser, "int (*)[3]", &error);
	mu_assert_null(error, "no error");
	mu_assert_notnull(type, "pointer to an array");
	mu_assert_eq(type->kind, RZ_TYPE_KIND_POINTER, "pointer");
	mu_assert_eq(type->pointer.type->kind, RZ_TYPE_KIND_ARRAY, "array");
	rz_type_free(type);
	mu_assert_eq(rz_type_parse_string(typedb, "void f(int (*)[3]);", &error), 0, "parameter");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_type_parser_comments(void) {
	RzTypeDB *typedb = rz_type_db_new();
	char *error = NULL;
	mu_assert_eq(rz_type_parse_string(typedb,
			     "/* a */ struct S { int /* b */ a; }; // c\n"
			     "void f(int a /* d */, /* e */ int);",
			     &error),
		0, "comments between and in declarations");
	mu_assert_null(error, "no error");
	mu_assert_streq_free(member_type(typedb, "S", 0), "a: int", "member");
	mu_assert_eq(rz_type_func_args_count(typedb, "f"), 2, "parameters");
	mu_assert_streq(rz_type_func_args_name(typedb, "f", 1), "arg1", "unnamed parameter after a comment");
	RzType *type = rz_type_parse_string_single(typedb->parser, "/* a */ int /* b */ *", &error);
	mu_assert_notnull(type, "single type");
	mu_assert_streq_free(rz_type_as_string(typedb, type), "int *", "single type");
	rz_type_free(type);
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_type_parser_sized_bitfields(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_eq(rz_type_parse_string(typedb, "struct S { unsigned int a : 3, b : 5; }; union U { unsigned long long a : 40; };", NULL), 0, "parse");
	mu_assert_streq_free(member_type(typedb, "S", 1), "b: unsigned int", "second bitfield");
	RzTypeStructMember *member = rz_vector_index_ptr(&rz_type_db_get_struct(typedb, "S")->struct_data.members, 1);
	mu_assert_eq(member->size, 5, "width of the second bitfield");
	RzTypeUnionMember *union_member = rz_vector_index_ptr(&rz_type_db_get_union(typedb, "U")->union_data.members, 0);
	mu_assert_eq(union_member->size, 40, "width in the union");
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_type_parser_number_limits(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_eq(rz_type_parse_string(typedb,
			     "struct S { char a[0x80000000]; };\n"
			     "enum E { MAX = 0x7fffffffffffffff, NEXT };",
			     NULL),
		0, "parse");
	RzTypeStructMember *member = rz_vector_index_ptr(&rz_type_db_get_struct(typedb, "S")->struct_data.members, 0);
	mu_assert_eq(member->type->array.count, 0x80000000, "array size above INT_MAX");
	RzTypeEnumCase *cas = rz_vector_index_ptr(&rz_type_db_get_enum(typedb, "E")->enum_data.cases, 1);
	mu_assert_eq(cas->val, INT64_MIN, "case after the largest value");
	RzType *type = rz_type_parse_string_single(typedb->parser, "char[0x100000001]", NULL);
	mu_assert_notnull(type, "array type");
	mu_assert_eq(type->array.count, 0x100000001, "array size above UINT32_MAX");
	rz_type_free(type);
	rz_type_db_free(typedb);
	mu_end;
}

static bool test_type_parser_nesting_limit(void) {
	RzTypeDB *typedb = rz_type_db_new();
	RzStrBuf *source = rz_strbuf_new("int ");
	for (size_t i = 0; i < 100000; i++) {
		rz_strbuf_append(source, "*");
	}
	char *error = NULL;
	RzType *type = rz_type_parse_string_single(typedb->parser, rz_strbuf_get(source), &error);
	mu_assert_null(type, "abstract declarator");
	mu_assert_streq_free(error, "ERROR: The declarations are nested too deeply!\n", "error");
	rz_strbuf_append(source, "x;");
	error = NULL;
	type = rz_type_parse_string_declaration_single(typedb->parser, rz_strbuf_get(source), &error);
	mu_assert_null(type, "declarator");
	mu_assert_streq_free(error, "ERROR: The declarations are nested too deeply!\n", "error");
	error = NULL;
	mu_assert_neq(rz_type_parse_string(typedb, rz_strbuf_get(source), &error), 0, "declaration");
	mu_assert_streq_free(error, "ERROR: The declarations are nested too deeply!\n", "error");

	rz_strbuf_set(source, "int ");
	for (size_t i = 0; i < 1000; i++) {
		rz_strbuf_append(source, "*");
	}
	rz_strbuf_append(source, " x;");
	mu_assert_eq(rz_type_parse_string(typedb, rz_strbuf_get(source), NULL), 0, "within the limit");
	rz_strbuf_free(source);
	rz_type_db_free(typedb);
	mu_end;
}

int all_tests() {
	mu_run_test(test_type_layout);
	mu_run_test(test_types_containing_themselves);
	mu_run_test(test_size_of_nested_unions);
	mu_run_test(test_unwrap_typedef_without_type);
	mu_run_test(test_edit_types_restores_on_late_error);
	mu_run_test(test_rename_base_type);
	mu_run_test(test_rename_in_recursive_callables);
	mu_run_test(test_bitfield_without_representation);
	mu_run_test(test_func_delete_all);
	mu_run_test(test_removed_callables_in_members);
	mu_run_test(test_func_cc);
	mu_run_test(test_integral_set_sign);
	mu_run_test(test_cond_invert);
	mu_run_test(test_constraints_without_operator);
	mu_run_test(test_c_highlight);
	mu_run_test(test_atomic_is_void_typedef);
	mu_run_test(test_type_parser_leaks_and_errors);
	mu_run_test(test_type_parser_declarator_lists);
	mu_run_test(test_type_parser_attributed_declarators);
	mu_run_test(test_type_parser_name_conflicts);
	mu_run_test(test_type_parser_abstract_declarators);
	mu_run_test(test_type_parser_comments);
	mu_run_test(test_type_parser_sized_bitfields);
	mu_run_test(test_type_parser_number_limits);
	mu_run_test(test_type_parser_nesting_limit);
	mu_run_test(test_type_format_to_c_declaration_struct);
	mu_run_test(test_type_format_to_c_declaration_union);
	mu_run_test(test_type_format_to_c_declaration_pointers_and_strings);
	mu_run_test(test_type_format_to_c_declaration_array);
	mu_run_test(test_type_format_to_c_declaration_invalid);
	mu_run_test(test_type_format_to_c_declaration_registers_base_type);
	mu_run_test(test_typedef_parse_error_and_multi_declarator);
	mu_run_test(test_types_get_base_type_struct);
	mu_run_test(test_types_get_base_type_union);
	mu_run_test(test_types_get_base_type_enum);
	mu_run_test(test_types_get_base_type_typedef);
	mu_run_test(test_types_get_base_type_atomic);
	mu_run_test(test_types_get_base_type_not_found);
	mu_run_test(test_types_get_base_types);
	mu_run_test(test_types_get_base_types_of_kind);
	mu_run_test(test_type_as_string);
	mu_run_test(test_type_as_pretty_string);
	mu_run_test(test_enum_types);
	mu_run_test(test_enum_get_bitfield);
	mu_run_test(test_enum_underlying_type);
	mu_run_test(test_const_types);
	mu_run_test(test_array_types);
	mu_run_test(test_single_typedef_aliases);
	mu_run_test(test_struct_func_types);
	mu_run_test(test_struct_array_types);
	mu_run_test(test_struct_union_bitfield);
	mu_run_test(test_struct_identifier_without_specifier);
	mu_run_test(test_union_identifier_without_specifier);
	mu_run_test(test_edit_types);
	mu_run_test(test_references);
	mu_run_test(test_addr_bits);
	mu_run_test(test_typedef_loop);
	mu_run_test(test_struct_union_loop, RZ_BASE_TYPE_KIND_STRUCT);
	mu_run_test(test_struct_union_loop, RZ_BASE_TYPE_KIND_UNION);
	mu_run_test(test_path_by_offset_struct);
	mu_run_test(test_path_by_offset_union);
	mu_run_test(test_path_by_offset_array);
	mu_run_test(test_path_by_offset_typedef);
	mu_run_test(test_offset_by_path_struct);
	mu_run_test(test_offset_by_path_array);
	mu_run_test(test_offset_by_path_elements);
	mu_run_test(test_path_by_offset_loop);
	mu_run_test(test_format_typedef_loop);
	mu_run_test(test_format_set_replaces);
	mu_run_test(test_callable_unspecified_parameters);
	mu_run_test(test_callable_as_string_with_suffix);
	return tests_passed != tests_run;
}

mu_main(all_tests)
