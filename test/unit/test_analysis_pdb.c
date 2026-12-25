// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * Types which rz_analysis makes of the type stream of a PDB file, valid and damaged ones.
 */

#include <rz_core.h>
#include <rz_pdb.h>
#include "analysis_private.h"
#include "../../librz/bin/pdb/pdb.h"
#include "minunit.h"

enum {
	PAGE = 512,
	FIRST = 0x1000, ///< index of the first type
	VOID_TYPE = 0x03,
	INT_TYPE = 0x74,
	FORWARD = 1 << 7, ///< property of a type without a definition
	PUBLIC = 3,
};

static struct {
	ut8 *data;
	size_t size;
	size_t capacity;
	size_t record; ///< start of the current record
	ut32 count; ///< number of types
	RzCore *core;
	RzTypeDB *typedb;
	RzPdb *pdb;
} t;

static void put(const void *data, size_t size) {
	if (t.size + size > t.capacity) {
		t.capacity = 2 * (t.size + size) + 256;
		t.data = realloc(t.data, t.capacity);
	}
	memcpy(t.data + t.size, data, size);
	t.size += size;
}

static void put16(ut16 value) {
	ut8 bytes[2];
	rz_write_le16(bytes, value);
	put(bytes, sizeof(bytes));
}

static void put32(ut32 value) {
	ut8 bytes[4];
	rz_write_le32(bytes, value);
	put(bytes, sizeof(bytes));
}

static void put_str(const char *str) {
	put(str, strlen(str) + 1);
}

/** Begin the record of a type, its index is the result */
static ut32 begin(ut16 leaf) {
	t.record = t.size;
	put16(0);
	put16(leaf);
	return FIRST + t.count++;
}

static ut32 end(void) {
	rz_write_le16(t.data + t.record, t.size - t.record - 2);
	return FIRST + t.count - 1;
}

static ut32 pointer_to(ut32 type) {
	begin(LF_POINTER);
	put32(type);
	put32(0x1000c);
	return end();
}

static ut32 modifier(ut32 type) {
	begin(LF_MODIFIER);
	put32(type);
	put16(1);
	return end();
}

static ut32 array_of(ut32 type, ut16 count) {
	begin(LF_ARRAY);
	put32(type);
	put32(INT_TYPE);
	put16(count);
	put("", 1);
	return end();
}

static ut32 structure(const char *name, ut16 property, ut32 fields, ut16 size) {
	begin(LF_STRUCTURE);
	put16(1);
	put16(property);
	put32(fields);
	put32(0);
	put32(0);
	put16(size);
	put_str(name);
	return end();
}

static ut32 union_of(const char *name, ut16 property, ut32 fields, ut16 size) {
	begin(LF_UNION);
	put16(1);
	put16(property);
	put32(fields);
	put16(size);
	put_str(name);
	return end();
}

static ut32 enumeration(const char *name, ut16 property, ut32 type, ut32 fields) {
	begin(LF_ENUM);
	put16(1);
	put16(property);
	put32(type);
	put32(fields);
	put_str(name);
	return end();
}

static ut32 arguments(ut32 count, const ut32 *types) {
	begin(LF_ARGLIST);
	put32(count);
	for (ut32 i = 0; i < count; i++) {
		put32(types[i]);
	}
	return end();
}

static ut32 procedure(ut32 ret, ut32 args) {
	begin(LF_PROCEDURE);
	put32(ret);
	put16(0);
	put16(1);
	put32(args);
	return end();
}

static void member(const char *name, ut32 type, ut16 offset) {
	put16(LF_MEMBER);
	put16(PUBLIC);
	put32(type);
	put16(offset);
	put_str(name);
}

/** Continues the list of fields in another one */
static void continued(ut32 list) {
	put16(LF_INDEX);
	put16(0);
	put32(list);
}

/** A structure with a single member, it takes two indices */
static ut32 structure_with(const char *name, const char *member_name, ut32 type) {
	const ut32 fields = begin(LF_FIELDLIST);
	member(member_name, type, 0);
	end();
	return structure(name, 0, fields, 8);
}

/** Write the file with a page for the header, one for the directory and the streams behind them */
static bool load(void) {
	ut8 *types = t.data;
	const size_t types_size = t.size;
	t.data = NULL;
	t.size = t.capacity = 0;
	const ut32 types_pages = (56 + types_size + PAGE - 1) / PAGE;
	const ut32 directory_pages = (4 * (1 + 4 + 2 + types_pages) + PAGE - 1) / PAGE;
	const ut32 map_pages = (4 * directory_pages + PAGE - 1) / PAGE;
	const ut32 pages = 1 + map_pages + directory_pages + 2 + types_pages;
	put(PDB_SIGNATURE, PDB_SIGNATURE_LEN);
	put32(PAGE);
	put32(0);
	put32(pages);
	put32(4 * (1 + 4 + 2 + types_pages));
	put32(0);
	put32(1);
#define PAD() \
	while (t.size % PAGE) { \
		put("", 1); \
	}
	PAD();
	for (ut32 i = 0; i < directory_pages; i++) {
		put32(1 + map_pages + i);
	}
	PAD();
	// sizes of the streams 0 to 3 and their pages
	put32(4);
	put32(0);
	put32(28);
	put32(56 + types_size);
	put32(64 + 22);
	ut32 page = 1 + map_pages + directory_pages;
	put32(page);
	for (ut32 i = 0; i < types_pages; i++) {
		put32(page + 2 + i);
	}
	put32(page + 1);
	PAD();
	// information about the file
	put32(VC70);
	PAD();
	// DBI stream, without modules and other streams
	for (int i = 0; i < 64 / 2; i++) {
		put16(i == 10 ? 0xffff : 0);
	}
	for (int i = 0; i < 11; i++) {
		put16(0xffff);
	}
	PAD();
	// types
	put32(V80);
	put32(56);
	put32(FIRST);
	put32(FIRST + t.count);
	put32(types_size);
	for (int i = 0; i < 9; i++) {
		put32(0);
	}
	put(types, types_size);
	PAD();
	free(types);

	t.core = rz_core_new();
	t.typedb = t.core->analysis->typedb;
	RzBuffer *buf = rz_buf_new_with_bytes(t.data, t.size);
	free(t.data);
	t.data = NULL;
	t.pdb = rz_bin_pdb_parse_from_buf(buf);
	if (t.pdb) {
		rz_type_db_pdb_load(t.typedb, t.pdb);
	}
	return t.pdb;
}

static void done(void) {
	rz_bin_pdb_free(t.pdb);
	rz_core_free(t.core);
	memset(&t, 0, sizeof(t));
}

static const char *type_string(const RzType *type) {
	static char text[256];
	char *s = type ? rz_type_as_string(t.typedb, type) : NULL;
	rz_str_ncpy(text, s ? s : "(none)", sizeof(text));
	free(s);
	return text;
}

static RzBaseType *base_type(const char *name, RzBaseTypeKind kind) {
	RzBaseType *type = rz_type_db_get_base_type(t.typedb, name);
	return type && type->kind == kind ? type : NULL;
}

static const RzTypeStructMember *member_of(const char *name, size_t index) {
	const RzBaseType *type = base_type(name, RZ_BASE_TYPE_KIND_STRUCT);
	return type && index < rz_vector_len(&type->struct_data.members) ? rz_vector_index_ptr(&type->struct_data.members, index) : NULL;
}

static const char *member_type(const char *name, size_t index) {
	const RzTypeStructMember *member = member_of(name, index);
	return type_string(member ? member->type : NULL);
}

/** The printed types are all in the database, one time each */
static bool check_printed(size_t count) {
	RzListIter *it, *other;
	const RzBaseType *type;
	mu_assert_eq(rz_list_length(t.pdb->s_tpi->print_type), count, "printed types");
	RzList *all = rz_type_db_get_base_types(t.typedb);
	rz_list_foreach (t.pdb->s_tpi->print_type, it, type) {
		mu_assert_true(rz_list_contains(all, type), "printed type of the database");
		size_t n = 0;
		const RzBaseType *other_type;
		rz_list_foreach (t.pdb->s_tpi->print_type, other, other_type) {
			n += type == other_type;
		}
		mu_assert_eq(n, 1, "type printed once");
	}
	rz_list_free(all);
	return true;
}

static bool test_pdb_types(void) {
	const ut32 node = structure("node", FORWARD, 0, 0);
	const ut32 next = pointer_to(node);
	const ut32 args = arguments(2, (const ut32[]){ next, INT_TYPE });
	const ut32 callback = pointer_to(procedure(INT_TYPE, args));
	begin(LF_BITFIELD);
	put32(INT_TYPE);
	put("\x03\x00", 2);
	const ut32 bits = end();
	const ut32 cases = begin(LF_FIELDLIST);
	put16(LF_ENUMERATE);
	put16(PUBLIC);
	put16(7);
	put_str("RED");
	end();
	enumeration("color", 0, INT_TYPE, cases);
	const ut32 constant = modifier(INT_TYPE);
	const ut32 numbers = array_of(INT_TYPE, 12);
	const ut32 list = begin(LF_FIELDLIST);
	member("next", next, 0);
	member("callback", callback, 8);
	member("bits", bits, 16);
	member("constant", constant, 20);
	member("numbers", numbers, 24);
	end();
	structure("node", 0, list, 40);
	const ut32 either = begin(LF_FIELDLIST);
	member("node", node, 0);
	member("number", INT_TYPE, 0);
	end();
	union_of("either", 0, either, 40);
	mu_assert_true(load(), "loaded");
	const RzBaseType *type = base_type("node", RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_notnull(type, "structure");
	mu_assert_eq(rz_vector_len(&type->struct_data.members), 5, "members");
	mu_assert_eq(type->size, 40, "size");
	mu_assert_streq(member_type("node", 0), "struct node *", "pointer to the structure");
	mu_assert_streq(member_of("node", 1)->name, "callback", "name of the callback");
	const RzCallable *callable = rz_type_func_get(t.typedb, "callback");
	mu_assert_notnull(callable, "callable");
	mu_assert_eq(rz_pvector_len(callable->args), 2, "arguments");
	mu_assert_eq(member_of("node", 2)->size, 3, "bits");
	mu_assert_streq(member_type("node", 3), "const int32_t", "constant");
	mu_assert_eq(member_of("node", 4)->offset, 24, "offset");
	mu_assert_eq(member_of("node", 4)->type->array.count, 12, "elements");
	type = base_type("either", RZ_BASE_TYPE_KIND_UNION);
	mu_assert_notnull(type, "union");
	mu_assert_eq(rz_vector_len(&type->union_data.members), 2, "members of the union");
	type = base_type("color", RZ_BASE_TYPE_KIND_ENUM);
	mu_assert_notnull(type, "enumeration");
	const RzTypeEnumCase *cas = rz_vector_index_ptr(&type->enum_data.cases, 0);
	mu_assert_streq(cas->name, "RED", "name of the case");
	mu_assert_eq(cas->val, 7, "value of the case");
	mu_assert_true(check_printed(3), "printed types");
	done();
	mu_end;
}

/** Types which refer to themselves have no type, structures and unions are only named then */
static bool test_pdb_cycles(void) {
	enum { ARGS = 8 };
	const ut32 self = FIRST;
	pointer_to(self);
	modifier(FIRST + 1);
	array_of(FIRST + 2, 3);
	procedure(FIRST + 3, 0);
	// every argument is the function itself
	ut32 types[ARGS];
	for (int i = 0; i < ARGS; i++) {
		types[i] = FIRST + 5;
	}
	arguments(ARGS, types);
	const ut32 function = procedure(INT_TYPE, FIRST + 4);
	mu_assert_eq(function, FIRST + 5, "index of the function");
	for (int i = 0; i < 6; i++) {
		char name[] = { 's', '0' + i, 0 };
		structure_with(name, "m", FIRST + i);
	}
	// an enumeration of itself
	const ut32 enumerated = FIRST + t.count;
	enumeration("e", 0, enumerated, 0);
	// a structure and a union which contain each other, without a declaration
	const ut32 fields = FIRST + t.count;
	begin(LF_FIELDLIST);
	member("inner", fields + 3, 0);
	member("same", fields + 1, 0);
	member("number", INT_TYPE, 4);
	end();
	structure("outer", 0, fields, 8);
	const ut32 union_fields = begin(LF_FIELDLIST);
	member("outer", fields + 1, 0);
	end();
	union_of("inner", 0, union_fields, 8);
	structure("last", 0, 0, 4);
	mu_assert_true(load(), "loaded");
	mu_assert_notnull(base_type("last", RZ_BASE_TYPE_KIND_STRUCT), "last type");
	const RzBaseType *type = base_type("outer", RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_notnull(type, "structure");
	mu_assert_eq(rz_vector_len(&type->struct_data.members), 3, "members of the structure");
	mu_assert_streq(member_type("outer", 0), "union inner", "member with the union");
	mu_assert_streq(member_type("outer", 1), "struct outer", "member with the structure itself");
	type = base_type("inner", RZ_BASE_TYPE_KIND_UNION);
	mu_assert_eq(rz_vector_len(&type->union_data.members), 1, "members of the union");
	done();
	mu_end;
}

static bool test_pdb_chain(void) {
	enum { COUNT = 60000 };
	structure_with("chain", "m", FIRST + 2);
	for (ut32 i = 0; i < COUNT; i++) {
		pointer_to(FIRST + t.count + 1);
	}
	structure("last", 0, 0, 4);
	mu_assert_true(load(), "loaded");
	mu_assert_notnull(base_type("chain", RZ_BASE_TYPE_KIND_STRUCT), "structure with the chain");
	mu_assert_notnull(base_type("last", RZ_BASE_TYPE_KIND_STRUCT), "last type");
	done();
	mu_end;
}

/** Each function has two arguments of the next one */
static bool test_pdb_function_tree(void) {
	enum { COUNT = 40 };
	structure_with("tree", "m", FIRST + 3);
	for (ut32 i = 0; i < COUNT; i++) {
		const ut32 next = FIRST + t.count + 3;
		arguments(2, (const ut32[]){ next, next });
		procedure(INT_TYPE, next - 3);
	}
	mu_assert_true(load(), "loaded");
	const RzCallable *callable = rz_type_func_get(t.typedb, "m");
	mu_assert_notnull(callable, "first function");
	mu_assert_eq(rz_pvector_len(callable->args), 2, "arguments");
	done();
	mu_end;
}

static bool test_pdb_continued_fields(void) {
	begin(LF_FIELDLIST);
	member("c", INT_TYPE, 8);
	end();
	begin(LF_FIELDLIST);
	member("b", INT_TYPE, 4);
	continued(FIRST);
	end();
	const ut32 fields = begin(LF_FIELDLIST);
	member("a", INT_TYPE, 0);
	continued(FIRST + 1);
	end();
	structure("continued", 0, fields, 12);
	// a list which continues itself, and two lists which continue each other
	const ut32 cycle = FIRST + t.count;
	begin(LF_FIELDLIST);
	member("a", INT_TYPE, 0);
	continued(cycle);
	end();
	structure("cycle", 0, cycle, 4);
	const ut32 first = FIRST + t.count;
	begin(LF_FIELDLIST);
	member("a", INT_TYPE, 0);
	continued(first + 1);
	end();
	begin(LF_FIELDLIST);
	member("b", INT_TYPE, 0);
	continued(first);
	end();
	union_of("cycle2", 0, first, 4);
	const ut32 cases = FIRST + t.count;
	begin(LF_FIELDLIST);
	put16(LF_ENUMERATE);
	put16(PUBLIC);
	put16(7);
	put_str("RED");
	continued(cases);
	end();
	enumeration("cycle3", 0, INT_TYPE, cases);
	mu_assert_true(load(), "loaded");
	const RzBaseType *type = base_type("continued", RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_eq(rz_vector_len(&type->struct_data.members), 3, "members of three lists");
	mu_assert_streq(member_of("continued", 2)->name, "c", "last member");
	type = base_type("cycle", RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_eq(rz_vector_len(&type->struct_data.members), 1, "members of the list which continues itself");
	type = base_type("cycle2", RZ_BASE_TYPE_KIND_UNION);
	mu_assert_eq(rz_vector_len(&type->union_data.members), 2, "members of the lists which continue each other");
	type = base_type("cycle3", RZ_BASE_TYPE_KIND_ENUM);
	mu_assert_eq(rz_vector_len(&type->enum_data.cases), 1, "cases of the list which continues itself");
	done();
	mu_end;
}

/** A type which replaces another one of a different kind also replaces it in the list of printed types */
static bool test_pdb_replaced_types(void) {
	const ut32 fields = begin(LF_FIELDLIST);
	member("m", INT_TYPE, 0);
	end();
	structure("same", 0, fields, 4);
	union_of("same", 0, fields, 4);
	structure("other", 0, fields, 4);
	enumeration("other", 0, INT_TYPE, 0);
	mu_assert_true(load(), "loaded");
	mu_assert_notnull(base_type("same", RZ_BASE_TYPE_KIND_UNION), "union");
	mu_assert_notnull(base_type("other", RZ_BASE_TYPE_KIND_ENUM), "enumeration");
	mu_assert_true(check_printed(2), "printed types");
	done();
	mu_end;
}

/** A member of a type has a type with the same name, which replaces the outer one while its members are parsed */
static bool test_pdb_replaced_by_member(void) {
	const ut32 fields = begin(LF_FIELDLIST);
	member("m", INT_TYPE, 0);
	end();
	const ut32 outer = FIRST + t.count;
	begin(LF_FIELDLIST);
	member("a", INT_TYPE, 0);
	member("b", outer + 2, 4);
	member("c", INT_TYPE, 8);
	end();
	structure("same", 0, outer, 12);
	union_of("same", 0, fields, 4);
	const ut32 outer2 = FIRST + t.count;
	begin(LF_FIELDLIST);
	member("a", INT_TYPE, 0);
	member("b", outer2 + 2, 4);
	member("c", INT_TYPE, 8);
	end();
	structure("twice", 0, outer2, 12);
	structure("twice", 0, fields, 4);
	mu_assert_true(load(), "loaded");
	// the types are parsed in the order of their indices, the last definition stays
	const RzBaseType *type = base_type("twice", RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_notnull(type, "structure");
	mu_assert_eq(rz_vector_len(&type->struct_data.members), 3, "members of the outer structure");
	mu_assert_streq(member_of("twice", 0)->name, "a", "first member of the outer structure");
	mu_assert_eq(type->size, 12, "size of the outer structure");
	type = base_type("same", RZ_BASE_TYPE_KIND_UNION);
	mu_assert_notnull(type, "union, which has the last definition");
	mu_assert_eq(rz_vector_len(&type->union_data.members), 1, "members of the union");
	mu_assert_true(check_printed(2), "printed types");
	done();
	mu_end;
}

/** The types of numbers are added to the tree of types while they are parsed, which must not hide another type */
static bool test_pdb_all_types(void) {
	enum { COUNT = 200 };
	for (ut32 i = 0; i < COUNT; i++) {
		char name[16];
		rz_strf(name, "s%d", (int)i);
		structure_with(name, "m", i + 1);
	}
	mu_assert_true(load(), "loaded");
	for (ut32 i = 0; i < COUNT; i++) {
		char name[16];
		rz_strf(name, "s%d", (int)i);
		mu_assert_notnull(base_type(name, RZ_BASE_TYPE_KIND_STRUCT), name);
	}
	mu_assert_true(check_printed(COUNT), "printed types");
	done();
	mu_end;
}

static bool test_pdb_parse_without_load(void) {
	structure_with("s", "m", INT_TYPE);
	mu_assert_true(load(), "loaded");
	RzPdbTpiStream *stream = t.pdb->s_tpi;
	RzPdbTpiType *type = rz_bin_pdb_get_type_by_index(stream, FIRST + 1);
	// load again, and parse into a database which has not the type
	rz_type_db_pdb_load(t.typedb, t.pdb);
	rz_type_db_purge(t.typedb);
	rz_list_free(stream->print_type);
	stream->print_type = NULL;
	type->parsed = false;
	RzType *parsed = rz_type_db_pdb_parse(t.typedb, stream, type);
	mu_assert_streq(type_string(parsed), "struct s", "type");
	rz_type_free(parsed);
	mu_assert_true(check_printed(1), "printed types");
	done();
	mu_end;
}

/** The index of a list of arguments can refer to any type */
static bool test_pdb_wrong_arguments(void) {
	begin(LF_ARGLIST);
	const ut32 damaged = end();
	const ut32 other = structure("other", 0, 0, 4);
	const ut32 targets[] = { damaged, INT_TYPE, other, 0 };
	ut32 functions[RZ_ARRAY_SIZE(targets)];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(targets); i++) {
		functions[i] = procedure(VOID_TYPE, targets[i]);
	}
	const ut32 fields = begin(LF_FIELDLIST);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(targets); i++) {
		char name[] = { 'f', '0' + i, 0 };
		member(name, functions[i], 0);
	}
	end();
	structure("functions", 0, fields, 4);
	mu_assert_true(load(), "loaded");
	const RzBaseType *type = base_type("functions", RZ_BASE_TYPE_KIND_STRUCT);
	mu_assert_notnull(type, "structure");
	mu_assert_eq(rz_vector_len(&type->struct_data.members), RZ_ARRAY_SIZE(targets), "members");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(targets); i++) {
		char name[] = { 'f', '0' + i, 0 };
		const RzCallable *callable = rz_type_func_get(t.typedb, name);
		mu_assert_notnull(callable, "function");
		mu_assert_eq(rz_pvector_len(callable->args), 0, "arguments");
	}
	done();
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_pdb_types);
	mu_run_test(test_pdb_cycles);
	mu_run_test(test_pdb_chain);
	mu_run_test(test_pdb_function_tree);
	mu_run_test(test_pdb_continued_fields);
	mu_run_test(test_pdb_replaced_types);
	mu_run_test(test_pdb_replaced_by_member);
	mu_run_test(test_pdb_all_types);
	mu_run_test(test_pdb_wrong_arguments);
	mu_run_test(test_pdb_parse_without_load);
	return tests_passed != tests_run;
}

mu_main(all_tests)
