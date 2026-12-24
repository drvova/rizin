// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_bin_stabs.h>
#include <rz_type.h>
#include "minunit.h"

static void push_record(RzBinStabs *stabs, RzBinStabsType type, const char *string) {
	RzBinStabsEntry entry = { .strx = 1, .type = type, .value = 0x1000, .string = string };
	rz_vector_push(&stabs->entries, &entry);
}

/// Number of pointers, arrays and the final type.
static size_t type_depth(const RzType *type) {
	size_t depth = 0;
	while (type) {
		depth++;
		type = type->kind == RZ_TYPE_KIND_POINTER  ? type->pointer.type
			: type->kind == RZ_TYPE_KIND_ARRAY ? type->array.type
							   : NULL;
	}
	return depth;
}

/// Bounds which start with 0 are octal numbers.
bool test_stabs_octal_range(void) {
	static const struct {
		const char *string;
		const char *name;
		ut64 size;
	} types[] = {
		{ "unsigned int:t(0,4)=r(0,4);0;037777777777;", "unsigned int", 32 },
		{ "long unsigned int:t(0,5)=r(0,5);0;01777777777777777777777;", "long unsigned int", 64 },
		{ "short unsigned int:t(0,6)=r(0,6);0;0177777;", "short unsigned int", 16 },
		{ "byte:t(0,7)=r(0,7);0;0377;", "byte", 8 },
		{ "decimal:t(0,8)=r(0,8);0;4294967295;", "decimal", 32 },
		{ "small:t(0,9)=r(0,9);-128;127;", "small", 8 },
	};
	RzBinStabs stabs = { 0 };
	rz_vector_init(&stabs.entries, sizeof(RzBinStabsEntry), NULL, NULL);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(types); i++) {
		push_record(&stabs, RZ_BIN_STABS_N_LSYM, types[i].string);
	}
	RzTypeDB *typedb = rz_type_db_new();
	RzBinStabsDebugInfo *di = rz_bin_stabs_debug_info(&stabs, typedb);
	mu_assert_notnull(di, "debug info");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(types); i++) {
		RzBaseType *type = rz_type_db_get_base_type(typedb, types[i].name);
		mu_assert_notnull(type, types[i].name);
		mu_assert_eq(type->size, types[i].size, types[i].name);
	}
	rz_bin_stabs_debug_info_free(di);
	rz_type_db_free(typedb);
	rz_vector_fini(&stabs.entries);
	mu_end;
}

/// The size of a type must not grow with the number of records, because all of them can be nested.
bool test_stabs_nested_references(void) {
	enum { RECORDS = 200 };
	static char strings[RECORDS][64];
	RzBinStabs stabs = { 0 };
	rz_vector_init(&stabs.entries, sizeof(RzBinStabsEntry), NULL, NULL);
	push_record(&stabs, RZ_BIN_STABS_N_GSYM, "first:G(0,1)=r(0,1);-128;127;");
	for (size_t i = 0; i < RECORDS; i++) {
		rz_strf(strings[i], "v%d:G(0,%d)=*(0,%d)", (int)i, (int)i + 2, (int)i + 1);
		push_record(&stabs, RZ_BIN_STABS_N_GSYM, strings[i]);
	}
	RzTypeDB *typedb = rz_type_db_new();
	RzBinStabsDebugInfo *di = rz_bin_stabs_debug_info(&stabs, typedb);
	mu_assert_notnull(di, "debug info");
	mu_assert_eq(rz_pvector_len(&di->symbols), RECORDS + 1, "symbols");
	size_t max = 0;
	void **it;
	rz_pvector_foreach (&di->symbols, it) {
		const RzBinStabsSymbol *symbol = *it;
		max = RZ_MAX(max, type_depth(symbol->type));
	}
	mu_assert_eq(max, 64, "depth of the types");
	RzBinStabsSymbol *third = rz_pvector_at(&di->symbols, 3);
	mu_assert_eq(type_depth(third->type), 4, "depth of char ***");
	mu_assert_streq(third->type->pointer.type->pointer.type->pointer.type->identifier.name, "char", "char ***");
	rz_bin_stabs_debug_info_free(di);
	rz_type_db_free(typedb);
	rz_vector_fini(&stabs.entries);
	mu_end;
}

bool test_stabs_array_bounds(void) {
	static const struct {
		const char *string;
		ut64 count;
	} arrays[] = {
		{ "a:G(0,2)=ar(0,1);0;15;(0,3)", 16 },
		{ "a:G(0,2)=ar(0,1);5;4;(0,3)", 0 },
		{ "a:G(0,2)=ar(0,1);-1;9223372036854775807;(0,3)", 0x8000000000000001 },
		{ "a:G(0,2)=ar(0,1);-9223372036854775808;9223372036854775807;(0,3)", 0 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(arrays); i++) {
		RzBinStabs stabs = { 0 };
		rz_vector_init(&stabs.entries, sizeof(RzBinStabsEntry), NULL, NULL);
		push_record(&stabs, RZ_BIN_STABS_N_GSYM, arrays[i].string);
		RzTypeDB *typedb = rz_type_db_new();
		RzBinStabsDebugInfo *di = rz_bin_stabs_debug_info(&stabs, typedb);
		mu_assert_notnull(di, "debug info");
		RzBinStabsSymbol *symbol = rz_pvector_at(&di->symbols, 0);
		mu_assert_notnull(symbol, "symbol");
		mu_assert_eq(symbol->type->kind, RZ_TYPE_KIND_ARRAY, "array");
		mu_assert_eq(symbol->type->array.count, arrays[i].count, arrays[i].string);
		rz_bin_stabs_debug_info_free(di);
		rz_type_db_free(typedb);
		rz_vector_fini(&stabs.entries);
	}
	mu_end;
}

/// Types without a name are numbered.
bool test_stabs_anonymous_types(void) {
	static const char *const names[] = { "anonymous struct 0", "anonymous union 1", "anonymous enum 2" };
	RzBinStabs stabs = { 0 };
	rz_vector_init(&stabs.entries, sizeof(RzBinStabsEntry), NULL, NULL);
	push_record(&stabs, RZ_BIN_STABS_N_GSYM, "a:G(0,1)=s4x:(0,9),0,32;;");
	push_record(&stabs, RZ_BIN_STABS_N_GSYM, "b:G(0,2)=u4x:(0,9),0,32;;");
	push_record(&stabs, RZ_BIN_STABS_N_GSYM, "c:G(0,3)=ex:1,;");
	RzTypeDB *typedb = rz_type_db_new();
	RzBinStabsDebugInfo *di = rz_bin_stabs_debug_info(&stabs, typedb);
	mu_assert_notnull(di, "debug info");
	mu_assert_eq(rz_pvector_len(&di->symbols), RZ_ARRAY_SIZE(names), "symbols");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		RzBinStabsSymbol *symbol = rz_pvector_at(&di->symbols, i);
		mu_assert_streq(symbol->type->identifier.name, names[i], "name");
		mu_assert_notnull(rz_type_db_get_base_type(typedb, names[i]), "base type");
	}
	rz_bin_stabs_debug_info_free(di);
	rz_type_db_free(typedb);
	rz_vector_fini(&stabs.entries);
	mu_end;
}

/// The Odin version has its own declarations of the structures in rz_bin_stabs.h.
bool test_bin_stabs_layout(void) {
	mu_assert_eq(offsetof(RzBinStabsEntry, type), 4, "RzBinStabsEntry.type");
	mu_assert_eq(offsetof(RzBinStabsEntry, other), 8, "RzBinStabsEntry.other");
	mu_assert_eq(offsetof(RzBinStabsEntry, desc), 10, "RzBinStabsEntry.desc");
	mu_assert_eq(offsetof(RzBinStabs, str), sizeof(RzVector), "RzBinStabs.str");
	mu_assert_eq(offsetof(RzBinStabsSymbol, kind), sizeof(void *), "RzBinStabsSymbol.kind");
	mu_assert_eq(offsetof(RzBinStabsDebugInfo, symbols), 0, "RzBinStabsDebugInfo.symbols");
	mu_assert_eq(sizeof(RzBinStabsDebugInfo), sizeof(RzPVector), "RzBinStabsDebugInfo");
	mu_assert_eq(sizeof(RzBinStabsType), sizeof(int), "RzBinStabsType");
	mu_assert_eq(sizeof(RzBinStabsSymbolKind), sizeof(int), "RzBinStabsSymbolKind");
	if (sizeof(void *) == 8) {
		mu_assert_eq(offsetof(RzBinStabsEntry, value), 16, "RzBinStabsEntry.value");
		mu_assert_eq(offsetof(RzBinStabsEntry, string), 24, "RzBinStabsEntry.string");
		mu_assert_eq(sizeof(RzBinStabsEntry), 32, "RzBinStabsEntry");
		mu_assert_eq(offsetof(RzBinStabs, str_size), sizeof(RzVector) + 8, "RzBinStabs.str_size");
		mu_assert_eq(offsetof(RzBinStabs, big_endian), sizeof(RzVector) + 16, "RzBinStabs.big_endian");
		mu_assert_eq(sizeof(RzBinStabs), sizeof(RzVector) + 24, "RzBinStabs");
		mu_assert_eq(offsetof(RzBinStabsSymbol, type), 16, "RzBinStabsSymbol.type");
		mu_assert_eq(offsetof(RzBinStabsSymbol, value), 24, "RzBinStabsSymbol.value");
		mu_assert_eq(offsetof(RzBinStabsSymbol, function), 32, "RzBinStabsSymbol.function");
		mu_assert_eq(sizeof(RzBinStabsSymbol), 40, "RzBinStabsSymbol");
	}
	mu_end;
}

bool all_tests() {
	mu_run_test(test_bin_stabs_layout);
	mu_run_test(test_stabs_octal_range);
	mu_run_test(test_stabs_nested_references);
	mu_run_test(test_stabs_array_bounds);
	mu_run_test(test_stabs_anonymous_types);
	return tests_passed != tests_run;
}

mu_main(all_tests)
