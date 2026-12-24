// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"
#include "../../librz/bin/format/wasm/wasm.h"

#define I32 0x7f

/** \brief Append a section with less than 128 bytes. */
#define SECTION(module, id, ...) \
	do { \
		const ut8 content[] = { __VA_ARGS__ }; \
		append_section(module, id, content, sizeof(content)); \
	} while (0)

static void append_section(RzBuffer *module, ut8 id, const ut8 *content, ut8 size) {
	const ut8 header[] = { id, size };
	rz_buf_append_bytes(module, header, sizeof(header));
	rz_buf_append_bytes(module, content, size);
}

static RzBuffer *new_module(void) {
	const ut8 header[] = { 0, 'a', 's', 'm', 1, 0, 0, 0 };
	return rz_buf_new_with_bytes(header, sizeof(header));
}

/** \brief Append code with a number of functions without instructions. The first byte of code is at offset + 3. */
static ut64 append_functions(RzBuffer *module, ut8 count) {
	ut8 code[1 + 3 * 40] = { count };
	const ut64 offset = rz_buf_size(module) + 3;
	for (size_t i = 0; i < count; i++) {
		code[1 + i * 3] = 2;
		code[3 + i * 3] = RZ_BIN_WASM_END_OF_CODE;
	}
	append_section(module, RZ_BIN_WASM_SECTION_CODE, code, 1 + 3 * count);
	return offset + 2;
}

/** \brief Open the module and release it. */
static RzBinFile *open_module(RzBin *bin, RzBuffer *module) {
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = "wasm";
	opt.filename = "module.wasm";
	RzBinFile *bf = rz_bin_open_buf(bin, module, &opt);
	rz_buf_free(module);
	return bf && bf->o && bf->o->bin_obj ? bf : NULL;
}

static const RzBinSymbol *symbol_at(RzBinFile *bf, size_t index) {
	return index < rz_pvector_len(bf->o->symbols) ? rz_pvector_at(bf->o->symbols, index) : NULL;
}

static bool test_layout(void) {
#define CHECK_LAYOUT(type, field, offset) mu_assert_eq(rz_offsetof(type, field), offset, #type "." #field)
	mu_assert_eq(sizeof(RzBinWasmResizableLimits), 12, "RzBinWasmResizableLimits");
	mu_assert_eq(sizeof(RzBinWasmName), 16, "RzBinWasmName");
	mu_assert_eq(sizeof(RzBinWasmSection), 40, "RzBinWasmSection");
	CHECK_LAYOUT(RzBinWasmSection, name, 16);
	CHECK_LAYOUT(RzBinWasmSection, count, 36);
	mu_assert_eq(sizeof(RzBinWasmTypeEntry), 24, "RzBinWasmTypeEntry");
	CHECK_LAYOUT(RzBinWasmTypeEntry, return_type, 17);
	mu_assert_eq(sizeof(RzBinWasmImportEntry), 56, "RzBinWasmImportEntry");
	CHECK_LAYOUT(RzBinWasmImportEntry, kind, 32);
	CHECK_LAYOUT(RzBinWasmImportEntry, type_t, 36);
	mu_assert_eq(sizeof(RzBinWasmTableEntry), 16, "RzBinWasmTableEntry");
	mu_assert_eq(sizeof(RzBinWasmMemoryEntry), 12, "RzBinWasmMemoryEntry");
	mu_assert_eq(sizeof(RzBinWasmGlobalEntry), 16, "RzBinWasmGlobalEntry");
	mu_assert_eq(sizeof(RzBinWasmExportEntry), 24, "RzBinWasmExportEntry");
	CHECK_LAYOUT(RzBinWasmExportEntry, index, 20);
	mu_assert_eq(sizeof(RzBinWasmStartEntry), 4, "RzBinWasmStartEntry");
	mu_assert_eq(sizeof(RzBinWasmLocalEntry), 8, "RzBinWasmLocalEntry");
	mu_assert_eq(sizeof(RzBinWasmCodeEntry), 32, "RzBinWasmCodeEntry");
	CHECK_LAYOUT(RzBinWasmCodeEntry, code, 16);
	CHECK_LAYOUT(RzBinWasmCodeEntry, byte, 24);
	mu_assert_eq(sizeof(RzBinWasmDataEntry), 24, "RzBinWasmDataEntry");
	CHECK_LAYOUT(RzBinWasmDataEntry, data, 20);
	mu_assert_eq(sizeof(RzBinWasmCustomNameFunctionNames), 16, "RzBinWasmCustomNameFunctionNames");
	mu_assert_eq(sizeof(RzBinWasmCustomNameLocalName), 16, "RzBinWasmCustomNameLocalName");
	mu_assert_eq(sizeof(RzBinWasmCustomNameLocalNames), 16, "RzBinWasmCustomNameLocalNames");
	mu_assert_eq(sizeof(RzBinWasmCustomNameEntry), 24, "RzBinWasmCustomNameEntry");
	CHECK_LAYOUT(RzBinWasmCustomNameEntry, func, 16);
	mu_assert_eq(sizeof(RzBinWasmObj), 120, "RzBinWasmObj");
	CHECK_LAYOUT(RzBinWasmObj, entrypoint, 16);
	CHECK_LAYOUT(RzBinWasmObj, g_sections, 24);
	CHECK_LAYOUT(RzBinWasmObj, g_names, 112);
#undef CHECK_LAYOUT
	mu_end;
}

static bool test_module(void) {
	RzBin *bin = rz_bin_new();
	RzBuffer *module = new_module();
	SECTION(module, RZ_BIN_WASM_SECTION_TYPE, 2, 0x60, 2, I32, 0x7e, 1, I32, 0x60, 0, 0);
	SECTION(module, RZ_BIN_WASM_SECTION_IMPORT, 4,
		3, 'e', 'n', 'v', 1, 'f', RZ_BIN_WASM_EXTERNALKIND_Function, 1,
		3, 'e', 'n', 'v', 1, 't', RZ_BIN_WASM_EXTERNALKIND_Table, 0x70, 1, 2, 3,
		3, 'e', 'n', 'v', 1, 'm', RZ_BIN_WASM_EXTERNALKIND_Memory, 0, 5,
		3, 'e', 'n', 'v', 1, 'g', RZ_BIN_WASM_EXTERNALKIND_Global, 0x7e, 1);
	SECTION(module, RZ_BIN_WASM_SECTION_EXPORT, 2, 1, 'a', RZ_BIN_WASM_EXTERNALKIND_Function, 1, 1, 'b', RZ_BIN_WASM_EXTERNALKIND_Memory, 2);
	const ut64 code = rz_buf_size(module) + 3;
	SECTION(module, RZ_BIN_WASM_SECTION_CODE, 2, 6, 2, 1, I32, 3, 0x7e, RZ_BIN_WASM_END_OF_CODE, 3, 0, 1, RZ_BIN_WASM_END_OF_CODE);
	SECTION(module, RZ_BIN_WASM_SECTION_DATA, 1, 0, 0x41, 8, RZ_BIN_WASM_END_OF_CODE, 3, 'a', 'b', 'c');
	SECTION(module, RZ_BIN_WASM_SECTION_CUSTOM, 4, 'n', 'a', 'm', 'e', RZ_BIN_WASM_NAMETYPE_Function, 11, 3, 0, 1, 'f', 1, 1, 'x', 2, 2, 'y', 'z');
	RzBinFile *bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->arch, "wasm", "arch");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 6, "sections");
	mu_assert_streq(((RzBinSection *)rz_pvector_at(bf->o->sections, 5))->name, "name", "custom section");
	const RzBinWasmObj *wasm = bf->o->bin_obj;
	const RzBinWasmTypeEntry *type = rz_list_first_val(wasm->g_types);
	mu_assert_eq(type->param_count, 2, "parameters");
	mu_assert_eq(type->param_types[1], 0x7e, "second parameter");
	mu_assert_eq(type->return_type, I32, "return type");
	const RzBinWasmImportEntry *table = rz_list_get_n(wasm->g_imports, 1);
	mu_assert_eq(table->type_t.limits.maximum, 3, "limit of the table");
	const RzBinWasmDataEntry *data = rz_list_first_val(wasm->g_datas);
	mu_assert_eq(data->offset.len, 3, "length of the expression");
	mu_assert_eq(data->size, 3, "size of the data");

	mu_assert_eq(rz_pvector_len(bf->o->imports), 4, "imports");
	const RzBinImport *import = rz_pvector_at(bf->o->imports, 3);
	mu_assert_streq(import->name, "g", "name");
	mu_assert_streq(import->classname, "env", "module");
	mu_assert_streq(import->type, "GLOBAL", "type");
	mu_assert_eq(import->ordinal, 3, "ordinal");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 6, "symbols");
	const RzBinSymbol *symbol = symbol_at(bf, 4);
	mu_assert_streq(symbol->name, "x", "name of the first function");
	mu_assert_streq(symbol->bind, RZ_BIN_BIND_GLOBAL_STR, "exported function");
	mu_assert_eq(symbol->vaddr, code + 6, "address behind the locals");
	mu_assert_eq(symbol->size, 1, "size");
	symbol = symbol_at(bf, 5);
	mu_assert_streq(symbol->name, "yz", "name of the second function");
	mu_assert_streq(symbol->bind, "NONE", "index of an exported memory");
	mu_assert_eq(((RzBinAddr *)rz_pvector_at(bf->o->entries, 0))->vaddr, code + 6, "first function without a start section");
	mu_assert_notnull(bf->o->structured_data, "structured data");
	rz_bin_free(bin);
	mu_end;
}

static bool test_start(void) {
	// The index of the start function counts the imported functions.
	RzBin *bin = rz_bin_new();
	RzBuffer *module = new_module();
	SECTION(module, RZ_BIN_WASM_SECTION_IMPORT, 2,
		1, 'm', 1, 'f', RZ_BIN_WASM_EXTERNALKIND_Function, 0,
		1, 'm', 1, 'g', RZ_BIN_WASM_EXTERNALKIND_Global, I32, 0);
	SECTION(module, RZ_BIN_WASM_SECTION_START, 2);
	const ut64 code = append_functions(module, 3);
	RzBinFile *bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(((RzBinAddr *)rz_pvector_at(bf->o->entries, 0))->vaddr, code + 3, "second function of the module");

	module = new_module();
	SECTION(module, RZ_BIN_WASM_SECTION_IMPORT, 1, 1, 'm', 1, 'f', RZ_BIN_WASM_EXTERNALKIND_Function, 0);
	SECTION(module, RZ_BIN_WASM_SECTION_START, 0);
	append_functions(module, 1);
	bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened with an imported start function");
	mu_assert_eq(((RzBinWasmObj *)bf->o->bin_obj)->entrypoint, 0, "imported function has no address");
	rz_bin_free(bin);
	mu_end;
}

static bool test_init_expression(void) {
	// The byte which ends an expression can be in an immediate.
	RzBin *bin = rz_bin_new();
	RzBuffer *module = new_module();
	SECTION(module, RZ_BIN_WASM_SECTION_GLOBAL, 5,
		I32, 0, 0x41, 11, RZ_BIN_WASM_END_OF_CODE,
		0x7e, 0, 0x42, 0x8b, 11, RZ_BIN_WASM_END_OF_CODE,
		0x7d, 0, 0x43, 11, 11, 11, 11, RZ_BIN_WASM_END_OF_CODE,
		0x7c, 0, 0x44, 0, 0, 0, 0, 0, 0, 11, 0, RZ_BIN_WASM_END_OF_CODE,
		I32, 1, 0x23, 11, RZ_BIN_WASM_END_OF_CODE);
	SECTION(module, RZ_BIN_WASM_SECTION_DATA, 2,
		0, 0x41, 0x80, 11, RZ_BIN_WASM_END_OF_CODE, 1, 'a',
		0, 0x41, 1, 0x41, 11, 0x6a, RZ_BIN_WASM_END_OF_CODE, 2, 'b', 'c');
	RzBinFile *bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	const RzBinWasmObj *wasm = bf->o->bin_obj;
	mu_assert_eq(rz_list_length(wasm->g_globals), 5, "globals");
	const RzBinWasmGlobalEntry *global = rz_list_last_val(wasm->g_globals);
	mu_assert_eq(global->content_type, I32, "type of the last global");
	mu_assert_eq(global->mutability, 1, "mutability of the last global");
	mu_assert_eq(rz_list_length(wasm->g_datas), 2, "segments");
	const RzBinWasmDataEntry *data = rz_list_last_val(wasm->g_datas);
	mu_assert_eq(data->offset.len, 6, "length of the expression with an addition");
	mu_assert_eq(data->size, 2, "size of the second segment");
	rz_bin_free(bin);
	mu_end;
}

static bool test_sparse_names(void) {
	RzBin *bin = rz_bin_new();
	RzBuffer *module = new_module();
	append_functions(module, 4);
	SECTION(module, RZ_BIN_WASM_SECTION_CUSTOM, 4, 'n', 'a', 'm', 'e',
		RZ_BIN_WASM_NAMETYPE_Module, 2, 1, 'm',
		RZ_BIN_WASM_NAMETYPE_Function, 13, 4, 1, 1, 'a', 3, 1, 'b', 3, 1, 'c', 0x87, 2, 0,
		RZ_BIN_WASM_NAMETYPE_Local, 6, 1, 1, 1, 5, 1, 'l');
	RzBinFile *bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(symbol_at(bf, 0)->name, "fcn.0", "function without a name");
	mu_assert_streq(symbol_at(bf, 1)->name, "a", "function 1");
	mu_assert_streq(symbol_at(bf, 2)->name, "fcn.2", "function between the named ones");
	mu_assert_streq(symbol_at(bf, 3)->name, "b", "first name of function 3");
	rz_bin_free(bin);
	mu_end;
}

static bool test_exported_function(void) {
	RzBin *bin = rz_bin_new();
	RzBuffer *module = new_module();
	SECTION(module, RZ_BIN_WASM_SECTION_EXPORT, 1, 1, 'e', RZ_BIN_WASM_EXTERNALKIND_Function, 0xab, 2);
	const ut8 header[] = { RZ_BIN_WASM_SECTION_CODE, 0x86, 7, 0xac, 2 };
	const ut8 function[] = { 2, 0, RZ_BIN_WASM_END_OF_CODE };
	rz_buf_append_bytes(module, header, sizeof(header));
	for (size_t i = 0; i < 300; i++) {
		rz_buf_append_bytes(module, function, sizeof(function));
	}
	SECTION(module, RZ_BIN_WASM_SECTION_CUSTOM, 4, 'n', 'a', 'm', 'e',
		RZ_BIN_WASM_NAMETYPE_Function, 9, 2, 0xaa, 2, 1, 'a', 0xab, 2, 1, 'b');
	RzBinFile *bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 300, "symbols");
	mu_assert_streq(symbol_at(bf, 298)->bind, "NONE", "function 298");
	mu_assert_streq(symbol_at(bf, 299)->name, "b", "name of function 299");
	mu_assert_streq(symbol_at(bf, 299)->bind, RZ_BIN_BIND_GLOBAL_STR, "exported function 299");
	rz_bin_free(bin);
	mu_end;
}

static bool test_unknown_names(void) {
	// The names are in the second custom section, and there are names of globals and data segments.
	RzBin *bin = rz_bin_new();
	RzBuffer *module = new_module();
	append_functions(module, 1);
	SECTION(module, RZ_BIN_WASM_SECTION_CUSTOM, 5, 'o', 't', 'h', 'e', 'r', 1, 2, 3);
	SECTION(module, RZ_BIN_WASM_SECTION_CUSTOM, 4, 'n', 'a', 'm', 'e',
		RZ_BIN_WASM_NAMETYPE_Function, 4, 1, 0, 1, 'f',
		7, 7, 1, 0, 4, 'g', 'l', 'o', 'b',
		9, 4, 1, 0, 1, 'd');
	RzBinFile *bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(symbol_at(bf, 0)->name, "f", "name");
	rz_bin_free(bin);
	mu_end;
}

static bool test_unknown_section(void) {
	// The section with the number of data segments is between the elements and the code.
	RzBin *bin = rz_bin_new();
	RzBuffer *module = new_module();
	SECTION(module, 12, 1);
	SECTION(module, 12, 0x81, 0);
	const ut64 code = append_functions(module, 1);
	RzBinFile *bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 1, "sections");
	mu_assert_eq(rz_pvector_len(bf->o->symbols), 1, "symbols");
	mu_assert_eq(symbol_at(bf, 0)->vaddr, code, "vaddr");
	rz_bin_free(bin);
	mu_end;
}

static bool test_multiple_results(void) {
	RzBin *bin = rz_bin_new();
	RzBuffer *module = new_module();
	SECTION(module, RZ_BIN_WASM_SECTION_TYPE, 2, 0x60, 0, 2, 0x7e, I32, 0x60, 1, I32, 0);
	RzBinFile *bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	const RzBinWasmObj *wasm = bf->o->bin_obj;
	mu_assert_eq(rz_list_length(wasm->g_types), 2, "types");
	const RzBinWasmTypeEntry *type = rz_list_first_val(wasm->g_types);
	mu_assert_eq(type->return_count, 2, "results");
	mu_assert_eq(type->return_type, 0x7e, "first result");
	type = rz_list_last_val(wasm->g_types);
	mu_assert_eq(type->param_count, 1, "parameters of the second type");
	rz_bin_free(bin);
	mu_end;
}

static bool test_truncated(void) {
	// Numbers which don't end in the file, or in their section.
	RzBin *bin = rz_bin_new();
	RzBuffer *module = new_module();
	SECTION(module, RZ_BIN_WASM_SECTION_MEMORY, 1, 0, 0x80);
	RzBinFile *bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	const RzBinWasmObj *wasm = bf->o->bin_obj;
	mu_assert_eq(rz_list_length(wasm->g_memories), 0, "number at the end of the file");

	module = new_module();
	SECTION(module, RZ_BIN_WASM_SECTION_MEMORY, 1, 0, 0x80);
	append_functions(module, 1);
	bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	wasm = bf->o->bin_obj;
	mu_assert_eq(rz_list_length(wasm->g_memories), 0, "number at the end of the section");
	mu_assert_eq(rz_list_length(wasm->g_codes), 1, "code");

	// Neither the length of the string nor the number of locals fits into the file.
	module = new_module();
	SECTION(module, RZ_BIN_WASM_SECTION_CODE, 1, 7, 0xff, 0xff, 0xff, 0xff, 0xf, I32, RZ_BIN_WASM_END_OF_CODE);
	SECTION(module, RZ_BIN_WASM_SECTION_CUSTOM, 0xff, 0xff, 0xff, 0xff, 0xf, 'n');
	bf = open_module(bin, module);
	mu_assert_notnull(bf, "opened");
	wasm = bf->o->bin_obj;
	mu_assert_eq(rz_list_length(wasm->g_codes), 0, "too many locals");
	mu_assert_eq(rz_list_length(wasm->g_sections), 1, "too long name");
	rz_bin_free(bin);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_layout);
	mu_run_test(test_module);
	mu_run_test(test_start);
	mu_run_test(test_init_expression);
	mu_run_test(test_sparse_names);
	mu_run_test(test_exported_function);
	mu_run_test(test_unknown_names);
	mu_run_test(test_unknown_section);
	mu_run_test(test_multiple_results);
	mu_run_test(test_truncated);
	return tests_passed != tests_run;
}

mu_main(all_tests)
