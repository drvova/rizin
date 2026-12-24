// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "minunit.h"

static int violations;

static void count_violation(const char *output, const char *function, const char *file, ut32 line, RzLogLevel level, const char *tag, const char *format, ...) {
	if (strstr(output, "assertion")) {
		violations++;
	}
}

static bool load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	return true;
}

static const char *info_language;

static RzBinInfo *plugin_info(RzBinFile *bf) {
	RzBinInfo *info = RZ_NEW0(RzBinInfo);
	info->rclass = rz_str_dup("elf");
	info->lang = info_language;
	return info;
}

static RzBinFile *open_with(RzBin *bin, RzBinPlugin *plugin) {
	plugin->load_buffer = load_buffer;
	if (!rz_bin_plugin_get(bin, plugin->name)) {
		rz_bin_plugin_add(bin, plugin);
	}
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)"content", 7);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = plugin->name;
	opt.pluginname = plugin->name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

static RzBinSection *new_section(const char *name, ut64 vaddr, ut64 paddr, ut64 size, bool is_segment) {
	RzBinSection *s = rz_bin_section_new(name);
	s->vaddr = vaddr;
	s->paddr = paddr;
	s->size = s->vsize = size;
	s->is_segment = is_segment;
	return s;
}

static RzBinMap *new_map(ut64 vaddr, ut64 paddr, ut64 size) {
	RzBinMap *map = RZ_NEW0(RzBinMap);
	map->vaddr = vaddr;
	map->paddr = paddr;
	map->psize = map->vsize = size;
	return map;
}

/// The last page of the address space ends at 2^64, which wraps around to 0.
static bool test_ranges_at_the_end_of_the_address_space(void) {
	const ut64 page = UT64_MAX - 0xfff;
	RzBinObject o = { 0 };
	o.sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	o.maps = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	RzBinSection *section = new_section("section", page, 0x100, 0x1000, false);
	RzBinSection *segment = new_section("segment", page, 0x100, 0x1000, true);
	RzBinSection *unknown = new_section("unknown", UT64_MAX, UT64_MAX, 0x1000, false);
	RzBinMap *map = new_map(page, 0x100, 0x1000);
	rz_pvector_push(o.sections, unknown);
	rz_pvector_push(o.sections, section);
	rz_pvector_push(o.sections, segment);
	rz_pvector_push(o.maps, map);

	mu_assert_ptreq(rz_bin_get_section_at(&o, page, true), section, "start of section");
	mu_assert_ptreq(rz_bin_get_section_at(&o, page + 0x800, true), section, "middle of section");
	mu_assert_ptreq(rz_bin_get_section_at(&o, page - 1, true), NULL, "before section");
	mu_assert_ptreq(rz_bin_get_section_at(&o, 0, true), NULL, "no wrap around");
	mu_assert_ptreq(rz_bin_get_section_at(&o, UT64_MAX, false), NULL, "unknown address");
	mu_assert_ptreq(rz_bin_get_segment_at(&o, page + 0x800, true), segment, "segment");
	mu_assert_ptreq(rz_bin_object_get_map_at(&o, page + 0x800, true), map, "map");
	mu_assert_eq(rz_bin_object_v2p(&o, page + 0x800), 0x900, "v2p");
	mu_assert_eq(rz_bin_object_p2v(&o, 0x900), page + 0x800, "p2v");
	RzPVector *maps = rz_bin_object_get_maps_at(&o, page + 0x800, true);
	mu_assert_eq(rz_pvector_len(maps), 1, "all maps");
	rz_pvector_free(maps);

	RzVector *mapping = rz_bin_object_sections_mapping_list(&o);
	mu_assert_eq(rz_vector_len(mapping), 1, "one segment");
	RzBinSectionMap *sm = rz_vector_index_ptr(mapping, 0);
	mu_assert_eq(rz_pvector_len(&sm->sections), 1, "section in segment");
	rz_vector_free(mapping);

	rz_pvector_free(o.sections);
	rz_pvector_free(o.maps);

	RzPVector *relocs = rz_pvector_new((RzPVectorFree)rz_bin_reloc_free);
	RzBinReloc *reloc = RZ_NEW0(RzBinReloc);
	reloc->vaddr = UT64_MAX - 7;
	rz_pvector_push(relocs, reloc);
	RzBinRelocStorage *storage = rz_bin_reloc_storage_new(relocs);
	mu_assert_ptreq(rz_bin_reloc_storage_get_reloc_in(storage, UT64_MAX - 7, 8), reloc, "reloc");
	mu_assert_ptreq(rz_bin_reloc_storage_get_reloc_in(storage, UT64_MAX - 15, 8), NULL, "before reloc");
	rz_bin_reloc_storage_free(storage);
	mu_end;
}

static bool test_addresses_of_moved_object(void) {
	RzBinObject o = { .baddr_shift = 0x10000 };
	o.maps = rz_pvector_new((RzPVectorFree)rz_bin_map_free);
	RzBinMap *map = new_map(0x1000, 0x100, 0x1000);
	rz_pvector_push(o.maps, map);
	mu_assert_ptreq(rz_bin_object_get_map_at(&o, 0x11080, true), map, "moved map");
	mu_assert_eq(rz_bin_object_p2v(&o, 0x180), 0x1080, "p2v");
	mu_assert_eq(rz_bin_object_v2p(&o, 0x1080), 0x180, "v2p reverses p2v");
	mu_assert_eq(rz_bin_object_v2p(&o, 0x11080), UT64_MAX, "moved address");
	rz_pvector_free(o.maps);
	mu_end;
}

static bool test_reload_keeps_options(void) {
	RzBin *bin = rz_bin_new();
	RzBinPlugin plugin = { .name = "options", .info = plugin_info };
	RzBinFile *bf = open_with(bin, &plugin);
	mu_assert_notnull(bf, "open");
	bf->o->opts.force_elf_to_use_baddr = true;
	bf->o->opts.elf_load_sections = false;
	bf->o->opts.elf_checks_segments = true;
	bf = rz_bin_reload(bin, bf, 0x1000);
	mu_assert_notnull(bf, "reload");
	mu_assert_eq(bf->o->opts.baseaddr, 0x1000, "baseaddr");
	mu_assert_true(bf->o->opts.force_elf_to_use_baddr, "force_elf_to_use_baddr");
	mu_assert_false(bf->o->opts.elf_load_sections, "elf_load_sections");
	mu_assert_true(bf->o->opts.elf_checks_segments, "elf_checks_segments");
	rz_bin_free(bin);
	mu_end;
}

static bool test_file_at_the_end_of_the_address_space(void) {
	RzBin *bin = rz_bin_new();
	RzBinPlugin plugin = { .name = "last", .info = plugin_info };
	RzBinFile *bf = open_with(bin, &plugin);
	mu_assert_notnull(bf, "open");
	bf->o->opts.baseaddr = UT64_MAX - 6;
	mu_assert_ptreq(rz_bin_file_at(bin, UT64_MAX - 7), NULL, "before the file");
	mu_assert_ptreq(rz_bin_file_at(bin, UT64_MAX - 6), bf, "first byte");
	mu_assert_ptreq(rz_bin_file_at(bin, UT64_MAX), bf, "last byte");
	mu_assert_ptreq(rz_bin_file_at(bin, 0), NULL, "no wrap around");
	bf->o->opts.baseaddr = 0x1000;
	bf->size = -1;
	mu_assert_ptreq(rz_bin_file_at(bin, 0x2000), NULL, "size does not fit into an int");
	rz_bin_free(bin);
	mu_end;
}

/// A section which wraps around does not fit into any segment.
static bool test_wrapping_section_is_in_no_segment(void) {
	RzBinObject o = { 0 };
	o.sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	rz_pvector_push(o.sections, new_section("segment", 0x1000, 0, 0x1000, true));
	rz_pvector_push(o.sections, new_section("inside", 0x1800, 0, 0x800, false));
	rz_pvector_push(o.sections, new_section("wraps", 0x1800, 0, UT64_MAX - 0x7ff, false));
	RzVector *mapping = rz_bin_object_sections_mapping_list(&o);
	RzBinSectionMap *sm = rz_vector_index_ptr(mapping, 0);
	mu_assert_eq(rz_pvector_len(&sm->sections), 1, "only one section fits");
	rz_vector_free(mapping);
	rz_pvector_free(o.sections);
	mu_end;
}

static RzPVector *unnamed_sections(RzBinFile *bf) {
	RzPVector *sections = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	for (int i = 0; i < 2; i++) {
		RzBinSection *section = new_section(NULL, 0x1000, 0, 0x100, false);
		section->perm = RZ_PERM_RX;
		rz_pvector_push(sections, section);
	}
	rz_pvector_push(sections, new_section("segment", 0x1000, 0, 0x100, true));
	return sections;
}

static RzPVector *unnamed_imports(RzBinFile *bf) {
	RzPVector *imports = rz_pvector_new((RzPVectorFree)rz_bin_import_free);
	rz_pvector_push(imports, RZ_NEW0(RzBinImport));
	RzBinImport *import = RZ_NEW0(RzBinImport);
	import->name = rz_str_dup("objc_retain");
	rz_pvector_push(imports, import);
	return imports;
}

/// Names of sections and imports are optional.
static bool test_unnamed_sections_and_imports(void) {
	RzBin *bin = rz_bin_new();
	bin->filter = true;
	RzBinPlugin plugin = { .name = "unnamed", .info = plugin_info, .sections = unnamed_sections, .imports = unnamed_imports };
	info_language = NULL;
	RzBinFile *bf = open_with(bin, &plugin);
	mu_assert_notnull(bf, "open");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_null(section->name, "still no name");
	mu_assert_eq(bf->o->lang, RZ_BIN_LANGUAGE_OBJC, "language");
	bf->o->info->arch = rz_str_dup("arm");
	bf->o->info->bits = 16;
	bf->o->info->has_va = true;
	mu_assert_eq(rz_bin_object_get_vaddr(bf->o, 0x10, 0x1011), 0x1011, "address in unnamed section");
	RzVector *mapping = rz_bin_object_sections_mapping_list(bf->o);
	RzBinSectionMap *sm = rz_vector_index_ptr(mapping, 0);
	mu_assert_eq(rz_pvector_len(&sm->sections), 0, "unnamed sections are left out");
	rz_vector_free(mapping);
	rz_bin_free(bin);
	mu_end;
}

static bool test_static_without_info(void) {
	RzBinObject o = { 0 };
	mu_assert_true(rz_bin_object_is_static(&o), "no libraries");
	o.libs = rz_pvector_new(free);
	rz_pvector_push(o.libs, rz_str_dup("libc.so"));
	mu_assert_false(rz_bin_object_is_static(&o), "library without info");
	rz_pvector_free(o.libs);
	mu_end;
}

static bool test_strings_with_shared_address(void) {
	RzBinString *strings[2];
	RzBinStrDb *db = rz_bin_string_database_new(NULL);
	for (int i = 0; i < 2; i++) {
		strings[i] = RZ_NEW0(RzBinString);
		strings[i]->string = rz_str_dup("text");
		strings[i]->paddr = 0x10;
		strings[i]->vaddr = 0x1000 + i;
		mu_assert_true(rz_bin_string_database_add(db, strings[i]), "add");
	}
	RzBinObject o = { .strings = db };
	mu_assert_true(rz_bin_string_database_remove(db, 0x1000, true), "remove the first one, which must be freed");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_strings(&o)), 1, "one left");
	mu_assert_ptreq(rz_bin_object_get_string_at(&o, 0x1000, true), NULL, "removed");
	mu_assert_ptreq(rz_bin_object_get_string_at(&o, 0x1001, true), strings[1], "by vaddr");
	mu_assert_ptreq(rz_bin_object_get_string_at(&o, 0x10, false), strings[1], "by paddr");
	mu_assert_true(rz_bin_string_database_remove(db, 0x10, false), "remove the second one");
	mu_assert_false(rz_bin_string_database_remove(db, 0x10, false), "nothing left");
	rz_bin_string_database_free(db);
	mu_end;
}

static bool test_string_filter_numbers(void) {
	RzBin *bin = rz_bin_new();
	bin->strfilter = 'i';
	mu_assert_true(rz_bin_string_filter(bin, "at 127.0.0.1", 0), "address");
	mu_assert_false(rz_bin_string_filter(bin, "256.0.0.1", 0), "segment too large");
	mu_assert_false(rz_bin_string_filter(bin, "4294967297.1.1.1", 0), "segment which does not fit into an int");
	bin->strfilter = 'U';
	const size_t len = ST32_MAX / 100 + 1;
	char *str = malloc(len + 1);
	memset(str, 'A', len);
	str[len] = '\0';
	mu_assert_false(rz_bin_string_filter(bin, str, 0), "one character only");
	free(str);
	rz_bin_free(bin);
	mu_end;
}

static bool is_purged(RzBin *bin, const char *rules, const char *str, ut64 addr) {
	bin->strpurge = (char *)rules;
	bool purged = rz_bin_strpurge(bin, str, addr);
	bin->strpurge = NULL;
	return purged;
}

static bool test_string_purge_rules(void) {
	RzBin *bin = rz_bin_new();
	mu_assert_false(is_purged(bin, NULL, "string", 0x10), "no rules");
	mu_assert_true(is_purged(bin, "all", "string", 0x10), "all");
	mu_assert_true(is_purged(bin, "true", "strin", 0x10), "false positive");
	mu_assert_false(is_purged(bin, "true", "a real string", 0x10), "real string");
	mu_assert_false(is_purged(bin, "all,!0x10", "string", 0x10), "all except this one");
	mu_assert_true(is_purged(bin, "all,!0x10", "string", 0x11), "all except another one");
	mu_assert_true(is_purged(bin, "0x20,0x10", "string", 0x10), "second address");
	mu_assert_true(is_purged(bin, "0x8-0xf,0x10-0x12,0x20", "string", 0x12), "end of range");
	mu_assert_false(is_purged(bin, "0x8-0xf,0x10-0x12,0x20", "string", 0x13), "after range");
	mu_assert_false(is_purged(bin, "0x8-0x20,!0x10-0x12", "string", 0x11), "range without another range");
	mu_assert_true(is_purged(bin, "0", "string", 0), "address 0");
	mu_assert_false(is_purged(bin, "unknown", "string", 0), "not a value");
	rz_bin_free(bin);
	mu_end;
}

static bool test_select_without_file(void) {
	RzBin *bin = rz_bin_new();
	violations = 0;
	rz_log_add_callback(count_violation);
	bool selected = rz_bin_select(bin, "x86", 64, NULL, NULL);
	rz_log_del_callback(count_violation);
	mu_assert_false(selected, "nothing to select");
	mu_assert_eq(violations, 0, "not a violated precondition");
	rz_bin_free(bin);
	mu_end;
}

static bool test_object_size_overflow(void) {
	RzBin *bin = rz_bin_new();
	RzBinPlugin plugin = { .name = "size", .info = plugin_info };
	RzBinFile *bf = open_with(bin, &plugin);
	mu_assert_eq(bf->o->obj_size, 7, "whole file");
	rz_bin_force_plugin(bin, "size");
	RzBinXtrData *data = rz_bin_xtrdata_new(bf->buf, UT64_MAX - 1, 4, 1, RZ_NEW0(RzBinXtrMetadata));
	RzBinObjectLoadOptions opts = { 0 };
	mu_assert_true(rz_bin_file_set_xtr_data_as_current_obj(bin, bf, &opts, data), "load");
	mu_assert_eq(bf->o->obj_size, 0, "outside of the file");
	rz_bin_xtrdata_free(data);
	rz_bin_free(bin);
	mu_end;
}

static int xtr_users;

static int xtr_init(void *user) {
	xtr_users++;
	return true;
}

static int xtr_fini(void *user) {
	xtr_users--;
	return true;
}

static bool xtr_check(RzBuffer *buf) {
	return true;
}

static RzList *xtr_extractall(RzBin *bin, RzBuffer *buf) {
	return rz_list_newf(rz_bin_xtrdata_free);
}

static RzBinXtrPlugin xtr_plugin = {
	.name = "test_xtr",
	.desc = "archive",
	.init = xtr_init,
	.fini = xtr_fini,
	.check_buffer = xtr_check,
	.extractall_from_buffer = xtr_extractall,
};

static RzBinFile *open_archive(RzBin *bin, const char *name) {
	RzBuffer *buf = rz_buf_new_with_bytes((const ut8 *)"archive", 7);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.filename = name;
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf;
}

static bool test_xtr_plugin(void) {
	RzBin *bin = rz_bin_new();
	bin->use_xtr = true;
	xtr_users = 0;
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_plugin), "add");
	mu_assert_eq(xtr_users, 1, "initialized");
	mu_assert_ptreq(rz_bin_xtrplugin_get(bin, "test_xtr"), &xtr_plugin, "get");
	mu_assert_ptreq(rz_bin_xtrplugin_get(bin, "elf"), NULL, "not an xtr plugin");
	mu_assert_true(rz_bin_xtr_plugin_add(bin, &xtr_plugin), "add again");
	mu_assert_eq(xtr_users, 1, "not initialized again");

	mu_assert_true(rz_bin_xtr_plugin_del(bin, &xtr_plugin), "remove without files");
	mu_assert_eq(xtr_users, 0, "finished");
	mu_assert_false(rz_bin_xtr_plugin_del(bin, &xtr_plugin), "remove again");
	mu_assert_eq(xtr_users, 0, "not finished again");

	rz_bin_xtr_plugin_add(bin, &xtr_plugin);
	mu_assert_notnull(open_archive(bin, "first"), "first file");
	mu_assert_notnull(open_archive(bin, "second"), "second file");
	mu_assert_eq(rz_list_length(bin->binfiles), 2, "two files");
	mu_assert_true(rz_bin_xtr_plugin_del(bin, &xtr_plugin), "remove with files");
	mu_assert_eq(rz_list_length(bin->binfiles), 0, "files of the plugin are closed");
	mu_assert_eq(xtr_users, 0, "finished once");
	rz_bin_free(bin);
	mu_assert_eq(xtr_users, 0, "removed plugin is not finished by rz_bin_free()");
	mu_end;
}

static bool test_reload_archive(void) {
	RzBin *bin = rz_bin_new();
	bin->use_xtr = true;
	rz_bin_xtr_plugin_add(bin, &xtr_plugin);
	RzBinFile *bf = open_archive(bin, "archive");
	mu_assert_notnull(bf, "open");
	// This happens for an archive in an archive.
	bf->buf = rz_buf_new_with_bytes((const ut8 *)"archive", 7);
	bf = rz_bin_reload(bin, bf, 0);
	mu_assert_notnull(bf, "reload");
	mu_assert_ptreq(rz_list_get_n(bin->binfiles, 0), bf, "result is still open");
	mu_assert_ptreq(rz_bin_cur(bin), bf, "result is the current file");
	rz_bin_free(bin);
	mu_end;
}

static const char *symbol_name;

static RzPVector *one_symbol(RzBinFile *bf) {
	RzPVector *symbols = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	RzBinSymbol *symbol = rz_bin_symbol_new(symbol_name, 0x10, 0x1010);
	symbol->classname = rz_str_dup(rz_str_startswith(symbol_name, "with class") ? "Old" : NULL);
	symbol->type = RZ_BIN_TYPE_FUNC_STR;
	rz_pvector_push(symbols, symbol);
	return symbols;
}

/// Returns the text after the separator, or the name with the flags.
static char *demangle_text(const char *symbol, RzDemanglerFlag flags) {
	const char *separator = strchr(symbol, ';');
	return separator ? rz_str_dup(separator + 1) : rz_str_newf("%s %u", symbol, flags);
}

static RzBinFile *open_with_language(RzBin *bin, RzBinPlugin *plugin, RzDemanglerPlugin *demangler, const char *name) {
	rz_demangler_plugin_add(bin->demangler, demangler);
	bin->demangle = true;
	info_language = demangler->language;
	symbol_name = name;
	return open_with(bin, plugin);
}

static bool test_swift_class_names(void) {
	RzDemanglerPlugin demangler = { .language = "swift", .author = "", .license = "", .demangle = demangle_text };
	RzBinPlugin plugin = { .name = "swift", .info = plugin_info, .symbols = one_symbol };
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_with_language(bin, &plugin, &demangler, "x;main.Klass.method()");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->classname, "main.Klass", "class of the symbol");
	mu_assert_notnull(rz_bin_object_find_method(bf->o, "main.Klass", "method()"), "method");

	// The previous class name must be freed.
	bf = open_with_language(bin, &plugin, &demangler, "with class;main.Klass.method()");
	symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->classname, "main.Klass", "replaced class");

	bf = open_with_language(bin, &plugin, &demangler, "x;main.Klass.");
	symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_null(symbol->classname, "no method, no class");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_classes(bf->o)), 0, "no classes");

	violations = 0;
	rz_log_add_callback(count_violation);
	bf = open_with_language(bin, &plugin, &demangler, "x;type metadata for ");
	rz_log_del_callback(count_violation);
	mu_assert_eq(violations, 0, "metadata without a class");
	mu_assert_eq(rz_pvector_len(rz_bin_object_get_classes(bf->o)), 0, "no classes");
	rz_bin_free(bin);
	mu_end;
}

static bool test_names_in_the_global_namespace(void) {
	static const char *languages[] = { "rust", "c++" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(languages); i++) {
		RzDemanglerPlugin demangler = { .language = languages[i], .author = "", .license = "", .demangle = demangle_text };
		RzBinPlugin plugin = { .name = "global", .info = plugin_info, .symbols = one_symbol };
		RzBin *bin = rz_bin_new();
		violations = 0;
		rz_log_add_callback(count_violation);
		RzBinFile *bf = open_with_language(bin, &plugin, &demangler, "x;::function()");
		RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
		rz_log_del_callback(count_violation);
		mu_assert_streq(symbol->dname, "::function()", "demangled");
		mu_assert_eq(violations, 0, "not in a class");
		mu_assert_eq(rz_pvector_len(rz_bin_object_get_classes(bf->o)), 0, "no classes");
		rz_bin_free(bin);
	}
	mu_end;
}

static bool test_objc_class_names(void) {
	RzDemanglerPlugin demangler = { .language = "objc", .author = "", .license = "", .demangle = demangle_text };
	RzBinPlugin plugin = { .name = "objc", .info = plugin_info, .imports = unnamed_imports, .symbols = one_symbol };
	RzBin *bin = rz_bin_new();
	RzBinFile *bf = open_with_language(bin, &plugin, &demangler, "Mangled;Klass.method");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->classname, "Klass", "before the dot");
	mu_assert_notnull(rz_bin_object_find_class(bf->o, "Klass"), "class");
	bf = open_with_language(bin, &plugin, &demangler, "mangled;method.Klass.name");
	symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->classname, "Klass", "between the dots");
	rz_bin_free(bin);
	mu_end;
}

static bool test_demangle_with_fewer_flags(void) {
	RzDemanglerPlugin demangler = { .language = "c++", .author = "", .license = "", .demangle = demangle_text };
	RzBinPlugin plugin = { .name = "flags", .info = plugin_info, .symbols = one_symbol };
	RzBin *bin = rz_bin_new();
	rz_demangler_set_flags(bin->demangler, RZ_DEMANGLER_FLAG_SIMPLIFY);
	RzBinFile *bf = open_with_language(bin, &plugin, &demangler, "name");
	RzBinSymbol *symbol = rz_pvector_at(bf->o->symbols, 0);
	mu_assert_streq(symbol->dname, "name 1", "simplified");
	rz_bin_demangle_with_flags(bin, RZ_DEMANGLER_FLAG_BASE);
	mu_assert_eq(rz_demangler_get_flags(bin->demangler), RZ_DEMANGLER_FLAG_BASE, "flags");
	mu_assert_streq(symbol->dname, "name 0", "not simplified");
	rz_bin_demangle_with_flags(bin, RZ_DEMANGLER_FLAG_SIMPLIFY);
	mu_assert_streq(symbol->dname, "name 1", "simplified again");
	rz_bin_free(bin);
	mu_end;
}

static RzPVector *class_without_members(RzBinFile *bf) {
	RzPVector *classes = rz_pvector_new((RzPVectorFree)rz_bin_class_free);
	RzBinClass *c = RZ_NEW0(RzBinClass);
	c->name = rz_str_dup("Klass");
	c->addr = UT64_MAX;
	rz_pvector_push(classes, c);
	return classes;
}

static bool test_members_of_plugin_class(void) {
	RzBin *bin = rz_bin_new();
	RzBinPlugin plugin = { .name = "classes", .info = plugin_info, .classes = class_without_members };
	info_language = NULL;
	RzBinFile *bf = open_with(bin, &plugin);
	mu_assert_notnull(bf, "open");
	RzBinSymbol *method = rz_bin_object_add_method(bf->o, "Klass", "method", UT64_MAX, UT64_MAX);
	mu_assert_notnull(method, "add method");
	mu_assert_notnull(rz_bin_object_add_field(bf->o, "Klass", "field", 0x10, 0x1010), "add field");
	RzBinClass *c = rz_bin_object_find_class(bf->o, "Klass");
	mu_assert_eq(rz_list_length(c->methods), 1, "methods");
	mu_assert_eq(rz_list_length(c->fields), 1, "fields");

	mu_assert_ptreq(rz_bin_object_find_method_by_vaddr(bf->o, 0x1020), NULL, "address is unknown");
	mu_assert_ptreq(rz_bin_object_add_method(bf->o, "Klass", "method", 0x20, 0x1020), method, "set address");
	mu_assert_eq(method->vaddr, 0x1020, "vaddr");
	mu_assert_ptreq(rz_bin_object_find_method_by_vaddr(bf->o, 0x1020), method, "find by address");
	rz_bin_free(bin);
	mu_end;
}

static bool all_tests(void) {
	mu_run_test(test_ranges_at_the_end_of_the_address_space);
	mu_run_test(test_addresses_of_moved_object);
	mu_run_test(test_reload_keeps_options);
	mu_run_test(test_file_at_the_end_of_the_address_space);
	mu_run_test(test_wrapping_section_is_in_no_segment);
	mu_run_test(test_unnamed_sections_and_imports);
	mu_run_test(test_static_without_info);
	mu_run_test(test_strings_with_shared_address);
	mu_run_test(test_string_filter_numbers);
	mu_run_test(test_string_purge_rules);
	mu_run_test(test_select_without_file);
	mu_run_test(test_object_size_overflow);
	mu_run_test(test_xtr_plugin);
	mu_run_test(test_reload_archive);
	mu_run_test(test_swift_class_names);
	mu_run_test(test_names_in_the_global_namespace);
	mu_run_test(test_objc_class_names);
	mu_run_test(test_demangle_with_fewer_flags);
	mu_run_test(test_members_of_plugin_class);
	return tests_passed != tests_run;
}

mu_main(all_tests)
