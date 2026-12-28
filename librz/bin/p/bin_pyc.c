// SPDX-FileCopyrightText: 2016-2020 c0riolis
// SPDX-FileCopyrightText: 2016-2020 x0urc3
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include "../format/pyc/pyc.h"

static bool check_buffer(RzBuffer *b) {
	if (rz_buf_size(b) > 4) {
		ut32 magic = 0;
		rz_buf_read_le32_at(b, 0, &magic);
		struct pyc_version version = get_pyc_version(magic);
		return version.magic != -1;
	}
	return false;
}

static void fini_pyc_cache(RzBinPycObj *pyc) {
	rz_list_free(pyc->shared);
	rz_pvector_free(pyc->interned_table);
	rz_pvector_free(pyc->refs);
	rz_pvector_free(pyc->objects);
	rz_pvector_free(pyc->sections_cache);
	rz_pvector_free(pyc->symbols_cache);
	rz_pvector_free(pyc->strings_cache);
	pyc->shared = NULL;
	pyc->interned_table = pyc->refs = pyc->objects = NULL;
	pyc->sections_cache = pyc->symbols_cache = pyc->strings_cache = NULL;
}

static bool init_pyc_cache(RzBinPycObj *pyc, RzBuffer *buf) {
	fini_pyc_cache(pyc);
	pyc->shared = rz_list_newf((RzListFree)rz_list_free);
	pyc->interned_table = rz_pvector_new(NULL);
	pyc->refs = rz_pvector_new(NULL);
	pyc->objects = rz_pvector_new((RzPVectorFree)pyc_object_free);
	pyc->sections_cache = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	pyc->symbols_cache = rz_pvector_new((RzPVectorFree)rz_bin_symbol_free);
	pyc->strings_cache = rz_pvector_new((RzPVectorFree)rz_bin_string_free);
	RzList /*<pyc_code_object *>*/ *cobjs = rz_list_new();
	if (!pyc->shared || !pyc->interned_table || !pyc->refs || !pyc->objects ||
		!pyc->sections_cache || !pyc->symbols_cache || !pyc->strings_cache ||
		!cobjs || !rz_list_append(pyc->shared, cobjs)) {
		rz_list_free(cobjs);
		fini_pyc_cache(pyc);
		return false;
	}
	pyc->symbols_ordinal = 0;
	rz_buf_seek(buf, pyc->code_start_offset, RZ_BUF_SET);
	pyc_get_sections_symbols(pyc, pyc->sections_cache, pyc->symbols_cache, cobjs, buf, pyc->version.magic);
	return true;
}

/**
 * \brief Returns the size of the header, which the first code object follows.
 *
 * It is the magic number and the time stamp of the source, since Python 3.3a1 also the
 * size of the source (PEP 3147) and since Python 3.7a4 a set of flags (PEP 552). The
 * fields can have any value, so the code object cannot be searched for.
 */
static ut64 get_header_size(ut32 magic) {
	bool error = false;
	if (magic_int_within(magic, 0x9494, 0x0c80, &error)) {
		return 8;
	}
	return magic_int_within(magic, 0x0c8a, 0x0d3f, &error) ? 12 : 16;
}

static bool load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *buf, Sdb *sdb) {
	RzBinPycObj *ctx = RZ_NEW0(RzBinPycObj);
	if (!ctx) {
		return false;
	}
	ut32 magic = 0;
	rz_buf_read_le32_at(buf, 0, &magic);
	ctx->version = get_pyc_version(magic);
	ctx->code_start_offset = get_header_size(ctx->version.magic);
	obj->bin_obj = ctx;
	return true;
}

static ut64 get_entrypoint(RzBinFile *arch) {
	RzBinPycObj *pyc = arch->o->bin_obj;
	RzBuffer *buf = arch->buf;
	ut8 b = 0;
	const ut64 addr = pyc->code_start_offset;
	if (!rz_buf_read8_at(buf, addr, &b) || !pyc_is_code(b, pyc->version.magic)) {
		return 0;
	}
	rz_buf_seek(buf, addr + 1, RZ_BUF_SET);
	const ut64 result = get_code_object_addr(pyc, buf, pyc->version.magic);
	return result ? result : addr;
}

static RzBinInfo *info(RzBinFile *arch) {
	RzBinPycObj *ctx = arch->o->bin_obj;
	RzBinInfo *ret = RZ_NEW0(RzBinInfo);
	if (!ret) {
		return NULL;
	}

	bool error = false;
	bool is_before_py_36 = magic_int_within(ctx->version.magic, 0x9494, 0x0d16, &error);
	if (error) {
		free(ret);
		return NULL;
	}

	ret->file = rz_str_dup(arch->file);
	ret->type = rz_str_newf("Python %s byte-compiled file", ctx->version.version);
	ret->bclass = rz_str_dup("Python byte-compiled file");
	ret->rclass = rz_str_dup("pyc");
	ret->arch = rz_str_dup("pyc");
	ret->machine = rz_str_newf("Python %s VM (rev %s)", ctx->version.version,
		ctx->version.revision);
	ret->os = rz_str_dup("any");
	ret->bits = is_before_py_36 ? 16 : 8;
	ret->cpu = rz_str_dup(ctx->version.version); // pass version info in cpu, Asm plugin will get it
	return ret;
}

static RzPVector /*<RzBinAddr *>*/ *entries(RzBinFile *arch) {
	RzBinPycObj *pyc = arch->o->bin_obj;

	RzPVector *entries = rz_pvector_new((RzPVectorFree)free);
	if (!entries) {
		return NULL;
	}
	RzBinAddr *addr = RZ_NEW0(RzBinAddr);
	if (!addr) {
		rz_pvector_free(entries);
		return NULL;
	}
	ut64 entrypoint = get_entrypoint(arch);
	addr->paddr = entrypoint;
	addr->vaddr = entrypoint;
	rz_buf_seek(arch->buf, entrypoint, RZ_IO_SEEK_SET);
	rz_pvector_push(entries, addr);

	if (!init_pyc_cache(pyc, arch->buf)) {
		rz_pvector_free(entries);
		return NULL;
	}
	return entries;
}

static ut64 baddr(RzBinFile *bf) {
	return 0;
}

static RzPVector /*<RzBinSection *>*/ *sections(RzBinFile *arch) {
	RzBinPycObj *ctx = arch->o->bin_obj;
	return ctx->sections_cache ? rz_pvector_clone(ctx->sections_cache) : NULL;
}

static RzPVector /*<RzBinSymbol *>*/ *symbols(RzBinFile *arch) {
	RzBinPycObj *pyc = arch->o->bin_obj;
	return pyc->symbols_cache ? rz_pvector_clone(pyc->symbols_cache) : NULL;
}

static RzPVector /*<RzBinString *>*/ *strings(RzBinFile *bf) {
	RzBinPycObj *pyc = bf->o->bin_obj;
	if (!pyc->strings_cache) {
		return NULL;
	}
	// the strings can be requested again, so the caller gets copies
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_string_free);
	if (!ret) {
		return NULL;
	}
	void **it;
	rz_pvector_foreach (pyc->strings_cache, it) {
		const RzBinString *string = *it;
		RzBinString *copy = rz_mem_dup(string, sizeof(*string));
		if (!copy) {
			break;
		}
		copy->string = rz_str_dup(string->string);
		rz_pvector_push(ret, copy);
	}
	return ret;
}

static void destroy(RzBinFile *bf) {
	RzBinPycObj *pyc = bf->o->bin_obj;
	fini_pyc_cache(pyc);
	RZ_FREE(bf->o->bin_obj);
}

static RzStructuredData *pyc_structure(RzBinFile *bf) {
	rz_return_val_if_fail(bf && bf->o && bf->o->bin_obj, NULL);

	RzBinPycObj *pyc = bf->o->bin_obj;

	RzStructuredData *info = rz_structured_data_new_map();
	if (!info) {
		return NULL;
	}

	RzStructuredData *pyc_data = rz_structured_data_map_add_map(info, "pyc");
	if (!pyc_data) {
		rz_structured_data_free(info);
		return NULL;
	}

	rz_structured_data_map_add_unsigned(pyc_data, "magic", pyc->version.magic, true);
	rz_structured_data_map_add_string(pyc_data, "python_version", rz_str_get(pyc->version.version));
	rz_structured_data_map_add_string(pyc_data, "revision", rz_str_get(pyc->version.revision));
	rz_structured_data_map_add_unsigned(pyc_data, "code_start_offset", pyc->code_start_offset, true);

	return info;
}

RzBinPlugin rz_bin_plugin_pyc = {
	.name = "pyc",
	.desc = "Python byte-compiled",
	.license = "LGPL3",
	.author = "c0riolis",
	.info = &info,
	.load_buffer = &load_buffer,
	.check_buffer = &check_buffer,
	.entries = &entries,
	.sections = &sections,
	.baddr = &baddr,
	.symbols = &symbols,
	.strings = &strings,
	.destroy = &destroy,
	.bin_structure = &pyc_structure
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_pyc,
	.version = RZ_VERSION,
};
#endif
