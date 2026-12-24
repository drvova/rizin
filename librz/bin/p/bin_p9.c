// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_lib.h>
#include <rz_bin.h>
#include "../format/p9/p9bin.h"

typedef struct p9_sizes_t {
	ut32 text;
	ut32 data;
	ut32 syms;
	ut32 spsz;
	ut32 pcsz;
} P9Sizes;

static bool check_buffer(RzBuffer *buf) {
	return rz_bin_p9_get_arch(buf, NULL, NULL);
}

static bool load_buffer(RzBinFile *bf, RzBinObject *obj, RzBuffer *b, Sdb *sdb) {
	return check_buffer(b);
}

static void destroy(RzBinFile *bf) {
	rz_buf_free(bf->o->bin_obj);
}

static ut64 baddr(RzBinFile *bf) {
	return 0x1000000; // XXX
}

static RzBinAddr *binsym(RzBinFile *bf, RzBinSpecialSymbol type) {
	return NULL; // TODO
}

static RzPVector /*<RzBinAddr *>*/ *entries(RzBinFile *bf) {
	RzPVector *ret;
	RzBinAddr *ptr = NULL;

	if (!(ret = rz_pvector_new(free))) {
		return NULL;
	}
	if ((ptr = RZ_NEW0(RzBinAddr))) {
		ptr->paddr = 8 * 4;
		ptr->vaddr = 8 * 4; // + baddr (bf);
		rz_pvector_push(ret, ptr);
	}
	return ret;
}

/**
 * \brief Read the sizes of the parts of the file, which follow the header in this order.
 * \return false if the header is truncated.
 *
 * All numbers of the header are big endian, no matter which CPU the file is for.
 */
static bool read_sizes(RzBuffer *b, P9Sizes *sizes) {
	return rz_buf_read_be32_at(b, 4, &sizes->text) &&
		rz_buf_read_be32_at(b, 8, &sizes->data) &&
		rz_buf_read_be32_at(b, 16, &sizes->syms) &&
		rz_buf_read_be32_at(b, 24, &sizes->spsz) &&
		rz_buf_read_be32_at(b, 28, &sizes->pcsz);
}

static bool add_section(RzPVector /*<RzBinSection *>*/ *sections, const char *name, ut64 paddr, ut64 size, ut32 perm) {
	RzBinSection *section = RZ_NEW0(RzBinSection);
	if (!section) {
		return false;
	}
	section->name = rz_str_dup(name);
	section->size = size;
	section->vsize = size + (size % 4096);
	section->paddr = paddr;
	section->vaddr = paddr;
	section->perm = perm;
	rz_pvector_push(sections, section);
	return true;
}

static RzPVector /*<RzBinSection *>*/ *sections(RzBinFile *bf) {
	P9Sizes sizes;
	if (!bf->o->info || !read_sizes(bf->buf, &sizes)) {
		return NULL;
	}
	RzPVector *ret = rz_pvector_new((RzPVectorFree)rz_bin_section_free);
	if (!ret) {
		return NULL;
	}
	const struct {
		const char *name;
		ut32 size;
		ut32 perm;
	} parts[] = {
		{ "text", sizes.text, RZ_PERM_RX },
		{ "data", sizes.data, RZ_PERM_RW },
		{ "syms", sizes.syms, RZ_PERM_R },
		{ "spsz", sizes.spsz, RZ_PERM_R },
		{ "pcsz", sizes.pcsz, RZ_PERM_R },
	};
	ut64 paddr = HDR_SIZE;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(parts); i++) {
		// only the text is always there
		if ((!i || parts[i].size) && !add_section(ret, parts[i].name, paddr, parts[i].size, parts[i].perm)) {
			break;
		}
		paddr += parts[i].size;
	}
	return ret;
}

static RzPVector /*<RzBinSymbol *>*/ *symbols(RzBinFile *bf) {
	// TODO: parse symbol table
	return NULL;
}

static RzPVector /*<RzBinImport *>*/ *imports(RzBinFile *bf) {
	return NULL;
}

static RzPVector /*<char *>*/ *libs(RzBinFile *bf) {
	return NULL;
}

static RzBinInfo *info(RzBinFile *bf) {
	RzBinInfo *ret = NULL;
	int bits = 32, bina, big_endian = 0;

	if (!(bina = rz_bin_p9_get_arch(bf->buf, &bits, &big_endian))) {
		return NULL;
	}
	if (!(ret = RZ_NEW0(RzBinInfo))) {
		return NULL;
	}
	ret->file = rz_str_dup(bf->file);
	ret->bclass = rz_str_dup("program");
	ret->rclass = rz_str_dup("p9");
	ret->os = rz_str_dup("Plan9");
	ret->arch = rz_str_dup(rz_sys_arch_str(bina));
	ret->machine = rz_str_dup(ret->arch);
	ret->subsystem = rz_str_dup("plan9");
	ret->type = rz_str_dup("EXEC (executable file)");
	ret->bits = bits;
	ret->has_va = true;
	ret->big_endian = big_endian;
	ret->dbg_info = 0;
	return ret;
}

static ut64 size(RzBinFile *bf) {
	if (!bf) {
		return 0;
	}
	if (!bf->o->info) {
		bf->o->info = info(bf);
	}
	if (!bf->o->info) {
		return 0;
	}
	P9Sizes sizes;
	if (!read_sizes(bf->buf, &sizes)) {
		return 0;
	}
	return (ut64)HDR_SIZE + sizes.text + sizes.data + sizes.syms + sizes.spsz + sizes.pcsz;
}

static void append_be32(RzBuffer *buf, ut32 value) {
	ut8 bytes[sizeof(value)];
	rz_write_be32(bytes, value);
	rz_buf_append_bytes(buf, bytes, sizeof(bytes));
}

/* inspired in http://www.phreedom.org/solar/code/tinype/tiny.97/tiny.asm */
static RzBuffer *create(RzBin *bin, const ut8 *code, int codelen, const ut8 *data, int datalen, RzBinArchOptions *opt) {
	RzBuffer *buf = rz_buf_new_with_bytes(NULL, 0);
#define B(x, y) rz_buf_append_bytes(buf, (const ut8 *)(x), y)
#define D(x)    append_be32(buf, x)
	D(I_MAGIC); // i386 only atm
	D(codelen);
	D(datalen);
	D(4096); // bss
	D(0); // syms
	D(8 * 4); // entry
	D(4096); // spsz
	D(4096); // pcsz
	B(code, codelen);
	if (datalen > 0) {
		B(data, datalen);
	}
	return buf;
}

RzBinPlugin rz_bin_plugin_p9 = {
	.name = "p9",
	.desc = "Plan9 binary",
	.license = "LGPL3",
	.author = "pancake",
	.load_buffer = &load_buffer,
	.size = &size,
	.destroy = &destroy,
	.check_buffer = &check_buffer,
	.baddr = &baddr,
	.binsym = &binsym,
	.entries = &entries,
	.maps = &rz_bin_maps_of_file_sections,
	.sections = &sections,
	.symbols = &symbols,
	.imports = &imports,
	.info = &info,
	.libs = &libs,
	.create = &create,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_BIN,
	.data = &rz_bin_plugin_p9,
	.version = RZ_VERSION
};
#endif
