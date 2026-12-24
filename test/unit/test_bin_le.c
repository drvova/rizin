// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>
#include <rz_util.h>
#include "minunit.h"
#include "../../librz/bin/format/le/le.h"
#include "../../librz/bin/format/ne/ne.h"

/**
 * \file
 * Small generated files. The tables of LE and LX are at fixed offsets behind
 * the header, which is at the start of the file. NE needs an MZ header.
 */

#define OBJECTS   0x100
#define PAGES     0x200
#define FPAGES    0x300
#define RESIDENT  0x400
#define ENTRIES   0x440
#define MODULES   0x500
#define PROCS     0x540
#define FIXUPS    0x600
#define DATA      0x1000
#define FILE_SIZE 0x8000
#define PAGE_SIZE 0x1000

#define OBJECT_FLAGS (O_READABLE | (O_EXECUTABLE) | (O_BIG_BIT))

typedef struct image_t {
	ut8 *data;
	size_t size;
	bool is_le;
	ut32 objects;
	ut32 pages;
	size_t fixups; ///< End of the fixup records
} Image;

static void put16(Image *image, size_t offset, ut16 value) {
	rz_write_le16(image->data + offset, value);
}

static void put32(Image *image, size_t offset, ut32 value) {
	rz_write_le32(image->data + offset, value);
}

#define PUT(image, offset, ...) \
	do { \
		const ut8 bytes[] = { __VA_ARGS__ }; \
		memcpy((image)->data + (offset), bytes, sizeof(bytes)); \
	} while (0)

#define PUT_HEADER(image, field, value) put32(image, rz_offsetof(LE_header, field), value)

static Image new_image(const char *magic) {
	Image image = { .data = calloc(1, FILE_SIZE), .size = FILE_SIZE, .is_le = !strcmp(magic, "LE"), .fixups = FIXUPS };
	memcpy(image.data, magic, 2);
	put16(&image, rz_offsetof(LE_header, cpu), 2);
	put16(&image, rz_offsetof(LE_header, os), 1);
	PUT_HEADER(&image, pagesize, PAGE_SIZE);
	PUT_HEADER(&image, objtab, OBJECTS);
	PUT_HEADER(&image, objmap, PAGES);
	PUT_HEADER(&image, fpagetab, FPAGES);
	PUT_HEADER(&image, frectab, FIXUPS);
	PUT_HEADER(&image, restab, RESIDENT);
	PUT_HEADER(&image, enttab, ENTRIES);
	PUT_HEADER(&image, impmod, MODULES);
	PUT_HEADER(&image, impproc, PROCS);
	PUT_HEADER(&image, datapage, DATA);
	PUT_HEADER(&image, itermap, DATA);
	return image;
}

static void add_object(Image *image, ut32 vaddr, ut32 vsize, ut32 page, ut32 pages) {
	const size_t offset = OBJECTS + image->objects * sizeof(LE_object);
	put32(image, offset, vsize);
	put32(image, offset + 4, vaddr);
	put32(image, offset + 8, OBJECT_FLAGS);
	put32(image, offset + 12, page);
	put32(image, offset + 16, pages);
	PUT_HEADER(image, objcnt, ++image->objects);
}

static void add_page(Image *image, ut32 offset, ut16 size, ut16 type) {
	if (image->is_le) {
		rz_write_be32(image->data + PAGES + image->pages * 4, (offset / PAGE_SIZE + 1) << 8);
	} else {
		const size_t entry = PAGES + image->pages * 8;
		put32(image, entry, offset);
		put16(image, entry + 4, size);
		put16(image, entry + 6, type);
	}
	PUT_HEADER(image, mpages, ++image->pages);
}

/** \brief Append fixup records and end the range of the page with the index. */
#define ADD_FIXUPS(image, page, ...) \
	do { \
		const ut8 records[] = { __VA_ARGS__ }; \
		memcpy((image)->data + (image)->fixups, records, sizeof(records)); \
		(image)->fixups += sizeof(records); \
		for (ut32 i = (page) + 1; i <= (image)->pages; i++) { \
			put32(image, FPAGES + i * 4, (image)->fixups - FIXUPS); \
		} \
	} while (0)

static RzBinFile *open_plugin(RzBin *bin, Image *image, const char *plugin) {
	RzBuffer *buf = rz_buf_new_with_pointers(image->data, image->size, true);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = plugin;
	opt.filename = "image.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	return bf && bf->o && bf->o->bin_obj ? bf : NULL;
}

/** \brief Open the image and release its data. */
static RzBinFile *open_image(RzBin *bin, Image *image) {
	return open_plugin(bin, image, "le");
}

/** \brief Read from a virtual file, returns whether all bytes are there. */
static bool read_vfile(RzBinFile *bf, const char *name, ut64 offset, ut8 *out, size_t size) {
	RzBinVirtualFile *vf = rz_bin_object_get_virtual_file(bf->o, name);
	return vf && vf->buf && rz_buf_read_at(vf->buf, offset, out, size) == size;
}

static ut64 vfile_size(RzBinFile *bf, const char *name) {
	RzBinVirtualFile *vf = rz_bin_object_get_virtual_file(bf->o, name);
	return vf && vf->buf ? rz_buf_size(vf->buf) : 0;
}

static bool is_filled(const ut8 *data, size_t size, ut8 value) {
	for (size_t i = 0; i < size; i++) {
		if (data[i] != value) {
			return false;
		}
	}
	return true;
}

static bool test_layout(void) {
#define CHECK_LAYOUT(type, field, offset) mu_assert_eq(rz_offsetof(type, field), offset, #type "." #field)
	mu_assert_eq(sizeof(LE_header), 0xb0, "LE_header");
	CHECK_LAYOUT(LE_header, pagesize, 0x28);
	CHECK_LAYOUT(LE_header, stacksize, 0xac);
	mu_assert_eq(sizeof(LE_object), 24, "LE_object");
	mu_assert_eq(sizeof(LE_import), 32, "LE_import");
	CHECK_LAYOUT(LE_import, proc_name, 8);
	CHECK_LAYOUT(LE_import, symbol, 24);
	mu_assert_eq(sizeof(LE_page), 40, "LE_page");
	CHECK_LAYOUT(LE_page, type, 20);
	CHECK_LAYOUT(LE_page, obj_num, 24);
	CHECK_LAYOUT(LE_page, fixup_page_end, 36);
	mu_assert_eq(sizeof(LE_map), 56, "LE_map");
	CHECK_LAYOUT(LE_map, paddr, 24);
	CHECK_LAYOUT(LE_map, first_page_num, 48);
	mu_assert_eq(sizeof(LE_entry), 16, "LE_entry");
	CHECK_LAYOUT(LE_entry, param_count, 1);
	CHECK_LAYOUT(LE_entry, obj_num, 4);
	CHECK_LAYOUT(LE_entry, symbol, 8);
	mu_assert_eq(sizeof(LE_reloc), 48, "LE_reloc");
	CHECK_LAYOUT(LE_reloc, addend, 24);
	CHECK_LAYOUT(LE_reloc, src_off, 32);
	CHECK_LAYOUT(LE_reloc, target_vaddr, 40);
	mu_assert_eq(sizeof(rz_bin_le_obj_t), 168, "rz_bin_le_obj_t");
	CHECK_LAYOUT(rz_bin_le_obj_t, header, 16);
	CHECK_LAYOUT(rz_bin_le_obj_t, type, 40);
	CHECK_LAYOUT(rz_bin_le_obj_t, buf, 72);
	CHECK_LAYOUT(rz_bin_le_obj_t, le_maps, 104);
	CHECK_LAYOUT(rz_bin_le_obj_t, le_relocs, 152);
	CHECK_LAYOUT(rz_bin_le_obj_t, reloc_target_map_base, 160);

	mu_assert_eq(sizeof(NE_image_header), 0x40, "NE_image_header");
	CHECK_LAYOUT(NE_image_header, InitStack, 0x18);
	CHECK_LAYOUT(NE_image_header, expctwinver, 0x3e);
	mu_assert_eq(sizeof(NE_seg_relocation_entry), 8, "NE_seg_relocation_entry");
	mu_assert_eq(sizeof(NE_resident_name_entry), 16, "NE_resident_name_entry");
	mu_assert_eq(sizeof(NE_segment_entry), 10, "NE_segment_entry");
	CHECK_LAYOUT(NE_segment_entry, movable.entry_point_offset, 8);
	mu_assert_eq(sizeof(NE_image_segment_entry), 8, "NE_image_segment_entry");
	mu_assert_eq(sizeof(NE_relocation_entry), 24, "NE_relocation_entry");
	mu_assert_eq(sizeof(rz_ne_resource_entry), 24, "rz_ne_resource_entry");
	mu_assert_eq(sizeof(rz_ne_resource), 16, "rz_ne_resource");
	mu_assert_eq(sizeof(ne_t), 96, "ne_t");
	CHECK_LAYOUT(ne_t, alignment, 10);
	CHECK_LAYOUT(ne_t, relocation_entries, 48);
	CHECK_LAYOUT(ne_t, os, 88);
#undef CHECK_LAYOUT
	mu_end;
}

static bool test_le_header(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image("LE");
	PUT_HEADER(&image, le_last_page_size, 0x800);
	PUT_HEADER(&image, startobj, 1);
	PUT_HEADER(&image, eip, 0x10);
	PUT(&image, RESIDENT, 4, 'n', 'a', 'm', 'e', 0, 0);
	add_object(&image, 0x10000, 0x1800, 1, 2);
	add_page(&image, 0, 0, 0);
	add_page(&image, PAGE_SIZE, 0, 0);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->file, "name", "module name");
	mu_assert_streq(bf->o->info->os, "OS/2", "os");
	mu_assert_streq(bf->o->info->cpu, "80386", "cpu");
	mu_assert_streq(bf->o->info->arch, "x86", "arch");
	mu_assert_streq(bf->o->info->type, "Program module (EXE)", "type");
	RzBinAddr *entry = rz_pvector_at(bf->o->entries, 0);
	mu_assert_eq(entry->vaddr, 0x10010, "entry vaddr");
	mu_assert_eq(entry->paddr, DATA + 0x10, "entry paddr");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 1, "sections");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_eq(section->paddr, DATA, "paddr");
	mu_assert_eq(section->size, 0x1800, "size with the short last page");
	mu_assert_eq(section->perm, RZ_PERM_RX, "perm");
	mu_assert_eq(section->bits, RZ_SYS_BITS_32, "bits");
	mu_assert_notnull(bf->o->structured_data, "structured data");
	rz_bin_free(bin);
	mu_end;
}

/** \brief Append the header of a file with 512 bytes per page. */
static void put_mz(Image *image, size_t offset, const char *magic, ut16 pages, ut16 last_page, ut32 new_header) {
	memcpy(image->data + offset, magic, 2);
	put16(image, offset + 2, last_page);
	put16(image, offset + 4, pages);
	put32(image, offset + 0x3c, new_header);
}

static bool test_le_bound(void) {
	// an extender with an MZ and a BW header in front of the program
	RzBin *bin = rz_bin_new();
	Image image = { .data = calloc(1, FILE_SIZE), .size = FILE_SIZE };
	put_mz(&image, 0, "MZ", 2, 0x10, 0);
	put_mz(&image, 0x210, "BW", 1, 0x20, 0);
	put_mz(&image, 0x430, "MZ", 0, 0, 0x80);
	memcpy(image.data + 0x4b0, "LX", 2);
	put32(&image, 0x4b0 + rz_offsetof(LE_header, pagesize), PAGE_SIZE);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	rz_bin_le_obj_t *le = bf->o->bin_obj;
	mu_assert_eq(le->mz_off, 0x430, "MZ header");
	mu_assert_eq(le->le_off, 0x4b0, "LX header");
	mu_assert_false(le->is_le, "LX");
	rz_bin_free(bin);
	mu_end;
}

/** \brief Whether the plugin accepts a file which starts with an MZ or BW header. */
static bool accepts_mz(RzBin *bin, const char *magic, ut16 pages, ut16 last_page) {
	Image image = { .data = calloc(1, 0x400), .size = 0x400 };
	put_mz(&image, 0, magic, pages, last_page, 0);
	return open_image(bin, &image) != NULL;
}

static bool test_le_header_loop(void) {
	// Each of these refers to itself or to something before itself.
	RzBin *bin = rz_bin_new();
	mu_assert_false(accepts_mz(bin, "MZ", 1, 0), "MZ without a program");
	mu_assert_false(accepts_mz(bin, "MZ", 0, 512), "MZ with a full last page");
	mu_assert_false(accepts_mz(bin, "MZ", 0, 0), "MZ without a page");
	mu_assert_false(accepts_mz(bin, "BW", 0, 0), "BW without a page");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_iterated(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	add_object(&image, 0x10000, PAGE_SIZE, 1, 1);
	add_page(&image, 0, 0x20, PAGE_ITERATED);
	PUT(&image, DATA,
		3, 0, 2, 0, 'a', 'b',
		1, 0, 3, 0, 'x', 'y', 'z',
		0xff, 0xff, 1, 0, '-');
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	ut8 page[PAGE_SIZE];
	mu_assert_true(read_vfile(bf, "obj1-virtual1", 0, page, sizeof(page)), "virtual file");
	mu_assert_memeq(page, (const ut8 *)"abababxyz", 9, "records");
	mu_assert_true(is_filled(page + 9, sizeof(page) - 9, '-'), "the last record is cut off at the end of the page");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_compressed(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	add_object(&image, 0x10000, PAGE_SIZE, 1, 1);
	add_page(&image, 0, 0x40, PAGE_COMPRESSED);
	PUT(&image, DATA,
		4 << 2, 'a', 'b', 'c', 'd', // copy 4
		0, 3, '!', // run of 3
		1 | 2 << 2 | 1 << 4 | (7 & 1) << 7, 7 >> 1, 'x', 'y', // copy 2, repeat 4 from 7 back
		2 | 1 << 2 | (2 & 15) << 4, 2 >> 4, // repeat 4 from 2 back
		3 | 1 << 2 | (5 & 3) << 6, 5 >> 2 | (1 & 15) << 4, 1 >> 4, 'z', // copy 1, repeat 5 from 1 back
		0, 0);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	ut8 page[PAGE_SIZE];
	mu_assert_true(read_vfile(bf, "obj1-virtual1", 0, page, sizeof(page)), "virtual file");
	const char *expected = "abcd!!!xycd!!!!!!zzzzzz";
	mu_assert_memeq(page, (const ut8 *)expected, strlen(expected), "content");
	mu_assert_true(is_filled(page + strlen(expected), sizeof(page) - strlen(expected), 0), "zero filled");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_compressed_overflow(void) {
	// 16 runs of 255 and one of 15 bytes, then a repetition which exceeds the page by 62 bytes.
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	add_object(&image, 0x10000, PAGE_SIZE, 1, 1);
	add_page(&image, 0, 0x40, PAGE_COMPRESSED);
	for (size_t i = 0; i < 17; i++) {
		PUT(&image, DATA + i * 3, 0, i < 16 ? 255 : 15, 'a');
	}
	PUT(&image, DATA + 17 * 3, 3 | (63 & 3) << 6, 63 >> 2 | (1 & 15) << 4, 0, 0, 0);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	ut8 page[PAGE_SIZE];
	mu_assert_true(read_vfile(bf, "obj1-virtual1", 0, page, sizeof(page)), "virtual file");
	mu_assert_true(is_filled(page, PAGE_SIZE - 1, 'a'), "content before the malformed instruction");
	mu_assert_eq(vfile_size(bf, "obj1-virtual1"), PAGE_SIZE, "size");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_mixed_pages(void) {
	// The rest of a short page and the unpacked page after it are one map.
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	add_object(&image, 0x10000, 4 * PAGE_SIZE, 1, 4);
	add_page(&image, 0, 0x100, PAGE_LEGAL);
	add_page(&image, 0x200, 0x10, PAGE_ITERATED);
	add_page(&image, 0x300, 0x80, PAGE_LEGAL);
	add_page(&image, 0x200, 0x10, PAGE_ITERATED);
	memset(image.data + DATA, 'p', 0x100);
	PUT(&image, DATA + 0x200, 0xff, 0xff, 1, 0, 'i');
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 4, "sections");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_eq(section->vaddr, 0x10100, "address of the rest");
	mu_assert_eq(section->size, 0xf00 + PAGE_SIZE, "size of the rest and the next page");
	mu_assert_eq(section->vsize, 0xf00 + PAGE_SIZE, "virtual size of the rest and the next page");
	ut8 content[0xf00 + PAGE_SIZE];
	mu_assert_true(read_vfile(bf, "obj1-virtual2", 0, content, sizeof(content)), "virtual file");
	mu_assert_true(is_filled(content, 0xf00, 0), "rest of the short page");
	mu_assert_true(is_filled(content + 0xf00, PAGE_SIZE, 'i'), "unpacked page");
	mu_assert_true(read_vfile(bf, "obj1-virtual4", 0xf80, content, PAGE_SIZE), "last virtual file");
	mu_assert_true(is_filled(content, PAGE_SIZE, 'i'), "last page");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_object_order(void) {
	// The size of the second object must not affect the pages of the first one.
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	add_object(&image, 0x10000, 2 * PAGE_SIZE, 2, 2);
	add_object(&image, 0x20000, 0x10, 1, 1);
	for (size_t i = 0; i < 3; i++) {
		add_page(&image, i * PAGE_SIZE, i ? 0 : PAGE_SIZE, i ? PAGE_ZEROED : PAGE_LEGAL);
	}
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_eq(section->vaddr, 0x10000, "vaddr");
	mu_assert_eq(section->size, 2 * PAGE_SIZE, "size of both pages");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_page_limits(void) {
	RzBin *bin = rz_bin_new();
	// The sum of the sizes does not fit into 32 bits.
	Image image = new_image("LX");
	PUT_HEADER(&image, pagesize, 0x80000000);
	add_object(&image, 0, 0x80000000, 1, 3);
	for (size_t i = 0; i < 3; i++) {
		add_page(&image, 0, 0x10, PAGE_ITERATED);
	}
	PUT(&image, DATA, 1, 0, 1, 0, 'a');
	mu_assert_null(open_image(bin, &image), "page size");

	// More pages than there are in the table.
	image = new_image("LX");
	add_page(&image, 0, 0x10, PAGE_LEGAL);
	add_page(&image, 0x100, 0x10, PAGE_LEGAL);
	add_object(&image, 0x10000, PAGE_SIZE, 1, 2);
	add_object(&image, 0x20000, PAGE_SIZE, 1, 2);
	mu_assert_null(open_image(bin, &image), "objects which share all pages");

	image = new_image("LX");
	add_page(&image, 0, 0x10, PAGE_LEGAL);
	add_object(&image, 0x10000, PAGE_SIZE, 1, 2);
	mu_assert_null(open_image(bin, &image), "missing page");

	// The offset is shifted out.
	image = new_image("LX");
	PUT_HEADER(&image, pageshift, 32);
	add_page(&image, 0x100, 0x10, PAGE_LEGAL);
	add_object(&image, 0x10000, PAGE_SIZE, 1, 1);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "page shift");
	mu_assert_eq(((RzBinSection *)rz_pvector_at(bf->o->sections, 0))->paddr, DATA, "paddr");
	rz_bin_free(bin);
	mu_end;
}

static const RzBinSymbol *find_symbol(RzBinFile *bf, const char *name) {
	void **it;
	rz_pvector_foreach (bf->o->symbols, it) {
		const RzBinSymbol *symbol = *it;
		if (!strcmp(symbol->name, name)) {
			return symbol;
		}
	}
	return NULL;
}

static bool test_lx_entries(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	add_object(&image, 0x10000, PAGE_SIZE, 1, 1);
	add_object(&image, 0x11000, PAGE_SIZE, 2, 1);
	add_page(&image, 0x1000, PAGE_SIZE, PAGE_LEGAL);
	add_page(&image, 0x4000, PAGE_SIZE, PAGE_LEGAL);
	PUT(&image, RESIDENT, 3, 'm', 'o', 'd', 0, 0, 5, 'f', 'i', 'r', 's', 't', 1, 0, 4, 'n', 'e', 'x', 't', 6, 0, 0);
	PUT(&image, ENTRIES,
		1, ENTRY_16, 1, 0, 1 | 2 << 3, 0x34, 0x02,
		2, ENTRY_EMPTY,
		1, ENTRY_CALLGATE, 1, 0, 0, 0x10, 0, 0xff, 0xff,
		2, ENTRY_32, 2, 0, 1, 0x20, 0, 0, 0, 1, 0, 0, 0, 0,
		2, ENTRY_FORWARDER, 0, 0, E_IMPORT_BY_ORD, 2, 0, 7, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0,
		0);
	PUT_HEADER(&image, impmodcnt, 2);
	PUT(&image, MODULES, 1, 'A', 2, 'B', 'B');
	PUT(&image, PROCS, 0, 4, 'p', 'r', 'o', 'c');
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	const RzBinSymbol *symbol = find_symbol(bf, "first");
	mu_assert_notnull(symbol, "16 bit entry");
	mu_assert_eq(symbol->ordinal, 1, "ordinal");
	mu_assert_eq(symbol->vaddr, 0x10234, "vaddr");
	mu_assert_eq(symbol->paddr, DATA + 0x1234, "paddr");
	symbol = find_symbol(bf, "4");
	mu_assert_notnull(symbol, "call gate without a name");
	mu_assert_eq(symbol->vaddr, 0x10010, "vaddr of the call gate");
	symbol = find_symbol(bf, "next");
	mu_assert_notnull(symbol, "32 bit entry");
	mu_assert_eq(symbol->vaddr, 0x11000, "start of the second object");
	mu_assert_eq(symbol->paddr, DATA + 0x4000, "not the end of the first object");
	mu_assert_notnull(find_symbol(bf, "BB_7"), "forwarder by ordinal");
	mu_assert_notnull(find_symbol(bf, "A_proc"), "forwarder by name");
	mu_assert_eq(rz_pvector_len(bf->o->imports), 2, "imports");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 3, "exported entries");
	mu_assert_eq(rz_pvector_len(bf->o->libs), 2, "libs");
	mu_assert_streq(rz_pvector_at(bf->o->libs, 1), "BB", "lib");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_many_entries(void) {
	// Ordinals have 16 bits, so there can't be more entries.
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	PUT_HEADER(&image, enttab, DATA);
	for (size_t i = 0; i < 300; i++) {
		PUT(&image, DATA + i * 2, 255, ENTRY_EMPTY);
	}
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_vector_len(((rz_bin_le_obj_t *)bf->o->bin_obj)->le_entries), 257 * 255, "entries");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_empty_module_name(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	PUT_HEADER(&image, impmodcnt, 2);
	PUT(&image, MODULES, 0, 1, 'B');
	PUT(&image, ENTRIES, 2, ENTRY_FORWARDER, 0, 0, E_IMPORT_BY_ORD, 1, 0, 7, 0, 0, 0, E_IMPORT_BY_ORD, 2, 0, 8, 0, 0, 0, 0);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_notnull(find_symbol(bf, "_7"), "import without the name of a module");
	mu_assert_notnull(find_symbol(bf, "B_8"), "import from the second module");
	mu_assert_eq(rz_pvector_len(bf->o->libs), 1, "libs");
	mu_assert_streq(rz_pvector_at(bf->o->libs, 0), "B", "lib");
	rz_bin_free(bin);
	mu_end;
}

typedef struct endless_t {
	const ut8 *data;
	ut64 size;
	ut64 offset;
	ut64 *last; ///< Largest offset which was read
} Endless;

static bool endless_init(RzBuffer *b, const void *user) {
	b->priv = rz_mem_dup(user, sizeof(Endless));
	return b->priv != NULL;
}

static bool endless_fini(RzBuffer *b) {
	free(b->priv);
	return true;
}

static st64 endless_read(RzBuffer *b, ut8 *out, ut64 len) {
	Endless *endless = b->priv;
	for (ut64 i = 0; i < len; i++, endless->offset++) {
		out[i] = endless->offset < endless->size ? endless->data[endless->offset] : 0;
	}
	*endless->last = RZ_MAX(*endless->last, endless->offset);
	return len;
}

static ut64 endless_size(RzBuffer *b) {
	return ((Endless *)b->priv)->size;
}

static st64 endless_seek(RzBuffer *b, st64 addr, int whence) {
	Endless *endless = b->priv;
	const st64 offset = rz_seek_offset(endless->offset, endless->size, addr, whence);
	if (offset >= 0) {
		endless->offset = offset;
	}
	return offset;
}

/** \brief Tables which are longer than the file, in a buffer that has zeros behind its end like a sparse one. */
static bool test_lx_long_tables(void) {
	static const RzBufferMethods methods = {
		.init = endless_init,
		.fini = endless_fini,
		.read = endless_read,
		.get_size = endless_size,
		.seek = endless_seek,
	};
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	PUT_HEADER(&image, impmodcnt, 100000);
	PUT_HEADER(&image, nrestab, DATA);
	PUT_HEADER(&image, cbnrestab, 100000);
	ut64 last = 0;
	Endless endless = { .data = image.data, .size = image.size, .last = &last };
	RzBuffer *buf = rz_buf_new_with_methods(&methods, &endless, RZ_BUFFER_CUSTOM);
	RzBinOptions opt;
	rz_bin_options_init(&opt, -1, 0, 0, false);
	opt.pluginname = "le";
	opt.filename = "image.exe";
	RzBinFile *bf = rz_bin_open_buf(bin, buf, &opt);
	rz_buf_free(buf);
	mu_assert_true(bf && bf->o && bf->o->bin_obj, "opened");
	const rz_bin_le_obj_t *le = bf->o->bin_obj;
	mu_assert_eq(rz_pvector_len(le->imp_mod_names), FILE_SIZE - MODULES, "modules in the file");
	mu_assert_true(last < FILE_SIZE + 0x100, "no table is read far behind the end");
	rz_bin_free(bin);
	free(image.data);
	mu_end;
}

static ut32 patched32(RzBinFile *bf, ut32 offset) {
	ut8 value[4] = { 0 };
	return read_vfile(bf, "patched", offset, value, sizeof(value)) ? rz_read_le32(value) : UT32_MAX;
}

static const RzBinReloc *reloc_at(RzBinFile *bf, ut64 vaddr) {
	for (size_t i = 0; i < bf->o->relocs->relocs_count; i++) {
		if (bf->o->relocs->relocs[i]->vaddr == vaddr) {
			return bf->o->relocs->relocs[i];
		}
	}
	return NULL;
}

static bool test_lx_fixups(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	add_object(&image, 0x10000, PAGE_SIZE, 1, 1);
	add_object(&image, 0x20000, PAGE_SIZE, 2, 1);
	add_page(&image, 0, PAGE_SIZE, PAGE_LEGAL);
	add_page(&image, PAGE_SIZE, PAGE_SIZE, PAGE_LEGAL);
	PUT_HEADER(&image, impmodcnt, 1);
	PUT(&image, MODULES, 1, 'A');
	PUT(&image, PROCS, 0, 1, 'p');
	PUT(&image, ENTRIES, 1, ENTRY_32, 2, 0, 1, 0x44, 0, 0, 0, 0);
	ADD_FIXUPS(&image, 0,
		// 32 bit offset, 32 bit target
		FIXUP_OFF32, F_TARGET_OFF32, 0x10, 0, 2, 0x78, 0x56, 0, 0,
		// relative, 16 bit target
		FIXUP_REL32, 0, 0x20, 0, 2, 0x34, 0x12,
		// 16:32, 16 bit addend
		FIXUP_SEL16_OFF32, F_TARGET_ADDITIVE, 0x30, 0, 2, 0x10, 0, 5, 0,
		// 16:16
		FIXUP_SEL16_OFF16, 0, 0x40, 0, 2, 0x11, 0,
		// selector
		FIXUP_SEL16, 0, 0x50, 0, 2,
		// list of sources, imported ordinal with 8 bits
		FIXUP_OFF32 | F_SOURCE_LIST, TARGET_IMPORT_ORDINAL | F_TARGET_ORD8, 2, 1, 9, 0x60, 0, 0x70, 0,
		// imported name, 16 bit ordinal of the module
		FIXUP_OFF32, TARGET_IMPORT_NAME | F_TARGET_ORD16, 0x80, 0, 1, 0, 1, 0,
		// entry
		FIXUP_OFF32, TARGET_INTERNAL_ENTRY, 0x90, 0, 1);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(patched32(bf, DATA + 0x10), 0x25678, "32 bit offset");
	mu_assert_eq(patched32(bf, DATA + 0x20), 0x21234 - 0x10024, "relative offset");
	mu_assert_eq(patched32(bf, DATA + 0x30), 0x20015, "16:32 offset");
	mu_assert_eq(patched32(bf, DATA + 0x34), 2, "16:32 selector");
	mu_assert_eq(patched32(bf, DATA + 0x40), 0x20011, "16:16");
	mu_assert_eq(patched32(bf, DATA + 0x50), 2, "selector");
	const ut32 targets = ((rz_bin_le_obj_t *)bf->o->bin_obj)->reloc_target_map_base;
	mu_assert_eq(patched32(bf, DATA + 0x60), targets, "first source of a list");
	mu_assert_eq(patched32(bf, DATA + 0x70), targets, "second source of a list");
	mu_assert_eq(patched32(bf, DATA + 0x80), targets + 4, "imported name");
	mu_assert_eq(patched32(bf, DATA + 0x90), 0x20044, "entry");
	mu_assert_streq(reloc_at(bf, 0x10060)->import->name, "A_9", "import by ordinal");
	mu_assert_streq(reloc_at(bf, 0x10080)->import->name, "A_p", "import by name");
	mu_assert_eq(reloc_at(bf, 0x10034)->type, RZ_BIN_RELOC_16, "relocation of a selector");
	mu_assert_eq(vfile_size(bf, "reloc-targets"), 8, "targets");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_fixup_chain(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	add_object(&image, 0x10000, 2 * PAGE_SIZE, 1, 2);
	add_page(&image, 0, PAGE_SIZE, PAGE_LEGAL);
	add_page(&image, PAGE_SIZE, PAGE_SIZE, PAGE_LEGAL);
	put32(&image, DATA + 0x10, 0x100u << 20 | 0x123);
	put32(&image, DATA + 0x100, 0xfffu << 20 | 0x456);
	put32(&image, DATA + PAGE_SIZE, 0x200u << 20 | 1);
	put32(&image, DATA + PAGE_SIZE + 0x200, 0);
	ADD_FIXUPS(&image, 0, FIXUP_OFF32, F_TARGET_CHAIN, 0x10, 0, 1, 0, 0);
	ADD_FIXUPS(&image, 1,
		FIXUP_OFF32, F_TARGET_CHAIN, 0, 0, 1, 0, 0,
		FIXUP_OFF32, 0, 0x40, 0, 1, 0x50, 0);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(patched32(bf, DATA + 0x10), 0x10123, "first link");
	mu_assert_eq(patched32(bf, DATA + 0x100), 0x10456, "second link");
	mu_assert_eq(patched32(bf, DATA + PAGE_SIZE), 0x20000001, "circular chain is ignored");
	mu_assert_eq(patched32(bf, DATA + PAGE_SIZE + 0x40), 0x10050, "fixup after the circular chain");
	mu_assert_eq(bf->o->relocs->relocs_count, 3, "relocations");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_shared_fixups(void) {
	// Every second page has the range with all records. The page table is behind the file header here.
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	enum { PAGE_COUNT = 1000,
		RECORDS = 1000 };
	const size_t pages = DATA, fpages = pages + PAGE_COUNT * 8, records = fpages + (PAGE_COUNT + 1) * 4;
	PUT_HEADER(&image, objmap, pages);
	PUT_HEADER(&image, fpagetab, fpages);
	PUT_HEADER(&image, frectab, records);
	PUT_HEADER(&image, mpages, PAGE_COUNT);
	add_object(&image, 0x10000, PAGE_COUNT * PAGE_SIZE, 1, PAGE_COUNT);
	for (size_t i = 0; i < PAGE_COUNT; i++) {
		put16(&image, pages + i * 8 + 4, PAGE_SIZE);
		put32(&image, fpages + i * 4, i % 2 ? RECORDS * 7 : 0);
	}
	for (size_t i = 0; i < RECORDS; i++) {
		PUT(&image, records + i * 7, FIXUP_OFF32, 0, 0, 0, 1, 0, 0);
	}
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_true(bf->o->relocs->relocs_count >= RECORDS, "records of the first page");
	mu_assert_true(bf->o->relocs->relocs_count <= FILE_SIZE / 7 + 1, "not more than fit into the file");
	rz_bin_free(bin);
	mu_end;
}

static bool test_lx_fixup_behind_data(void) {
	// The fixup is in the zero filled part of the first object. The data of the
	// second one follows in the file and must not be changed.
	RzBin *bin = rz_bin_new();
	Image image = new_image("LX");
	add_object(&image, 0x10000, PAGE_SIZE, 1, 1);
	add_object(&image, 0x20000, PAGE_SIZE, 2, 1);
	add_object(&image, 0x30000, PAGE_SIZE, 3, 1);
	add_page(&image, 0, 0x100, PAGE_LEGAL);
	add_page(&image, 0x100, 0x400, PAGE_LEGAL);
	add_page(&image, 0, 0, PAGE_LEGAL);
	memset(image.data + DATA + 0x100, 'x', 0x400);
	ADD_FIXUPS(&image, 0, FIXUP_OFF32, 0, 0x80, 1, 2, 0x12, 0);
	ADD_FIXUPS(&image, 1, FIXUP_OFF32, 0, 0xfe, 3, 2, 0x13, 0);
	ADD_FIXUPS(&image, 2, FIXUP_OFF32, 0, 0x40, 0, 2, 0x14, 0);
	RzBinFile *bf = open_image(bin, &image);
	mu_assert_notnull(bf, "opened");
	ut8 content[0x400];
	mu_assert_true(read_vfile(bf, "patched", DATA + 0x100, content, sizeof(content)), "second page");
	mu_assert_true(is_filled(content, 0x3fe, 'x'), "data of the second object");
	mu_assert_eq(rz_read_le16(content + 0x3fe), 0x13, "low half of a fixup on the boundary");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 5, "sections");
	RzBinSection *section = rz_pvector_at(bf->o->sections, 0);
	mu_assert_eq(section->size, 0x100, "size of the data");
	section = rz_pvector_at(bf->o->sections, 1);
	mu_assert_eq(section->vaddr, 0x10100, "address behind the data");
	mu_assert_eq(section->vsize, 0xf00, "size behind the data");
	const RzBinMap *map = rz_pvector_at(bf->o->maps, 1);
	mu_assert_eq(map->vaddr, 0x10100, "map behind the data");
	mu_assert_true(read_vfile(bf, map->vfile_name, 0, content, 0x84), "virtual file");
	mu_assert_true(is_filled(content, 0x80, 0), "zero filled");
	mu_assert_eq(rz_read_le32(content + 0x80), 0x20012, "patched value");
	map = rz_pvector_at(bf->o->maps, 3);
	mu_assert_eq(map->vaddr, 0x20400, "map behind the data of the second object");
	mu_assert_true(read_vfile(bf, map->vfile_name, 0, content, 2), "virtual file of the second object");
	mu_assert_eq(rz_read_le16(content), 2, "high half of a fixup on the boundary");
	map = rz_pvector_at(bf->o->maps, 4);
	mu_assert_true(read_vfile(bf, map->vfile_name, 0, content, 0x44), "virtual file of an object without data");
	mu_assert_true(is_filled(content, 0x40, 0), "object without data is zero filled");
	mu_assert_eq(rz_read_le32(content + 0x40), 0x20014, "patched value in an object without data");
	rz_bin_free(bin);
	mu_end;
}

#define NE_HEADER    0x40
#define NE_SEGMENTS  0x80
#define NE_RESIDENT  0xc0
#define NE_MODULES   0x100
#define NE_NAMES     0x120
#define NE_ENTRIES   0x160
#define NE_RESOURCES 0x200
#define NE_ALIGNMENT 0x200
#define NE_SEGMENT   0x400

#define PUT_NE16(image, field, value) put16(image, NE_HEADER + rz_offsetof(NE_image_header, field), value)

static Image new_ne(size_t size) {
	Image image = { .data = calloc(1, size), .size = size };
	put_mz(&image, 0, "MZ", 1, 0, NE_HEADER);
	memcpy(image.data + NE_HEADER, "NE", 2);
	PUT_NE16(&image, SegTableOffset, NE_SEGMENTS - NE_HEADER);
	PUT_NE16(&image, ResidNamTable, NE_RESIDENT - NE_HEADER);
	PUT_NE16(&image, ModRefTable, NE_MODULES - NE_HEADER);
	PUT_NE16(&image, ImportNameTable, NE_NAMES - NE_HEADER);
	PUT_NE16(&image, EntryTableOffset, NE_ENTRIES - NE_HEADER);
	PUT_NE16(&image, ResTableOffset, NE_RESOURCES - NE_HEADER);
	PUT_NE16(&image, FileAlnSzShftCnt, 9);
	image.data[NE_HEADER + rz_offsetof(NE_image_header, targOS)] = 2;
	return image;
}

static void add_segment(Image *image, ut16 sector, ut16 size, ut16 flags) {
	const size_t offset = NE_SEGMENTS + image->objects * 8;
	put16(image, offset, sector);
	put16(image, offset + 2, size);
	put16(image, offset + 4, flags);
	put16(image, offset + 6, size);
	PUT_NE16(image, SegCount, ++image->objects);
}

static RzBinFile *open_ne(RzBin *bin, Image *image) {
	return open_plugin(bin, image, "ne");
}

static bool test_ne(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_ne(0x1000);
	add_segment(&image, 2, 0x100, SEGFLAGS_HAS_RELOCS | SEGFLAGS_MOVABLE);
	add_segment(&image, 4, 0x80, SEGFLAGS_TYPE_DATA);
	PUT_NE16(&image, csEntryPoint, 1);
	PUT_NE16(&image, ipEntryPoint, 0x12);
	PUT(&image, NE_RESIDENT, 3, 'm', 'o', 'd', 0, 0, 3, 'f', 'u', 'n', 1, 0, 2, 'm', 'v', 3, 0, 0);
	PUT_NE16(&image, EntryTableLength, 14);
	PUT(&image, NE_ENTRIES, 1, 1, ENTRY_FLAGS_EXPORTED, 0x20, 0, 1, 0, 1, 0xff, ENTRY_FLAGS_GLOBALDATA, 0xcd, 0x3f, 2, 8, 0);
	PUT_NE16(&image, ModRefs, 2);
	put16(&image, NE_MODULES, 1);
	put16(&image, NE_MODULES + 2, 5);
	PUT(&image, NE_NAMES, 0, 3, 'O', 'N', 'E', 3, 'T', 'W', 'O', 4, 'p', 'r', '\n', 'c');
	put16(&image, NE_SEGMENT + 0x100, 5);
	PUT(&image, NE_SEGMENT + 0x102,
		RELOC_SOURCE_FAR_ADDR_32, RELOC_TARGET_IMPORT_ORDINAL, 0, 0, 1, 0, 7, 0,
		RELOC_SOURCE_FAR_ADDR_32, RELOC_TARGET_IMPORT_ORDINAL, 4, 0, 2, 0, 7, 0,
		RELOC_SOURCE_FAR_ADDR_32, RELOC_TARGET_IMPORT_NAME, 8, 0, 2, 0, 9, 0,
		RELOC_SOURCE_OFFSET_16, RELOC_TARGET_INTERNAL_REF, 12, 0, 0xff, 0, 1, 0,
		RELOC_SOURCE_SEGMENT, RELOC_TARGET_IMPORT_ORDINAL, 0, 0, 1, 0, 7, 0);
	// one type with one named resource and one with a number
	PUT(&image, NE_RESOURCES,
		4, 0,
		2, 0x80, 2, 0, 0, 0, 0, 0,
		0x30, 0, 3, 0, 0x30, 0, 0x40, 0, 0, 0, 0, 0,
		0x40, 0, 1, 0, 0, 0, 5, 0x80, 0, 0, 0, 0,
		0, 0);
	PUT(&image, NE_RESOURCES + 0x40, 3, 'b', 'm', 'p');
	RzBinFile *bf = open_ne(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_streq(bf->o->info->os, "Windows", "os");
	mu_assert_eq(rz_pvector_len(bf->o->sections), 2, "sections");
	mu_assert_streq(((RzBinSection *)rz_pvector_at(bf->o->sections, 0))->name, "code_seg_02", "section");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 4, "entries");
	mu_assert_eq(((RzBinAddr *)rz_pvector_at(bf->o->entries, 0))->vaddr, NE_SEGMENT + 0x12, "entry point");
	const RzBinSymbol *symbol = find_symbol(bf, "fun");
	mu_assert_eq(symbol->vaddr, NE_SEGMENT + 0x20, "fixed entry");
	mu_assert_streq(symbol->bind, "EXPORT", "bind");
	symbol = find_symbol(bf, "mv");
	mu_assert_eq(symbol->vaddr, 0x808, "movable entry");
	mu_assert_eq(rz_pvector_len(bf->o->libs), 2, "libs");
	mu_assert_eq(rz_pvector_len(bf->o->imports), 3, "ordinal 7 of both modules and the name");
	const RzBinImport *import = rz_pvector_at(bf->o->imports, 1);
	mu_assert_streq(import->name, "ordinal_7", "name");
	mu_assert_streq(import->libname, "TWO", "module");
	mu_assert_streq(((RzBinImport *)rz_pvector_at(bf->o->imports, 2))->name, "pr?c", "sanitized name");
	const RzBinReloc *reloc = reloc_at(bf, NE_SEGMENT + 0x20);
	mu_assert_notnull(reloc, "movable reference to the first entry");
	mu_assert_streq(reloc->print_name, "OFFSET_16 INTERNAL_REF MOVABLE", "relocation");
	mu_assert_eq(rz_pvector_len(bf->o->resources), 2, "resources");
	const RzBinResource *resource = rz_pvector_at(bf->o->resources, 0);
	mu_assert_streq(resource->name, "BITMAP bmp", "resource");
	mu_assert_streq(resource->type, "MOVABLE, PURE", "flags");
	mu_assert_eq(resource->paddr, 0x300, "offset");
	mu_assert_eq(resource->size, 0x30, "size in units of the alignment");
	mu_assert_streq(((RzBinResource *)rz_pvector_at(bf->o->resources, 1))->name, "BITMAP 5", "numbered resource");
	rz_bin_free(bin);
	mu_end;
}

static bool test_ne_entry_point(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_ne(0x1000);
	add_segment(&image, 2, 0x100, 0);
	PUT_NE16(&image, csEntryPoint, 2);
	RzBinFile *bf = open_ne(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 0, "entry point in a missing segment");
	rz_bin_free(bin);
	mu_end;
}

static bool test_ne_empty_module_name(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_ne(0x1000);
	add_segment(&image, 2, 0x100, 0);
	PUT_NE16(&image, ModRefs, 2);
	put16(&image, NE_MODULES + 2, 1);
	PUT(&image, NE_NAMES, 0, 3, 'T', 'W', 'O');
	RzBinFile *bf = open_ne(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->libs), 1, "libs");
	mu_assert_streq(rz_pvector_at(bf->o->libs, 0), "TWO", "lib");
	rz_bin_free(bin);
	mu_end;
}

static bool test_ne_no_resources(void) {
	// Both offsets are the same if there are no resources. The names would give an alignment of 0x6d03.
	RzBin *bin = rz_bin_new();
	Image image = new_ne(0x1000);
	add_segment(&image, 2, 0x100, 0);
	PUT(&image, NE_RESIDENT, 3, 'm', 'o', 'd', 0, 0, 0);
	PUT_NE16(&image, ResTableOffset, NE_RESIDENT - NE_HEADER);
	RzBinFile *bf = open_ne(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_notnull(find_symbol(bf, "mod"), "symbol");
	mu_assert_eq(rz_pvector_len(bf->o->resources), 0, "resources");
	rz_bin_free(bin);
	mu_end;
}

static bool test_ne_full_segment(void) {
	// The relocations of a segment with 64 KiB, whose size is 0 in the table.
	RzBin *bin = rz_bin_new();
	Image image = new_ne(0x11000);
	add_segment(&image, 2, 0, SEGFLAGS_HAS_RELOCS);
	const size_t relocs = NE_SEGMENT + 0x10000;
	put16(&image, relocs, 1);
	PUT(&image, relocs + 2, RELOC_SOURCE_OFFSET_16, RELOC_TARGET_INTERNAL_REF, 0, 0, 1, 0, 0x34, 0x12);
	RzBinFile *bf = open_ne(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(bf->o->relocs->relocs_count, 1, "relocations");
	mu_assert_eq(bf->o->relocs->relocs[0]->vaddr, NE_SEGMENT + 0x1234, "vaddr");
	rz_bin_free(bin);
	mu_end;
}

static bool test_ne_shared_relocs(void) {
	RzBin *bin = rz_bin_new();
	Image image = new_ne(0x8000);
	enum { COUNT = 1000 };
	const size_t segments = 0x1000, relocs = 0x4000;
	PUT_NE16(&image, SegTableOffset, segments - NE_HEADER);
	PUT_NE16(&image, SegCount, COUNT);
	for (size_t i = 0; i < COUNT; i++) {
		put16(&image, segments + i * 8, (relocs - 0x200) / NE_ALIGNMENT);
		put16(&image, segments + i * 8 + 2, 0x200);
		put16(&image, segments + i * 8 + 4, SEGFLAGS_HAS_RELOCS);
	}
	put16(&image, relocs, COUNT);
	RzBinFile *bf = open_ne(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_true(bf->o->relocs->relocs_count >= COUNT, "relocations of the first segment");
	mu_assert_true(bf->o->relocs->relocs_count <= 0x8000 / 8, "not more than fit into the file");
	rz_bin_free(bin);
	mu_end;
}

static bool test_ne_many_entries(void) {
	// Ordinals have 16 bits, so there can't be more entries.
	RzBin *bin = rz_bin_new();
	Image image = new_ne(0x1000);
	add_segment(&image, 2, 0x100, 0);
	PUT_NE16(&image, EntryTableOffset, 0x800);
	PUT_NE16(&image, EntryTableLength, 600);
	for (size_t i = 0; i < 300; i++) {
		image.data[NE_HEADER + 0x800 + i * 2] = 255;
	}
	RzBinFile *bf = open_ne(bin, &image);
	mu_assert_notnull(bf, "opened");
	mu_assert_eq(rz_pvector_len(bf->o->entries), 257 * 255, "entries");
	rz_bin_free(bin);
	mu_end;
}

static bool test_ne_truncated_names(void) {
	// The file ends after a name without its ordinal, which must be released.
	RzBin *bin = rz_bin_new();
	Image image = new_ne(0x1000);
	add_segment(&image, 2, 0x100, 0);
	put32(&image, NE_HEADER + rz_offsetof(NE_image_header, OffStartNonResTab), 0xffb);
	PUT(&image, 0xffb, 4, 'n', 'a', 'm', 'e');
	mu_assert_null(open_ne(bin, &image), "not opened");
	rz_bin_free(bin);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_layout);
	mu_run_test(test_le_header);
	mu_run_test(test_le_bound);
	mu_run_test(test_le_header_loop);
	mu_run_test(test_lx_iterated);
	mu_run_test(test_lx_compressed);
	mu_run_test(test_lx_compressed_overflow);
	mu_run_test(test_lx_mixed_pages);
	mu_run_test(test_lx_object_order);
	mu_run_test(test_lx_page_limits);
	mu_run_test(test_lx_entries);
	mu_run_test(test_lx_many_entries);
	mu_run_test(test_lx_empty_module_name);
	mu_run_test(test_lx_long_tables);
	mu_run_test(test_lx_fixups);
	mu_run_test(test_lx_fixup_chain);
	mu_run_test(test_lx_shared_fixups);
	mu_run_test(test_lx_fixup_behind_data);
	mu_run_test(test_ne);
	mu_run_test(test_ne_entry_point);
	mu_run_test(test_ne_empty_module_name);
	mu_run_test(test_ne_no_resources);
	mu_run_test(test_ne_full_segment);
	mu_run_test(test_ne_shared_relocs);
	mu_run_test(test_ne_many_entries);
	mu_run_test(test_ne_truncated_names);
	return tests_passed != tests_run;
}

mu_main(all_tests)
