// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef DEX_BUILDER_H
#define DEX_BUILDER_H

/** \file
 * Writes small DEX files with tables at fixed positions.
 */

#include <rz_util.h>

#define DEX_FILE_SIZE   0x1000
#define DEX_HEADER_SIZE 0x70
#define DEX_STRING_IDS  0x70
#define DEX_TYPE_IDS    0x130
#define DEX_PROTO_IDS   0x1b0
#define DEX_FIELD_IDS   0x240
#define DEX_METHOD_IDS  0x2c0
#define DEX_CLASS_DEFS  0x340
#define DEX_DATA        0x440

typedef struct {
	ut8 raw[DEX_FILE_SIZE];
	ut32 end; ///< Offset of the next free byte
	ut32 n_strings;
	ut32 n_types;
	ut32 n_protos;
	ut32 n_fields;
	ut32 n_methods;
	ut32 n_classes;
} DexBuilder;

static inline void dex_begin(DexBuilder *d) {
	memset(d, 0, sizeof(*d));
	d->end = DEX_DATA;
}

static inline ut32 dex_uleb(DexBuilder *d, ut64 value) {
	const ut32 at = d->end;
	do {
		d->raw[d->end++] = (value & 0x7f) | (value > 0x7f ? 0x80 : 0);
		value >>= 7;
	} while (value);
	return at;
}

/// Add a string with \p units UTF-16 code units, which has \p len bytes in the file.
static inline ut32 dex_string_n(DexBuilder *d, const char *text, ut32 len, ut64 units) {
	rz_write_le32(d->raw + DEX_STRING_IDS + 4 * d->n_strings, d->end);
	dex_uleb(d, units);
	memcpy(d->raw + d->end, text, len);
	d->end += len + 1;
	return d->n_strings++;
}

static inline ut32 dex_string(DexBuilder *d, const char *text) {
	return dex_string_n(d, text, strlen(text), strlen(text));
}

static inline ut32 dex_type(DexBuilder *d, const char *descriptor) {
	rz_write_le32(d->raw + DEX_TYPE_IDS + 4 * d->n_types, dex_string(d, descriptor));
	return d->n_types++;
}

static inline ut32 dex_type_list(DexBuilder *d, ut32 count, const ut16 *types) {
	const ut32 at = d->end = RZ_ROUND(d->end, 4);
	rz_write_le32(d->raw + at, count);
	for (ut32 i = 0; i < count; i++) {
		rz_write_le16(d->raw + at + 4 + 2 * i, types[i]);
	}
	d->end += 4 + 2 * count;
	return at;
}

static inline ut32 dex_proto(DexBuilder *d, ut32 return_type, ut32 parameters) {
	ut8 *at = d->raw + DEX_PROTO_IDS + 12 * d->n_protos;
	rz_write_le32(at + 4, return_type);
	rz_write_le32(at + 8, parameters);
	return d->n_protos++;
}

static inline void dex_write_member(ut8 *at, ut16 class_idx, ut16 type, ut32 name) {
	rz_write_le16(at, class_idx);
	rz_write_le16(at + 2, type);
	rz_write_le32(at + 4, name);
}

static inline ut32 dex_field(DexBuilder *d, ut16 class_idx, ut16 type, ut32 name) {
	dex_write_member(d->raw + DEX_FIELD_IDS + 8 * d->n_fields, class_idx, type, name);
	return d->n_fields++;
}

static inline ut32 dex_method(DexBuilder *d, ut16 class_idx, ut16 proto, ut32 name) {
	dex_write_member(d->raw + DEX_METHOD_IDS + 8 * d->n_methods, class_idx, proto, name);
	return d->n_methods++;
}

/// Returns the offset of the definition.
static inline ut32 dex_class(DexBuilder *d, ut16 type, ut32 access_flags, ut16 super, ut32 interfaces, ut32 class_data) {
	const ut32 at = DEX_CLASS_DEFS + 32 * d->n_classes++;
	rz_write_le16(d->raw + at, type);
	rz_write_le32(d->raw + at + 4, access_flags);
	rz_write_le16(d->raw + at + 8, super);
	rz_write_le32(d->raw + at + 12, interfaces);
	rz_write_le32(d->raw + at + 16, UT32_MAX);
	rz_write_le32(d->raw + at + 24, class_data);
	return at;
}

/// Returns the offset of a code item with \p n_units code units.
static inline ut32 dex_code(DexBuilder *d, ut32 n_units) {
	const ut32 at = d->end = RZ_ROUND(d->end, 4);
	rz_write_le16(d->raw + at, 1);
	rz_write_le16(d->raw + at + 2, 2);
	rz_write_le16(d->raw + at + 4, 3);
	rz_write_le32(d->raw + at + 12, n_units);
	for (ut32 i = 0; i < n_units; i++) {
		rz_write_le16(d->raw + at + 16 + 2 * i, 0x000e); // return-void
	}
	d->end += 16 + 2 * n_units;
	return at;
}

static inline void dex_table(DexBuilder *d, ut32 at, ut32 count, ut32 offset) {
	rz_write_le32(d->raw + at, count);
	rz_write_le32(d->raw + at + 4, offset);
}

/// Write the header, returns a buffer with a copy of the file.
static inline RzBuffer *dex_finish(DexBuilder *d) {
	memcpy(d->raw, "dex\n035", 8);
	rz_write_le32(d->raw + 8, 0x11223344);
	for (ut32 i = 0; i < 20; i++) {
		d->raw[12 + i] = i;
	}
	rz_write_le32(d->raw + 32, d->end);
	rz_write_le32(d->raw + 36, DEX_HEADER_SIZE);
	rz_write_le32(d->raw + 40, 0x12345678);
	dex_table(d, 56, d->n_strings, DEX_STRING_IDS);
	dex_table(d, 64, d->n_types, DEX_TYPE_IDS);
	dex_table(d, 72, d->n_protos, DEX_PROTO_IDS);
	dex_table(d, 80, d->n_fields, DEX_FIELD_IDS);
	dex_table(d, 88, d->n_methods, DEX_METHOD_IDS);
	dex_table(d, 96, d->n_classes, DEX_CLASS_DEFS);
	dex_table(d, 104, d->end - DEX_DATA, DEX_DATA);
	return rz_buf_new_with_bytes(d->raw, d->end);
}

#endif
