// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef MACHO_BUILDER_H
#define MACHO_BUILDER_H

#include <rz_util.h>
#include <rz_endian.h>
#include "../../librz/bin/format/mach0/mach0_defines.h"

/**
 * \brief Writes a small Mach-O image with one segment into a zeroed buffer
 *
 * All offsets are relative to `raw`, the virtual address of offset x is `base + x`.
 */
typedef struct {
	ut8 *raw;
	ut64 base;
	int bits;
	bool big_endian;
	ut32 header_at;
	ut32 section_at; ///< offset of the next section header
	ut32 n_sections;
	ut32 max_sections;
	ut32 command_at; ///< offset of the next load command
} MachoBuilder;

static inline void macho_w32(MachoBuilder *m, ut32 off, ut32 value) {
	rz_write_ble32(m->raw + off, value, m->big_endian);
}

static inline ut32 macho_wptr(MachoBuilder *m, ut32 off, ut64 value) {
	rz_write_ble(m->raw + off, value, m->big_endian, m->bits);
	return off + m->bits / 8;
}

/// \return the virtual address of the text
static inline ut64 macho_wstr(MachoBuilder *m, ut32 off, const char *text) {
	strcpy((char *)m->raw + off, text);
	return m->base + off;
}

static inline void macho_begin(MachoBuilder *m, ut32 header_at, ut32 cputype, ut32 filetype, ut32 max_sections, ut64 seg_size) {
	const bool is_64 = m->bits == 64;
	const ut32 header_size = is_64 ? 32 : 28;
	const ut32 command_size = (is_64 ? 72 : 56) + max_sections * (is_64 ? 80 : 68);
	m->header_at = header_at;
	m->n_sections = 0;
	m->max_sections = max_sections;
	macho_w32(m, header_at, is_64 ? MH_MAGIC_64 : MH_MAGIC);
	macho_w32(m, header_at + 4, cputype);
	macho_w32(m, header_at + 8, 0);
	macho_w32(m, header_at + 12, filetype);
	macho_w32(m, header_at + 16, 1);
	macho_w32(m, header_at + 20, command_size);

	ut32 at = header_at + header_size;
	macho_w32(m, at, is_64 ? LC_SEGMENT_64 : LC_SEGMENT);
	macho_w32(m, at + 4, command_size);
	strcpy((char *)m->raw + at + 8, "__TEXT");
	at = macho_wptr(m, at + 24, m->base);
	at = macho_wptr(m, at, seg_size);
	at = macho_wptr(m, at, 0);
	at = macho_wptr(m, at, seg_size);
	macho_w32(m, at, 7);
	macho_w32(m, at + 4, 7);
	macho_w32(m, at + 8, max_sections);
	m->section_at = at + 16;
	m->command_at = header_at + header_size + command_size;
}

/**
 * \brief Append a load command after the one of the segment
 * \return offset of its data, which follows the type and the size of the command
 */
static inline ut32 macho_command(MachoBuilder *m, ut32 type, ut32 size) {
	const ut32 at = m->command_at;
	macho_w32(m, at, type);
	macho_w32(m, at + 4, size);
	m->command_at += size;
	macho_w32(m, m->header_at + 16, rz_read_ble32(m->raw + m->header_at + 16, m->big_endian) + 1);
	macho_w32(m, m->header_at + 20, rz_read_ble32(m->raw + m->header_at + 20, m->big_endian) + size);
	return at + 8;
}

static inline void macho_section(MachoBuilder *m, const char *segment, const char *name, ut32 offset, ut64 size) {
	rz_return_if_fail(m->n_sections < m->max_sections);
	ut32 at = m->section_at;
	// a name with 16 characters has no terminating zero
	memcpy(m->raw + at, name, RZ_MIN(strlen(name), 16));
	memcpy(m->raw + at + 16, segment, RZ_MIN(strlen(segment), 16));
	at = macho_wptr(m, at + 32, m->base + offset);
	at = macho_wptr(m, at, size);
	macho_w32(m, at, offset);
	m->section_at += m->bits == 64 ? 80 : 68;
	m->n_sections++;
}

#endif
