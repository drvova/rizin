// SPDX-FileCopyrightText: 2014-2016 iniside <inisider@gmail.com>
// SPDX-FileCopyrightText: 2014-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

#include "pdb.h"

#define CMP_ADDRESS(x, y) ((x) > (y) ? 1 : ((x) < (y) ? -1 : 0))

/**
 * Parses the entries of an OMAP stream and replaces those of a stream that was parsed before.
 */
RZ_IPI bool omap_stream_parse(RzPdb *pdb, RzPdbMsfStream *stream) {
	rz_return_val_if_fail(pdb && stream, false);
	if (!pdb->s_omap) {
		pdb->s_omap = RZ_NEW0(RzPdbOmapStream);
	}
	RzBuffer *buf = stream->stream_data;
	RzPdbOmapStream *s = pdb->s_omap;
	if (!s) {
		RZ_LOG_ERROR("Error allocating memory.\n");
		return false;
	}
	rz_list_free(s->entries);
	RZ_FREE(s->froms);
	s->entries = rz_list_newf(free);
	if (!s->entries) {
		return false;
	}
	ut32 size = rz_buf_size(buf);
	ut32 read_len = 0;
	while (read_len < size) {
		OmapEntry *entry = RZ_NEW0(OmapEntry);
		if (!entry) {
			rz_list_free(s->entries);
			s->entries = NULL;
			return false;
		}
		if (!rz_buf_read_le32(buf, &entry->from) ||
			!rz_buf_read_le32(buf, &entry->to)) {
			free(entry);
			rz_list_free(s->entries);
			s->entries = NULL;
			return false;
		}
		read_len += sizeof(ut32) * 2;
		rz_list_append(s->entries, entry);
	}
	return true;
}

RZ_IPI void omap_stream_free(RzPdbOmapStream *stream) {
	if (!stream) {
		return;
	}
	rz_list_free(stream->entries);
	free(stream->froms);
	free(stream);
}

/**
 * Copies the addresses of all entries: first the source, then the target of each one.
 */
static ut64 *copy_addresses(const RzPdbOmapStream *stream, ut32 count) {
	ut64 *addresses = RZ_NEWS(ut64, (size_t)count * 2);
	if (!addresses) {
		return NULL;
	}
	RzListIter *it;
	OmapEntry *entry;
	ut32 i = 0;
	rz_list_foreach (stream->entries, it, entry) {
		addresses[i] = entry->from;
		addresses[count + i] = entry->to;
		i++;
	}
	return addresses;
}

/**
 * \brief Remap an address of the original image to the final one
 *
 * \param stream Entries which are sorted by the source address
 * \param address Where to remap
 * \return The new address, 0 if the code at the address was removed and UT64_MAX if there is no entry
 */
static ut64 pdb_omap_remap(RZ_NONNULL RzPdbOmapStream *stream, ut64 address) {
	const ut32 count = rz_list_length(stream->entries);
	if (!count) {
		return UT64_MAX;
	}
	if (!stream->froms) {
		stream->froms = copy_addresses(stream, count);
		if (!stream->froms) {
			return UT64_MAX;
		}
	}

	// An entry is valid up to the next one, so find the last one that is not above the address
	const ut64 *froms = stream->froms;
	size_t i;
	rz_array_upper_bound(froms, count, address, i, CMP_ADDRESS);
	if (!i) {
		return UT64_MAX;
	}
	i--;
	const ut64 to = froms[count + i];
	return to ? to + (address - froms[i]) : 0;
}

/**
 * \brief Convert the section offset to relative virtual address
 *
 * \param pdb The PDB reference
 * \param section_offset The section offset
 * \return The relative virtual address
 */
RZ_API ut64 rz_bin_pdb_to_rva(
	RZ_BORROW RZ_NONNULL const RzPdb *pdb,
	RZ_BORROW RZ_NONNULL const PDBSectionOffset *section_offset) {
	static const ut64 DEFAULT = UT64_MAX;
	rz_return_val_if_fail(pdb && pdb->s_pe && section_offset, DEFAULT);
	PeImageSectionHeader *section_hdr = pdb_section_hdr_by_index(pdb->s_pe, section_offset->section_index);
	if (!section_hdr) {
		return DEFAULT;
	}
	ut64 internal_rva = section_offset->offset + section_hdr->virtual_address;
	if (pdb->s_omap) {
		return pdb_omap_remap(pdb->s_omap, internal_rva);
	}
	return internal_rva;
}
