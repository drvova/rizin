// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "coff.h"
#include <rz_util.h>
#include <rz_util/ht_uu.h>

/// base vaddr where to map the artificial reloc target vfile
RZ_API ut64 rz_coff_get_reloc_targets_map_base(struct rz_bin_coff_obj *obj) {
	rz_return_val_if_fail(obj, 0);
	if (obj->reloc_targets_map_base_calculated) {
		return obj->reloc_targets_map_base;
	}
	if (!obj->scn_va) {
		return 0;
	}
	ut64 max = 0;

	size_t i = 0;
	CoffScnHdr *hdr;
	rz_vector_enumerate (obj->scn_hdrs, hdr, i) {
		ut64 val = obj->scn_va[i] + (ut64)hdr->s_size * rz_coff_section_scale(obj, hdr);
		if (val > max) {
			max = val;
		}
	}

	max += 8;
	max += rz_num_align_delta(max, RZ_COFF_RELOC_TARGET_SIZE);
	obj->reloc_targets_map_base = max;
	obj->reloc_targets_map_base_calculated = true;
	return obj->reloc_targets_map_base;
}

RZ_API ut64 rz_coff_import_index_addr(struct rz_bin_coff_obj *obj, ut64 imp_index) {
	return rz_coff_get_reloc_targets_map_base(obj) + imp_index * RZ_COFF_RELOC_TARGET_SIZE;
}

typedef void (*RelocsForeachCb)(RZ_BORROW RzBinReloc *reloc, ut8 *patch_buf, size_t patch_buf_sz, void *user);

/** \brief Number of bytes of a relocation in the file */
static size_t reloc_entry_size(const struct rz_bin_coff_obj *bin) {
	switch (bin->hdr.f_magic) {
	case COFF_FILE_MACHINE_TI_1:
	case COFF_FILE_MACHINE_TI_2:
		return COFF_RELOC_SIZE_TI;
	case COFF_FILE_MACHINE_H8300:
	case COFF_FILE_MACHINE_H8500:
		return COFF_RELOC_SIZE_H8;
	default:
		return COFF_RELOC_SIZE;
	}
}

static bool are_relocs_in_file(const struct rz_bin_coff_obj *bin, const CoffScnHdr *scn_hdr) {
	return scn_hdr->s_relptr + (ut64)scn_hdr->s_nreloc * reloc_entry_size(bin) <= bin->size;
}

/** \brief Set the addresses of a relocation. \p r_vaddr includes the address of the section \p index in the file. */
static void set_reloc_address(struct rz_bin_coff_obj *bin, RzBinReloc *reloc, size_t index, ut32 r_vaddr) {
	const CoffScnHdr *scn_hdr = rz_vector_index_ptr(bin->scn_hdrs, index);
	const ut64 offset = (ut64)(ut32)(r_vaddr - scn_hdr->s_vaddr) * rz_coff_section_scale(bin, scn_hdr);
	reloc->paddr = scn_hdr->s_scnptr + offset;
	reloc->vaddr = bin->scn_va ? bin->scn_va[index] + offset : 0;
}

/** \brief Read the entry of a relocation and move \p offset to the next one. */
static bool read_reloc(struct rz_bin_coff_obj *bin, ut64 *offset, struct coff_reloc *reloc) {
	const size_t size = reloc_entry_size(bin);
	// Only for H8, the type is not at the end.
	const size_t type = size == COFF_RELOC_SIZE_H8 ? 12 : size - sizeof(ut16);
	const ut64 start = *offset;
	*offset += size;
	return rz_buf_read_ble32_at(bin->b, start, &reloc->rz_vaddr, bin->big_endian) &&
		rz_buf_read_ble32_at(bin->b, start + 4, &reloc->rz_symndx, bin->big_endian) &&
		rz_buf_read_ble16_at(bin->b, start + type, &reloc->rz_type, bin->big_endian);
}

/** \brief Add the address of the symbol to the 32 bits at the relocation, relative to the next instruction if \p relative is set. */
static size_t reloc_add32_common(struct rz_bin_coff_obj *bin, RzBinReloc *reloc, ut64 sym_vaddr, ut8 *patch_buf, bool relative, const char *print_name) {
	reloc->print_name = print_name;
	reloc->type = RZ_BIN_RELOC_32;
	reloc->additive = 1;
	ut32 data;
	if (!rz_buf_read_le32_at(bin->b, reloc->paddr, &data)) {
		return 0;
	}
	reloc->addend = (st32)data;
	data += sym_vaddr;
	if (relative) {
		data -= reloc->vaddr + 4;
	}
	rz_write_le32(patch_buf, data);

	return 4;
}

/**
 * \brief Set the target of BL, BLX (T1, T2) or B.W (T4)
 *
 * The offset from the next instruction has 25 bits. Its bits 23 and 22 are stored
 * as J1 and J2, which are the inverted exclusive or of these bits with the sign.
 */
static size_t reloc_arm_branches_common(struct rz_bin_coff_obj *bin, RzBinReloc *reloc, ut64 sym_vaddr, ut8 *patch_buf, const char *print_name) {
	reloc->print_name = print_name;
	reloc->type = RZ_BIN_RELOC_32;
	ut16 hiword;
	if (!rz_buf_read_le16_at(bin->b, reloc->paddr, &hiword)) {
		return 0;
	}
	ut16 loword;
	if (!rz_buf_read_le16_at(bin->b, reloc->paddr + 2, &loword)) {
		return 0;
	}
	const ut64 dst = sym_vaddr - reloc->vaddr - 4;
	const ut64 limit = 1ULL << 24;
	if ((dst & 1) || dst + limit >= 2 * limit) {
		return 0;
	}
	const ut32 sign = (dst >> 24) & 1;
	const ut32 j1 = (~(dst >> 23) & 1) ^ sign;
	const ut32 j2 = (~(dst >> 22) & 1) ^ sign;
	hiword = (hiword & 0xf800) | sign << 10 | ((dst >> 12) & 0x3ff);
	loword = (loword & 0xd000) | j1 << 13 | j2 << 11 | ((dst >> 1) & 0x7ff);
	rz_write_le16(patch_buf, hiword);
	rz_write_le16(patch_buf + 2, loword);

	return 4;
}

static ut8 handle_i386_relocs(struct rz_bin_coff_obj *bin, RzBinReloc *reloc, ut64 sym_vaddr, ut8 *patch_buf, ut16 reloc_type) {
	switch (reloc_type) {
	case COFF_REL_I386_DIR32:
		return reloc_add32_common(bin, reloc, sym_vaddr, patch_buf, false, "IMAGE_REL_I386_32");
	case COFF_REL_I386_REL32:
		return reloc_add32_common(bin, reloc, sym_vaddr, patch_buf, true, "IMAGE_REL_I386_REL32");
		// TODO: Missing handling of other relocation types
	default:
		RZ_LOG_DEBUG("Unimplemented/unknown COFF i386 relocation type: %d\n", reloc_type);
		break;
	}

	return 0;
}

static ut8 handle_amd64_relocs(struct rz_bin_coff_obj *bin, RzBinReloc *reloc, ut64 sym_vaddr, ut8 *patch_buf, ut16 reloc_type) {
	switch (reloc_type) {
	case COFF_REL_AMD64_REL32:
		return reloc_add32_common(bin, reloc, sym_vaddr, patch_buf, true, "IMAGE_REL_AMD64_REL32");
		// TODO: Missing handling of other relocation types
	default:
		RZ_LOG_DEBUG("Unimplemented/unknown COFF AMD64 relocation type: %d\n", reloc_type);
		break;
	}

	return 0;
}

static ut8 handle_arm_relocs(struct rz_bin_coff_obj *bin, RzBinReloc *reloc, ut64 sym_vaddr, ut8 *patch_buf, ut16 reloc_type) {
	switch (reloc_type) {
	case COFF_REL_ARM_BRANCH24T:
		return reloc_arm_branches_common(bin, reloc, sym_vaddr, patch_buf, "IMAGE_REL_ARM_BRANCH24T");
	case COFF_REL_ARM_BLX23T:
		return reloc_arm_branches_common(bin, reloc, sym_vaddr, patch_buf, "IMAGE_REL_ARM_BLX23T");
		// TODO: Missing handling of other relocation types
	default:
		RZ_LOG_DEBUG("Unimplemented/unknown COFF ARM relocation type: %d\n", reloc_type);
		break;
	}

	return 0;
}

static ut8 handle_arm64_relocs(struct rz_bin_coff_obj *bin, RzBinReloc *reloc, ut64 sym_vaddr, ut8 *patch_buf, ut16 reloc_type) {
	switch (reloc_type) {
	case COFF_REL_ARM64_BRANCH26:
		reloc->type = RZ_BIN_RELOC_32;
		ut32 data;
		if (!rz_buf_read_le32_at(bin->b, reloc->paddr, &data)) {
			break;
		}
		ut64 dst = sym_vaddr - reloc->vaddr;
		data |= (ut32)((dst >> 2) & 0x3ffffffULL);
		rz_write_le32(patch_buf, data);
		reloc->print_name = "IMAGE_REL_ARM64_BRANCH26";
		return 4;
		// TODO: Missing handling of other relocation types
	default:
		RZ_LOG_DEBUG("Unimplemented/unknown COFF ARM64 relocation type: %d\n", reloc_type);
		break;
	}

	return 0;
}

// Store `value` into the field of the word at `paddr` that a TI
// C6000 field spec describes: bits [start, start + size) of a `container`-bit
// word, other bits preserved. The patched word is written to patch_buf; returns
// the byte count (container / 8), or 0 if the spec or read is invalid.
static size_t ti_c6000_store_field(struct rz_bin_coff_obj *bin, ut64 paddr, ut32 fldspec, ut64 value, ut8 *patch_buf) {
	ut8 start = fldspec & 0xff;
	ut8 size = (fldspec >> 8) & 0xff;
	ut8 container = (fldspec >> 16) & 0xff;
	if (!size || size > container || start + size > container) {
		return 0;
	}
	ut64 mask = size >= 64 ? UT64_MAX : (((ut64)1 << size) - 1);
	ut64 field = (value & mask) << start;
	ut64 clear = mask << start;
	switch (container) {
	case 32: {
		ut32 word;
		if (!rz_buf_read_ble32_at(bin->b, paddr, &word, bin->big_endian)) {
			return 0;
		}
		word = (word & ~(ut32)clear) | (ut32)field;
		rz_write_ble32(patch_buf, word, bin->big_endian);
		return 4;
	}
	case 16: {
		ut16 hw;
		if (!rz_buf_read_ble16_at(bin->b, paddr, &hw, bin->big_endian)) {
			return 0;
		}
		hw = (hw & ~(ut16)clear) | (ut16)field;
		rz_write_ble16(patch_buf, hw, bin->big_endian);
		return 2;
	}
	case 8: {
		ut8 b;
		if (rz_buf_read_at(bin->b, paddr, &b, 1) != 1) {
			return 0;
		}
		patch_buf[0] = (b & ~(ut8)clear) | (ut8)field;
		return 1;
	}
	default:
		return 0;
	}
}

// Evaluate the TI TMS320C6000 relocation expressions of every section. Each
// field is patched by a contiguous RPN sequence (operators in coff_specs.h)
// that ends in a store; the running stack is reset at each store so the next
// field starts clean. One RzBinReloc is emitted per store, carrying the field
// width and the symbol the expression referenced.
static void ti_c6000_relocs_foreach(struct rz_bin_coff_obj *bin, RelocsForeachCb cb, void *user) {
	size_t i = 0;
	CoffScnHdr *scn_hdr = NULL;
	rz_vector_enumerate (bin->scn_hdrs, scn_hdr, i) {
		if (!scn_hdr->s_nreloc || !bin->scn_va) {
			continue;
		}
		if (!are_relocs_in_file(bin, scn_hdr)) {
			continue;
		}
		ut64 off = scn_hdr->s_relptr;
		ut64 stack[16];
		int sp = 0;
		RzBinSymbol *cur_sym = NULL;
		bool resolved = true; // whether all symbols of the expression have an address
		for (ut32 j = 0; j < scn_hdr->s_nreloc; j++) {
			struct coff_reloc rel;
			if (!read_reloc(bin, &off, &rel)) {
				break;
			}
			const ut32 r_symndx = rel.rz_symndx;
			const ut16 r_type = rel.rz_type;
#define C6000_BINOP(expr) \
	do { \
		if (sp >= 2) { \
			ut64 b = stack[--sp], a = stack[sp - 1]; \
			stack[sp - 1] = (expr); \
		} \
	} while (0)
			switch (r_type) {
			case COFF_REL_C6000_PUSH: {
				RzBinSymbol *sym = ht_up_find(bin->sym_ht, (ut64)r_symndx, NULL);
				if (sp < 16) {
					stack[sp++] = sym ? sym->vaddr : 0;
				}
				if (sym) {
					cur_sym = sym;
					resolved = resolved && sym->vaddr != UT64_MAX;
				}
				break;
			}
			case COFF_REL_C6000_PUSHUK:
				if (sp < 16) {
					stack[sp++] = r_symndx;
				}
				break;
			case COFF_REL_C6000_PUSHSK:
				if (sp < 16) {
					stack[sp++] = (ut64)(st64)(st32)r_symndx;
				}
				break;
			case COFF_REL_C6000_ADD: C6000_BINOP(a + b); break;
			case COFF_REL_C6000_SUB: C6000_BINOP(a - b); break;
			case COFF_REL_C6000_MPY: C6000_BINOP(a * b); break;
			case COFF_REL_C6000_DIV: C6000_BINOP(b ? a / b : 0); break;
			case COFF_REL_C6000_MOD: C6000_BINOP(b ? a % b : 0); break;
			case COFF_REL_C6000_SR: C6000_BINOP(b < 64 ? a >> b : 0); break;
			case COFF_REL_C6000_ASR: C6000_BINOP(b < 64 ? (ut64)((st64)a >> b) : 0); break;
			case COFF_REL_C6000_SL: C6000_BINOP(b < 64 ? a << b : 0); break;
			case COFF_REL_C6000_AND: C6000_BINOP(a & b); break;
			case COFF_REL_C6000_OR: C6000_BINOP(a | b); break;
			case COFF_REL_C6000_XOR: C6000_BINOP(a ^ b); break;
			case COFF_REL_C6000_NEG:
				if (sp >= 1) {
					stack[sp - 1] = (ut64)(-(st64)stack[sp - 1]);
				}
				break;
			case COFF_REL_C6000_NOTB:
				if (sp >= 1) {
					stack[sp - 1] = ~stack[sp - 1];
				}
				break;
			case COFF_REL_C6000_USTFLD:
			case COFF_REL_C6000_SSTFLD:
			case COFF_REL_C6000_XSTFLD: {
				if (sp < 1) {
					break;
				}
				ut64 value = stack[--sp];
				ut8 patch_buf[8];
				ut8 container = (r_symndx >> 16) & 0xff;
				RzBinReloc reloc = { 0 };
				set_reloc_address(bin, &reloc, i, rel.rz_vaddr);
				reloc.symbol = cur_sym;
				reloc.target_vaddr = cur_sym ? cur_sym->vaddr : value;
				reloc.type = container == 16 ? RZ_BIN_RELOC_16 : (container == 8 ? RZ_BIN_RELOC_8 : RZ_BIN_RELOC_32);
				reloc.print_name = "R_C6000_STFLD";
				size_t plen = ti_c6000_store_field(bin, reloc.paddr, r_symndx, value, patch_buf);
				if (!resolved) {
					plen = 0;
				}
				cb(&reloc, plen ? patch_buf : NULL, plen, user);
				sp = 0;
				cur_sym = NULL;
				resolved = true;
				break;
			}
			case COFF_REL_C6000_RELBYTE:
			case COFF_REL_C6000_RELWORD:
			case COFF_REL_C6000_RELLONG: {
				// classic direct relocations: add the symbol value to the
				// in-place field, no stack involved
				RzBinSymbol *sym = ht_up_find(bin->sym_ht, (ut64)r_symndx, NULL);
				sp = 0;
				cur_sym = NULL;
				resolved = true;
				if (!sym) {
					break;
				}
				ut8 width = r_type == COFF_REL_C6000_RELLONG ? 32 : (r_type == COFF_REL_C6000_RELWORD ? 16 : 8);
				ut8 patch_buf[8];
				RzBinReloc reloc = { 0 };
				set_reloc_address(bin, &reloc, i, rel.rz_vaddr);
				reloc.symbol = sym;
				reloc.additive = 1;
				reloc.type = width == 32 ? RZ_BIN_RELOC_32 : (width == 16 ? RZ_BIN_RELOC_16 : RZ_BIN_RELOC_8);
				reloc.print_name = r_type == COFF_REL_C6000_RELLONG ? "R_C6000_RELLONG" : (r_type == COFF_REL_C6000_RELWORD ? "R_C6000_RELWORD" : "R_C6000_RELBYTE");
				ut32 fldspec = ((ut32)width << 16) | ((ut32)width << 8);
				ut64 addend = 0;
				if (width == 32) {
					ut32 v;
					addend = rz_buf_read_ble32_at(bin->b, reloc.paddr, &v, bin->big_endian) ? v : 0;
				} else if (width == 16) {
					ut16 v;
					addend = rz_buf_read_ble16_at(bin->b, reloc.paddr, &v, bin->big_endian) ? v : 0;
				} else {
					ut8 v;
					addend = rz_buf_read_at(bin->b, reloc.paddr, &v, 1) == 1 ? v : 0;
				}
				reloc.addend = addend;
				reloc.target_vaddr = sym->vaddr;
				size_t plen = ti_c6000_store_field(bin, reloc.paddr, fldspec, sym->vaddr + addend, patch_buf);
				if (sym->vaddr == UT64_MAX) {
					plen = 0;
				}
				cb(&reloc, plen ? patch_buf : NULL, plen, user);
				break;
			}
			default:
				// framing/attribute relocations (alignment, fetch-packet
				// header, no-compact): no operand, and they terminate any
				// field expression, so drop the stack
				sp = 0;
				cur_sym = NULL;
				resolved = true;
				break;
			}
#undef C6000_BINOP
		}
	}
}

static size_t patch_reloc(struct rz_bin_coff_obj *bin, RzBinReloc *reloc, ut64 sym_vaddr, ut8 *patch_buf, ut16 reloc_type) {
	switch (bin->hdr.f_magic) {
	// TODO: Missing handling of MIPS architecture
	case COFF_FILE_MACHINE_I386:
		return handle_i386_relocs(bin, reloc, sym_vaddr, patch_buf, reloc_type);
	case COFF_FILE_MACHINE_AMD64:
		return handle_amd64_relocs(bin, reloc, sym_vaddr, patch_buf, reloc_type);
	case COFF_FILE_MACHINE_ARMNT:
		return handle_arm_relocs(bin, reloc, sym_vaddr, patch_buf, reloc_type);
	case COFF_FILE_MACHINE_ARM64:
		return handle_arm64_relocs(bin, reloc, sym_vaddr, patch_buf, reloc_type);
	default:
		RZ_LOG_DEBUG("Unimplemented/unknown COFF architecture type: %d\n", bin->hdr.f_magic);
		return 0;
	}
}

static void relocs_foreach(struct rz_bin_coff_obj *bin, RelocsForeachCb cb, void *user) {
	if (!bin->scn_hdrs) {
		return;
	}
	if (bin->target_id == COFF_FILE_TARGET_TI_TMS320C6000) {
		ti_c6000_relocs_foreach(bin, cb, user);
		return;
	}

	size_t i = 0;
	CoffScnHdr *scn_hdr = NULL;
	rz_vector_enumerate (bin->scn_hdrs, scn_hdr, i) {
		if (!scn_hdr->s_nreloc) {
			continue;
		}
		if (!are_relocs_in_file(bin, scn_hdr)) {
			break;
		}
		ut64 offset = scn_hdr->s_relptr;
		for (size_t j = 0; j < scn_hdr->s_nreloc; j++) {
			struct coff_reloc rel;
			if (!read_reloc(bin, &offset, &rel)) {
				break;
			}
			RzBinSymbol *symbol = (RzBinSymbol *)ht_up_find(bin->sym_ht, (ut64)rel.rz_symndx, NULL);
			if (!symbol) {
				continue;
			}
			RzBinReloc reloc = { 0 };

			reloc.symbol = symbol;
			set_reloc_address(bin, &reloc, i, rel.rz_vaddr);
			reloc.type = rel.rz_type;

			ut64 sym_vaddr = symbol->vaddr;
			if (symbol->is_imported) {
				reloc.import = (RzBinImport *)ht_up_find(bin->imp_ht, (ut64)rel.rz_symndx, NULL);
				ut64 imp_idx = ht_uu_find(bin->imp_index, (ut64)rel.rz_symndx, NULL);
				sym_vaddr = rz_coff_import_index_addr(bin, imp_idx);
			}
			reloc.target_vaddr = sym_vaddr;

			ut8 patch_buf[8];
			size_t plen = patch_reloc(bin, &reloc, sym_vaddr, patch_buf, rel.rz_type);
			if (sym_vaddr == UT64_MAX) {
				// There is nothing the relocation could point to.
				plen = 0;
			}
			cb(&reloc, plen ? patch_buf : NULL, plen, user);
		}
	}
}

void get_relocs_pvector_cb(RZ_BORROW RzBinReloc *reloc, ut8 *patch_buf, size_t patch_buf_sz, void *user) {
	RzPVector *r = user;
	RzBinReloc *reloc_copy = RZ_NEW(RzBinReloc);
	if (!reloc_copy) {
		return;
	}
	memcpy(reloc_copy, reloc, sizeof(*reloc_copy));
	rz_pvector_push(r, reloc_copy);
}

RZ_API RzPVector /*<RzBinReloc *>*/ *rz_coff_get_relocs(struct rz_bin_coff_obj *bin) {
	rz_return_val_if_fail(bin, NULL);
	RzPVector *r = rz_pvector_new(free);
	if (!r) {
		return NULL;
	}
	relocs_foreach(bin, get_relocs_pvector_cb, r);
	return r;
}

/// size of the artificial reloc target vfile
RZ_API ut64 rz_coff_get_reloc_targets_vfile_size(struct rz_bin_coff_obj *obj) {
	rz_return_val_if_fail(obj, 0);
	ut64 count = obj->imp_index ? ht_uu_size(obj->imp_index) : 0;
	return count * RZ_COFF_RELOC_TARGET_SIZE;
}

static void patch_reloc_cb(RZ_BORROW RzBinReloc *reloc, ut8 *patch_buf, size_t patch_buf_sz, void *user) {
	RzBuffer *buf = user;
	if (patch_buf) {
		rz_buf_write_at(buf, reloc->paddr, patch_buf, patch_buf_sz);
	}
}

RZ_API RZ_BORROW RzBuffer *rz_coff_get_patched_buf(struct rz_bin_coff_obj *bin) {
	rz_return_val_if_fail(bin, NULL);
	if (bin->buf_patched) {
		return bin->buf_patched;
	}
	bin->buf_patched = rz_buf_new_sparse_overlay(bin->b, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	if (!bin->buf_patched) {
		return NULL;
	}
	relocs_foreach(bin, patch_reloc_cb, bin->buf_patched);
	rz_buf_sparse_set_write_mode(bin->buf_patched, RZ_BUF_SPARSE_WRITE_MODE_THROUGH);
	return bin->buf_patched;
}
