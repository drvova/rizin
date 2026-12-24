// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019-2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "kernelcache.h"

RZ_API bool rz_xnu_kernelcache_buf_is_kernelcache(RzBuffer *b) {
	ut64 length = rz_buf_size(b);
	if (length < sizeof(struct MACH0_(mach_header))) {
		return false;
	}
	ut32 cputype;
	if (!rz_buf_read_le32_at(b, 4, &cputype)) {
		return false;
	}
	if (cputype != CPU_TYPE_ARM64) {
		return false;
	}
	ut32 filetype;
	if (!rz_buf_read_le32_at(b, 12, &filetype)) {
		return false;
	}
	if (filetype == MH_FILESET) {
		return true;
	}
	ut32 flags;
	if (!rz_buf_read_le32_at(b, 24, &flags)) {
		return false;
	}
	if (!(flags & MH_PIE)) {
		return false;
	}
	ut32 ncmds;
	if (!rz_buf_read_le32_at(b, 16, &ncmds)) {
		return false;
	}
	bool has_unixthread = false;
	bool has_negative_vaddr = false;
	bool has_kext = false;

	ut64 cursor = sizeof(struct MACH0_(mach_header));
	for (size_t i = 0; i < ncmds && cursor < length; i++) {

		ut32 cmdtype;
		if (!rz_buf_read_le32_at(b, cursor, &cmdtype)) {
			return false;
		}

		ut32 cmdsize;
		if (!rz_buf_read_le32_at(b, cursor + 4, &cmdsize)) {
			return false;
		}

		switch (cmdtype) {
		case LC_FILESET_ENTRY:
			has_kext = true;
			break;
		case LC_UNIXTHREAD:
			has_unixthread = true;
			break;
		case LC_LOAD_DYLIB:
		case LC_LOAD_WEAK_DYLIB:
		case LC_LAZY_LOAD_DYLIB:
			return false;
		case LC_SEGMENT_64: {
			if (has_negative_vaddr) {
				break;
			}
			ut64 tmp;
			if (!rz_buf_read_le64_at(b, cursor + 24, &tmp)) {
				return false;
			}

			st64 vmaddr = convert_to_two_complement_64(tmp);
			if (vmaddr < 0) {
				has_negative_vaddr = true;
			}
		} break;
		}

		if (cmdsize < sizeof(struct load_command)) {
			// it would loop on the same command for ncmds (up to UT32_MAX) times
			break;
		}
		cursor += cmdsize;
	}

	return has_kext || (has_unixthread && has_negative_vaddr);
}

static ut64 rebase_offset_to_paddr(RzXNUKernelCacheObj *obj, struct section_t *sections, ut64 offset) {
	ut64 vaddr = obj->rebase_info->kernel_base + offset;
	int i = 0;
	for (; !sections[i].last; i++) {
		if (sections[i].addr <= vaddr && vaddr < (sections[i].addr + sections[i].vsize)) {
			return sections[i].offset + (vaddr - sections[i].addr);
		}
	}
	return offset;
}

/**
 * \brief Turn the starts of the chains, which are offsets from the base of the kernel, into physical addresses
 */
static void rebase_info_populate(RzXNUKernelCacheRebaseInfo *info, RzXNUKernelCacheObj *obj) {
	if (obj->rebase_info_populated) {
		return;
	}
	obj->rebase_info_populated = true;

	struct section_t *sections = MACH0_(get_sections)(obj->mach0);
	if (!sections) {
		return;
	}
	for (ut64 i = 0; i < info->n_ranges; i++) {
		info->ranges[i].offset = rebase_offset_to_paddr(obj, sections, info->ranges[i].offset);
	}
	free(sections);
}

/**
 * \brief Write the rebased pointers of the chain which starts at \p offset to \p dst
 * \param visited A bit for each offset whose pointer was already rebased. A chain which joins another one ends there,
 *        else overlapping chains in a malformed file would take quadratic time.
 */
static void rebase_chain(RzXNUKernelCacheObj *obj, RzBuffer *dst, ut8 *visited, ut64 offset) {
	const ut64 size = rz_buf_size(obj->cache_buf);
	while (offset < size && !(visited[offset / 8] & (1 << (offset % 8)))) {
		visited[offset / 8] |= 1 << (offset % 8);
		ut64 decorated_addr;
		if (!rz_buf_read_le64_at(obj->cache_buf, offset, &decorated_addr)) {
			return;
		}
		RzXNUKernelCacheParsedPointer ptr;
		rz_xnu_kernelcache_parse_pointer(&ptr, decorated_addr, obj);
		rz_buf_write_le64_at(dst, offset, ptr.address);

		const ut64 delta = ((decorated_addr >> 51) & 0x7ff) * obj->rebase_info->multiplier;
		if (!delta) {
			return;
		}
		offset += delta;
	}
}

static void rebase_buffer(RzXNUKernelCacheObj *obj, RzBuffer *dst) {
	rebase_info_populate(obj->rebase_info, obj);

	ut8 *visited = calloc(1, rz_buf_size(obj->cache_buf) / 8 + 1);
	if (!visited) {
		return;
	}
	for (ut64 i = 0; i < obj->rebase_info->n_ranges; i++) {
		rebase_chain(obj, dst, visited, obj->rebase_info->ranges[i].offset);
	}
	free(visited);
}

RZ_API bool rz_xnu_kernelcache_parse_pointer(RzXNUKernelCacheParsedPointer *ptr, ut64 decorated_addr, RzXNUKernelCacheObj *obj) {
	/*
	 * Logic taken from:
	 * https://github.com/Synacktiv/kernelcache-laundering/blob/master/ios12_kernel_cache_helper.py
	 */

	if ((decorated_addr & 0x4000000000000000LL) == 0 && obj->rebase_info) {
		if (decorated_addr & 0x8000000000000000LL) {
			ptr->address = obj->rebase_info->kernel_base + (decorated_addr & 0xFFFFFFFFLL);
		} else {
			ptr->address = ((decorated_addr << 13) & 0xFF00000000000000LL) | (decorated_addr & 0x7ffffffffffLL);
			if (decorated_addr & 0x40000000000LL) {
				ptr->address |= 0xfffc0000000000LL;
			}
		}
	} else {
		ptr->address = decorated_addr;
	}

	return true;
}

RZ_API RzBuffer *rz_xnu_kernelcache_new_patched_buf(RzXNUKernelCacheObj *obj) {
	RzBuffer *out_buf = rz_buf_new_sparse_overlay(obj->cache_buf, RZ_BUF_SPARSE_WRITE_MODE_SPARSE);
	if (!out_buf) {
		return NULL;
	}

	if (MACH0_(has_chained_fixups)(obj->mach0)) {
		// clang-format off
		MACH0_(patch_chained_fixups)(obj->mach0, out_buf);
		// clang-format on
	} else if (obj->rebase_info) {
		rebase_buffer(obj, out_buf);
	}

	// from now on, all writes should propagate through to the actual file
	rz_buf_sparse_set_write_mode(out_buf, RZ_BUF_SPARSE_WRITE_MODE_THROUGH);
	return out_buf;
}

RZ_API bool rz_xnu_kernelcache_needs_rebasing(RzXNUKernelCacheObj *obj) {
	return obj->rebase_info || obj->mach0->chained_fixups.starts;
}
