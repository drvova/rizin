// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-FileCopyrightText: 2023 svr <svr.work@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// Size of the pseudo address of an import.
LE_TARGET_SIZE :: 4

// The offset which ends a chain of fixups.
@(private = "file")
CHAIN_END :: 0xfff

le_fixup_address :: #force_inline proc "contextless" (file: ^Le_File, fixup: ^Le_Reloc) -> u32 {
	return le_pages(file)[fixup.src_page].vaddr + u32(i32(fixup.src_off))
}

@(private = "file")
fixup_size :: proc "contextless" (type: Le_Fixup_Type) -> u32 {
	switch type {
	case .Byte:
		return 1
	case .Selector, .Offset_16:
		return 2
	case .Offset_32, .Selector_Off16, .Relative_32:
		return 4
	case .Selector_Off32:
		return 6
	}
	return 0
}

// The records of one page.
@(private = "file")
Records :: struct {
	file:        ^Le_File,
	page_index:  u32,
	offset:      u64,
	end:         u64,
	// Number of links which the chains of the page can still have.
	chain_links: u32,
}

@(private = "file")
read_integer :: #force_inline proc "contextless" (records: ^Records, $T: typeid) -> (value: u32, ok: bool) {
	integer: T
	le_read(records.file.buf, &records.offset, &integer) or_return
	return u32(integer), records.offset <= records.end
}

@(private = "file")
read_16_or_32 :: proc "contextless" (records: ^Records, is_32: bool) -> (value: u32, ok: bool) {
	if is_32 {
		return read_integer(records, u32)
	}
	return read_integer(records, u16)
}

// Where a fixup points to.
@(private = "file")
Target :: struct {
	// Address of the object with the target.
	base:  u32,
	// It has invalid data and must not be added.
	skip:  bool,
}

// Read the target of a record and store it in the fixup.
@(private = "file")
read_target :: proc "contextless" (
	records: ^Records,
	fixup: ^Le_Reloc,
	flags: u8,
	ordinal: u16,
) -> (
	target: Target,
	ok: bool,
) {
	file := records.file
	objects := le_objects(file)
	is_32 := flags & LE_TARGET_OFFSET_32 != 0
	module: u16
	procedure: u32
	by_ordinal: bool
	switch Le_Fixup_Target(flags & LE_TARGET_TYPE_MASK) {
	case .Internal:
		if le_is_number(ordinal, u64(len(objects))) {
			fixup.trg_obj_num = u32(ordinal)
			target.base = objects[ordinal - 1].reloc_base_addr
		} else {
			target.skip = true
		}
		// A selector has no offset. Its target is the start of the object, for
		// information only.
		fixup.target_vaddr = target.base
		if fixup.type != .Selector {
			fixup.target_vaddr += read_16_or_32(records, is_32) or_return
		}
		return target, true
	case .Import_Ordinal:
		module = ordinal
		if flags & LE_TARGET_ORDINAL_8 != 0 {
			procedure = read_integer(records, u8) or_return
		} else {
			procedure = read_16_or_32(records, is_32) or_return
		}
		// An ordinal of 0 is handled like an import by name with the offset 0.
		by_ordinal = procedure != 0
	case .Import_Name:
		module = ordinal
		procedure = read_16_or_32(records, is_32) or_return
	case .Internal_Entry:
		entries := vector_elements(file.le_entries, Le_Entry)
		entry := &entries[ordinal - 1] if le_is_number(ordinal, u64(len(entries))) else nil
		if entry == nil || entry.is_empty || entry.is_forwarder || entry.symbol == nil {
			util.rz_log(
				"le",
				#file,
				#line,
				.Warn,
				nil,
				"LE: relocation references invalid entry #%d.\n",
				c.int(ordinal),
			)
			target.skip = true
			return target, true
		}
		fixup.symbol = entry.symbol
		fixup.target_vaddr = u32(entry.symbol.vaddr)
		fixup.trg_obj_num = entry.obj_num
		if le_is_number(entry.obj_num, u64(len(objects))) {
			target.base = objects[entry.obj_num - 1].reloc_base_addr
		}
		return target, true
	}

	if module != 0 {
		// The imports are in a pseudo object behind the others.
		fixup.trg_obj_num = file.header.objcnt + 1
		import_ := le_add_import(file, module, by_ordinal, procedure, 0)
		if import_ == nil {
			return target, false
		}
		fixup.import_ = import_.import_
		fixup.target_vaddr = u32(import_.symbol.vaddr)
	}
	return target, true
}

@(private = "file")
add_fixup :: proc "contextless" (file: ^Le_File, fixup: ^Le_Reloc, target: Target) -> bool {
	// A fixup which crosses pages has a record for each of them. In the one of the
	// second page the offset is negative, see [1] 3.13.
	if target.skip || fixup.src_off < 0 {
		return true
	}
	added := new_zeroed(Le_Reloc)
	if added == nil {
		return false
	}
	added^ = fixup^
	if util.rz_list_append(file.le_relocs, added) == nil {
		util.free(added)
		return false
	}
	return true
}

// Add the fixups of a chain, see [1] 3.13.5. Each source has the offset of the next
// one in the upper 12 bits and the offset of the target in the others. Nothing is
// added if the chain is malformed.
@(private = "file")
add_chain :: proc "contextless" (records: ^Records, fixup: ^Le_Reloc, target: Target) -> bool {
	file := records.file
	page := &le_pages(file)[records.page_index]
	last := file.le_relocs.tail
	first := fixup.src_off
	for fixup.src_off != CHAIN_END {
		offset := i32(fixup.src_off)
		if offset < 0 || u32(offset) + size_of(u32) > file.header.pagesize || records.chain_links == 0 {
			util.rz_log(
				"le",
				#file,
				#line,
				.Warn,
				nil,
				"LE: malformed or circular fixup chain at 0x%lx.\n",
				c.ulong(page.paddr + u64(i64(first))),
			)
			for file.le_relocs.tail != last {
				util.free(util.rz_list_pop(file.le_relocs))
			}
			break
		}
		records.chain_links -= 1
		link: u32
		le_access_page(file, page, page.vaddr + u32(offset), ([^]u8)(&link)[:size_of(link)], .Read) or_return
		fixup.target_vaddr = target.base + link & 0xfffff
		add_fixup(file, fixup, target) or_return
		fixup.src_off = i16(link >> 20)
	}
	return true
}

// Read a record and add its fixups, see [1] 3.13.
@(private = "file")
load_record :: proc "contextless" (records: ^Records) -> bool {
	fixup := Le_Reloc {
		src_page = records.page_index,
	}
	source := read_integer(records, u8) or_return
	fixup.type = Le_Fixup_Type(source & LE_FIXUP_TYPE_MASK)
	flags := u8(read_integer(records, u8) or_return)
	list_count: u32
	if source & LE_FIXUP_LIST != 0 {
		list_count = read_integer(records, u8) or_return
	} else {
		fixup.src_off = i16(read_integer(records, u16) or_return)
	}
	ordinal: u32
	if flags & LE_TARGET_ORDINAL_16 != 0 {
		ordinal = read_integer(records, u16) or_return
	} else {
		ordinal = read_integer(records, u8) or_return
	}
	target := read_target(records, &fixup, flags, u16(ordinal)) or_return
	if flags & LE_TARGET_ADDITIVE != 0 {
		fixup.addend = read_16_or_32(records, flags & LE_TARGET_ADDEND_32 != 0) or_return
	}

	if list_count == 0 {
		if flags & LE_TARGET_CHAIN != 0 {
			return add_chain(records, &fixup, target)
		}
		return add_fixup(records.file, &fixup, target)
	}
	for _ in 0 ..< list_count {
		fixup.src_off = i16(read_integer(records, u16) or_return)
		add_fixup(records.file, &fixup, target) or_return
	}
	return true
}

le_load_fixups :: proc "contextless" (file: ^Le_File) -> bool {
	file.le_relocs = util.rz_list_newf(util.free)
	if file.le_relocs == nil {
		return false
	}
	// Every record belongs to one page, so all of them together are not larger than
	// the file.
	left := util.rz_buf_size(file.buf)
	for &page, i in le_pages(file) {
		records := Records {
			file        = file,
			page_index  = u32(i),
			offset      = u64(page.fixup_page_start),
			end         = u64(page.fixup_page_end),
			// Links can't overlap.
			chain_links = file.header.pagesize / size_of(u32),
		}
		for records.offset < records.end {
			start := records.offset
			if !load_record(&records) {
				util.rz_log(
					"le",
					#file,
					#line,
					.Warn,
					nil,
					"LE: unsupported or malformed fixup record at 0x%lx, skipping the rest of the page.\n",
					c.ulong(start),
				)
				break
			}
			size := records.offset - start
			if size > left {
				util.rz_log(
					"le",
					#file,
					#line,
					.Warn,
					nil,
					"LE: pages share fixup records, skipping the remainder.\n",
				)
				return true
			}
			left -= size
		}
	}
	return true
}

@(private = "file")
Object_End :: struct {
	last_map: u32,
	// Address behind the last fixup.
	end:      u32,
}

// Make sure that the objects have data where fixups are applied.
@(private = "file")
extend_objects :: proc "contextless" (file: ^Le_File) -> bool {
	objects := le_objects(file)
	ends := new_zeroed_array(Object_End, u64(len(objects)))
	if ends == nil {
		return false
	}
	defer util.free(ends)
	for &m, i in le_maps(file) {
		ends[m.obj_num - 1].last_map = u32(i)
	}
	for &object, i in objects {
		ends[i].end = object.reloc_base_addr
	}
	node := file.le_relocs.head
	for value in next_value(&node) {
		fixup := (^Le_Reloc)(value)
		if number := le_pages(file)[fixup.src_page].obj_num; number != 0 {
			end := &ends[number - 1].end
			end^ = max(end^, le_fixup_address(file, fixup) + fixup_size(fixup.type))
		}
	}
	// Backwards, because this can move the maps of the objects behind it.
	#reverse for &end in ends[:len(objects)] {
		le_extend_object(file, end.last_map, end.end) or_return
	}
	return true
}

@(private = "file")
write_value :: #force_inline proc "contextless" (file: ^Le_File, page: ^Le_Page, address: u32, value: $T) -> bool {
	value := value
	return le_access_page(file, page, address, ([^]u8)(&value)[:size_of(T)], .Write)
}

@(private = "file")
apply_offset_16 :: proc "contextless" (file: ^Le_File, page: ^Le_Page, fixup: ^Le_Reloc, address: u32) -> bool {
	number := fixup.trg_obj_num
	if number == 0 {
		util.rz_log(
			"le",
			#file,
			#line,
			.Warn,
			nil,
			"LE: failed to apply fixup at vaddr=0x%x, no target object specified.\n",
			address,
		)
		return true
	}
	objects := le_objects(file)
	base := file.reloc_target_map_base
	if le_is_number(number, u64(len(objects))) {
		base = objects[number - 1].reloc_base_addr
	}
	target := fixup.target_vaddr + fixup.addend - base
	if target > u32(max(u16)) {
		util.rz_log(
			"le",
			#file,
			#line,
			.Warn,
			nil,
			"LE: failed to apply fixup at vaddr=0x%x, 16 bit target offset=0x%x is too big.\n",
			address,
			target,
		)
		return true
	}
	return write_value(file, page, address, u16(target))
}

// Write the targets into the patched file and the buffers of the maps. Fixups of a
// single byte are not supported, but extremely rare.
le_apply_fixups :: proc "contextless" (file: ^Le_File) -> bool {
	extend_objects(file) or_return
	node := file.le_relocs.head
	for value in next_value(&node) {
		fixup := (^Le_Reloc)(value)
		page := &le_pages(file)[fixup.src_page]
		if page.obj_num == 0 {
			continue
		}
		address := le_fixup_address(file, fixup)
		#partial switch fixup.type {
		case .Offset_32, .Selector_Off32:
			write_value(file, page, address, fixup.target_vaddr + fixup.addend) or_return
		case .Relative_32:
			write_value(file, page, address, fixup.target_vaddr + fixup.addend - (address + 4)) or_return
		case .Offset_16, .Selector_Off16:
			apply_offset_16(file, page, fixup, address) or_return
		}
		#partial switch fixup.type {
		case .Selector, .Selector_Off16, .Selector_Off32:
			// It is in the last two bytes.
			selector := address + fixup_size(fixup.type) - 2
			write_value(file, page, selector, u16(fixup.trg_obj_num)) or_return
		}
	}
	if file.buf_patched != nil {
		util.rz_buf_sparse_set_write_mode(file.buf_patched, .Through)
	}
	return true
}
