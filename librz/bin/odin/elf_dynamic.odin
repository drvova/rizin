// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The dynamic section of an ELF file, and the number of symbols in its hash tables.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
find_value :: #force_inline proc "contextless" (dynamic_info: ^Elf_Dynamic, tag: u64) -> (value: u64, ok: bool) {
	found: c.bool
	value = util.ht_uu_find(dynamic_info.info, tag, &found)
	return value, bool(found)
}

// The value of the first entry with this tag, which is not DT_NEEDED.
elf_find_dynamic :: proc "contextless" (object: ^Elf_Object($A, $P, $S), tag: u64) -> (value: u64, ok: bool) {
	if object.dt_dynamic == nil {
		return
	}
	return find_value(object.dt_dynamic, tag)
}

// The values of DT_NEEDED, none if there is no dynamic section.
elf_needed_names :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> []u64 {
	return vector_elements(&object.dt_dynamic.dt_needed, u64) if object.dt_dynamic != nil else nil
}

@(private = "file")
fill :: proc "contextless" (object: ^Elf_Object($A, $P, $S), dynamic_info: ^Elf_Dynamic, offset, size: u64) -> bool {
	Entry_Tag :: i64 when size_of(A) == 8 else i32

	for entry_offset := offset; entry_offset < offset + size; entry_offset += 2 * size_of(A) {
		storage: [2 * size_of(A)]u8
		record, ok := elf_read_record(object, entry_offset, storage[:])
		if !ok {
			elf_log_number(.Warn, "Failed to read DT_DYNAMIC entry at 0x%llx.\n", entry_offset, "get_dynamic_entry")
			return false
		}
		tag := u64(i64(elf_next(&record, Entry_Tag)))
		value := u64(elf_next(&record, A))
		if tag == DT_NULL {
			break
		}
		if tag == DT_NEEDED {
			if util.rz_vector_push(&dynamic_info.dt_needed, &value) == nil {
				return false
			}
			continue
		}
		if _, exists := find_value(dynamic_info, tag); exists {
			util.rz_log(
				"fill_dt_dynamic",
				#file,
				#line,
				.Warn,
				nil,
				"DT_DYNAMIC entry (0x%llx) at 0x%llx was already handled.\n",
				tag,
				entry_offset,
			)
			continue
		}
		if !util.ht_uu_insert(dynamic_info.info, tag, value) {
			return false
		}
	}
	return true
}

@(private = "file")
locate_and_fill :: proc "contextless" (object: ^Elf_Object($A, $P, $S), dynamic_info: ^Elf_Dynamic) -> bool {
	PROCEDURE :: "init_dt_dynamic"

	segment := elf_find_segment(object, PT_DYNAMIC)
	if segment == nil {
		elf_log(.Warn, "No PT_DYNAMIC segment in the ELF binary.\n", PROCEDURE)
		return false
	}
	if !segment.is_valid {
		elf_log(.Warn, "The PT_DYNAMIC segment is invalid.\n", PROCEDURE)
		return false
	}
	offset := elf_address_to_offset(object, u64(segment.data.p_vaddr))
	if offset == max(u64) {
		elf_log(.Info, "Failed to convert PT_DYNAMIC segment p_vaddr to a physical offset.\n", PROCEDURE)
		return false
	}
	return fill(object, dynamic_info, offset, u64(segment.data.p_filesz))
}

// Reads the dynamic section, or returns nil if the file has none which is valid.
elf_read_dynamic :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> ^Elf_Dynamic {
	dynamic_info := elf_allocate(Elf_Dynamic)
	if dynamic_info == nil {
		return nil
	}
	util.rz_vector_init(&dynamic_info.dt_needed, size_of(u64), nil, nil)
	dynamic_info.info = util.ht_uu_new()
	if dynamic_info.info == nil || !locate_and_fill(object, dynamic_info) {
		elf_free_dynamic(dynamic_info)
		return nil
	}
	return dynamic_info
}

elf_free_dynamic :: proc "contextless" (dynamic_info: ^Elf_Dynamic) {
	if dynamic_info != nil {
		util.ht_uu_free(dynamic_info.info)
		util.rz_vector_fini(&dynamic_info.dt_needed)
		util.free(dynamic_info)
	}
}

// The offset of the table whose address is in the dynamic section.
@(private = "file")
find_table :: proc "contextless" (object: ^Elf_Object($A, $P, $S), tag: u64) -> (offset: u64, ok: bool) {
	address := elf_find_dynamic(object, tag) or_return
	offset = elf_address_to_offset(object, address)
	return offset, offset != max(u64)
}

// The header of DT_HASH, whose chains have one entry for each symbol.
@(private = "file")
read_hash_header :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> (header: Elf_Hash_Header, offset: u64, ok: bool) {
	offset = find_table(object, DT_HASH) or_return
	storage: [size_of(Elf_Hash_Header)]u8
	record, is_read := elf_read_record(object, offset, storage[:])
	if !is_read {
		elf_log_number(.Warn, "Failed to read the hash table (DT_HASH) at 0x%llx.\n", offset, "rz_bin_elf_get_hash_table")
		return
	}
	header.nbuckets = elf_next(&record, u32)
	header.nchains = elf_next(&record, u32)
	return header, offset, true
}

// The header of DT_GNU_HASH.
@(private = "file")
read_gnu_hash_header :: proc "contextless" (
	object: ^Elf_Object($A, $P, $S),
) -> (
	header: Elf_Gnu_Hash_Header,
	offset: u64,
	ok: bool,
) {
	offset = find_table(object, DT_GNU_HASH) or_return
	storage: [size_of(Elf_Gnu_Hash_Header)]u8
	record, is_read := elf_read_record(object, offset, storage[:])
	if !is_read {
		elf_log_number(
			.Warn,
			"Failed to read the GNU hash table (DT_GNU_HASH) at 0x%llx.\n",
			offset,
			"rz_bin_elf_get_gnu_hash_table",
		)
		return
	}
	header.nbuckets = elf_next(&record, u32)
	header.symoffset = elf_next(&record, u32)
	header.bloom_size = elf_next(&record, u32)
	header.bloom_shift = elf_next(&record, u32)
	return header, offset, true
}

// The highest index of a symbol in the buckets, 0 if they can not be read.
@(private = "file")
highest_bucket :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset: u64, count: u32) -> u64 {
	offset := offset
	highest := u32(0)
	for _ in 0 ..< count {
		index, ok := elf_read_next(object, &offset, u32)
		if !ok {
			elf_log_number(
				.Warn,
				"Failed to read the GNU hash table (DT_GNU_HASH) bucket at 0x%llx.\n",
				offset,
				"get_highest_chain_index_in_gnu_hash_table_buckets",
			)
			return 0
		}
		highest = max(highest, index)
	}
	return u64(highest)
}

// The number of symbols in DT_GNU_HASH, which is the end of the chain that starts
// with the highest symbol of the buckets. 0 if there is no valid table.
@(private = "file")
count_gnu_hash_symbols :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u64 {
	header, offset, ok := read_gnu_hash_header(object)
	if !ok {
		return 0
	}
	buckets := offset + size_of(Elf_Gnu_Hash_Header) + u64(header.bloom_size) * size_of(A)
	index := highest_bucket(object, buckets, header.nbuckets)
	if index < u64(header.symoffset) {
		return 0
	}
	chain := buckets + (u64(header.nbuckets) + index - u64(header.symoffset)) * size_of(u32)
	for {
		index += 1
		hash, is_read := elf_read_next(object, &chain, u32)
		if !is_read {
			elf_log_number(
				.Warn,
				"Failed to read the GNU hash table (DT_GNU_HASH) chain at 0x%llx.\n",
				chain,
				"get_highest_symbol_index_in_gnu_hash_table_chains",
			)
			return 0
		}
		// The last entry of a chain has the lowest bit set.
		if hash & 1 != 0 {
			return index
		}
	}
}

@(private = "file")
count_section_symbols :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u32 {
	section := elf_find_section(object, ".dynsym")
	return u32(section.size / size_of(S)) if section != nil else 0
}

// The table of strings usually follows the one of symbols.
@(private = "file")
count_symbols_before_strings :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u32 {
	symbols, has_symbols := elf_find_dynamic(object, DT_SYMTAB)
	strings, has_strings := elf_find_dynamic(object, DT_STRTAB)
	if !has_symbols || !has_strings {
		return 0
	}
	symbols = elf_address_to_offset(object, symbols)
	strings = elf_address_to_offset(object, strings)
	if symbols == max(u64) || strings == max(u64) || symbols > strings {
		return 0
	}
	return u32((strings - symbols) / size_of(S))
}

// The number of dynamic symbols with the first one, which has no name, or 0 if it is unknown.
elf_count_dynamic_symbols :: proc "contextless" (object: ^Elf_Object($A, $P, $S)) -> u32 {
	PROCEDURE :: "rz_bin_elf_get_number_of_dynamic_symbols"

	if header, _, ok := read_hash_header(object); ok && header.nchains != 0 {
		return header.nchains
	}
	if count := u32(count_gnu_hash_symbols(object)); count != 0 {
		return count
	}
	elf_log(
		.Warn,
		"Neither hash nor gnu_hash exist. Falling back to heuristics for deducing the number of dynamic symbols...\n",
		PROCEDURE,
	)
	if count := count_section_symbols(object); count != 0 {
		return count
	}
	if count := count_symbols_before_strings(object); count != 0 {
		return count
	}
	elf_log(.Error, "Failed to determine the number of dynamic symbols from heuristics.\n", PROCEDURE)
	return 0
}

@(private = "file")
get_dynamic_value :: #force_inline proc "contextless" (object: ^Elf_Object($A, $P, $S), tag: u64, result: ^u64) -> c.bool {
	if !util.precondition(object != nil) {
		return false
	}
	value, ok := elf_find_dynamic(object, tag)
	if ok && result != nil {
		result^ = value
	}
	return c.bool(ok)
}

@(export)
Elf32_rz_bin_elf_get_dt_info :: proc "c" (object: ^Elf32_Object, tag: u64, value: ^u64) -> c.bool {
	return get_dynamic_value(object, tag, value)
}

@(export)
Elf64_rz_bin_elf_get_dt_info :: proc "c" (object: ^Elf64_Object, tag: u64, value: ^u64) -> c.bool {
	return get_dynamic_value(object, tag, value)
}

@(export)
Elf32_rz_bin_elf_has_dt_dynamic :: proc "c" (object: ^Elf32_Object) -> c.bool {
	return util.precondition(object != nil) && object.dt_dynamic != nil
}

@(export)
Elf64_rz_bin_elf_has_dt_dynamic :: proc "c" (object: ^Elf64_Object) -> c.bool {
	return util.precondition(object != nil) && object.dt_dynamic != nil
}
