// SPDX-FileCopyrightText: 2019 GustavoLCR <gugulcr@gmail.com>
// SPDX-FileCopyrightText: 2023 svr <svr.work@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
free_import :: proc "contextless" (import_: ^Le_Import) {
	if import_ != nil {
		util.free(rawptr(import_.proc_name))
		util.free(import_)
	}
}

@(private = "file")
release_import :: proc "c" (pair: ^util.HtPPKv, user: rawptr) {
	free_import((^Le_Import)(pair.key))
}

@(private = "file")
hash_import :: proc "c" (key: rawptr) -> u32 {
	import_ := (^Le_Import)(key)
	ordinals := (u32(import_.mod_ord) + 1) << 16 ~ (import_.proc_ord + 1)
	return util.sdb_hash(import_.proc_name) ~ (ordinals + 1013904223) * 1664525
}

@(private = "file")
compare_imports :: proc "c" (a, b: rawptr) -> c.int {
	a, b := (^Le_Import)(a), (^Le_Import)(b)
	if a.mod_ord != b.mod_ord {
		return -1 if a.mod_ord < b.mod_ord else 1
	}
	if a.proc_ord != b.proc_ord {
		return -1 if a.proc_ord < b.proc_ord else 1
	}
	return util.rz_str_cmp(a.proc_name, b.proc_name, -1)
}

// Returns a symbol which the file owns. The ordinal is the next one if it is 0.
@(private = "file")
add_symbol :: proc "contextless" (file: ^Le_File, ordinal, address: u32) -> ^Bin_Symbol {
	symbol := new_zeroed(Bin_Symbol)
	if symbol == nil {
		return nil
	}
	symbol.ordinal = ordinal
	if ordinal == 0 {
		last := file.symbols.tail
		symbol.ordinal = (^Bin_Symbol)(last.val).ordinal + 1 if last != nil else 1
	}
	if util.rz_list_append(file.symbols, symbol) == nil {
		rz_bin_symbol_free(symbol)
		return nil
	}
	symbol.vaddr = u64(address)
	symbol.paddr = le_file_offset(file, address)
	symbol.bind = BIN_BIND_GLOBAL_STR
	symbol.type = BIN_TYPE_UNKNOWN_STR
	return symbol
}

// Returns an import which the file owns, with the next address behind the objects.
@(private = "file")
add_bin_import :: proc "contextless" (file: ^Le_File, source: ^Le_Import) -> ^Bin_Import {
	import_ := new_zeroed(Bin_Import)
	if import_ == nil {
		return nil
	}
	modules := elements(file.imp_mod_names, u8)
	module: cstring = ""
	if le_is_number(source.mod_ord, u64(len(modules))) {
		// It can be empty.
		if name := cstring(modules[source.mod_ord - 1]); name != nil {
			module = name
		}
	}
	if source.proc_name != nil {
		import_.name = util.rz_str_newf("%s_%s", module, source.proc_name)
	} else {
		import_.name = util.rz_str_newf("%s_%u", module, source.proc_ord)
	}
	import_.bind = BIN_BIND_GLOBAL_STR
	import_.type = BIN_TYPE_UNKNOWN_STR
	if import_.name == nil || !append_pointer(file.imports, import_) {
		rz_bin_import_free(import_)
		return nil
	}
	file.reloc_targets_count += 1
	import_.ordinal = file.reloc_targets_count
	return import_
}

// Returns the import of a procedure, which the file owns, or nil on failure. The
// procedure is its ordinal, or the offset of its name. A symbol with the ordinal
// is added if the import is new.
le_add_import :: proc "contextless" (
	file: ^Le_File,
	module: u16,
	by_ordinal: bool,
	procedure: u32,
	symbol_ordinal: u32,
) -> ^Le_Import {
	if file.le_import_ht == nil {
		options := util.HtPPOptions {
			finalize = release_import,
			compare  = compare_imports,
			hash     = hash_import,
		}
		file.le_import_ht = util.ht_pp_new_opt(&options)
		if file.le_import_ht == nil {
			return nil
		}
	}
	key := Le_Import {
		mod_ord = module,
	}
	if by_ordinal {
		key.proc_ord = procedure
	} else {
		offset := file.le_off + u64(file.header.impproc) + u64(procedure)
		ok: bool
		key.proc_name, ok = le_read_text(file.buf, &offset)
		if !ok {
			return nil
		}
	}
	if pair := util.ht_pp_find_kv(file.le_import_ht, &key, nil); pair != nil {
		util.free(rawptr(key.proc_name))
		return (^Le_Import)(pair.key)
	}

	added := new_zeroed(Le_Import)
	if added == nil {
		util.free(rawptr(key.proc_name))
		return nil
	}
	added^ = key
	if !fill_import(file, added, symbol_ordinal) || !util.ht_pp_insert(file.le_import_ht, added, nil) {
		free_import(added)
		return nil
	}
	return added
}

@(private = "file")
fill_import :: proc "contextless" (file: ^Le_File, added: ^Le_Import, symbol_ordinal: u32) -> bool {
	added.import_ = add_bin_import(file, added)
	if added.import_ == nil {
		return false
	}
	address := file.reloc_target_map_base + (added.import_.ordinal - 1) * LE_TARGET_SIZE
	added.symbol = add_symbol(file, symbol_ordinal, address)
	if added.symbol == nil {
		return false
	}
	added.symbol.is_imported = true
	added.symbol.name = util.rz_str_dup(added.import_.name)
	return added.symbol.name != nil
}

// Read one entry of a bundle, see [1] 3.8.1 to 3.8.4.
@(private = "file")
load_entry :: proc "contextless" (file: ^Le_File, offset: ^u64, type: Le_Entry_Type, object: u16) -> bool {
	flags: u8
	le_read(file.buf, offset, &flags) or_return
	ordinal := u32(file.le_entries.len) + 1
	entry: Le_Entry
	if type == .Forwarder {
		module: u16
		procedure: u32
		le_read(file.buf, offset, &module) or_return
		le_read(file.buf, offset, &procedure) or_return
		by_ordinal := flags & LE_ENTRY_IMPORT_BY_ORDINAL != 0
		import_ := le_add_import(file, module, by_ordinal, procedure, ordinal)
		if import_ == nil {
			return false
		}
		entry.is_forwarder = true
		entry.is_exported = true
		entry.is_forwarder_import_by_ord = by_ordinal
		entry.symbol = import_.symbol
		return util.rz_vector_push(file.le_entries, &entry) != nil
	}

	entry_offset: u32
	if type == .Bits_32 {
		le_read(file.buf, offset, &entry_offset) or_return
	} else {
		offset_16: u16
		le_read(file.buf, offset, &offset_16) or_return
		entry_offset = u32(offset_16)
	}
	if type == .Callgate {
		// The selector is filled by the loader.
		gate: u16
		le_read(file.buf, offset, &gate) or_return
	}
	entry.is_exported = flags & LE_ENTRY_EXPORTED != 0
	entry.is_shared = flags & LE_ENTRY_SHARED != 0
	entry.is_param_dword = type == .Bits_32
	entry.param_count = flags >> LE_ENTRY_PARAM_COUNT_SHIFT
	entry.obj_num = u32(object)
	if objects := le_objects(file); le_is_number(object, u64(len(objects))) {
		entry.symbol = add_symbol(file, ordinal, objects[object - 1].reloc_base_addr + entry_offset)
		if entry.symbol == nil {
			return false
		}
	} else {
		// Rare, only for 16 bits.
		util.rz_log(
			"le",
			#file,
			#line,
			.Warn,
			nil,
			"LE: invalid object #%u specified for symbol %u\n",
			c.uint(object),
			ordinal,
		)
	}
	return util.rz_vector_push(file.le_entries, &entry) != nil
}

// See [1] 3.8.
@(private = "file")
load_bundles :: proc "contextless" (file: ^Le_File) -> bool {
	entries := file.le_entries
	offset := file.le_off + u64(file.header.enttab)
	for {
		count: u8
		le_read(file.buf, &offset, &count) or_return
		if count == 0 {
			return true
		}
		type_and_flag: u8
		le_read(file.buf, &offset, &type_and_flag) or_return
		type := Le_Entry_Type(type_and_flag &~ LE_ENTRY_TYPING_PRESENT)
		if entries.len + c.size_t(count) > c.size_t(max(u16)) {
			util.rz_log(
				"le",
				#file,
				#line,
				.Warn,
				nil,
				"LE: entry table is longer than the largest ordinal, skipping the remainder of the table.\n",
			)
			return true
		}
		util.rz_vector_reserve(entries, entries.len + c.size_t(count))
		switch type {
		case .Empty:
			entry: Le_Entry
			entry.is_empty = true
			for _ in 0 ..< count {
				util.rz_vector_push(entries, &entry)
			}
		case .Bits_16, .Callgate, .Bits_32, .Forwarder:
			object: u16
			le_read(file.buf, &offset, &object) or_return
			for _ in 0 ..< count {
				load_entry(file, &offset, type, object) or_return
			}
		case:
			util.rz_log(
				"le",
				#file,
				#line,
				.Warn,
				nil,
				"LE: unsupported entry bundle type %d, skipping the remainder of the table after having read %zu entries.\n",
				c.int(type),
				entries.len,
			)
			return true
		}
	}
}

// Read a table of names with the ordinals of their entries, see [1] 3.7. The first
// name of an entry is used.
@(private = "file")
load_names :: proc "contextless" (file: ^Le_File, start, end: u64) -> bool {
	offset := start
	entries := vector_elements(file.le_entries, Le_Entry)
	// Reads behind the size can succeed, for example in a sparse buffer.
	size := util.rz_buf_size(file.buf)
	for offset + 1 <= end && offset < size {
		name := le_read_text(file.buf, &offset) or_break
		if offset + 2 > end {
			util.free(rawptr(name))
			break
		}
		ordinal: u16
		if !le_read(file.buf, &offset, &ordinal) {
			util.free(rawptr(name))
			return false
		}
		if name != nil && le_is_number(ordinal, u64(len(entries))) {
			if symbol := entries[ordinal - 1].symbol; symbol != nil && symbol.name == nil {
				symbol.name = name
				continue
			}
		}
		util.free(rawptr(name))
	}
	return true
}

le_load_entries :: proc "contextless" (file: ^Le_File) -> bool {
	file.le_entries = util.rz_vector_new(size_of(Le_Entry), nil, nil)
	if file.le_entries == nil {
		return false
	}
	load_bundles(file) or_return
	header := file.header
	load_names(file, file.le_off + u64(header.restab), file.le_off + u64(header.enttab)) or_return
	non_resident := file.mz_off + u64(header.nrestab)
	load_names(file, non_resident, non_resident + u64(header.cbnrestab)) or_return
	for &entry, i in vector_elements(file.le_entries, Le_Entry) {
		if !entry.is_empty && !entry.is_forwarder && entry.symbol != nil && entry.symbol.name == nil {
			entry.symbol.name = util.rz_str_newf("%u", c.uint(i + 1))
		}
	}
	return true
}
