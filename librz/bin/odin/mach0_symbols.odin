// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// A name in the string table also ends at this byte.
@(private = "file")
NAME_END :: 0xff
// The imports are not listed if the file declares more.
@(private = "file")
MAX_UNDEFINED_SYMBOLS :: 0xfffff

// The set of the addresses and names of the symbols which were already added.
// The names are borrowed.
@(private = "file")
Seen :: struct {
	slots: [^]Seen_Slot,
	mask:  u64,
}

@(private = "file")
Seen_Slot :: struct {
	address: u64,
	// nil if the slot is empty.
	name:    cstring,
	hash:    u64,
}

@(private = "file")
seen_init :: proc "contextless" (seen: ^Seen, max_count: uint) -> bool {
	capacity := uint(16)
	for capacity / 2 < max_count {
		capacity *= 2
	}
	seen.slots = ([^]Seen_Slot)(util.calloc(capacity, size_of(Seen_Slot)))
	seen.mask = u64(capacity) - 1
	return seen.slots != nil
}

// Hot path. Adds the symbol unless it is in the set, returns whether it was added.
@(private = "file")
seen_add :: proc "contextless" (seen: ^Seen, name: cstring, address: u64) -> bool {
	PRIME :: 0x9e3779b97f4a7c15
	// A symbol without a name is the same as one with this name.
	name := name if name != nil else "(null)"
	hash := address * PRIME
	for bytes := ([^]u8)(name); bytes[0] != 0; bytes = bytes[1:] {
		hash = (hash ~ u64(bytes[0])) * 0x100000001b3
	}
	hash ~= hash >> 29
	hash *= PRIME
	index := (hash >> 32) & seen.mask
	for {
		slot := &seen.slots[index]
		if slot.name == nil {
			slot^ = {address, name, hash}
			return true
		}
		if slot.hash == hash && slot.address == address && util.strcmp(slot.name, name) == 0 {
			return false
		}
		index = (index + 1) & seen.mask
	}
}

// The symbols which are added to an array with room for count symbols and the
// last element.
@(private = "file")
Builder :: struct {
	symbols: [^]Mach0_Symbol,
	count:   uint,
	used:    uint,
	seen:    Seen,
}

// Completes the next element, whose address and name are set. If the symbol is
// already in the array, the name is freed and the next symbol uses the element.
// The members which that one does not set keep their value.
@(private = "file")
commit :: proc "contextless" (builder: ^Builder) {
	symbol := &builder.symbols[builder.used]
	if seen_add(&builder.seen, symbol.name, symbol.addr) {
		builder.used += 1
	} else {
		util.free(rawptr(symbol.name))
		symbol.name = nil
	}
}

@(private = "file")
linkage :: #force_inline proc "contextless" (entry: ^Mach0_Symbol_Entry($W)) -> c.int {
	return MACH0_SYMBOL_TYPE_EXT if entry.n_type & MACH0_SYMBOL_EXT != 0 else MACH0_SYMBOL_TYPE_LOCAL
}

@(private = "file")
is_main_name :: proc "contextless" (name: cstring) -> bool {
	switch string(name) {
	case "__Dmain", "_main":
		return true
	}
	return util.strstr(name, "4main") != nil && util.strstr(name, "STATIC") == nil
}

// The string at the index in the string table, owned by the caller. Returns nil
// if it is empty.
mach0_get_name :: proc "contextless" (object: ^Mach0_Object($W), index: u32, filter: bool) -> cstring {
	if object.symstr == nil || index >= u32(object.symstrlen) {
		return nil
	}
	size := int(c.int(u32(object.symstrlen) - index))
	text := object.symstr[index:]
	length := 0
	for length < size && text[length] != 0 && text[length] != NAME_END {
		length += 1
	}
	if length == 0 {
		return nil
	}
	name := util.rz_str_ndup(text, length)
	if filter {
		util.rz_str_filter(([^]u8)(name))
	}
	return name
}

// Fills the symbol with the stub for the import with this index in the symbol
// table. Returns false if there is none.
@(private = "file")
find_import_stub :: proc "contextless" (object: ^Mach0_Object($W), symbol: ^Mach0_Symbol, index: u32) -> bool {
	symbol.offset = 0
	symbol.addr = 0
	symbol.name = nil
	if object.sects == nil || object.indirectsyms == nil || index >= u32(object.nsymtab) {
		return false
	}
	for &section in object.sects[:object.nsects] {
		if section.flags & MACH0_SECTION_TYPE != u32(Mach0_Section_Type.Symbol_Stubs) || section.reserved2 == 0 {
			continue
		}
		if u64(section.offset) > object.size {
			log_error("mach0: section offset starts way beyond the end of the file\n", #procedure)
			continue
		}
		size := u64(section.size)
		if size > object.size {
			log_error("mach0: invalid symbol table size\n", #procedure)
			size = object.size - u64(section.offset)
		}
		// The first indirect symbol for the stubs.
		first := section.reserved1
		if first >= object.nindirectsyms {
			continue
		}
		count := min(size / u64(section.reserved2), u64(object.nindirectsyms - first))
		for indirect, i in object.indirectsyms[first:][:count] {
			if indirect != index {
				continue
			}
			delta := u64(i) * u64(section.reserved2)
			symbol.type = MACH0_SYMBOL_TYPE_LOCAL
			symbol.offset = u64(section.offset) + delta
			symbol.addr = u64(section.addr) + delta
			symbol.size = 0
			symbol.is_imported = true
			text := cstring("???")
			string_index := u64(object.symtab[index].n_strx)
			if string_index < u64(object.symstrlen) {
				text = cstring(object.symstr[string_index:])
			}
			// All imports have an additional underscore.
			if ([^]u8)(text)[0] == '_' {
				text = cstring(([^]u8)(text)[1:])
			}
			symbol.name = util.rz_str_dup(text)
			return true
		}
	}
	return false
}

// Adds the entries of the symbol table from first to end.
@(private = "file")
add_entries :: proc "contextless" (object: ^Mach0_Object($W), builder: ^Builder, first, end: u64, bits: c.int) {
	for i in first ..< end {
		if builder.used >= builder.count {
			break
		}
		entry := &object.symtab[i]
		symbol := &builder.symbols[builder.used]
		symbol.offset, _ = mach0_find_paddr(object, u64(entry.n_value))
		symbol.addr = u64(entry.n_value)
		symbol.size = 0
		symbol.bits = 16 if entry.n_desc & MACH0_SYMBOL_ARM_THUMB_DEF != 0 else bits
		symbol.is_imported = false
		symbol.type = linkage(entry)
		symbol.name = mach0_get_name(object, entry.n_strx, false)
		if object.main_addr == 0 &&
		   symbol.name != nil &&
		   (is_main_name(symbol.name) || string(symbol.name) == "main") {
			object.main_addr = symbol.addr
		}
		commit(builder)
	}
}

@(private = "file")
add_import_stubs :: proc "contextless" (object: ^Mach0_Object($W), builder: ^Builder) {
	first := object.dysymtab.iundefsym
	for i in first ..< min(u32(object.nsymtab), first + object.dysymtab.nundefsym) {
		if builder.used >= builder.count {
			log_error("mach0: failed to get symbols\n", "get_symbols")
			break
		}
		symbol := &builder.symbols[builder.used]
		if find_import_stub(object, symbol, i) {
			builder.used += 1
		} else {
			symbol.is_imported = false
		}
	}
}

// Adds the symbols of the first section which the dynamic symbol table does not
// have.
@(private = "file")
add_code_symbols :: proc "contextless" (object: ^Mach0_Object($W), builder: ^Builder) {
	for &entry, i in object.symtab[:object.nsymtab] {
		if builder.used >= builder.count {
			break
		}
		if entry.n_type & MACH0_SYMBOL_STAB != 0 || entry.n_sect != 1 {
			continue
		}
		symbol := &builder.symbols[builder.used]
		symbol.addr = u64(entry.n_value)
		symbol.offset, _ = mach0_find_paddr(object, symbol.addr)
		symbol.size = 0
		symbol.type = linkage(&entry)
		symbol.name = mach0_get_name(object, entry.n_strx, false)
		if symbol.name == nil {
			symbol.name = util.rz_str_newf("entry%zu", i)
		}
		commit(builder)

		// Not necessarily the symbol which was added.
		candidate := &builder.symbols[i]
		if object.main_addr == 0 && candidate.name != nil && is_main_name(candidate.name) {
			object.main_addr = candidate.addr
		}
	}
}

@(private = "file")
add_exports :: proc "contextless" (object: ^Mach0_Object($W), builder: ^Builder) {
	for entry in vector_elements(&object.exports, Mach0_Export) {
		if builder.used >= builder.count {
			break
		}
		symbol := &builder.symbols[builder.used]
		symbol.offset = entry.offset
		symbol.addr = mach0_find_vaddr(object, entry.offset)
		if seen_add(&builder.seen, entry.name, symbol.addr) {
			symbol.size = 0
			symbol.type = MACH0_SYMBOL_TYPE_EXT
			symbol.name = util.rz_str_dup(entry.name)
			builder.used += 1
		}
	}
}

// Returns the symbols, which the object owns. The last element has last set.
mach0_get_symbols :: proc "contextless" (object: ^Mach0_Object($W)) -> [^]Mach0_Symbol {
	if object.symbols != nil {
		return object.symbols
	}
	has_table := object.symtab != nil && object.symstr != nil
	export_count := uint(object.exports_count)
	if !has_table && export_count == 0 {
		return nil
	}
	dynamic_table := &object.dysymtab
	entry_count := u64(object.nsymtab)
	builder := Builder {
		count = export_count,
	}
	size := export_count + 1
	if has_table {
		// The numbers in the file can be larger than the table.
		builder.count = uint(
			min(u64(dynamic_table.nextdefsym), entry_count) +
			min(u64(dynamic_table.nlocalsym), entry_count) +
			min(u64(dynamic_table.nundefsym), entry_count) +
			entry_count +
			1,
		)
		// add_entries() accepts indices up to this size.
		size = builder.count * 2
	}
	builder.symbols = ([^]Mach0_Symbol)(util.calloc(size, size_of(Mach0_Symbol)))
	if builder.symbols == nil || !seen_init(&builder.seen, builder.count) {
		util.free(builder.symbols)
		return nil
	}
	if has_table {
		object.main_addr = 0
		bits := mach0_header_bits(&object.hdr)
		for table in ([2][2]u32 {
				{dynamic_table.iextdefsym, dynamic_table.nextdefsym},
				{dynamic_table.ilocalsym, dynamic_table.nlocalsym},
			}) {
			first := u64(table[0])
			add_entries(
				object,
				&builder,
				min(first, u64(size)),
				min(first + u64(table[1]), entry_count, u64(size)),
				bits,
			)
		}
		add_import_stubs(object, &builder)
		add_code_symbols(object, &builder)
	}
	if export_count != 0 && builder.count - builder.used >= export_count {
		add_exports(object, &builder)
	}
	util.free(builder.seen.slots)
	builder.symbols[builder.used].last = true
	object.symbols = builder.symbols
	return builder.symbols
}

@(private = "file")
visit_undefined_symbols :: proc "contextless" (
	object: ^Mach0_Object($W),
	callback: Mach0_Import_Callback,
	user: rawptr,
) {
	command := &object.dysymtab
	if object.sects == nil ||
	   object.symtab == nil ||
	   object.symstr == nil ||
	   object.indirectsyms == nil ||
	   command.nundefsym > MAX_UNDEFINED_SYMBOLS {
		return
	}
	for i in 0 ..< command.nundefsym {
		index := command.iundefsym + i
		if index >= u32(object.nsymtab) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"mach0: imports index out of bounds. Ignoring relocs\n",
			)
			return
		}
		name := mach0_get_name(object, object.symtab[index].n_strx, false)
		if name != nil {
			callback(name, c.int(i), user)
		}
	}
}

mach0_visit_imports :: proc "contextless" (
	object: ^Mach0_Object($W),
	callback: Mach0_Import_Callback,
	user: rawptr,
) {
	if !mach0_has_chained_fixups(object) {
		visit_undefined_symbols(object, callback, user)
		return
	}
	for i in 0 ..< mach0_chained_import_count(object) {
		entry, ok := mach0_get_chained_import(object, u32(i))
		if !ok {
			continue
		}
		name := mach0_chained_import_name(object, &entry)
		if name != nil {
			callback(name, c.int(i), user)
		}
	}
}

// The largest number of imports that mach0_visit_imports() can find.
mach0_import_count :: proc "contextless" (object: ^Mach0_Object($W)) -> uint {
	if mach0_has_chained_fixups(object) {
		return mach0_chained_import_count(object)
	}
	if object.dysymtab.nundefsym > u32(object.nsymtab) {
		log_error("mach0: invalid nundefsym value in LC_DYSYMTAB\n", #procedure)
		return 0
	}
	return uint(object.dysymtab.nundefsym)
}
