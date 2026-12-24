// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The elements of the vector. Do not add or remove elements while it is in use.
vector_elements :: #force_inline proc "contextless" (vector: ^util.Vector, $T: typeid) -> []T {
	return ([^]T)(vector.a)[:vector.len]
}

dwarf_push_pointer :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, pointer: rawptr) {
	pointer := pointer
	util.rz_vector_push(&vector.v, &pointer)
}

@(private = "file")
release_decl :: proc "c" (element, user: rawptr) {
	util.rz_vector_fini(&(^Dwarf_Abbrev_Decl)(element).defs)
}

@(private = "file")
release_table :: proc "c" (value: rawptr) {
	table := (^Dwarf_Abbrev_Table)(value)
	if table == nil {
		return
	}
	util.rz_vector_fini(&table.abbrevs)
	util.free(table)
}

@(private = "file")
table_new :: proc "contextless" (offset: u64) -> ^Dwarf_Abbrev_Table {
	table := (^Dwarf_Abbrev_Table)(util.calloc(1, size_of(Dwarf_Abbrev_Table)))
	if table == nil {
		return nil
	}
	util.rz_vector_init(&table.abbrevs, size_of(Dwarf_Abbrev_Decl), release_decl, nil)
	table.offset = c.size_t(offset)
	return table
}

// Reads the members of the declaration after its code. The caller releases the
// attributes, also if it fails.
@(private = "file")
read_decl :: proc "contextless" (reader: ^Endian_Reader, decl: ^Dwarf_Abbrev_Decl) -> (ok: bool) {
	util.rz_vector_init(&decl.defs, size_of(Dwarf_Attribute_Spec), nil, nil)
	decl.tag = Dwarf_Tag(u32(reader_read_unsigned(reader) or_return))
	decl.has_children = Dwarf_Children(reader_read(reader, u8) or_return)
	if decl.has_children != .Yes && decl.has_children != .No {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			".debug_abbrevs parse error: 0x%llx\t[%s] invalid DW_CHILDREN value: %d\n",
			reader.offset,
			rz_bin_dwarf_tag(decl.tag),
			decl.has_children,
		)
		return false
	}
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"0x%llx:\t[%llu] %s, has_children: %d\n",
			decl.offset,
			decl.code,
			rz_bin_dwarf_tag(decl.tag),
			decl.has_children,
		)
	}
	for {
		spec: Dwarf_Attribute_Spec
		spec.at = Dwarf_Attribute_Name(u32(reader_read_unsigned(reader) or_return))
		spec.form = Dwarf_Form(u32(reader_read_unsigned(reader) or_return))
		if u32(spec.at) == 0 {
			if u32(spec.form) == 0 {
				return true
			}
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"invalid name and form %d %d\n",
				spec.at,
				spec.form,
			)
			return false
		}
		if spec.form == .Implicit_Const {
			// The value is here and not in .debug_info.
			spec.special = reader_read_signed(reader) or_return
		}
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"0x%llx:\t\t%s [%s] special = %lld\n",
				reader.offset,
				rz_bin_dwarf_attr(spec.at),
				rz_bin_dwarf_form(spec.form),
				spec.special,
			)
		}
		util.rz_vector_push(&decl.defs, &spec)
	}
}

// Reads all tables of the section. The end of the section ends the last one.
@(private = "file")
read_tables :: proc "contextless" (abbrevs: ^Dwarf_Abbrev) -> bool {
	reader := abbrevs.R
	table: ^Dwarf_Abbrev_Table
	for {
		offset := reader.offset
		if table == nil {
			table = table_new(offset)
			if table == nil {
				return false
			}
		}
		code, ok := reader_read_unsigned(reader)
		if !ok {
			util.ht_up_update(abbrevs.by_offset, u64(table.offset), table)
			return true
		}
		if code == 0 {
			util.ht_up_update(abbrevs.by_offset, u64(table.offset), table)
			table = nil
			continue
		}
		decl := Dwarf_Abbrev_Decl {
			code   = code,
			offset = offset,
		}
		if !read_decl(reader, &decl) {
			util.rz_vector_fini(&decl.defs)
			release_table(table)
			return false
		}
		util.rz_vector_push(&table.abbrevs, &decl)
		abbrevs.count += 1
	}
}

// Takes ownership of the reader, also if it returns nil.
@(export)
rz_bin_dwarf_abbrev_new :: proc "c" (reader: ^Endian_Reader) -> ^Dwarf_Abbrev {
	if !util.precondition(reader != nil) {
		return nil
	}
	abbrevs := (^Dwarf_Abbrev)(util.calloc(1, size_of(Dwarf_Abbrev)))
	if abbrevs == nil {
		return nil
	}
	abbrevs.R = reader
	abbrevs.by_offset = util.ht_up_new(nil, release_table)
	if abbrevs.by_offset == nil || !read_tables(abbrevs) {
		rz_bin_dwarf_abbrev_free(abbrevs)
		return nil
	}
	return abbrevs
}

@(export)
rz_bin_dwarf_abbrev_from_file :: proc "c" (file: ^Bin_File) -> ^Dwarf_Abbrev {
	if !util.precondition(file != nil) {
		return nil
	}
	reader := dwarf_reader_from_file(file, ".debug_abbrev")
	return rz_bin_dwarf_abbrev_new(reader) if reader != nil else nil
}

@(export)
rz_bin_dwarf_abbrev_free :: proc "c" (abbrevs: ^Dwarf_Abbrev) {
	if abbrevs == nil {
		return
	}
	util.ht_up_free(abbrevs.by_offset)
	reader_free(abbrevs.R)
	util.free(abbrevs)
}

@(export)
rz_bin_dwarf_abbrev_count :: proc "c" (abbrevs: ^Dwarf_Abbrev) -> c.size_t {
	return abbrevs.count if util.precondition(abbrevs != nil) else 0
}

// Returns the declaration with the index, which starts at 1. It is equal to
// the code if the table has consecutive codes.
@(export)
rz_bin_dwarf_abbrev_get :: proc "c" (table: ^Dwarf_Abbrev_Table, index: c.size_t) -> ^Dwarf_Abbrev_Decl {
	if !util.precondition(table != nil) || index == 0 || index > table.abbrevs.len {
		return nil
	}
	return &([^]Dwarf_Abbrev_Decl)(table.abbrevs.a)[index - 1]
}

@(export)
rz_bin_dwarf_abbrev_decl_count :: proc "c" (decl: ^Dwarf_Abbrev_Decl) -> c.size_t {
	return decl.defs.len if util.precondition(decl != nil) else 0
}

@(private = "file")
dump_table :: proc "c" (user: rawptr, _: u64, value: rawptr) -> c.bool {
	sb := (^util.String_Buffer)(user)
	table := (^Dwarf_Abbrev_Table)(value)
	if table == nil {
		return false
	}
	if table.abbrevs.len != 0 {
		util.rz_strbuf_appendf(sb, "Abbrev table for offset: 0x%08zx\n", table.offset)
	}
	for &decl in vector_elements(&table.abbrevs, Dwarf_Abbrev_Decl) {
		util.rz_strbuf_appendf(sb, "%lld ", decl.code)
		util.rz_strbuf_appendf(sb, "%s\t", rz_bin_dwarf_tag(decl.tag))
		util.rz_strbuf_appendf(sb, "%s ", rz_bin_dwarf_children(decl.has_children))
		util.rz_strbuf_appendf(sb, "(0x%llx)\n", decl.offset)
		for spec in vector_elements(&decl.defs, Dwarf_Attribute_Spec) {
			util.rz_strbuf_appendf(sb, "\t%s\t%s\n", rz_bin_dwarf_attr(spec.at), rz_bin_dwarf_form(spec.form))
		}
		util.rz_strbuf_append(sb, "\n")
	}
	return true
}

@(export)
rz_core_bin_dwarf_abbrevs_dump :: proc "c" (abbrevs: ^Dwarf_Abbrev, sb: ^util.String_Buffer) {
	if !util.precondition(abbrevs != nil && sb != nil) {
		return
	}
	if util.ht_up_size(abbrevs.by_offset) > 0 {
		util.rz_strbuf_append(sb, ".debug_abbrevs content:\n")
	}
	util.ht_up_foreach(abbrevs.by_offset, dump_table, sb)
}
