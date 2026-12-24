// SPDX-FileCopyrightText: 2021 08A <dev@08a.re>
// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// String tables of ELF files.
package rz_bin

import "core:c"
import util "rz:util/odin"

// The string at the index, which belongs to the table, or nil.
elf_string_at :: proc "contextless" (table: ^Elf_Strtab, index: u64) -> cstring {
	return cstring(table.data[index:]) if index < u64(table.size) else nil
}

// A new copy of the string at the index, or nil.
elf_copy_string_at :: proc "contextless" (table: ^Elf_Strtab, index: u64) -> cstring {
	return cstring(util.rz_str_dup(elf_string_at(table, index)))
}

// Reads the table. It must start and end with a NUL byte.
elf_read_strings :: proc "contextless" (object: ^Elf_Object($A, $P, $S), offset, size: u64) -> ^Elf_Strtab {
	PROCEDURE :: "rz_bin_elf_strtab_new"

	if size == 0 || !elf_is_array_in_file(object, A(offset), A(size), 1) {
		elf_log_number(.Warn, "Invalid strtab at 0x%llx (check array failed).\n", offset, PROCEDURE)
		return nil
	}
	table := (^Elf_Strtab)(util.malloc(size_of(Elf_Strtab)))
	if table == nil {
		return nil
	}
	table.size = c.size_t(size)
	table.data = ([^]u8)(util.malloc(table.size))
	if table.data == nil || util.rz_buf_read_at(object.b, offset, table.data, size) < 0 {
		elf_free_strings(table)
		return nil
	}
	if table.data[0] != 0 || table.data[size - 1] != 0 {
		elf_log_number(.Warn, "String table at 0x%llx should start and end by a NULL byte\n", offset, PROCEDURE)
		elf_free_strings(table)
		return nil
	}
	return table
}

elf_free_strings :: proc "contextless" (table: ^Elf_Strtab) {
	if table != nil {
		util.free(table.data)
		util.free(table)
	}
}
