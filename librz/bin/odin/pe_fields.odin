// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 alvarofe <alvaro.felipe91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

// The fields of the headers in the order of the file, where they have no padding.
@(private = "file")
Header_Field :: struct {
	name: cstring,
	// In bytes. Those of 0 have the size of an address.
	size: int,
	// Whether the structure shows the value as a hexadecimal number.
	hex:  bool,
}

@(private = "file")
PE32_ONLY_FIELD :: "BaseOfData"

@(private = "file", rodata)
signature_fields := [?]Header_Field{{"Signature", 4, true}}

@(private = "file", rodata)
file_header_fields := [?]Header_Field {
	{"Machine", 2, true},
	{"NumberOfSections", 2, false},
	{"TimeDateStamp", 4, false},
	{"PointerToSymbolTable", 4, true},
	{"NumberOfSymbols", 4, false},
	{"SizeOfOptionalHeader", 2, false},
	{"Characteristics", 2, true},
}

@(private = "file", rodata)
optional_header_fields := [?]Header_Field {
	{"Magic", 2, true},
	{"MajorLinkerVersion", 1, false},
	{"MinorLinkerVersion", 1, false},
	{"SizeOfCode", 4, false},
	{"SizeOfInitializedData", 4, false},
	{"SizeOfUninitializedData", 4, false},
	{"AddressOfEntryPoint", 4, true},
	{"BaseOfCode", 4, true},
	{PE32_ONLY_FIELD, 4, true},
	{"ImageBase", 0, true},
	{"SectionAlignment", 4, true},
	{"FileAlignment", 4, true},
	{"MajorOperatingSystemVersion", 2, true},
	{"MinorOperatingSystemVersion", 2, true},
	{"MajorImageVersion", 2, true},
	{"MinorImageVersion", 2, true},
	{"MajorSubsystemVersion", 2, true},
	{"MinorSubsystemVersion", 2, true},
	{"Win32VersionValue", 4, true},
	{"SizeOfImage", 4, false},
	{"SizeOfHeaders", 4, false},
	{"CheckSum", 4, true},
	{"Subsystem", 2, true},
	{"DllCharacteristics", 2, true},
	{"SizeOfStackReserve", 0, false},
	{"SizeOfStackCommit", 0, false},
	{"SizeOfHeapReserve", 0, false},
	{"SizeOfHeapCommit", 0, false},
	{"LoaderFlags", 4, true},
	{"NumberOfRvaAndSizes", 4, false},
}

@(private = "file")
SIZE_PREFIX :: "SIZE_"

// The names for the sizes of the directories up to the reserved one. Those for the
// addresses have no prefix.
@(private = "file", rodata)
directory_names := [?]cstring {
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_EXPORT",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_IMPORT",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_RESOURCE",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_EXCEPTION",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_SECURITY",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_BASERELOC",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_DEBUG",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_COPYRIGHT",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_GLOBALPTR",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_TLS",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_IAT",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT",
	SIZE_PREFIX + "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR",
}

@(private = "file")
size_name :: proc "contextless" (directory: Pe_Directory) -> cstring {
	return directory_names[int(directory)]
}

@(private = "file")
address_name :: proc "contextless" (directory: Pe_Directory) -> cstring {
	return cstring(([^]u8)(size_name(directory))[len(SIZE_PREFIX):])
}

// A position in the NT headers.
@(private = "file")
Header_Cursor :: struct {
	bytes:        [^]u8,
	address_size: int,
}

@(private = "file")
header_cursor :: proc "contextless" (bin: ^Pe_Object($A)) -> Header_Cursor {
	return {([^]u8)(bin.nt_headers), size_of(A)}
}

// Returns false if files of this class do not have the field.
@(private = "file")
next_field :: proc "contextless" (
	cursor: ^Header_Cursor,
	field: ^Header_Field,
) -> (
	value: u64,
	size: int,
	ok: bool,
) {
	if cursor.address_size == size_of(u64) && util.strcmp(field.name, PE32_ONLY_FIELD) == 0 {
		return
	}
	size = field.size if field.size != 0 else cursor.address_size
	for byte, i in cursor.bytes[:size] {
		value |= u64(byte) << (uint(i) * 8)
	}
	cursor.bytes = cursor.bytes[size:]
	return value, size, true
}

@(private = "file")
append_field :: proc "contextless" (
	fields: ^util.Pointer_Vector,
	address: u64,
	size: int,
	name: cstring,
	value: u64,
) {
	text: [32]u8 = ---
	util.snprintf(raw_data(&text), len(text), "0x%08llx", value)
	append_pointer(
		fields,
		rz_bin_field_new(address, address, c.int(size), name, cstring(raw_data(&text)), "x", false),
	)
}

// Returns the fields of the headers, a vector which the caller owns.
pe_new_fields :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Pointer_Vector {
	// Files without rich entries usually have the NT headers there.
	DEFAULT_ADDRESS :: 128
	fields := util.rz_pvector_new(util.Pointer_Free(rz_bin_field_free))
	if fields == nil {
		return nil
	}
	address := bin.rich_header_offset if bin.rich_header_offset != 0 else DEFAULT_ADDRESS
	node := bin.rich_entries.head if bin.rich_entries != nil else nil
	for data in next_value(&node) {
		entry := (^Pe_Rich_Entry)(data)
		append_pointer(
			fields,
			rz_bin_field_new(address, address, 0, "RICH_ENTRY_NAME", entry.product_name, "s", false),
		)
		append_field(fields, address, size_of(u16), "RICH_ENTRY_ID", u64(entry.product_id))
		address += size_of(u16)
		append_field(fields, address, size_of(u16), "RICH_ENTRY_VERSION", u64(entry.min_version))
		address += size_of(u16)
		append_field(fields, address, size_of(u32), "RICH_ENTRY_TIMES", u64(entry.times_used))
		address += size_of(u32)
	}

	cursor := header_cursor(bin)
	groups := [?][]Header_Field{signature_fields[:], file_header_fields[:], optional_header_fields[:]}
	for group in groups {
		for &field in group {
			value, size := next_field(&cursor, &field) or_continue
			name, shown_size := field.name, size
			// The output of rizin always had these peculiarities.
			switch string(field.name) {
			case "NumberOfSymbols":
				name = "NumberOfSymbols "
			case "Subsystem":
				shown_size = 24
			}
			append_field(fields, address, shown_size, name, value)
			address += u64(size)
		}
	}
	for &entry, directory in bin.nt_headers.optional_header.data_directory {
		if entry.size == 0 || directory == .Reserved {
			continue
		}
		start := address + u64(directory) * size_of(Pe_Data_Directory)
		append_field(fields, start, size_of(u32), address_name(directory), u64(entry.virtual_address))
		append_field(fields, start + size_of(u32), size_of(u32), size_name(directory), u64(entry.size))
	}
	return fields
}

@(private = "file")
add_header :: proc "contextless" (
	parent: ^util.Structured_Data,
	name: cstring,
	fields: []Header_Field,
	cursor: ^Header_Cursor,
) -> bool {
	header := util.rz_structured_data_map_add_map(parent, name)
	if header == nil {
		return false
	}
	for &field in fields {
		value, _ := next_field(cursor, &field) or_continue
		util.rz_structured_data_map_add_unsigned(header, field.name, value, c.bool(field.hex))
	}
	return true
}

@(private = "file")
add_rich_entries :: proc "contextless" (parent: ^util.Structured_Data, entries: ^util.List) -> bool {
	if entries == nil || entries.head == nil {
		return true
	}
	array := util.rz_structured_data_map_add_array(parent, "RICH_FIELDS")
	if array == nil {
		return false
	}
	node := entries.head
	for data in next_value(&node) {
		entry := (^Pe_Rich_Entry)(data)
		item := util.rz_structured_data_array_add_map(array)
		if item == nil {
			return false
		}
		util.rz_structured_data_map_add_unsigned(item, "Product", u64(entry.product_id), false)
		util.rz_structured_data_map_add_string(item, "Name", entry.product_name)
		util.rz_structured_data_map_add_unsigned(item, "Version", u64(entry.min_version), false)
		util.rz_structured_data_map_add_unsigned(item, "Times", u64(entry.times_used), false)
	}
	return true
}

@(private = "file")
add_directories :: proc "contextless" (parent: ^util.Structured_Data, directories: ^Pe_Data_Directories) -> bool {
	for &entry, directory in directories {
		if entry.size == 0 || directory == .Reserved {
			continue
		}
		name := address_name(directory)
		if directory == .Architecture {
			name = "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE"
		}
		item := util.rz_structured_data_map_add_map(parent, name)
		if item == nil {
			return false
		}
		util.rz_structured_data_map_add_unsigned(item, "VirtualAddress", u64(entry.virtual_address), true)
		util.rz_structured_data_map_add_unsigned(item, "Size", u64(entry.size), false)
	}
	return true
}

@(private = "file")
add_headers :: proc "contextless" (info: ^util.Structured_Data, bin: ^Pe_Object($A)) -> bool {
	file := util.rz_structured_data_map_add_map(info, "pe32" if size_of(A) == size_of(u32) else "pe64")
	if file == nil {
		return false
	}
	cursor := header_cursor(bin)
	add_header(file, "IMAGE_NT_HEADERS", signature_fields[:], &cursor) or_return
	add_header(file, "IMAGE_FILE_HEADERS", file_header_fields[:], &cursor) or_return
	add_header(file, "IMAGE_OPTIONAL_HEADERS", optional_header_fields[:], &cursor) or_return
	add_rich_entries(file, bin.rich_entries) or_return
	add_directories(file, &bin.nt_headers.optional_header.data_directory) or_return
	when A == u32 {
		if bin.cms != nil {
			message := util.rz_pkcs7_cms_to_structure(bin.cms)
			util.rz_structured_data_map_add(file, "CryptographicMessageSyntax", message)
		}
		if bin.spcinfo != nil {
			content := util.rz_pkcs7_spcinfo_to_structure(bin.spcinfo)
			util.rz_structured_data_map_add(file, "Authenticode", content)
		}
	}
	return true
}

// Returns the content of the headers, owned by the caller.
pe_new_structure :: proc "contextless" (bin: ^Pe_Object($A)) -> ^util.Structured_Data {
	info := util.rz_structured_data_new_map()
	if info != nil && !add_headers(info, bin) {
		util.rz_structured_data_free(info)
		return nil
	}
	return info
}
