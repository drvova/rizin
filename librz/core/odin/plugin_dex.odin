// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_desc_argv_state_new :: proc(registry: ^Command_Registry, parent: ^Command_Descriptor, name: cstring, modes: c.int, cb: Argv_State_Callback, help: ^Descriptor_Help) -> ^Command_Descriptor ---
}

@(private = "file")
EXPORTED_ACCESS :: binary.ACCESS_FLAG_PUBLIC | binary.ACCESS_FLAG_PROTECTED

@(private = "file")
Dex_Printer :: struct {
	cons:         ^cons.Cons,
	dex:          ^binary.Bin_Dex,
	// Leave out private fields and methods
	only_exports: bool,
}

// Prints the text with the format and frees it.
@(private = "file")
print_owned :: proc "contextless" (printer: Dex_Printer, format, text: cstring) {
	cons.rz_cons_printf(printer.cons, format, text)
	util.free(rawptr(text))
}

@(private = "file")
print_type :: proc "contextless" (printer: Dex_Printer, format: cstring, type_id: u16) {
	print_owned(printer, format, binary.rz_bin_dex_resolve_type_id_by_idx(printer.dex, u32(type_id)))
}

// Returns the names of the flags in upper case.
@(private = "file")
access_flags_text :: proc "contextless" (access_flags: u32) -> cstring {
	text := binary.rz_bin_dex_access_flags_readable(access_flags)
	if text == nil {
		return util.rz_str_dup("")
	}
	for bytes := ([^]u8)(text); bytes[0] != 0; bytes = bytes[1:] {
		if 'a' <= bytes[0] && bytes[0] <= 'z' {
			bytes[0] -= 'a' - 'A'
		}
	}
	return text
}

@(private = "file")
print_member_access :: proc "contextless" (printer: Dex_Printer, access_flags: u64) {
	text := access_flags_text(u32(access_flags))
	cons.rz_cons_printf(printer.cons, "      access        : 0x%04llx (%s)\n", access_flags, text_or_empty(text))
	util.free(rawptr(text))
}

@(private = "file")
print_encoded_field :: proc "contextless" (printer: Dex_Printer, index: u32, encoded: ^binary.Dex_Encoded_Field) {
	dex := printer.dex
	if encoded.field_idx >= u64(dex.field_ids_size) {
		cons.rz_cons_printf(printer.cons, "    #%-14u: unknown id %llu\n", index, encoded.field_idx)
		return
	}
	field := (^binary.Dex_Field_Id)(util.pointers(dex.field_ids)[encoded.field_idx])
	cons.rz_cons_printf(printer.cons, "    #%-14u: ", index)
	print_type(printer, "(in %s)\n", field.class_idx)
	print_owned(printer, "      name          : '%s'\n", binary.rz_bin_dex_resolve_string_by_idx(dex, field.name_idx))
	print_type(printer, "      type          : '%s'\n", field.type_idx)
	print_member_access(printer, encoded.access_flags)
}

@(private = "file")
print_encoded_method :: proc "contextless" (printer: Dex_Printer, index: u32, encoded: ^binary.Dex_Encoded_Method) {
	dex := printer.dex
	if encoded.method_idx >= u64(dex.method_ids_size) {
		cons.rz_cons_printf(printer.cons, "    #%-14u: unknown id %llu\n", index, encoded.method_idx)
		return
	}
	method := (^binary.Dex_Method_Id)(util.pointers(dex.method_ids)[encoded.method_idx])
	cons.rz_cons_printf(printer.cons, "    #%-14u: ", index)
	print_type(printer, "(in %s)\n", method.class_idx)
	print_owned(printer, "      name          : '%s'\n", binary.rz_bin_dex_resolve_string_by_idx(dex, method.name_idx))
	print_owned(
		printer,
		"      type          : '%s'\n",
		binary.rz_bin_dex_resolve_proto_by_idx(dex, u32(method.proto_idx)),
	)
	print_member_access(printer, encoded.access_flags)
	cons.rz_cons_printf(printer.cons, "      method_idx    : %llu\n", encoded.method_idx)
	code := cstring("none") if encoded.code_offset >= binary.DEX_RELOC_ADDRESS else cstring("available")
	cons.rz_cons_printf(printer.cons, "      code          : (%s)\n", code)
}

@(private = "file")
print_fields :: proc "contextless" (printer: Dex_Printer, title: cstring, fields: ^util.List) {
	cons.rz_cons_printf(printer.cons, "  %s\n", title)
	if fields == nil {
		return
	}
	index: u32
	for node := fields.head; node != nil; node = node.next {
		field := (^binary.Dex_Encoded_Field)(node.val)
		if !printer.only_exports || field.access_flags & EXPORTED_ACCESS != 0 {
			print_encoded_field(printer, index, field)
		}
		index += 1
	}
}

@(private = "file")
print_methods :: proc "contextless" (printer: Dex_Printer, title: cstring, methods: ^util.List) {
	cons.rz_cons_printf(printer.cons, "  %s\n", title)
	if methods == nil {
		return
	}
	index: u32
	for node := methods.head; node != nil; node = node.next {
		method := (^binary.Dex_Encoded_Method)(node.val)
		if !printer.only_exports || method.access_flags & EXPORTED_ACCESS != 0 {
			print_encoded_method(printer, index, method)
		}
		index += 1
	}
}

@(private = "file")
print_class_header :: proc "contextless" (console: ^cons.Cons, index: u32, class: ^binary.Dex_Class_Def) {
	print_offset :: proc "contextless" (console: ^cons.Cons, title: cstring, offset: u32) {
		cons.rz_cons_printf(console, "%-20s: %u (0x%06x)\n", title, offset, offset)
	}
	print_length :: proc "contextless" (console: ^cons.Cons, title: cstring, list: ^util.List) {
		cons.rz_cons_printf(console, "%-20s: %u\n", title, list.length if list != nil else 0)
	}
	cons.rz_cons_printf(console, "Class #%u header:\n", index)
	cons.rz_cons_printf(console, "offset              : 0x%llx\n", class.offset)
	cons.rz_cons_printf(console, "class_idx           : %u\n", u32(class.class_idx))
	cons.rz_cons_printf(console, "access_flags        : %u (0x%04x)\n", class.access_flags, class.access_flags)
	cons.rz_cons_printf(console, "superclass_idx      : %u\n", u32(class.superclass_idx))
	print_offset(console, "interfaces_off", class.interfaces_offset)
	cons.rz_cons_printf(console, "source_file_idx     : %u\n", class.source_file_idx)
	print_offset(console, "annotations_off", class.annotations_offset)
	print_offset(console, "class_data_off", class.class_data_offset)
	print_offset(console, "static_values_offset", class.static_values_offset)
	print_length(console, "static_fields_size", class.static_fields)
	print_length(console, "instance_fields_size", class.instance_fields)
	print_length(console, "direct_methods_size", class.direct_methods)
	print_length(console, "virtual_methods_size", class.virtual_methods)
	cons.rz_cons_printf(console, "\n")
}

@(private = "file")
print_class_members :: proc "contextless" (printer: Dex_Printer, index: u32, class: ^binary.Dex_Class_Def) {
	cons.rz_cons_printf(printer.cons, "Class #%-13u-\n", index)
	print_type(printer, "  Class descriptor  : '%s'\n", class.class_idx)
	access := access_flags_text(class.access_flags)
	cons.rz_cons_printf(
		printer.cons,
		"  Access flags      : 0x%04x (%s)\n",
		class.access_flags,
		text_or_empty(access),
	)
	util.free(rawptr(access))
	print_type(printer, "  Superclass        : '%s'\n", class.superclass_idx)
	cons.rz_cons_printf(printer.cons, "  Interfaces        -\n")
	for interface, i in class.interfaces[:class.n_interfaces] {
		cons.rz_cons_printf(printer.cons, "    #%-15u: ", u32(i))
		print_type(printer, "'%s'\n", interface)
	}
	print_fields(printer, "Static fields     -", class.static_fields)
	print_fields(printer, "Instance fields   -", class.instance_fields)
	print_methods(printer, "Direct methods    -", class.direct_methods)
	print_methods(printer, "Virtual methods   -", class.virtual_methods)
}

// Prints the header like dexdump.
@(private = "file")
print_dex_header :: proc "contextless" (console: ^cons.Cons, dex: ^binary.Bin_Dex) {
	print_table :: proc "contextless" (console: ^cons.Cons, title: cstring, size, offset: u32) {
		cons.rz_cons_printf(console, "%s_size%*s: %u\n", title, c.int(15 - len(title)), cstring(""), size)
		cons.rz_cons_printf(console, "%s_off%*s: %u (0x%06x)\n", title, c.int(16 - len(title)), cstring(""), offset, offset)
	}
	cons.rz_cons_printf(console, "DEX file header:\n")
	version := binary.rz_bin_dex_version(dex)
	cons.rz_cons_printf(console, "version             : %s\n", version)
	util.free(rawptr(version))
	cons.rz_cons_printf(console, "checksum            : %08x\n", dex.checksum)
	cons.rz_cons_printf(
		console,
		"signature           : %02x%02x...%02x%02x\n",
		c.int(dex.signature[0]),
		c.int(dex.signature[1]),
		c.int(dex.signature[18]),
		c.int(dex.signature[19]),
	)
	cons.rz_cons_printf(console, "file_size           : %u\n", dex.file_size)
	cons.rz_cons_printf(console, "header_size         : %u\n", dex.header_size)
	print_table(console, "link", dex.link_size, dex.link_offset)
	print_table(console, "string_ids", dex.string_ids_size, dex.string_ids_offset)
	print_table(console, "type_ids", dex.type_ids_size, dex.type_ids_offset)
	print_table(console, "proto_ids", dex.proto_ids_size, dex.proto_ids_offset)
	print_table(console, "field_ids", dex.field_ids_size, dex.field_ids_offset)
	print_table(console, "method_ids", dex.method_ids_size, dex.method_ids_offset)
	print_table(console, "class_defs", dex.class_defs_size, dex.class_defs_offset)
	print_table(console, "data", dex.data_size, dex.data_offset)
	cons.rz_cons_printf(console, "\n")
}

@(private = "file")
dexs_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status {
	if argc != 1 {
		return .Wrong_Args
	}
	dex := (^binary.Bin_Dex)(loaded_object_of_plugin(core, "dex"))
	if dex == nil {
		return .Error
	}
	print_dex_header(core.cons, dex)
	printer := Dex_Printer{core.cons, dex, false}
	for class, i in util.pointers(dex.class_defs) {
		print_class_header(core.cons, u32(i), (^binary.Dex_Class_Def)(class))
		print_class_members(printer, u32(i), (^binary.Dex_Class_Def)(class))
	}
	return .Ok
}

@(private = "file")
dexe_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status {
	if argc != 1 {
		return .Wrong_Args
	}
	dex := (^binary.Bin_Dex)(loaded_object_of_plugin(core, "dex"))
	if dex == nil {
		return .Error
	}
	printer := Dex_Printer{core.cons, dex, true}
	for element, i in util.pointers(dex.class_defs) {
		class := (^binary.Dex_Class_Def)(element)
		if class.access_flags & binary.ACCESS_FLAG_PUBLIC != 0 {
			print_class_members(printer, u32(i), class)
		}
	}
	return .Ok
}

@(private = "file")
dex_help := Descriptor_Help {
	summary = "Core plugin to visualize dex class information",
}

@(private = "file")
dexs_help := Descriptor_Help {
	summary = "prints the dex structure",
}

@(private = "file")
dexe_help := Descriptor_Help {
	summary = "prints the dex exported methods",
}

@(private = "file")
dex_init :: proc "c" (core: ^Core, user: ^rawptr) -> c.bool {
	state := new_command_plugin_state(core, "dex", &dex_help)
	if state == nil {
		return false
	}
	// A constant cannot have the address of a variable
	dexs_help.args = raw_data(&no_arguments)
	dexe_help.args = raw_data(&no_arguments)
	MODES :: c.int(Output_Mode.Standard)
	dexs := rz_cmd_desc_argv_state_new(core.rcmd, state.group, "dexs", MODES, dexs_handler, &dexs_help)
	_ = util.precondition(dexs != nil)
	dexe := rz_cmd_desc_argv_state_new(core.rcmd, state.group, "dexe", MODES, dexe_handler, &dexe_help)
	_ = util.precondition(dexe != nil)
	user^ = state
	return true
}

@(export)
rz_core_plugin_dex: Core_Plugin = {
	name    = "dex",
	desc    = "Suite of dex commands, type `dex` for more info",
	license = "LGPL-3.0-only",
	author  = "deroad",
	version = "1.0",
	init    = dex_init,
	fini    = command_plugin_fini,
}
