// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the block as an encoded object: ASN.1 and what is stored in it, protobuf, Android XML.
package rz_core

import "core:c"
import util "rz:util/odin"

@(private = "file")
report_malformed :: proc "contextless" () -> Command_Status {
	report_error(
		"core: Malformed object: did you supply enough data?\ntry to change the block size (see b? or @!<size>)\n",
	)
	return .Error
}

@(private = "file")
print_decoded :: proc "contextless" (core: ^Core, text: [^]u8) -> Command_Status {
	return print_owned_text(core, text) if text != nil else report_malformed()
}

// Releases the data. They are nil if the conversion of the object failed.
@(private = "file")
print_structure :: proc "contextless" (
	core: ^Core,
	data: ^util.Structured_Data,
	name: cstring,
	state: ^Command_Output,
) -> Command_Status {
	if data == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: failed to create RzStructuredData from %s data.\n",
			name,
		)
		return .Error
	}
	defer util.rz_structured_data_free(data)
	if state.mode == .Json {
		util.rz_structured_data_to_pj(data, state.d.pj)
	} else {
		print_owned_line(core, util.rz_structured_data_to_yaml(data))
	}
	return .Ok
}

rz_cmd_print_asn1_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	object := util.rz_asn1_object_parse(loaded_block(core), core.blocksize)
	if object == nil {
		return report_malformed()
	}
	defer util.rz_asn1_object_free(object)
	return print_owned_text(core, util.rz_asn1_to_string(object))
}

rz_cmd_print_asn1_structure_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	object := util.rz_asn1_object_parse(loaded_block(core), core.blocksize)
	if object == nil {
		return report_malformed()
	}
	defer util.rz_asn1_object_free(object)
	return print_structure(core, util.rz_asn1_to_structure(object, state.mode == .Quiet), "ASN1", state)
}

rz_cmd_print_pkcs7_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	message := util.rz_pkcs7_cms_parse(loaded_block(core), core.blocksize)
	if message == nil {
		return report_malformed()
	}
	defer util.rz_pkcs7_cms_free(message)
	return print_structure(core, util.rz_pkcs7_cms_to_structure(message), "CMS", state)
}

rz_cmd_print_x509_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	certificate := util.rz_x509_certificate_parse2(loaded_block(core), core.blocksize)
	if certificate == nil {
		return report_malformed()
	}
	defer util.rz_x509_certificate_free(certificate)
	return print_structure(core, util.rz_x509_certificate_to_structure(certificate), "x509", state)
}

rz_cmd_print_pkcs8_pkey_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	key := util.rz_pkcs8_private_key_info_parse(loaded_block(core), core.blocksize)
	if key == nil {
		return report_malformed()
	}
	defer util.rz_pkcs8_private_key_info_free(key)
	return print_structure(core, util.rz_pkcs8_private_key_info_to_structure(key), "PrivateKeyInfo", state)
}

rz_cmd_print_protobuf_standard_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_decoded(core, util.rz_protobuf_decode(loaded_block(core), u64(core.blocksize), false))
}

rz_cmd_print_protobuf_verbose_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_decoded(core, util.rz_protobuf_decode(loaded_block(core), u64(core.blocksize), true))
}

rz_cmd_print_axml_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_decoded(core, util.rz_axml_decode(loaded_block(core), u64(core.blocksize)))
}
