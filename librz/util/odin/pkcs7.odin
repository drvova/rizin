// SPDX-FileCopyrightText: 2017-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_asn1_object_parse :: proc(buffer: [^]u8, length: u32) -> ^Der_Object ---
	rz_asn1_object_free :: proc(object: ^Der_Object) ---
	rz_asn1_binary_free :: proc(binary: ^Der_Binary) ---
	rz_asn1_string_free :: proc(text: ^Der_String) ---
	rz_asn1_stringify_bytes :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_asn1_stringify_integer :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_str_startswith :: proc(text, needle: cstring) -> c.bool ---
	rz_structured_data_new_map :: proc() -> ^Der_Structure ---
	rz_structured_data_map_add_map :: proc(parent: ^Der_Structure, key: cstring) -> ^Der_Structure ---
	rz_structured_data_map_add_array :: proc(parent: ^Der_Structure, key: cstring) -> ^Der_Structure ---
	rz_structured_data_map_add_signed :: proc(parent: ^Der_Structure, key: cstring, value: i64) -> c.bool ---
	rz_structured_data_map_add_string :: proc(parent: ^Der_Structure, key, value: cstring) -> c.bool ---
	rz_structured_data_array_add :: proc(parent, child: ^Der_Structure) -> c.bool ---
	rz_structured_data_array_add_map :: proc(parent: ^Der_Structure) -> ^Der_Structure ---
}

// Mirrors the list types in rz_pkcs7.h, which only differ in the element. An
// element is nil if it could not be parsed.
Pkcs7_List :: struct($T: typeid) {
	length:   u32,
	elements: [^]^T,
}

// Mirrors RzPKCS7ContentInfo in rz_pkcs7.h, as the other Pkcs7 types do.
Pkcs7_Content_Info :: struct {
	content_type: ^Der_String,
	content:      ^Der_Binary,
}

Pkcs7_Issuer_And_Serial_Number :: struct {
	issuer:        X509_Name,
	serial_number: ^Der_Binary,
}

Pkcs7_Attribute :: struct {
	oid:  ^Der_String,
	data: ^Der_Binary,
}

Pkcs7_Signer_Info :: struct {
	version:                     u32,
	issuer_and_serial_number:    Pkcs7_Issuer_And_Serial_Number,
	digest_algorithm:            X509_Algorithm_Identifier,
	authenticated_attributes:    Pkcs7_List(Pkcs7_Attribute),
	digest_encryption_algorithm: X509_Algorithm_Identifier,
	encrypted_digest:            ^Der_Binary,
	unauthenticated_attributes:  Pkcs7_List(Pkcs7_Attribute),
}

Pkcs7_Signed_Data :: struct {
	version:           u32,
	digest_algorithms: Pkcs7_List(X509_Algorithm_Identifier),
	content_info:      Pkcs7_Content_Info,
	certificates:      Pkcs7_List(X509_Certificate),
	crls:              Pkcs7_List(X509_Revocation_List),
	signer_infos:      Pkcs7_List(Pkcs7_Signer_Info),
}

// Mirrors RzCMS.
Pkcs7_Cms :: struct {
	content_type: ^Der_String,
	signed_data:  Pkcs7_Signed_Data,
}

// Mirrors RzSpcAttributeTypeAndOptionalValue.
Spc_Attribute :: struct {
	type: ^Der_String,
	data: ^Der_Binary,
}

// Mirrors RzSpcDigestInfo.
Spc_Digest_Info :: struct {
	digest_algorithm: X509_Algorithm_Identifier,
	digest:           ^Der_Binary,
}

// Mirrors RzSpcIndirectDataContent.
Spc_Indirect_Data_Content :: struct {
	data:           Spc_Attribute,
	message_digest: Spc_Digest_Info,
}

// test_pkcs7_layout checks the C side of the same layouts.
when size_of(rawptr) == 8 {
	#assert(offset_of(Pkcs7_List(Pkcs7_Attribute), elements) == 8)
	#assert(size_of(Pkcs7_List(Pkcs7_Attribute)) == 16)
	#assert(offset_of(Pkcs7_Attribute, data) == 8)
	#assert(offset_of(Pkcs7_Signer_Info, issuer_and_serial_number) == 8)
	#assert(offset_of(Pkcs7_Issuer_And_Serial_Number, serial_number) == 24)
	#assert(offset_of(Pkcs7_Signer_Info, digest_algorithm) == 40)
	#assert(offset_of(Pkcs7_Signer_Info, authenticated_attributes) == 56)
	#assert(offset_of(Pkcs7_Signer_Info, digest_encryption_algorithm) == 72)
	#assert(offset_of(Pkcs7_Signer_Info, encrypted_digest) == 88)
	#assert(offset_of(Pkcs7_Signer_Info, unauthenticated_attributes) == 96)
	#assert(size_of(Pkcs7_Signer_Info) == 112)
	#assert(offset_of(Pkcs7_Signed_Data, digest_algorithms) == 8)
	#assert(offset_of(Pkcs7_Signed_Data, content_info) == 24)
	#assert(offset_of(Pkcs7_Content_Info, content) == 8)
	#assert(offset_of(Pkcs7_Signed_Data, certificates) == 40)
	#assert(offset_of(Pkcs7_Signed_Data, crls) == 56)
	#assert(offset_of(Pkcs7_Signed_Data, signer_infos) == 72)
	#assert(offset_of(Pkcs7_Cms, signed_data) == 8)
	#assert(size_of(Pkcs7_Cms) == 96)
	#assert(offset_of(Spc_Attribute, data) == 8)
	#assert(offset_of(Spc_Indirect_Data_Content, message_digest) == 16)
	#assert(offset_of(Spc_Digest_Info, digest) == 16)
	#assert(size_of(Spc_Indirect_Data_Content) == 40)
}

// Fill list, which must be zeroed, with an element for each child of object.
// Returns false if no child was parsed.
@(private = "file")
parse_list :: proc "contextless" (
	list: ^Pkcs7_List($T),
	object: ^Der_Object,
	parse: proc "c" (object: ^Der_Object) -> ^T,
) -> bool {
	children := der_children(object)
	if len(children) == 0 {
		return false
	}
	list.elements = der_allocate_array(T, len(children))
	if list.elements == nil {
		return false
	}
	list.length = u32(len(children))
	for child, i in children {
		list.elements[i] = parse(child)
	}
	return true
}

@(private = "file")
free_list :: proc "contextless" (list: Pkcs7_List($T), release: proc "c" (element: ^T)) {
	if list.elements == nil {
		return
	}
	for element in list.elements[:list.length] {
		release(element)
	}
	free(list.elements)
}

// The result has no content if object is invalid.
@(private = "file")
parse_algorithm :: proc "c" (object: ^Der_Object) -> ^X509_Algorithm_Identifier {
	identifier := der_allocate(X509_Algorithm_Identifier)
	if identifier != nil {
		rz_x509_algorithmidentifier_parse(identifier, object)
	}
	return identifier
}

@(private = "file")
free_algorithm :: proc "c" (identifier: ^X509_Algorithm_Identifier) {
	rz_x509_algorithmidentifier_fini(identifier)
	free(identifier)
}

@(private = "file")
parse_attribute :: proc "c" (object: ^Der_Object) -> ^Pkcs7_Attribute {
	fields := der_children(object)
	if len(fields) < 1 {
		return nil
	}
	attribute := der_allocate(Pkcs7_Attribute)
	if attribute == nil {
		return nil
	}
	attribute.oid = der_oid(fields[0])
	if len(fields) == 2 {
		attribute.data = der_binary(fields[1])
	}
	return attribute
}

@(private = "file")
free_attribute :: proc "c" (attribute: ^Pkcs7_Attribute) {
	if attribute != nil {
		rz_asn1_string_free(attribute.oid)
		rz_asn1_binary_free(attribute.data)
		free(attribute)
	}
}

// The result has no content if object is invalid.
@(private = "file")
parse_signer_info :: proc "c" (object: ^Der_Object) -> ^Pkcs7_Signer_Info {
	MANDATORY_FIELDS :: 5

	info := der_allocate(Pkcs7_Signer_Info)
	fields := der_children(object)
	if info == nil || len(fields) < MANDATORY_FIELDS {
		return info
	}
	info.version = u32(fields[0].sector[0])
	if signer := der_children(fields[1]); len(signer) == 2 {
		rz_x509_name_parse(&info.issuer_and_serial_number.issuer, signer[0])
		info.issuer_and_serial_number.serial_number = der_binary(signer[1])
	}
	rz_x509_algorithmidentifier_parse(&info.digest_algorithm, fields[2])

	rest := fields[3:]
	if der_is_context(rest[0], 0) {
		parse_list(&info.authenticated_attributes, rest[0], parse_attribute)
		rest = rest[1:]
	}
	rz_x509_algorithmidentifier_parse(&info.digest_encryption_algorithm, rest[0])
	if len(rest) > 1 {
		info.encrypted_digest = der_binary(rest[1])
	}
	if len(rest) > 2 && der_is_context(rest[2], 1) {
		parse_list(&info.unauthenticated_attributes, rest[2], parse_attribute)
	}
	return info
}

@(private = "file")
free_signer_info :: proc "c" (info: ^Pkcs7_Signer_Info) {
	if info == nil {
		return
	}
	rz_x509_name_fini(&info.issuer_and_serial_number.issuer)
	rz_asn1_binary_free(info.issuer_and_serial_number.serial_number)
	rz_x509_algorithmidentifier_fini(&info.digest_algorithm)
	free_list(info.authenticated_attributes, free_attribute)
	rz_x509_algorithmidentifier_fini(&info.digest_encryption_algorithm)
	rz_asn1_binary_free(info.encrypted_digest)
	free_list(info.unauthenticated_attributes, free_attribute)
	free(info)
}

@(private = "file")
parse_signed_data :: proc "contextless" (data: ^Pkcs7_Signed_Data, object: ^Der_Object) {
	MANDATORY_FIELDS :: 4

	fields := der_children(object)
	if len(fields) < MANDATORY_FIELDS {
		return
	}
	data.version = u32(fields[0].sector[0])
	parse_list(&data.digest_algorithms, fields[1], parse_algorithm)
	if content := der_children(fields[2]); len(content) > 0 && content[0] != nil {
		data.content_info.content_type = der_oid(content[0])
		if len(content) > 1 {
			data.content_info.content = der_binary(content[1])
		}
	}

	rest := fields[3:]
	if der_is_context(rest[0], 0) {
		if parse_list(&data.certificates, rest[0], rz_x509_certificate_parse) {
			// Parsing a certificate has freed its object.
			for &certificate in der_children(rest[0]) {
				certificate = nil
			}
		}
		rest = rest[1:]
	}
	if len(rest) > 0 && der_is_context(rest[0], 1) {
		parse_list(&data.crls, rest[0], rz_x509_crl_parse)
		rest = rest[1:]
	}
	if len(rest) > 0 {
		parse_list(&data.signer_infos, rest[0], parse_signer_info)
	}
}

// Parse a Cryptographic Message Syntax (CMS) message. Returns nil if it has no
// content type or no content, but tolerates malformed content.
@(export)
rz_pkcs7_cms_parse :: proc "c" (buffer: [^]u8, length: u32) -> ^Pkcs7_Cms {
	if buffer == nil || length == 0 {
		return nil
	}
	object := rz_asn1_object_parse(buffer, length)
	defer rz_asn1_object_free(object)
	fields := der_children(object)
	if len(fields) < 2 || fields[0] == nil {
		return nil
	}
	content := der_children(fields[1])
	if len(content) < 1 {
		return nil
	}
	cms := der_allocate(Pkcs7_Cms)
	if cms == nil {
		return nil
	}
	cms.content_type = der_oid(fields[0])
	if cms.content_type == nil {
		free(cms)
		return nil
	}
	parse_signed_data(&cms.signed_data, content[0])
	return cms
}

@(export)
rz_pkcs7_cms_free :: proc "c" (cms: ^Pkcs7_Cms) {
	if cms == nil {
		return
	}
	rz_asn1_string_free(cms.content_type)
	data := &cms.signed_data
	free_list(data.digest_algorithms, free_algorithm)
	rz_asn1_string_free(data.content_info.content_type)
	rz_asn1_binary_free(data.content_info.content)
	free_list(data.certificates, rz_x509_certificate_free)
	free_list(data.crls, rz_x509_crl_free)
	free_list(data.signer_infos, free_signer_info)
	free(cms)
}

@(private = "file")
add_attributes :: proc "contextless" (parent: ^Der_Structure, key: cstring, attributes: Pkcs7_List(Pkcs7_Attribute)) {
	if attributes.length == 0 {
		return
	}
	array := rz_structured_data_map_add_array(parent, key)
	for i in 0 ..< attributes.length {
		attribute := attributes.elements[i]
		if attribute == nil || attribute.oid == nil {
			continue
		}
		entry := rz_structured_data_array_add_map(array)
		if attribute.data == nil {
			rz_structured_data_map_add_string(entry, attribute.oid.string, "")
		} else {
			der_add_binary(entry, attribute.oid.string, attribute.data, rz_asn1_stringify_bytes)
		}
	}
}

@(private = "file")
signer_info_to_structure :: proc "contextless" (info: ^Pkcs7_Signer_Info) -> ^Der_Structure {
	if info == nil {
		return nil
	}
	root := rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	// Unlike the version of the signed data, this one is shown incremented.
	rz_structured_data_map_add_signed(root, "version", i64(info.version + 1))
	signer := &info.issuer_and_serial_number
	rz_x509_name_to_structure(rz_structured_data_map_add_array(root, "issuer"), &signer.issuer)
	if signer.serial_number != nil {
		serial := rz_asn1_stringify_integer(signer.serial_number.binary, signer.serial_number.length)
		rz_structured_data_map_add_string(root, "serialNumber", serial.string if serial != nil else "")
		rz_asn1_string_free(serial)
	}
	rz_x509_algorithmidentifier_to_structure(
		rz_structured_data_map_add_map(root, "digestAlgorithm"),
		&info.digest_algorithm,
	)
	add_attributes(root, "authenticatedAttributes", info.authenticated_attributes)
	rz_x509_algorithmidentifier_to_structure(
		rz_structured_data_map_add_map(root, "digestEncryptionAlgorithm"),
		&info.digest_encryption_algorithm,
	)
	der_add_binary(root, "encryptedDigest", info.encrypted_digest, rz_asn1_stringify_bytes)
	add_attributes(root, "unauthenticatedAttributes", info.unauthenticated_attributes)
	return root
}

// Add an array with the elements of list which can be converted.
@(private = "file")
add_list :: proc "contextless" (
	parent: ^Der_Structure,
	key: cstring,
	list: Pkcs7_List($T),
	convert: proc "contextless" (element: ^T) -> ^Der_Structure,
) {
	if list.elements == nil || list.length == 0 {
		return
	}
	array := rz_structured_data_map_add_array(parent, key)
	for i in 0 ..< list.length {
		if structure := convert(list.elements[i]); structure != nil {
			rz_structured_data_array_add(array, structure)
		}
	}
}

@(export)
rz_pkcs7_cms_to_structure :: proc "c" (cms: ^Pkcs7_Cms) -> ^Der_Structure {
	if cms == nil {
		return nil
	}
	root := rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	data := &cms.signed_data
	parent := rz_structured_data_map_add_map(root, "signedData")
	rz_structured_data_map_add_signed(parent, "version", i64(data.version))
	add_list(
		parent,
		"digestAlgorithms",
		data.digest_algorithms,
		proc "contextless" (identifier: ^X509_Algorithm_Identifier) -> ^Der_Structure {
			if identifier == nil {
				return nil
			}
			structure := rz_structured_data_new_map()
			if structure != nil {
				rz_x509_algorithmidentifier_to_structure(structure, identifier)
			}
			return structure
		},
	)
	add_list(
		parent,
		"certificates",
		data.certificates,
		proc "contextless" (certificate: ^X509_Certificate) -> ^Der_Structure {
			return rz_x509_certificate_to_structure(certificate)
		},
	)
	add_list(
		parent,
		"crls",
		data.crls,
		proc "contextless" (list: ^X509_Revocation_List) -> ^Der_Structure {
			return rz_x509_crl_to_structure(list)
		},
	)
	add_list(parent, "signerInfos", data.signer_infos, signer_info_to_structure)
	return root
}

// Parse the content of an Authenticode signature. Returns nil if cms has
// another or invalid content.
@(export)
rz_pkcs7_spcinfo_parse :: proc "c" (cms: ^Pkcs7_Cms) -> ^Spc_Indirect_Data_Content {
	if !precondition(cms != nil) {
		return nil
	}
	info := &cms.signed_data.content_info
	if info.content_type != nil && !rz_str_startswith(info.content_type.string, "spcIndirectDataContext") {
		return nil
	}
	if info.content == nil {
		return nil
	}
	object := rz_asn1_object_parse(info.content.binary, info.content.length)
	defer rz_asn1_object_free(object)
	fields := der_children(object)
	if len(fields) < 2 {
		return nil
	}
	attribute := der_children(fields[0])
	digest := der_children(fields[1])
	if len(attribute) < 1 || len(digest) < 2 || digest[0] == nil || digest[1] == nil {
		return nil
	}

	spc := der_allocate(Spc_Indirect_Data_Content)
	if spc == nil {
		return nil
	}
	spc.data.type = der_oid(attribute[0])
	if spc.data.type == nil ||
	   !rz_x509_algorithmidentifier_parse(&spc.message_digest.digest_algorithm, digest[0]) {
		rz_pkcs7_spcinfo_free(spc)
		return nil
	}
	if len(attribute) > 1 {
		spc.data.data = der_binary(attribute[1])
	}
	spc.message_digest.digest = der_binary(digest[1])
	return spc
}

@(export)
rz_pkcs7_spcinfo_free :: proc "c" (spc: ^Spc_Indirect_Data_Content) {
	if spc == nil {
		return
	}
	rz_asn1_string_free(spc.data.type)
	rz_asn1_binary_free(spc.data.data)
	rz_x509_algorithmidentifier_fini(&spc.message_digest.digest_algorithm)
	rz_asn1_binary_free(spc.message_digest.digest)
	free(spc)
}

@(export)
rz_pkcs7_spcinfo_to_structure :: proc "c" (spc: ^Spc_Indirect_Data_Content) -> ^Der_Structure {
	if spc == nil {
		return nil
	}
	root := rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	attribute := rz_structured_data_map_add_map(root, "spcAttribute")
	der_add_text(attribute, "type", spc.data.type)
	der_add_binary(attribute, "data", spc.data.data, der_stringify_readable)

	message_digest := rz_structured_data_map_add_map(root, "messageDigest")
	rz_x509_algorithmidentifier_to_structure(
		rz_structured_data_map_add_map(message_digest, "digestAlgorithm"),
		&spc.message_digest.digest_algorithm,
	)
	der_add_binary(message_digest, "digest", spc.message_digest.digest, rz_asn1_stringify_bytes)
	return root
}
