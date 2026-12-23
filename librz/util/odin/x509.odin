// SPDX-FileCopyrightText: 2017-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_asn1_object_parse :: proc(buffer: [^]u8, length: u32) -> ^Der_Object ---
	rz_asn1_object_free :: proc(object: ^Der_Object) ---
	rz_asn1_to_structure :: proc(object: ^Der_Object, simplified: c.bool) -> ^Der_Structure ---
	rz_asn1_binary_parse :: proc(buffer: [^]u8, length: u32) -> ^Der_Binary ---
	rz_asn1_binary_free :: proc(binary: ^Der_Binary) ---
	rz_asn1_string_free :: proc(text: ^Der_String) ---
	rz_asn1_stringify_bytes :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_asn1_stringify_integer :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_asn1_stringify_oid :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_asn1_stringify_string :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_asn1_stringify_time :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_asn1_stringify_utctime :: proc(buffer: [^]u8, length: u32) -> ^Der_String ---
	rz_str_is_printable_limited :: proc(text: cstring, size: c.size_t) -> c.bool ---
	rz_structured_data_new_map :: proc() -> ^Der_Structure ---
	rz_structured_data_map_add :: proc(parent: ^Der_Structure, key: cstring, child: ^Der_Structure) -> c.bool ---
	rz_structured_data_map_add_map :: proc(parent: ^Der_Structure, key: cstring) -> ^Der_Structure ---
	rz_structured_data_map_add_array :: proc(parent: ^Der_Structure, key: cstring) -> ^Der_Structure ---
	rz_structured_data_map_add_boolean :: proc(parent: ^Der_Structure, key: cstring, value: c.bool) -> c.bool ---
	rz_structured_data_map_add_signed :: proc(parent: ^Der_Structure, key: cstring, value: i64) -> c.bool ---
	rz_structured_data_map_add_string :: proc(parent: ^Der_Structure, key, value: cstring) -> c.bool ---
	rz_structured_data_array_add_map :: proc(parent: ^Der_Structure) -> ^Der_Structure ---
}

// The values of RZ_ASN1_CLASS_* in rz_asn1.h.
Der_Class :: enum u8 {
	Universal   = 0x00,
	Application = 0x40,
	Context     = 0x80,
	Private     = 0xc0,
}

// The values of RZ_ASN1_FORM_* in rz_asn1.h.
Der_Form :: enum u8 {
	Primitive   = 0x00,
	Constructed = 0x20,
}

// The values of RZ_ASN1_TAG_* in rz_asn1.h, limited to the tags used here. The
// tag of an object can have any value up to 0x1f, also depending on its class.
Der_Tag :: enum u8 {
	Boolean          = 0x01,
	Integer          = 0x02,
	Bit_String       = 0x03,
	Octet_String     = 0x04,
	Oid              = 0x06,
	Sequence         = 0x10,
	Set              = 0x11,
	Utc_Time         = 0x17,
	Generalized_Time = 0x18,
}

// Mirrors RzASN1String in rz_asn1.h.
Der_String :: struct {
	length:    u32,
	string:    cstring,
	allocated: c.bool,
}

// Mirrors RzASN1List in rz_asn1.h.
Der_List :: struct {
	length:  u32,
	objects: [^]^Der_Object,
}

// Mirrors RzASN1Binary in rz_asn1.h.
Der_Binary :: struct {
	length: u32,
	binary: [^]u8,
}

// Mirrors RzASN1Object in rz_asn1.h. The sector points into the parsed buffer.
Der_Object :: struct {
	class:      Der_Class,
	form:       Der_Form,
	tag:        Der_Tag,
	sector:     [^]u8,
	length:     u32,
	offset:     u64,
	total_size: u64,
	list:       Der_List,
}

// The opaque RzStructuredData.
Der_Structure :: struct {}

// Mirrors RzX509Validity in rz_x509.h, as the other X509 types do.
X509_Validity :: struct {
	not_before: ^Der_String,
	not_after:  ^Der_String,
}

X509_Name :: struct {
	length: u32,
	oids:   [^]^Der_String,
	names:  [^]^Der_String,
}

X509_Algorithm_Identifier :: struct {
	algorithm:  ^Der_String,
	parameters: ^Der_Binary,
}

// The C names of exponent and module are swapped with regard to RFC 8017: the
// first one holds the modulus. Users see this in the output.
X509_Subject_Public_Key_Info :: struct {
	algorithm: X509_Algorithm_Identifier,
	key:       ^Der_Binary,
	exponent:  ^Der_Binary,
	module:    ^Der_Binary,
}

X509_Extension :: struct {
	id:       ^Der_String,
	critical: c.bool,
	value:    ^Der_Binary,
}

X509_Extensions :: struct {
	length:     u32,
	extensions: [^]^X509_Extension,
}

X509_Tbs_Certificate :: struct {
	version:                 u32,
	serial_number:           ^Der_String,
	signature:               X509_Algorithm_Identifier,
	issuer:                  X509_Name,
	validity:                X509_Validity,
	subject:                 X509_Name,
	subject_public_key_info: X509_Subject_Public_Key_Info,
	issuer_unique_id:        ^Der_Binary,
	subject_unique_id:       ^Der_Binary,
	extensions:              X509_Extensions,
}

X509_Certificate :: struct {
	tbs_certificate:      X509_Tbs_Certificate,
	algorithm_identifier: X509_Algorithm_Identifier,
	signature:            ^Der_Binary,
}

X509_Crl_Entry :: struct {
	user_certificate: ^Der_Binary,
	revocation_date:  ^Der_String,
}

X509_Revocation_List :: struct {
	signature:            X509_Algorithm_Identifier,
	issuer:               X509_Name,
	last_update:          ^Der_String,
	next_update:          ^Der_String,
	length:               u32,
	revoked_certificates: [^]^X509_Crl_Entry,
}

// test_x509_layout checks the C side of the same layouts.
when size_of(rawptr) == 8 {
	#assert(offset_of(Der_String, string) == 8)
	#assert(offset_of(Der_String, allocated) == 16)
	#assert(size_of(Der_String) == 24)
	#assert(offset_of(Der_Binary, binary) == 8)
	#assert(size_of(Der_Binary) == 16)
	#assert(offset_of(Der_Object, tag) == 2)
	#assert(offset_of(Der_Object, sector) == 8)
	#assert(offset_of(Der_Object, length) == 16)
	#assert(offset_of(Der_Object, offset) == 24)
	#assert(offset_of(Der_Object, total_size) == 32)
	#assert(offset_of(Der_Object, list) == 40)
	#assert(offset_of(Der_List, objects) == 8)
	#assert(size_of(Der_Object) == 56)

	#assert(offset_of(X509_Validity, not_after) == 8)
	#assert(offset_of(X509_Name, oids) == 8)
	#assert(offset_of(X509_Name, names) == 16)
	#assert(size_of(X509_Name) == 24)
	#assert(offset_of(X509_Algorithm_Identifier, parameters) == 8)
	#assert(size_of(X509_Algorithm_Identifier) == 16)
	#assert(offset_of(X509_Subject_Public_Key_Info, key) == 16)
	#assert(offset_of(X509_Subject_Public_Key_Info, exponent) == 24)
	#assert(offset_of(X509_Subject_Public_Key_Info, module) == 32)
	#assert(offset_of(X509_Extension, critical) == 8)
	#assert(offset_of(X509_Extension, value) == 16)
	#assert(size_of(X509_Extension) == 24)
	#assert(offset_of(X509_Extensions, extensions) == 8)
	#assert(offset_of(X509_Tbs_Certificate, serial_number) == 8)
	#assert(offset_of(X509_Tbs_Certificate, signature) == 16)
	#assert(offset_of(X509_Tbs_Certificate, issuer) == 32)
	#assert(offset_of(X509_Tbs_Certificate, validity) == 56)
	#assert(offset_of(X509_Tbs_Certificate, subject) == 72)
	#assert(offset_of(X509_Tbs_Certificate, subject_public_key_info) == 96)
	#assert(offset_of(X509_Tbs_Certificate, issuer_unique_id) == 136)
	#assert(offset_of(X509_Tbs_Certificate, subject_unique_id) == 144)
	#assert(offset_of(X509_Tbs_Certificate, extensions) == 152)
	#assert(offset_of(X509_Certificate, algorithm_identifier) == 168)
	#assert(offset_of(X509_Certificate, signature) == 184)
	#assert(size_of(X509_Certificate) == 192)
	#assert(offset_of(X509_Crl_Entry, revocation_date) == 8)
	#assert(size_of(X509_Crl_Entry) == 16)
	#assert(offset_of(X509_Revocation_List, issuer) == 16)
	#assert(offset_of(X509_Revocation_List, last_update) == 40)
	#assert(offset_of(X509_Revocation_List, next_update) == 48)
	#assert(offset_of(X509_Revocation_List, length) == 56)
	#assert(offset_of(X509_Revocation_List, revoked_certificates) == 64)
	#assert(size_of(X509_Revocation_List) == 72)
}

// The objects contained in object, which are none if it is nil.
der_children :: #force_inline proc "contextless" (object: ^Der_Object) -> []^Der_Object {
	if object == nil || object.list.objects == nil {
		return nil
	}
	return object.list.objects[:object.list.length]
}

der_is :: #force_inline proc "contextless" (object: ^Der_Object, class: Der_Class, tag: Der_Tag) -> bool {
	return object != nil && object.class == class && object.tag == tag
}

// An optional field, which is marked with [number] in the ASN.1 definition.
der_is_context :: #force_inline proc "contextless" (object: ^Der_Object, number: u8) -> bool {
	return der_is(object, .Context, Der_Tag(number))
}

// Copy the content of an object. Returns nil if there is none.
der_binary :: proc "contextless" (object: ^Der_Object) -> ^Der_Binary {
	return rz_asn1_binary_parse(object.sector, object.length) if object != nil else nil
}

// Decode the content of an object as OID, regardless of its tag.
der_oid :: proc "contextless" (object: ^Der_Object) -> ^Der_String {
	return rz_asn1_stringify_oid(object.sector, object.length) if object != nil else nil
}

der_allocate :: #force_inline proc "contextless" ($T: typeid) -> ^T {
	return cast(^T)calloc(1, size_of(T))
}

der_allocate_array :: #force_inline proc "contextless" ($T: typeid, count: int) -> [^]^T {
	return cast([^]^T)calloc(c.size_t(count), size_of(^T))
}

Der_Stringify :: proc "c" (buffer: [^]u8, length: u32) -> ^Der_String

// Printable contents are shown as they are, others as a hex dump.
der_stringify_readable :: proc "c" (buffer: [^]u8, length: u32) -> ^Der_String {
	if rz_str_is_printable_limited(cstring(buffer), c.size_t(length)) {
		return rz_asn1_stringify_string(buffer, length)
	}
	return rz_asn1_stringify_bytes(buffer, length)
}

// Add text to a map, unless it is nil.
der_add_text :: proc "contextless" (parent: ^Der_Structure, key: cstring, text: ^Der_String) {
	if text != nil {
		rz_structured_data_map_add_string(parent, key, text.string)
	}
}

// Add the content of binary to a map, unless there is none to show.
der_add_binary :: proc "contextless" (
	parent: ^Der_Structure,
	key: cstring,
	binary: ^Der_Binary,
	stringify: Der_Stringify,
) {
	if binary == nil {
		return
	}
	text := stringify(binary.binary, binary.length)
	der_add_text(parent, key, text)
	rz_asn1_string_free(text)
}

@(private = "file")
parse_time :: proc "contextless" (object: ^Der_Object) -> ^Der_String {
	if object == nil || object.class != .Universal || object.form != .Primitive {
		return nil
	}
	#partial switch object.tag {
	case .Utc_Time:
		return rz_asn1_stringify_utctime(object.sector, object.length)
	case .Generalized_Time:
		return rz_asn1_stringify_time(object.sector, object.length)
	}
	return nil
}

@(private = "file")
parse_validity :: proc "contextless" (validity: ^X509_Validity, object: ^Der_Object) {
	times := der_children(object)
	if len(times) == 2 && der_is(object, .Universal, .Sequence) && object.form == .Constructed {
		validity.not_before = parse_time(times[0])
		validity.not_after = parse_time(times[1])
	}
}

// Fills identifier, which must be zeroed. Release its content with
// rz_x509_algorithmidentifier_fini(). Returns false if object is none.
@(export)
rz_x509_algorithmidentifier_parse :: proc "c" (identifier: ^X509_Algorithm_Identifier, object: ^Der_Object) -> c.bool {
	if !precondition(identifier != nil && object != nil) {
		return false
	}
	fields := der_children(object)
	if len(fields) < 1 || !der_is(fields[0], .Universal, .Oid) {
		return false
	}
	identifier.algorithm = der_oid(fields[0])
	if len(fields) > 1 {
		identifier.parameters = der_binary(fields[1])
	}
	return true
}

@(private = "file")
parse_public_key_info :: proc "contextless" (info: ^X509_Subject_Public_Key_Info, object: ^Der_Object) {
	fields := der_children(object)
	if len(fields) != 2 {
		return
	}
	rz_x509_algorithmidentifier_parse(&info.algorithm, fields[0])
	info.key = der_binary(fields[1])
	// An RSA key is a sequence of two integers within the bit string.
	if key := der_children(fields[1]); len(key) == 1 {
		if numbers := der_children(key[0]); len(numbers) == 2 {
			info.exponent = der_binary(numbers[0])
			info.module = der_binary(numbers[1])
		}
	}
}

// Fills name, which must be zeroed, with an entry for each object, also for the
// invalid ones. Release its content with rz_x509_name_fini().
@(export)
rz_x509_name_parse :: proc "c" (name: ^X509_Name, object: ^Der_Object) -> c.bool {
	if name == nil || object == nil || object.list.length == 0 {
		return false
	}
	if !der_is(object, .Universal, .Sequence) {
		return true
	}
	sets := der_children(object)
	oids := der_allocate_array(Der_String, len(sets))
	names := der_allocate_array(Der_String, len(sets))
	if oids == nil || names == nil {
		free(oids)
		free(names)
		return false
	}
	name.length = u32(len(sets))
	name.oids = oids
	name.names = names

	for set, i in sets {
		members := der_children(set)
		if len(members) != 1 || !der_is(set, .Universal, .Set) || set.form != .Constructed {
			continue
		}
		fields := der_children(members[0])
		if len(fields) < 2 || !der_is(members[0], .Universal, .Sequence) {
			continue
		}
		if der_is(fields[0], .Universal, .Oid) {
			oids[i] = der_oid(fields[0])
		}
		if value := fields[1]; value != nil && value.class == .Universal {
			names[i] = rz_asn1_stringify_string(value.sector, value.length)
		}
	}
	return true
}

@(private = "file")
parse_extension :: proc "contextless" (object: ^Der_Object) -> ^X509_Extension {
	fields := der_children(object)
	if len(fields) < 2 {
		return nil
	}
	extension := der_allocate(X509_Extension)
	if extension == nil || fields[0] == nil || fields[0].tag != .Oid {
		return extension
	}
	extension.id = der_oid(fields[0])
	value := fields[1]
	if value != nil && value.tag == .Boolean && len(fields) > 2 {
		extension.critical = value.sector[0] != 0
		value = fields[2]
	}
	if value != nil && value.tag == .Octet_String {
		extension.value = der_binary(value)
	}
	return extension
}

@(private = "file")
free_extensions :: proc "contextless" (extensions: ^X509_Extensions) {
	if extensions.extensions == nil {
		return
	}
	for extension in extensions.extensions[:extensions.length] {
		if extension != nil {
			rz_asn1_string_free(extension.id)
			rz_asn1_binary_free(extension.value)
			free(extension)
		}
	}
	free(extensions.extensions)
}

// Replaces the extensions which are already there, if any.
@(private = "file")
parse_extensions :: proc "contextless" (extensions: ^X509_Extensions, object: ^Der_Object) {
	fields := der_children(object)
	if len(fields) != 1 || fields[0] == nil || fields[0].length == 0 {
		return
	}
	objects := der_children(fields[0])
	elements := der_allocate_array(X509_Extension, len(objects))
	if elements == nil {
		return
	}
	for element, i in objects {
		elements[i] = parse_extension(element)
	}
	free_extensions(extensions)
	extensions^ = {u32(len(objects)), elements}
}

@(private = "file")
parse_tbs_certificate :: proc "contextless" (certificate: ^X509_Tbs_Certificate, object: ^Der_Object) {
	MANDATORY_FIELDS :: 6
	VERSION_2 :: 1
	VERSION_3 :: 2

	fields := der_children(object)
	if len(fields) < MANDATORY_FIELDS {
		return
	}
	// The version is optional and defaults to 0, which stands for v1.
	if first := fields[0]; first != nil && first.class == .Context && first.form == .Constructed {
		inner := der_children(first)
		if len(inner) == 1 && inner[0] != nil && inner[0].tag == .Integer && inner[0].length == 1 {
			fields = fields[1:]
			if len(fields) < MANDATORY_FIELDS {
				return
			}
			certificate.version = u32(inner[0].sector[0])
		}
	}
	if serial := fields[0]; der_is(serial, .Universal, .Integer) {
		certificate.serial_number = rz_asn1_stringify_integer(serial.sector, serial.length)
	}
	rz_x509_algorithmidentifier_parse(&certificate.signature, fields[1])
	rz_x509_name_parse(&certificate.issuer, fields[2])
	parse_validity(&certificate.validity, fields[3])
	rz_x509_name_parse(&certificate.subject, fields[4])
	parse_public_key_info(&certificate.subject_public_key_info, fields[5])
	if certificate.version < VERSION_2 {
		return
	}

	// A malformed certificate may repeat these fields, then the last one counts.
	for field in fields[MANDATORY_FIELDS:] {
		switch {
		case der_is_context(field, 1):
			rz_asn1_binary_free(certificate.issuer_unique_id)
			certificate.issuer_unique_id = der_binary(field)
		case der_is_context(field, 2):
			rz_asn1_binary_free(certificate.subject_unique_id)
			certificate.subject_unique_id = der_binary(field)
		case der_is_context(field, 3) && field.form == .Constructed && certificate.version == VERSION_3:
			parse_extensions(&certificate.extensions, field)
		}
	}
}

// Parse a certificate. This always frees object. Returns nil if it is invalid,
// but tolerates malformed fields of the signed part.
@(export)
rz_x509_certificate_parse :: proc "c" (object: ^Der_Object) -> ^X509_Certificate {
	defer rz_asn1_object_free(object)
	fields := der_children(object)
	if len(fields) != 3 ||
	   object.class != .Universal ||
	   object.form != .Constructed ||
	   fields[0] == nil ||
	   fields[1] == nil ||
	   !der_is(fields[2], .Universal, .Bit_String) ||
	   fields[2].form != .Primitive {
		return nil
	}
	certificate := der_allocate(X509_Certificate)
	if certificate == nil {
		return nil
	}
	if !rz_x509_algorithmidentifier_parse(&certificate.algorithm_identifier, fields[1]) {
		free(certificate)
		return nil
	}
	certificate.signature = der_binary(fields[2])
	parse_tbs_certificate(&certificate.tbs_certificate, fields[0])
	return certificate
}

// Parse a DER encoded certificate.
@(export)
rz_x509_certificate_parse2 :: proc "c" (buffer: [^]u8, length: u32) -> ^X509_Certificate {
	if buffer == nil || length == 0 {
		return nil
	}
	return rz_x509_certificate_parse(rz_asn1_object_parse(buffer, length))
}

@(private = "file")
parse_crl_entry :: proc "contextless" (object: ^Der_Object) -> ^X509_Crl_Entry {
	fields := der_children(object)
	if len(fields) != 2 || fields[0] == nil || fields[1] == nil {
		return nil
	}
	entry := der_allocate(X509_Crl_Entry)
	if entry != nil {
		entry.user_certificate = der_binary(fields[0])
		entry.revocation_date = rz_asn1_stringify_utctime(fields[1].sector, fields[1].length)
	}
	return entry
}

// Parse a certificate revocation list. The caller keeps object.
@(export)
rz_x509_crl_parse :: proc "c" (object: ^Der_Object) -> ^X509_Revocation_List {
	fields := der_children(object)
	if len(fields) < 4 || fields[0] == nil || fields[1] == nil || fields[2] == nil || fields[3] == nil {
		return nil
	}
	list := der_allocate(X509_Revocation_List)
	if list == nil {
		return nil
	}
	rz_x509_algorithmidentifier_parse(&list.signature, fields[0])
	rz_x509_name_parse(&list.issuer, fields[1])
	list.last_update = rz_asn1_stringify_utctime(fields[2].sector, fields[2].length)
	list.next_update = rz_asn1_stringify_utctime(fields[3].sector, fields[3].length)
	if len(fields) > 4 && fields[4] != nil {
		revoked := der_children(fields[4])
		list.revoked_certificates = der_allocate_array(X509_Crl_Entry, len(revoked))
		if list.revoked_certificates == nil {
			rz_x509_crl_free(list)
			return nil
		}
		list.length = u32(len(revoked))
		for entry, i in revoked {
			list.revoked_certificates[i] = parse_crl_entry(entry)
		}
	}
	return list
}

// Release what identifier refers to, but not identifier itself.
@(export)
rz_x509_algorithmidentifier_fini :: proc "c" (identifier: ^X509_Algorithm_Identifier) {
	if identifier != nil {
		rz_asn1_string_free(identifier.algorithm)
		rz_asn1_binary_free(identifier.parameters)
	}
}

// Release what name refers to, but not name itself.
@(export)
rz_x509_name_fini :: proc "c" (name: ^X509_Name) {
	if name == nil || name.names == nil {
		return
	}
	for i in 0 ..< name.length {
		rz_asn1_string_free(name.oids[i])
		rz_asn1_string_free(name.names[i])
	}
	free(name.names)
	free(name.oids)
	name.names = nil
	name.oids = nil
}

@(export)
rz_x509_certificate_free :: proc "c" (certificate: ^X509_Certificate) {
	if certificate == nil {
		return
	}
	rz_asn1_binary_free(certificate.signature)
	rz_x509_algorithmidentifier_fini(&certificate.algorithm_identifier)

	signed := &certificate.tbs_certificate
	rz_asn1_string_free(signed.serial_number)
	rz_x509_algorithmidentifier_fini(&signed.signature)
	rz_x509_name_fini(&signed.issuer)
	rz_asn1_string_free(signed.validity.not_before)
	rz_asn1_string_free(signed.validity.not_after)
	rz_x509_name_fini(&signed.subject)
	rz_x509_algorithmidentifier_fini(&signed.subject_public_key_info.algorithm)
	rz_asn1_binary_free(signed.subject_public_key_info.key)
	rz_asn1_binary_free(signed.subject_public_key_info.exponent)
	rz_asn1_binary_free(signed.subject_public_key_info.module)
	rz_asn1_binary_free(signed.issuer_unique_id)
	rz_asn1_binary_free(signed.subject_unique_id)
	free_extensions(&signed.extensions)
	free(certificate)
}

@(export)
rz_x509_crl_free :: proc "c" (list: ^X509_Revocation_List) {
	if list == nil {
		return
	}
	rz_x509_algorithmidentifier_fini(&list.signature)
	rz_x509_name_fini(&list.issuer)
	rz_asn1_string_free(list.last_update)
	rz_asn1_string_free(list.next_update)
	if list.revoked_certificates != nil {
		for entry in list.revoked_certificates[:list.length] {
			if entry != nil {
				rz_asn1_binary_free(entry.user_certificate)
				rz_asn1_string_free(entry.revocation_date)
				free(entry)
			}
		}
		free(list.revoked_certificates)
	}
	free(list)
}

// Add the fields of identifier to the map parent. The parameters are shown as
// ASN.1 if they happen to be decodable.
@(export)
rz_x509_algorithmidentifier_to_structure :: proc "c" (parent: ^Der_Structure, identifier: ^X509_Algorithm_Identifier) {
	if !precondition(parent != nil && identifier != nil) {
		return
	}
	der_add_text(parent, "algorithm", identifier.algorithm)
	parameters := identifier.parameters
	if parameters == nil || add_decoded(parent, "parameters", parameters) {
		return
	}
	der_add_binary(parent, "parameters", parameters, der_stringify_readable)
}

// Add binary to a map as decoded ASN.1. Returns false if it is not decodable.
@(private = "file")
add_decoded :: proc "contextless" (parent: ^Der_Structure, key: cstring, binary: ^Der_Binary) -> bool {
	object := rz_asn1_object_parse(binary.binary, binary.length)
	if object == nil {
		return false
	}
	structure := rz_asn1_to_structure(object, true)
	rz_asn1_object_free(object)
	if structure != nil {
		rz_structured_data_map_add(parent, key, structure)
	}
	return true
}

@(export)
rz_x509_crl_to_structure :: proc "c" (list: ^X509_Revocation_List) -> ^Der_Structure {
	if list == nil {
		return nil
	}
	root := rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	rz_x509_algorithmidentifier_to_structure(rz_structured_data_map_add_map(root, "signature"), &list.signature)
	rz_x509_name_to_structure(rz_structured_data_map_add_array(root, "issuer"), &list.issuer)
	der_add_text(root, "lastUpdate", list.last_update)
	der_add_text(root, "nextUpdate", list.next_update)

	revoked := rz_structured_data_map_add_array(root, "revokedCertificates")
	for i in 0 ..< list.length {
		parent := rz_structured_data_array_add_map(revoked)
		if entry := list.revoked_certificates[i]; entry != nil {
			der_add_binary(parent, "userCertificate", entry.user_certificate, rz_asn1_stringify_integer)
			der_add_text(parent, "revocationDate", entry.revocation_date)
		}
	}
	return root
}

// Add the complete entries of name to an array.
@(export)
rz_x509_name_to_structure :: proc "c" (array: ^Der_Structure, name: ^X509_Name) {
	if array == nil || name == nil {
		return
	}
	for i in 0 ..< name.length {
		oid, value := name.oids[i], name.names[i]
		if oid == nil || value == nil {
			continue
		}
		entry := rz_structured_data_array_add_map(array)
		der_add_text(entry, "oid", oid)
		der_add_text(entry, "value", value)
	}
}

@(private = "file")
add_public_key_info :: proc "contextless" (parent: ^Der_Structure, info: ^X509_Subject_Public_Key_Info) {
	der_add_text(parent, "algorithm", info.algorithm.algorithm)
	if info.module != nil && info.exponent != nil {
		key := rz_structured_data_map_add_map(parent, "subjectPublicKey")
		der_add_binary(key, "exponent", info.exponent, rz_asn1_stringify_bytes)
		der_add_binary(key, "module", info.module, rz_asn1_stringify_integer)
	} else {
		der_add_binary(parent, "subjectPublicKey", info.key, rz_asn1_stringify_bytes)
	}
}

// Extension values are shown as text if they are printable, otherwise as
// decoded ASN.1, and as hexadecimal digits if both is impossible.
@(private = "file")
add_extension_value :: proc "contextless" (parent: ^Der_Structure, value: ^Der_Binary) {
	// Smaller values are taken for a plain number instead of ASN.1.
	DECODABLE_SIZE :: 4
	// Larger values are shown as a hex dump.
	NUMBER_SIZE_LIMIT :: 20

	text: ^Der_String
	if rz_str_is_printable_limited(cstring(value.binary), c.size_t(value.length)) {
		text = rz_asn1_stringify_string(value.binary, value.length)
	} else if value.length >= DECODABLE_SIZE && add_decoded(parent, "extnValue", value) {
		return
	}
	if text == nil {
		stringify := rz_asn1_stringify_integer if value.length < NUMBER_SIZE_LIMIT else rz_asn1_stringify_bytes
		text = stringify(value.binary, value.length)
	}
	der_add_text(parent, "extnValue", text)
	rz_asn1_string_free(text)
}

@(private = "file")
add_extensions :: proc "contextless" (parent: ^Der_Structure, extensions: ^X509_Extensions) {
	array := rz_structured_data_map_add_array(parent, "extensions")
	for i in 0 ..< extensions.length {
		extension := extensions.extensions[i]
		if extension == nil {
			continue
		}
		entry := rz_structured_data_array_add_map(array)
		der_add_text(entry, "extnID", extension.id)
		if extension.critical {
			rz_structured_data_map_add_boolean(entry, "critical", true)
		}
		if extension.value != nil {
			add_extension_value(entry, extension.value)
		}
	}
}

@(private = "file")
add_tbs_certificate :: proc "contextless" (root: ^Der_Structure, certificate: ^X509_Tbs_Certificate) {
	parent := rz_structured_data_map_add_map(root, "tbsCertificate")
	if parent == nil {
		return
	}
	rz_structured_data_map_add_signed(parent, "version", i64(certificate.version + 1))
	der_add_text(parent, "serialNumber", certificate.serial_number)
	rz_x509_algorithmidentifier_to_structure(
		rz_structured_data_map_add_map(parent, "signature"),
		&certificate.signature,
	)
	rz_x509_name_to_structure(rz_structured_data_map_add_array(parent, "issuer"), &certificate.issuer)
	validity := rz_structured_data_map_add_map(parent, "validity")
	der_add_text(validity, "notBefore", certificate.validity.not_before)
	der_add_text(validity, "notAfter", certificate.validity.not_after)
	rz_x509_name_to_structure(rz_structured_data_map_add_array(parent, "subject"), &certificate.subject)
	add_public_key_info(
		rz_structured_data_map_add_map(parent, "subjectPublicKeyInfo"),
		&certificate.subject_public_key_info,
	)
	der_add_binary(parent, "issuerUniqueID", certificate.issuer_unique_id, rz_asn1_stringify_integer)
	der_add_binary(parent, "subjectUniqueID", certificate.subject_unique_id, rz_asn1_stringify_integer)
	add_extensions(parent, &certificate.extensions)
}

@(export)
rz_x509_certificate_to_structure :: proc "c" (certificate: ^X509_Certificate) -> ^Der_Structure {
	if certificate == nil {
		return nil
	}
	root := rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	add_tbs_certificate(root, &certificate.tbs_certificate)
	rz_x509_algorithmidentifier_to_structure(
		rz_structured_data_map_add_map(root, "algorithmIdentifier"),
		&certificate.algorithm_identifier,
	)
	der_add_binary(root, "signature", certificate.signature, rz_asn1_stringify_bytes)
	return root
}
