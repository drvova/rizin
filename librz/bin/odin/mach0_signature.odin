// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import hash "rz:hash/odin"
import util "rz:util/odin"

// All structures of the signature are big endian, also in a little endian file.

@(private = "file")
MALFORMED :: "Malformed entitlement"

// The requirements blob: where the length of the first requirement and its
// identifier are, and which lengths are accepted.
@(private = "file")
REQUIREMENT_LENGTH_OFFSET :: 24
@(private = "file")
REQUIREMENT_IDENT_OFFSET :: 44
@(private = "file")
REQUIREMENT_MAX_LENGTH :: 256
@(private = "file")
REQUIREMENT_IDENT_MAX_LENGTH :: 227

@(private = "file")
Blob :: struct {
	magic:  u32,
	length: u32,
}

@(private = "file")
Super_Blob :: struct {
	using blob: Blob,
	count:      u32,
}

@(private = "file")
Blob_Index :: struct {
	type:   u32,
	offset: u32,
}

@(private = "file")
hash_algorithm :: proc "contextless" (type: u8) -> cstring {
	switch type {
	case 1:
		return "sha1"
	// The second one is truncated to 20 bytes.
	case 2, 3:
		return "sha256"
	case 4:
		return "sha384"
	}
	return nil
}

// The string at an offset in the blob, which has length bytes.
@(private = "file")
blob_string :: proc "contextless" (source: Mach0_Source, blob: u64, length, offset: u32) -> cstring {
	if offset == 0 || offset >= length {
		return nil
	}
	return cstring(util.rz_buf_get_nstring(source.buffer, blob + u64(offset), uint(length - offset), false))
}

@(private = "file")
code_directory_fini :: proc "c" (element, user: rawptr) {
	directory := (^Mach0_Code_Directory)(element)
	util.free(rawptr(directory.identity))
	util.free(rawptr(directory.team_id))
	util.free(directory.cdhash)
}

mach0_code_signature_init :: proc "contextless" (signature: ^Mach0_Code_Signature) {
	util.rz_vector_init(&signature.blobs, size_of(Mach0_Code_Signature_Blob), nil, nil)
	util.rz_vector_init(&signature.code_directories, size_of(Mach0_Code_Directory), code_directory_fini, nil)
}

mach0_code_signature_fini :: proc "contextless" (signature: ^Mach0_Code_Signature) {
	util.rz_vector_fini(&signature.blobs)
	util.rz_vector_fini(&signature.code_directories)
	util.free(rawptr(signature.requirements_ident))
	util.rz_pkcs7_cms_free(signature.cms)
}

@(private = "file")
read_code_directory :: proc "contextless" (
	source: Mach0_Source,
	offset: u64,
	header: ^Mach0_Code_Directory_Header,
) -> bool {
	cursor := offset
	if !mach0_read(source, &cursor, header, Mach0_Run{4, 9}, Mach0_Run{1, 4}, Mach0_Run{4, 1}) {
		return false
	}
	// The rest depends on the version and can be missing.
	if header.version >= MACH0_CODE_DIRECTORY_SCATTER_VERSION &&
	   !mach0_read_words(source, &cursor, &header.scatter_offset) {
		return true
	}
	if header.version >= MACH0_CODE_DIRECTORY_TEAM_ID_VERSION {
		mach0_read_words(source, &cursor, &header.team_id_offset)
	}
	return true
}

@(private = "file")
parse_code_directory :: proc "contextless" (
	object: ^Mach0_Object($W),
	source: Mach0_Source,
	slot: u32,
	offset: u64,
) {
	directory := Mach0_Code_Directory {
		slot   = slot,
		offset = offset,
	}
	header := &directory.cd
	if !read_code_directory(source, offset, header) || header.magic != MACH0_CODE_DIRECTORY_MAGIC {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"mach0: invalid code directory at 0x%llx\n",
			offset,
		)
		return
	}
	length := u32(min(u64(header.length), object.size - offset)) if offset < object.size else 0
	directory.identity = blob_string(source, offset, length, header.ident_offset)
	directory.team_id = blob_string(source, offset, length, header.team_id_offset)
	directory.hash_algo = hash_algorithm(header.hash_type)

	if directory.hash_algo != nil && length == header.length && length > 0 {
		blob := ([^]u8)(util.malloc(uint(length)))
		if blob != nil && mach0_read_bytes(source.buffer, offset, blob, u64(length)) {
			directory.cdhash = hash.rz_hash_cfg_calculate_small_block(
				object.hash,
				directory.hash_algo,
				blob,
				u64(length),
				&directory.cdhash_size,
			)
		}
		util.free(blob)
	}
	if util.rz_vector_push(&object.code_signature.code_directories, &directory) == nil {
		code_directory_fini(&directory, nil)
	}
}

// The blob contains the PKCS #7 signature encoded with DER.
@(private = "file")
parse_cms_signature :: proc "contextless" (object: ^Mach0_Object($W), source: Mach0_Source, offset: u64) {
	cursor := offset
	wrapper: Blob
	if !mach0_read_words(source, &cursor, &wrapper) || wrapper.length <= size_of(Blob) {
		return
	}
	size := wrapper.length - size_of(Blob)
	if cursor > object.size || u64(size) > object.size - cursor {
		log_error("mach0: invalid CMS signature size\n", #procedure)
		return
	}
	der := ([^]u8)(util.malloc(uint(size)))
	if der == nil {
		return
	}
	if mach0_read_bytes(source.buffer, cursor, der, u64(size)) {
		util.rz_pkcs7_cms_free(object.code_signature.cms)
		object.code_signature.cms = util.rz_pkcs7_cms_parse(der, size)
	}
	util.free(der)
}

@(private = "file")
set_signature :: proc "contextless" (object: ^Mach0_Object($W), message: cstring) {
	util.free(rawptr(object.signature))
	object.signature = util.rz_str_dup(message)
}

@(private = "file")
parse_entitlements :: proc "contextless" (object: ^Mach0_Object($W), source: Mach0_Source, offset: u64) {
	if offset > object.size || offset + size_of(Blob) > object.size {
		set_signature(object, MALFORMED)
		return
	}
	cursor := offset
	header: Blob
	if !mach0_read_words(source, &cursor, &header) {
		return
	}
	if header.length <= size_of(Blob) + 1 {
		set_signature(object, MALFORMED)
		return
	}
	length := header.length - size_of(Blob)
	if u64(length) > object.size || cursor + u64(length) > util.rz_buf_size(source.buffer) {
		set_signature(object, MALFORMED)
		return
	}
	text := ([^]u8)(util.calloc(1, uint(length) + 1))
	if text == nil {
		return
	}
	if !mach0_read_bytes(source.buffer, cursor, text, u64(length)) {
		util.free(text)
		set_signature(object, MALFORMED)
		return
	}
	util.free(rawptr(object.signature))
	object.signature = cstring(text)
}

@(private = "file")
parse_requirements :: proc "contextless" (object: ^Mach0_Object($W), source: Mach0_Source, offset: u64) {
	cursor := offset + REQUIREMENT_LENGTH_OFFSET
	length: u32
	if !mach0_read_words(source, &cursor, &length) {
		return
	}
	if length >= REQUIREMENT_MAX_LENGTH {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "mach0: invalid code slot size\n")
		}
		return
	}
	ident := cstring(
		util.rz_buf_get_nstring(
			source.buffer,
			offset + REQUIREMENT_IDENT_OFFSET,
			uint(min(length, REQUIREMENT_IDENT_MAX_LENGTH)),
			false,
		),
	)
	if ident == nil {
		return
	}
	util.sdb_set(object.kv, "mach0.ident", ident)
	util.free(rawptr(object.code_signature.requirements_ident))
	object.code_signature.requirements_ident = ident
}

@(private = "file")
parse_slot :: proc "contextless" (object: ^Mach0_Object($W), source: Mach0_Source, slot: u32, offset: u64) {
	switch slot {
	case MACH0_SLOT_ENTITLEMENTS:
		parse_entitlements(object, source, offset)
	case MACH0_SLOT_CMS_SIGNATURE:
		parse_cms_signature(object, source, offset)
	case MACH0_SLOT_REQUIREMENTS:
		parse_requirements(object, source, offset)
	case MACH0_SLOT_INFO, MACH0_SLOT_RESOURCE_DIR, MACH0_SLOT_APPLICATION, MACH0_SLOT_DER_ENTITLEMENTS:
	case MACH0_SLOT_CODE_DIRECTORY,
	     MACH0_SLOT_ALTERNATE_CODE_DIRECTORIES ..< MACH0_SLOT_ALTERNATE_CODE_DIRECTORIES +
	     MACH0_SLOT_ALTERNATE_CODE_DIRECTORY_MAX:
		parse_code_directory(object, source, slot, offset)
	case:
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"mach0: unknown code signature slot 0x%x\n",
				slot,
			)
		}
	}
}

// Parses the signature of the command LC_CODE_SIGNATURE. A file can have more
// than one, the last one wins.
mach0_parse_signature :: proc "contextless" (
	object: ^Mach0_Object($W),
	buffer: ^util.Buffer,
	offset: u64,
) -> bool {
	signature := &object.code_signature
	util.free(rawptr(object.signature))
	object.signature = nil
	mach0_code_signature_fini(signature)
	signature^ = {}
	mach0_code_signature_init(signature)

	if offset > object.size || offset + size_of(Mach0_Linkedit_Data_Command) > object.size {
		return false
	}
	cursor := offset
	link: Mach0_Linkedit_Data_Command
	if !mach0_read_words(mach0_source(object, buffer), &cursor, &link) {
		log_error("mach0: failed to get data while parsing LC_CODE_SIGNATURE command\n", #procedure)
		return false
	}

	source := Mach0_Source{buffer, true}
	data := u64(link.dataoff)
	if data > object.size || data + size_of(Super_Blob) > object.size {
		set_signature(object, MALFORMED)
		return true
	}
	cursor = data
	super: Super_Blob
	if !mach0_read_words(source, &cursor, &super) {
		return false
	}
	signature.present = true
	signature.offset = data
	signature.size = link.datasize
	signature.magic = super.magic
	signature.length = super.length
	signature.count = super.count

	// The table of the blobs cannot be larger than the signature.
	max_count := u32(0)
	size := min(u64(link.datasize), object.size - data)
	if size > size_of(Super_Blob) {
		max_count = u32((size - size_of(Super_Blob)) / size_of(Blob_Index))
	}
	if super.count > max_count {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"mach0: code signature blob count %u exceeds its data size, limiting it to %u\n",
			super.count,
			max_count,
		)
	}
	for _ in 0 ..< min(super.count, max_count) {
		index: Blob_Index
		if !mach0_read_words(source, &cursor, &index) {
			break
		}
		blob_offset := data + u64(index.offset)
		blob := Mach0_Code_Signature_Blob {
			type   = index.type,
			offset = index.offset,
		}
		header: Blob
		header_offset := blob_offset
		if blob_offset < object.size && mach0_read_words(source, &header_offset, &header) {
			blob.has_header = true
			blob.magic = header.magic
			blob.length = header.length
		}
		util.rz_vector_push(&signature.blobs, &blob)
		parse_slot(object, source, index.type, blob_offset)
	}
	if object.signature == nil {
		set_signature(object, "No entitlement found")
	}
	return true
}
