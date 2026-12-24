// SPDX-FileCopyrightText: 2008-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2008-2019 inisider <inisider@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import hash "rz:hash/odin"
import util "rz:util/odin"

@(private = "file")
update_hash :: proc "c" (data: [^]u8, length: u64, user: rawptr) -> u64 {
	return length if hash.rz_hash_cfg_update((^hash.Hash_Cfg)(user), data, length) else 0
}

// Returns the digest of the parts of the file which are signed in hexadecimal,
// owned by the caller.
pe_new_authentihash :: proc "contextless" (bin: ^Pe_Object($A)) -> cstring {
	if bin.spcinfo == nil || bin.spcinfo.message_digest.digest_algorithm.algorithm == nil {
		return nil
	}
	// This is "<name> (<oid>)".
	algorithm := bin.spcinfo.message_digest.digest_algorithm.algorithm.string
	length := uintptr(rawptr(util.rz_str_trim_head_wp(algorithm))) - uintptr(rawptr(algorithm))
	name := util.rz_str_ndup(([^]u8)(algorithm), int(length))
	defer util.free(rawptr(name))
	util.rz_str_replace_char(([^]u8)(name), '-', 0)
	cfg := hash.rz_hash_cfg_new_with_algo(bin.hash, name, nil, 0)
	if cfg == nil {
		return nil
	}
	defer hash.rz_hash_cfg_free(cfg)

	// All but the checksum, the data directory of the certificates and the
	// certificates. For malformed files, the ranges can wrap.
	OPTIONAL_HEADER_OFFSET :: u32(offset_of(Pe_Nt_Headers(A), optional_header))
	DIRECTORY_OFFSET ::
		OPTIONAL_HEADER_OFFSET +
		u32(offset_of(Pe_Optional_Header(A), data_directory)) +
		u32(Pe_Directory.Security) * size_of(Pe_Data_Directory)
	header := u32(bin.nt_header_offset)
	checksum := header + OPTIONAL_HEADER_OFFSET + u32(offset_of(Pe_Optional_Header(A), check_sum))
	directory := header + DIRECTORY_OFFSET
	after_checksum := checksum + size_of(u32)
	after_directory := directory + size_of(Pe_Data_Directory)
	certificates := A(bin.data_directory[.Security].virtual_address)
	after_certificates := certificates + A(bin.data_directory[.Security].size)
	rest := bin.size - u64(certificates) - u64(bin.data_directory[.Security].size)
	util.rz_buf_fwd_scan(bin.b, 0, u64(checksum), update_hash, cfg)
	util.rz_buf_fwd_scan(bin.b, u64(after_checksum), u64(directory - after_checksum), update_hash, cfg)
	util.rz_buf_fwd_scan(
		bin.b,
		u64(after_directory),
		u64(certificates - A(directory) - size_of(Pe_Data_Directory)),
		update_hash,
		cfg,
	)
	util.rz_buf_fwd_scan(bin.b, u64(after_certificates), rest, update_hash, cfg)

	if !hash.rz_hash_cfg_final(cfg) {
		return nil
	}
	digest_size: u32
	digest := hash.rz_hash_cfg_get_result(cfg, name, &digest_size)
	if digest == nil {
		return nil
	}
	return cstring(util.rz_hex_bin2strdup(digest, c.int(digest_size)))
}

// Returns the digest in the signature.
@(private = "file")
new_claimed_authentihash :: proc "contextless" (bin: ^Pe_Object($A)) -> cstring {
	digest := bin.spcinfo.message_digest.digest
	if digest == nil {
		return nil
	}
	return cstring(util.rz_hex_bin2strdup(digest.binary, c.int(digest.length)))
}

@(private = "file")
free_certificate :: proc "contextless" (certificate: ^Pe_Certificate) {
	if certificate != nil {
		util.free(certificate.certificate)
		util.free(certificate)
	}
}

// Reads the certificate whose size, which is aligned, is at most max_size. The
// first one with PKCS#7 data gives the signature.
@(private = "file")
new_certificate :: proc "contextless" (bin: ^Pe_Object($A), address, max_size: u64) -> ^Pe_Certificate {
	ALIGNMENT :: 8
	// The size of the first two members is subtracted from the length.
	HEADER_SIZE :: 6
	DATA_OFFSET :: 8
	certificate := (^Pe_Certificate)(util.calloc(1, size_of(Pe_Certificate)))
	if certificate == nil {
		return nil
	}
	if !buffer_read(bin.b, address, &certificate.length) {
		free_certificate(certificate)
		return nil
	}
	certificate.length += -certificate.length % ALIGNMENT
	if u64(certificate.length) > max_size {
		pe_log(.Info, "Invalid certificate entry\n")
		free_certificate(certificate)
		return nil
	}
	if !buffer_read(bin.b, address + u64(offset_of(Pe_Certificate, revision)), &certificate.revision) ||
	   !buffer_read(bin.b, address + u64(offset_of(Pe_Certificate, certificate_type)), &certificate.certificate_type) {
		free_certificate(certificate)
		return nil
	}
	if certificate.length < HEADER_SIZE {
		pe_log(.Error, "Invalid cert.dwLength (must be > 6)\n")
		free_certificate(certificate)
		return nil
	}
	data_size := certificate.length - HEADER_SIZE
	certificate.certificate = ([^]u8)(util.malloc(c.size_t(data_size)))
	if certificate.certificate == nil {
		free_certificate(certificate)
		return nil
	}
	util.rz_buf_read_at(bin.b, address + DATA_OFFSET, certificate.certificate, u64(data_size))
	if bin.cms == nil && certificate.certificate_type == PE_CERTIFICATE_PKCS_SIGNED_DATA {
		bin.cms = util.rz_pkcs7_cms_parse(certificate.certificate, data_size)
		bin.spcinfo = util.rz_pkcs7_spcinfo_parse(bin.cms) if bin.cms != nil else nil
	}
	if bin.cms == nil || bin.spcinfo == nil {
		free_certificate(certificate)
		return nil
	}
	return certificate
}

// The signature is only checked if all certificates are valid.
pe_init_security :: proc "contextless" (bin: ^Pe_Object($A)) {
	// Older files have fewer data directories.
	if bin.nt_headers.optional_header.number_of_rva_and_sizes <= u32(Pe_Directory.Security) {
		return
	}
	// This address is an offset in the file.
	address := u64(bin.data_directory[.Security].virtual_address)
	size := u64(bin.data_directory[.Security].size)
	if size < 8 || address > bin.size || size > bin.size - address {
		pe_log(.Info, "Invalid certificate table\n")
		return
	}
	directory := (^Pe_Security_Directory)(util.calloc(1, size_of(Pe_Security_Directory)))
	if directory == nil {
		return
	}
	bin.security_directory = directory
	end := address + size
	for address < end {
		grown := ([^]^Pe_Certificate)(
			util.realloc(directory.certificates, uint(directory.length + 1) * size_of(^Pe_Certificate)),
		)
		if grown == nil {
			return
		}
		directory.certificates = grown
		certificate := new_certificate(bin, address, end - address)
		if certificate == nil {
			return
		}
		directory.certificates[directory.length] = certificate
		directory.length += 1
		address += u64(certificate.length)
	}
	bin.authentihash = pe_new_authentihash(bin)
	claimed := new_claimed_authentihash(bin)
	bin.is_authhash_valid =
		bin.authentihash != nil && claimed != nil && util.strcmp(bin.authentihash, claimed) == 0
	util.free(rawptr(claimed))
	bin.is_signed = true
}

pe_free_security_directory :: proc "contextless" (directory: ^Pe_Security_Directory) {
	if directory == nil {
		return
	}
	for certificate in directory.certificates[:directory.length] {
		free_certificate(certificate)
	}
	util.free(directory.certificates)
	util.free(directory)
}
