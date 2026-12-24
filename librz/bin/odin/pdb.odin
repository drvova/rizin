// SPDX-FileCopyrightText: 2014-2020 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

// The container of a PDB file is a file system: blocks of the same size belong
// to numbered streams, whose sizes and blocks are listed in the directory.

@(private = "file")
SIGNATURE :: "Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
#assert(len(SIGNATURE) == PDB_SIGNATURE_LENGTH)

@(private = "file")
CAB_SIGNATURE :: "MSCF"

// Mirrors VC70 in rz_pdb.h, the only supported version of the format.
@(private = "file")
VERSION_VC70 :: 20000404

// Size of a stream which does not exist.
@(private = "file")
NO_STREAM_SIZE :: max(u32)

// Indices of the streams with a fixed number.
@(private = "file")
INFO_STREAM :: 1
@(private = "file")
TPI_STREAM :: 2
@(private = "file")
DBI_STREAM :: 3

@(private = "file")
free_stream :: proc "c" (data: rawptr) {
	stream := (^Pdb_Stream)(data)
	if stream != nil {
		util.rz_buf_free(stream.data)
		util.free(stream)
	}
}

@(private = "file")
free_directory :: proc "contextless" (directory: ^Pdb_Stream_Directory) {
	if directory != nil {
		util.free(directory.stream_sizes)
		util.rz_buf_free(directory.data)
		util.free(directory)
	}
}

@(private = "file")
count_blocks :: proc "contextless" (length: u64, block_size: u32) -> u64 {
	if block_size == 0 {
		return 0
	}
	return (length + u64(block_size) - 1) / u64(block_size)
}

// Copy the content of consecutive blocks to destination, which is zero. Blocks
// which cannot be read stay zero.
@(private = "file")
read_run :: proc "contextless" (pdb: ^Pdb, first, count: u64, destination: [^]u8) {
	block_size := u64(pdb.super_block.block_size)
	size := count * block_size
	util.rz_buf_seek(pdb.buffer, i64(first * block_size), util.BUFFER_SEEK_SET)
	if util.rz_buf_read(pdb.buffer, destination, size) == i64(size) || count == 1 {
		return
	}
	// Read the blocks behind the error, too. The buffer filled the rest of the
	// destination if it could read a part.
	util.memset(destination, 0, c.size_t(size))
	for i in 0 ..< count {
		util.rz_buf_seek(pdb.buffer, i64((first + i) * block_size), util.BUFFER_SEEK_SET)
		util.rz_buf_read(pdb.buffer, destination[i * block_size:], block_size)
	}
}

// Copy the content of blocks to destination, which is zero, with one read for
// consecutive ones. Returns false if the number of a block is invalid.
@(private = "file")
read_blocks :: proc "contextless" (pdb: ^Pdb, blocks: ^Pdb_Reader, count: u64, destination: [^]u8) -> bool {
	block_size := u64(pdb.super_block.block_size)
	first, length: u64
	written := destination
	for _ in 0 ..< count {
		block: u32
		if !pdb_read(blocks, &block) || block >= pdb.super_block.num_blocks {
			return false
		}
		if length > 0 && u64(block) != first + length {
			read_run(pdb, first, length, written)
			written = written[length * block_size:]
			length = 0
		}
		if length == 0 {
			first = u64(block)
		}
		length += 1
	}
	if length > 0 {
		read_run(pdb, first, length, written)
	}
	return true
}

// Read the content of the directory. Returns nil on failure.
@(private = "file")
read_directory_blocks :: proc "contextless" (pdb: ^Pdb) -> ^util.Buffer {
	super_block := pdb.super_block
	block_count := count_blocks(u64(super_block.num_directory_bytes), super_block.block_size)
	if block_count == 0 || block_count > u64(super_block.num_blocks) {
		log_error("Error block map size.\n", #procedure)
		return nil
	}

	map_size := block_count * size_of(u32)
	block_map := ([^]u8)(util.malloc(c.size_t(map_size)))
	if block_map == nil {
		log_error("Error memory allocation.\n", #procedure)
		return nil
	}
	defer util.free(block_map)
	map_address := i64(super_block.block_size) * i64(super_block.block_map_addr)
	util.rz_buf_seek(pdb.buffer, map_address, util.BUFFER_SEEK_SET)
	available := max(util.rz_buf_read(pdb.buffer, block_map, map_size), 0)
	blocks := Pdb_Reader {
		data = block_map[:available],
	}
	for !pdb_at_end(&blocks) {
		block: u32
		if !pdb_read(&blocks, &block) {
			break
		}
		if block >= super_block.num_blocks {
			log_error("Error block index.\n", #procedure)
			return nil
		}
	}
	if blocks.offset != int(map_size) {
		return nil
	}
	blocks.offset = 0

	size := block_count * u64(super_block.block_size)
	content := ([^]u8)(util.calloc(1, c.size_t(size)))
	if content == nil {
		log_error("Error memory allocation.\n", #procedure)
		return nil
	}
	read_blocks(pdb, &blocks, block_count, content)
	buffer := util.rz_buf_new_with_pointers(content, size, true)
	if buffer == nil {
		util.free(content)
		log_error("Error memory allocation.\n", #procedure)
	}
	return buffer
}

// Read the sizes of the streams and check that the directory has exactly the
// numbers of their blocks.
@(private = "file")
parse_stream_sizes :: proc "contextless" (pdb: ^Pdb, directory: ^Pdb_Stream_Directory, r: ^Pdb_Reader) -> bool {
	directory_size := u64(pdb.super_block.num_directory_bytes)
	if !pdb_read(r, &directory.stream_count) {
		return false
	}
	header_size := size_of(u32) * (1 + u64(directory.stream_count))
	if header_size > directory_size {
		log_error("Error stream directory size.\n", #procedure)
		return false
	}
	directory.stream_sizes = ([^]u32)(util.malloc(c.size_t(directory.stream_count) * size_of(u32)))
	if directory.stream_sizes == nil {
		log_error("Error memory allocation.\n", #procedure)
		return false
	}
	// The blocks of stream 0, an old directory, can be in use again. The others
	// are not shared, so the size of the file limits the memory for the streams.
	old_blocks, blocks: u64
	max_blocks := (directory_size - header_size) / size_of(u32)
	for &size, i in directory.stream_sizes[:directory.stream_count] {
		if !pdb_read(r, &size) {
			return false
		}
		if size == NO_STREAM_SIZE {
			size = 0
		}
		count := count_blocks(u64(size), pdb.super_block.block_size)
		blocks += count
		if blocks > max_blocks {
			log_error("Error stream directory size.\n", #procedure)
			return false
		}
		if i == 0 {
			old_blocks = count
		}
	}
	block_limit := u64(pdb.super_block.num_blocks)
	if header_size + blocks * size_of(u32) != directory_size ||
	   old_blocks > block_limit ||
	   blocks - old_blocks > block_limit {
		log_error("Error stream directory size.\n", #procedure)
		return false
	}
	return true
}

@(private = "file")
read_stream :: proc "contextless" (pdb: ^Pdb, index: u32, size: u32, blocks: ^Pdb_Reader) -> ^Pdb_Stream {
	stream := (^Pdb_Stream)(util.calloc(1, size_of(Pdb_Stream)))
	if stream == nil {
		log_error("Error memory allocation.\n", #procedure)
		return nil
	}
	block_size := pdb.super_block.block_size
	stream.index = index
	stream.size = size
	stream.block_count = u32(count_blocks(u64(size), block_size))
	content: [^]u8
	if size > 0 {
		content = ([^]u8)(util.calloc(c.size_t(stream.block_count), c.size_t(block_size)))
		if content == nil {
			log_error("Error allocating memory.\n", #procedure)
			util.free(stream)
			return nil
		}
		if !read_blocks(pdb, blocks, u64(stream.block_count), content) {
			util.free(content)
			util.free(stream)
			return nil
		}
	}
	stream.data = util.rz_buf_new_with_pointers(content, u64(size), true)
	if stream.data == nil {
		log_error("Error memory allocation.\n", #procedure)
		util.free(content)
		util.free(stream)
		return nil
	}
	return stream
}

@(private = "file")
read_streams :: proc "contextless" (pdb: ^Pdb) -> bool {
	data := read_directory_blocks(pdb)
	if data == nil {
		log_error("Error extracting stream directory.\n", #procedure)
		return false
	}
	directory := (^Pdb_Stream_Directory)(util.calloc(1, size_of(Pdb_Stream_Directory)))
	if directory == nil {
		util.rz_buf_free(data)
		log_error("Error memory allocation.\n", #procedure)
		return false
	}
	directory.data = data
	r := Pdb_Reader {
		data = pdb_stream_bytes(data),
	}
	if !parse_stream_sizes(pdb, directory, &r) {
		free_directory(directory)
		log_error("Error extracting stream directory.\n", #procedure)
		return false
	}
	pdb.directory = directory

	pdb.streams = util.rz_pvector_new_with_len(free_stream, c.size_t(directory.stream_count))
	if pdb.streams == nil {
		log_error("Error memory allocation.\n", #procedure)
		return false
	}
	for &stream, i in elements(pdb.streams, Pdb_Stream) {
		stream = read_stream(pdb, u32(i), directory.stream_sizes[i], &r)
		if stream == nil {
			log_error("Error extracting streams.\n", #procedure)
			return false
		}
	}
	util.rz_buf_seek(data, i64(r.offset), util.BUFFER_SEEK_SET)
	return true
}

// Returns nil if there is no such stream.
pdb_stream_at :: proc "contextless" (pdb: ^Pdb, index: u16) -> ^Pdb_Stream {
	streams := elements(pdb.streams, Pdb_Stream)
	return streams[index] if int(index) < len(streams) else nil
}

@(private = "file")
parse_info_stream :: proc "contextless" (pdb: ^Pdb, stream: ^Pdb_Stream) -> bool {
	info := (^Pdb_Info_Stream)(util.calloc(1, size_of(Pdb_Info_Stream)))
	if info == nil {
		return false
	}
	pdb.info = info
	r := pdb_open_stream(stream)
	ok :=
		pdb_read(&r, &info.version) &&
		pdb_read(&r, &info.signature) &&
		pdb_read(&r, &info.age) &&
		pdb_read(&r, &info.unique_id.data1) &&
		pdb_read(&r, &info.unique_id.data2) &&
		pdb_read(&r, &info.unique_id.data3)
	if !ok {
		return false
	}
	for &value in info.unique_id.data4 {
		pdb_read(&r, &value) or_return
	}
	pdb_close_stream(stream, r)
	if info.version != VERSION_VC70 {
		log_error("Error Unsupported PDB version.\n", #procedure)
		return false
	}
	return true
}

@(private = "file")
Parse_Stream :: proc "contextless" (pdb: ^Pdb, stream: ^Pdb_Stream) -> bool

@(private = "file")
parse_required :: proc "contextless" (pdb: ^Pdb, index: u16, parse: Parse_Stream) -> bool {
	stream := pdb_stream_at(pdb, index)
	return stream != nil && parse(pdb, stream)
}

@(private = "file")
parse_optional :: proc "contextless" (pdb: ^Pdb, index: u16, parse: Parse_Stream) -> bool {
	stream := pdb_stream_at(pdb, index)
	return stream == nil || parse(pdb, stream)
}

@(private = "file")
parse_streams :: proc "contextless" (pdb: ^Pdb) -> bool {
	parse_required(pdb, INFO_STREAM, parse_info_stream) or_return
	parse_required(pdb, TPI_STREAM, pdb_parse_tpi_stream) or_return
	parse_required(pdb, DBI_STREAM, pdb_parse_dbi_stream) or_return
	parse_optional(pdb, pdb.dbi.header.sym_record_stream, pdb_parse_global_symbols) or_return
	// A later stream replaces an earlier one: the symbols refer to the sections of
	// the original image, whose addresses are mapped to the final one.
	streams := &pdb.dbi.debug_header
	parse_optional(pdb, u16(streams.section_hdr), pdb_parse_pe_stream) or_return
	parse_optional(pdb, u16(streams.section_hdr_orig), pdb_parse_pe_stream) or_return
	parse_optional(pdb, u16(streams.omap_to_src), pdb_parse_omap_stream) or_return
	parse_optional(pdb, u16(streams.omap_from_src), pdb_parse_omap_stream) or_return
	return pdb_parse_module_infos(pdb)
}

@(private = "file")
is_compressed :: proc "contextless" (buffer: ^util.Buffer) -> bool {
	magic: [len(CAB_SIGNATURE)]u8
	count := util.rz_buf_read_at(buffer, 0, raw_data(&magic), len(magic))
	return count == len(magic) && string(magic[:]) == CAB_SIGNATURE
}

// Returns nil on failure. The result is released with rz_bin_pdb_free().
@(export)
rz_bin_pdb_parse_from_file :: proc "c" (filename: cstring) -> ^Pdb {
	if !util.precondition(filename != nil) {
		return nil
	}
	buffer := util.rz_buf_new_file(filename, posix.O_RDONLY, 0)
	if buffer == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"%s: Error reading file \"%s\"\n",
			cstring(#procedure),
			filename,
		)
		return nil
	}
	if is_compressed(buffer) {
		util.rz_buf_free(buffer)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"The pdb file %s seems to be compressed, please use idpx command to extract the contents.\n",
			filename,
		)
		return nil
	}
	return rz_bin_pdb_parse_from_buf(buffer)
}

@(private = "file")
parse_super_block :: proc "contextless" (pdb: ^Pdb) -> bool {
	block := pdb.super_block
	count := util.rz_buf_read(pdb.buffer, raw_data(&block.file_magic), PDB_SIGNATURE_LENGTH)
	if count != PDB_SIGNATURE_LENGTH {
		log_error("Wrong magic length!\n", #procedure)
		return false
	}
	if string(block.file_magic[:]) != SIGNATURE {
		log_error("PDB Signature Error!\n", #procedure)
		return false
	}
	rest: [size_of(Pdb_Super_Block) - PDB_SIGNATURE_LENGTH]u8
	if util.rz_buf_read(pdb.buffer, raw_data(&rest), len(rest)) != len(rest) {
		return false
	}
	r := Pdb_Reader {
		data = rest[:],
	}
	pdb_read(&r, &block.block_size)
	pdb_read(&r, &block.free_block_map_block)
	pdb_read(&r, &block.num_blocks)
	pdb_read(&r, &block.num_directory_bytes)
	pdb_read(&r, &block.unknown)
	pdb_read(&r, &block.block_map_addr)

	is_valid :=
		block.num_blocks > 0 &&
		u64(block.num_blocks) * u64(block.block_size) == util.rz_buf_size(pdb.buffer) &&
		block.free_block_map_block < block.num_blocks &&
		block.num_directory_bytes > 0
	if !is_valid {
		log_error("Invalid MSF superblock!\n", #procedure)
	}
	return is_valid
}

// Takes ownership of buffer, also on failure, when the result is nil.
@(export)
rz_bin_pdb_parse_from_buf :: proc "c" (buffer: ^util.Buffer) -> ^Pdb {
	if !util.precondition(buffer != nil) {
		return nil
	}
	pdb := (^Pdb)(util.calloc(1, size_of(Pdb)))
	if pdb == nil {
		return nil
	}
	pdb.buffer = buffer
	pdb.super_block = (^Pdb_Super_Block)(util.calloc(1, size_of(Pdb_Super_Block)))
	if pdb.super_block == nil || !parse_super_block(pdb) || !read_streams(pdb) || !parse_streams(pdb) {
		rz_bin_pdb_free(pdb)
		return nil
	}
	return pdb
}

@(export)
rz_bin_pdb_free :: proc "c" (pdb: ^Pdb) {
	if pdb == nil {
		return
	}
	util.rz_buf_free(pdb.buffer)
	util.free(pdb.super_block)
	free_directory(pdb.directory)
	util.rz_pvector_free(pdb.streams)
	util.rz_pvector_free(pdb.module_infos)
	util.free(pdb.info)
	pdb_free_dbi_stream(pdb.dbi)
	pdb_free_global_symbols(pdb.global_symbols)
	pdb_free_omap_stream(pdb.omap)
	pdb_free_tpi_stream(pdb.tpi)
	pdb_free_pe_stream(pdb.pe)
	util.free(pdb)
}
