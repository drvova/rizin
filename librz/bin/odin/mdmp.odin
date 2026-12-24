// SPDX-FileCopyrightText: 2016-2017 Davis
// SPDX-FileCopyrightText: 2016-2017 Alex Kornitzer <alex.kornitzer@countercept.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Reads the streams of a minidump, the crash dump of a process on Windows. A directory
// after the header has the type and the place of each stream.
package rz_bin

import util "rz:util/odin"
import io "rz:io/odin"

Mdmp_Object :: struct {
	header:           Mdmp_Header,
	b:                ^util.Buffer,
	size:             u64,
	kv:               ^util.Sdb,
	// Bit N is set if there was a stream of type N.
	seen:             u32,
	has_system_info:  bool,
	system_info:      Mdmp_System_Info,
	modules:          util.Vector, // Mdmp_Module
	memories:         util.Vector, // Mdmp_Memory
	// The first range starts at base_rva in the file.
	memories64:       util.Vector, // Mdmp_Memory64
	base_rva:         u64,
	memory_infos:     util.Vector, // Mdmp_Memory_Info

	// The first element for each address:
	// The offset in the file for each range of memories64 which is not empty.
	memory64_offsets: ^util.HtUU,
	// Borrowed elements of memory_infos.
	info_by_address:  ^util.HtUP, // Mdmp_Memory_Info
	images32:         Mdmp_Images(u32),
	images64:         Mdmp_Images(u64),
}

// What is known about a type of stream. The keys and formats are for the commands which
// print structures. Except of the types which mdmp_abi.odin has, this is all that is used of
// a stream.
@(private = "file")
Stream :: struct {
	type:          u32,
	// Nothing is added if the file does not have this many bytes at the stream.
	size:          int,
	// The type of the elements or the content, can be nil.
	record_key:    cstring,
	record_format: cstring,
	offset_key:    cstring,
	format_key:    cstring,
	format:        cstring,
	// Where the number of elements for the format is, count_size is 0, 4 or 8.
	count_offset:  int,
	count_size:    int,
}

@(private = "file")
MAX_STREAM_SIZE :: 168

@(rodata, private = "file")
streams := [?]Stream {
	{
		type = 3,
		size = 4,
		record_key = "mdmp_thread.format",
		record_format = "d4d4d4d4x8?? ThreadId SuspendCount PriorityClass Priority Teb " +
		"(mdmp_memory_descriptor)Stack (mdmp_location_descriptor)ThreadContext",
		offset_key = "mdmp_thread_list.offset",
		format_key = "mdmp_thread_list.format",
		format = "d[%d]? NumberOfThreads (mdmp_thread)Threads",
		count_size = 4,
	},
	{
		type = MDMP_STREAM_MODULE_LIST,
		size = 4,
		record_key = "mdmp_module.format",
		record_format = "x8d4d4td4???x8x8 BaseOfImage SizeOfImage CheckSum TimeDateStamp ModuleNameRVA " +
		"(mdmp_vs_fixedfileinfo)VersionInfo (mdmp_location_descriptor)CvRecord " +
		"(mdmp_location_descriptor)MiscRecord Reserved0 Reserved1",
		offset_key = "mdmp_module_list.offset",
		format_key = "mdmp_module_list.format",
		format = "d[%d]? NumberOfModule (mdmp_module)Modules",
		count_size = 4,
	},
	{
		type = MDMP_STREAM_MEMORY_LIST,
		size = 4,
		offset_key = "mdmp_memory_list.offset",
		format_key = "mdmp_memory_list.format",
		format = "d[%d]? NumberOfMemoryRanges (mdmp_memory_descriptor)MemoryRanges ",
		count_size = 4,
	},
	{
		type = 6,
		size = 168,
		record_key = "mdmp_exception.format",
		record_format = "[4]E[4]Ex8x8d4d4[15]x8 (mdmp_exception_code)ExceptionCode " +
		"(mdmp_exception_flags)ExceptionFlags ExceptionRecord ExceptionAddress " +
		"NumberParameters __UnusedAlignment ExceptionInformation",
		offset_key = "mdmp_exception_stream.offset",
		format_key = "mdmp_exception_stream.format",
		format = "d4d4?? ThreadId __Alignment (mdmp_exception)ExceptionRecord " +
		"(mdmp_location_descriptor)ThreadContext",
	},
	{
		type = MDMP_STREAM_SYSTEM_INFO,
		size = size_of(Mdmp_System_Info),
		offset_key = "mdmp_system_info.offset",
		format_key = "mdmp_system_info.format",
		format = "[2]Ex2x2x1Bd4d4d4[4]Ed4[2]Ex2[2]x8 " +
		"(mdmp_processor_architecture)ProcessorArchitecture ProcessorLevel ProcessorRevision " +
		"NumberOfProcessors (mdmp_product_type)ProductType MajorVersion MinorVersion BuildNumber " +
		"(mdmp_platform_id)PlatformId CsdVersionRva (mdmp_suite_mask)SuiteMask Reserved2 " +
		"ProcessorFeatures",
	},
	{
		type = 8,
		size = 4,
		record_key = "mdmp_thread_ex.format",
		record_format = "d4d4d4d4x8??? ThreadId SuspendCount PriorityClass Priority Teb " +
		"(mdmp_memory_descriptor)Stack (mdmp_location_descriptor)ThreadContext " +
		"(mdmp_memory_descriptor)BackingStore",
		offset_key = "mdmp_thread_ex_list.offset",
		format_key = "mdmp_thread_ex_list.format",
		format = "d[%d]? NumberOfThreads (mdmp_thread_ex)Threads",
		count_size = 4,
	},
	{
		type = MDMP_STREAM_MEMORY64_LIST,
		size = size_of(Mdmp_Memory64_List),
		offset_key = "mdmp_memory64_list.offset",
		format_key = "mdmp_memory64_list.format",
		format = "qq[%lld]? NumberOfMemoryRanges BaseRva (mdmp_memory_descriptor64)MemoryRanges",
		count_size = 8,
	},
	{
		type = 10,
		size = 32,
		offset_key = "mdmp_comment_stream_a.offset",
		format_key = "mdmp_comment_stream_a.format",
		format = "s CommentA",
	},
	{
		type = 11,
		size = 32,
		offset_key = "mdmp_comment_stream_w.offset",
		format_key = "mdmp_comment_stream_w.format",
		format = "s CommentW",
	},
	{
		type = 12,
		size = 16,
		offset_key = "mdmp_handle_data_stream.offset",
		format_key = "mdmp_handle_data_stream.format",
		format = "d4d4d4d4 SizeOfHeader SizeOfDescriptor NumberOfDescriptors Reserved",
	},
	{
		type = 13,
		size = 24,
		offset_key = "mdmp_function_table_stream.offset",
		format_key = "mdmp_function_table_stream.format",
		format = "d4d4d4d4d4d4 SizeOfHeader SizeOfDescriptor SizeOfNativeDescriptor " +
		"SizeOfFunctionEntry NumberOfDescriptors SizeOfAlignPad",
	},
	{
		type = 14,
		size = 12,
		record_key = "mdmp_unloaded_module.format",
		record_format = "x8d4d4td4 BaseOfImage SizeOfImage CheckSum TimeDateStamp ModuleNameRva",
		offset_key = "mdmp_unloaded_module_list.offset",
		format_key = "mdmp_unloaded_module_list.format",
		format = "d4d4d4 SizeOfHeader SizeOfEntry NumberOfEntries",
	},
	{
		type = 15,
		size = 24,
		offset_key = "mdmp_misc_info.offset",
		format_key = "mdmp_misc_info.format",
		format = "d4[4]Bd4tttd4d4d4d4d4 SizeOfInfo (mdmp_misc1_flags)Flags1 ProcessId " +
		"ProcessCreateTime ProcessUserTime ProcessKernelTime ProcessorMaxMhz ProcessorCurrentMhz " +
		"ProcessorMhzLimit ProcessorMaxIdleState ProcessorCurrentIdleState",
	},
	{
		type = MDMP_STREAM_MEMORY_INFO_LIST,
		size = size_of(Mdmp_Memory_Info_List),
		record_key = "mdmp_memory_info.format",
		record_format = "x8x8[4]Ed4x8[4]E[4]E[4]Ed4 BaseAddress AllocationBase " +
		"(mdmp_page_protect)AllocationProtect __Alignment1 RegionSize (mdmp_mem_state)State " +
		"(mdmp_page_protect)Protect (mdmp_mem_type)Type __Alignment2",
		offset_key = "mdmp_memory_info_list.offset",
		format_key = "mdmp_memory_info_list.format",
		format = "ddq[%lld]? SizeOfHeader SizeOfEntry NumberOfEntries (mdmp_memory_info)MemoryInfo",
		count_offset = 8,
		count_size = 8,
	},
	{
		type = 17,
		size = 12,
		record_key = "mdmp_thread_info.format",
		record_format = "d4d4d4d4ttttx8x8 ThreadId DumpFlags DumpError ExitStatus CreateTime " +
		"ExitTime KernelTime UserTime StartAddress Affinity",
		offset_key = "mdmp_thread_info_list.offset",
		format_key = "mdmp_thread_info_list.format",
		format = "d4d4d4 SizeOfHeader SizeOfEntry NumberOfEntries",
	},
	{
		type = 18,
		size = 16,
		offset_key = "mdmp_handle_operation_list.offset",
		format_key = "mdmp_handle_operation_list.format",
		format = "d4d4d4d4 SizeOfHeader SizeOfEntry NumberOfEntries Reserved",
	},
	{
		type = 19,
		size = 16,
		record_key = "mdmp_token_info.format",
		record_format = "d4d4x8 TokenSize TokenId TokenHandle",
		offset_key = "mdmp_token_info_list.offset",
		format_key = "mdmp_token_info_list.format",
		format = "d4d4d4d4 TokenListSize TokenListEntries ListHeaderSize ElementHeaderSize",
	},
}

@(private = "file")
find_stream :: proc "contextless" (type: u32) -> ^Stream {
	for &stream in streams {
		if stream.type == type {
			return &stream
		}
	}
	return nil
}

@(private = "file")
add_description :: proc "contextless" (sdb: ^util.Sdb, stream: ^Stream, offset: u32, data: ^[MAX_STREAM_SIZE]u8) {
	if stream.record_key != nil {
		util.sdb_set(sdb, stream.record_key, stream.record_format)
	}
	util.sdb_num_set(sdb, stream.offset_key, u64(offset))
	text: [256]u8
	at := rawptr(&data[stream.count_offset])
	switch stream.count_size {
	case 0:
		util.sdb_set(sdb, stream.format_key, stream.format)
	case 4:
		util.snprintf(&text[0], len(text), stream.format, (^u32)(at)^)
		util.sdb_set(sdb, stream.format_key, cstring(&text[0]))
	case:
		util.snprintf(&text[0], len(text), stream.format, (^u64)(at)^)
		util.sdb_set(sdb, stream.format_key, cstring(&text[0]))
	}
}

// Reads up to count records until one is not complete. The count is only limited by the
// size of the file, reads behind its end can succeed. Hot loop, full dumps have 100000
// memory ranges.
@(private = "file")
read_records :: proc "contextless" (object: ^Mdmp_Object, start, count: u64, records: ^util.Vector, $T: typeid) {
	offset := start
	for i := u64(0); i < count && offset < object.size; i += 1 {
		record: T
		if !buffer_read_record(object.b, offset, &record) || util.rz_vector_push(records, &record) == nil {
			return
		}
		offset += size_of(T)
	}
}

@(private = "file")
load_memories64 :: proc "contextless" (object: ^Mdmp_Object, offset: u64, header: ^Mdmp_Memory64_List) {
	object.base_rva = header.base_rva
	read_records(
		object,
		offset + size_of(Mdmp_Memory64_List),
		header.number_of_ranges,
		&object.memories64,
		Mdmp_Memory64,
	)
	paddr := header.base_rva
	for &memory in vector_elements(&object.memories64, Mdmp_Memory64) {
		// Empty ranges would hide the one with the data at the same address.
		if memory.data_size != 0 {
			util.ht_uu_insert(object.memory64_offsets, memory.address, paddr)
		}
		paddr += memory.data_size
	}
}

@(private = "file")
load_memory_infos :: proc "contextless" (object: ^Mdmp_Object, offset: u64, header: ^Mdmp_Memory_Info_List) {
	read_records(
		object,
		offset + size_of(Mdmp_Memory_Info_List),
		header.number_of_entries,
		&object.memory_infos,
		Mdmp_Memory_Info,
	)
	for &info in vector_elements(&object.memory_infos, Mdmp_Memory_Info) {
		if info.allocation_base != 0 {
			util.ht_up_insert(object.info_by_address, info.base_address, &info)
		}
	}
}

@(private = "file")
load_stream :: proc "contextless" (object: ^Mdmp_Object, type, offset: u32) {
	stream := find_stream(type)
	if stream == nil {
		LAST_UNUSED_STREAM :: 2
		LAST_RESERVED_STREAM :: 0xffff
		if type > LAST_UNUSED_STREAM && type != LAST_RESERVED_STREAM {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Invalid or unsupported enumeration encountered %d\n",
				type,
			)
		}
		return
	}
	// Large enough and aligned for all headers.
	data: struct #align(8) {
		bytes: [MAX_STREAM_SIZE]u8,
	}
	start := u64(offset)
	if util.rz_buf_read_at(object.b, start, &data.bytes[0], u64(stream.size)) != i64(stream.size) ||
	   !buffer_has_bytes(object.b, start, u64(stream.size)) {
		return
	}
	add_description(object.kv, stream, offset, &data.bytes)
	switch type {
	case MDMP_STREAM_MODULE_LIST:
		read_records(object, start + size_of(u32), u64((^u32)(&data)^), &object.modules, Mdmp_Module)
	case MDMP_STREAM_MEMORY_LIST:
		read_records(object, start + size_of(u32), u64((^u32)(&data)^), &object.memories, Mdmp_Memory)
	case MDMP_STREAM_SYSTEM_INFO:
		object.system_info = (^Mdmp_System_Info)(&data)^
		object.has_system_info = true
	case MDMP_STREAM_MEMORY64_LIST:
		load_memories64(object, start, (^Mdmp_Memory64_List)(&data))
	case MDMP_STREAM_MEMORY_INFO_LIST:
		load_memory_infos(object, start, (^Mdmp_Memory_Info_List)(&data))
	}
}

// Windows uses only the first stream of each type too.
@(private = "file")
is_repeated :: proc "contextless" (object: ^Mdmp_Object, type: u32) -> bool {
	if type >= 8 * size_of(object.seen) {
		return false
	}
	bit := u32(1) << type
	defer object.seen |= bit
	return object.seen & bit != 0
}

@(private = "file")
load_directory :: proc "contextless" (object: ^Mdmp_Object) -> bool {
	header := &object.header
	start := u64(header.stream_directory_rva)
	util.sdb_num_set(object.kv, "mdmp_directory.offset", start)
	util.sdb_set(
		object.kv,
		"mdmp_directory.format",
		"[4]E? (mdmp_stream_type)StreamType (mdmp_location_descriptor)Location",
	)
	rest := object.size - start if start < object.size else 0
	count := min(u64(header.number_of_streams), rest / size_of(Mdmp_Directory))
	if count < u64(header.number_of_streams) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Number of streams = %u is greater than is supportable by bin size\n",
			header.number_of_streams,
		)
	}
	for i in 0 ..< count {
		entry: Mdmp_Directory
		if !buffer_read_record(object.b, start + i * size_of(Mdmp_Directory), &entry) {
			return false
		}
		if u64(entry.location.rva) + u64(entry.location.data_size) > object.size {
			log_error("Size Mismatch - Stream data is larger than file size!\n", #procedure)
			return false
		}
		if !is_repeated(object, entry.stream_type) {
			load_stream(object, entry.stream_type, entry.location.rva)
		}
	}
	return true
}

@(private = "file")
load_header :: proc "contextless" (object: ^Mdmp_Object) -> bool {
	header := &object.header
	if !buffer_read_record(object.b, 0, header) {
		return false
	}
	if header.number_of_streams == 0 {
		log_text(.Warn, "%s", "No streams present!\n", #procedure)
		return false
	}
	if header.stream_directory_rva < size_of(Mdmp_Header) {
		log_error("RVA for directory resides in the header!\n", #procedure)
		return false
	}
	if header.check_sum != 0 {
		log_text(.Info, "%s", "Checksum present but needs validating!\n", #procedure)
		return false
	}
	util.sdb_num_set(object.kv, "mdmp.hdr.time_date_stamp", u64(header.time_date_stamp))
	util.sdb_num_set(object.kv, "mdmp.hdr.flags", header.flags)
	util.sdb_num_set(object.kv, "mdmp_header.offset", 0)
	util.sdb_set(
		object.kv,
		"mdmp_header.format",
		"[4]zd4d4d4d4t[8]B Signature Version NumberOfStreams StreamDirectoryRVA CheckSum " +
		"TimeDateStamp (mdmp_type)Flags",
	)
	return true
}

@(private = "file")
load :: proc "contextless" (object: ^Mdmp_Object) -> bool {
	mdmp_add_types(object.kv)
	if !load_header(object) {
		log_error("Failed to initialise header\n", #procedure)
		return false
	}
	if !load_directory(object) {
		log_error("Failed to initialise directory structures!\n", #procedure)
		return false
	}
	mdmp_load_images(object)
	return true
}

// Returns nil if this is no minidump. The buffer gets another reference.
mdmp_new :: proc "contextless" (buffer: ^util.Buffer) -> ^Mdmp_Object {
	object := (^Mdmp_Object)(util.calloc(1, size_of(Mdmp_Object)))
	if object == nil {
		return nil
	}
	util.rz_vector_init(&object.modules, size_of(Mdmp_Module), nil, nil)
	util.rz_vector_init(&object.memories, size_of(Mdmp_Memory), nil, nil)
	util.rz_vector_init(&object.memories64, size_of(Mdmp_Memory64), nil, nil)
	util.rz_vector_init(&object.memory_infos, size_of(Mdmp_Memory_Info), nil, nil)
	object.b = util.rz_buf_ref(buffer)
	object.size = util.rz_buf_size(buffer)
	object.kv = util.sdb_new0()
	object.memory64_offsets = util.ht_uu_new()
	object.info_by_address = util.ht_up_new(nil, nil)
	if object.kv == nil ||
	   object.memory64_offsets == nil ||
	   object.info_by_address == nil ||
	   !mdmp_init_images(&object.images32) ||
	   !mdmp_init_images(&object.images64) ||
	   !load(object) {
		mdmp_free(object)
		return nil
	}
	return object
}

mdmp_free :: proc "contextless" (object: ^Mdmp_Object) {
	if object == nil {
		return
	}
	mdmp_free_images(&object.images32)
	mdmp_free_images(&object.images64)
	util.ht_uu_free(object.memory64_offsets)
	util.ht_up_free(object.info_by_address)
	util.rz_vector_fini(&object.modules)
	util.rz_vector_fini(&object.memories)
	util.rz_vector_fini(&object.memories64)
	util.rz_vector_fini(&object.memory_infos)
	util.rz_buf_free(object.b)
	util.sdb_free(object.kv)
	util.free(object)
}

// The offset in the file of the data of a 64 bit range which starts at the address, or 0.
mdmp_offset_of :: #force_inline proc "contextless" (object: ^Mdmp_Object, address: u64) -> u64 {
	return util.ht_uu_find(object.memory64_offsets, address, nil)
}

// The description of the memory which starts at the address, or nil.
mdmp_memory_info :: #force_inline proc "contextless" (object: ^Mdmp_Object, address: u64) -> ^Mdmp_Memory_Info {
	return (^Mdmp_Memory_Info)(util.ht_up_find(object.info_by_address, address, nil))
}

mdmp_permissions :: proc "contextless" (object: ^Mdmp_Object, address: u64) -> u32 {
	info := mdmp_memory_info(object, address)
	if info == nil {
		return io.PERM_R
	}
	switch info.protect {
	case MDMP_PAGE_READONLY:
		return io.PERM_R
	case MDMP_PAGE_READWRITE:
		return io.PERM_R | io.PERM_W
	case MDMP_PAGE_EXECUTE:
		return io.PERM_X
	case MDMP_PAGE_EXECUTE_READ:
		return io.PERM_R | io.PERM_X
	case MDMP_PAGE_EXECUTE_READWRITE:
		return io.PERM_R | io.PERM_W | io.PERM_X
	}
	return 0
}
