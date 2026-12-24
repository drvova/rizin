// SPDX-FileCopyrightText: 2014-2017 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Types and functions of rzwinkd in subprojects and of the formats in rz_bin
// which the debug plugins for the kernel of Windows use.
// test_debug_plugins_layout.c checks the C side of the layouts.
package rz_debug

import "base:intrinsics"
import "core:c"
import binary "rz:bin/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirrors WindProc.
Windows_Process :: struct {
	eprocess:        u64,
	id:              u32,
	vad_root:        u64,
	directory_table: u64,
	peb:             u64,
	name:            [17]u8,
}

// Mirrors WindThread.
Windows_Thread :: struct {
	id:          u32,
	runnable:    c.bool,
	// PROCESS_*
	status:      i8,
	ethread:     u64,
	entry_point: u64,
}

// Mirrors WindModule.
Windows_Module :: struct {
	// Owned, can be nil.
	name:      cstring,
	addr:      u64,
	size:      u32,
	timestamp: u32,
}

// Mirrors WindMap.
Windows_Map :: struct {
	// Owned, can be nil.
	file:       cstring,
	start, end: u64,
	perm:       u32,
}

// Mirrors the E_, K_, P_ and other names of the offsets in winkd.h.
Windows_Offset :: enum {
	Process_Active_Links,
	Process_Id,
	Process_Peb,
	Process_Image_File_Name,
	Process_Vad_Root,
	Process_Thread_List_Head,
	Process_Directory_Table_Base,
	Peb_Image_Base_Address,
	Peb_Process_Parameters,
	Parameters_Image_Path_Name,
	Thread_Apc_Process,
	Thread_List_Entry,
	Thread_Win32_Start_Address,
	Thread_Cid,
	Client_Thread_Id,
}

// Mirrors Profile: the layout of the structures of one version of Windows.
Windows_Profile :: struct {
	build, service_pack, bits, flags: c.int,
	offsets:                          [Windows_Offset]c.int,
}

Windows_Read :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int
Windows_Write :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int

// Mirrors WindCtx. The access procedures return the number of bytes.
Windows_Context :: struct {
	// Owned.
	profile:                  ^Windows_Profile,
	read_physical:            Windows_Read,
	read_kernel_virtual:      Windows_Read,
	write_physical:           Windows_Write,
	// The first argument of the access procedures.
	user:                     rawptr,
	kd_debugger_data_block:   u64,
	ps_loaded_module_list:    u64,
	ps_active_process_head:   u64,
	is_64bit, is_pae, is_arm: c.bool,
	target:                   Windows_Process,
	target_thread:            Windows_Thread,
}

// Mirrors KdCtx, a connection to the kernel debugger.
Kd_Context :: struct {
	windows:             Windows_Context,
	transport:           rawptr,
	sequence_id:         u32,
	last_received_id:    u32,
	// Whether the handshake was done.
	is_synced:           c.int,
	cpu_count:           c.int,
	cpu:                 c.int,
	// Owned lists of ^Windows_Process and of ^Windows_Thread, can be nil.
	processes:           ^util.List,
	threads:             ^util.List,
	lock:                rawptr,
	kernel_module:       Windows_Module,
	context_cache:       [^]u8,
	context_cache_size:  c.int,
	context_cache_valid: c.bool,
	is_breaked:          c.bool,
	interrupt:           ^util.Interrupt,
}

// Mirrors K_OffsetKThreadApcProcess, an offset in the data of the debugger.
KDBG_OFFSET_THREAD_APC_PROCESS :: 0x2a0

// Mirrors KD_E_*.
KD_OK :: 0
KD_MALFORMED :: -3
KD_BREAK :: -5

// Mirrors KD_PACKET_TYPE_STATE_CHANGE64.
KD_PACKET_STATE_CHANGE64 :: 7

// Mirrors DbgKdExceptionStateChange and DbgKdLoadSymbolsStateChange.
KD_STATE_EXCEPTION :: 0x3030
KD_STATE_LOAD_SYMBOLS :: 0x3031

// Mirrors kd_packet_t, whose payload follows.
Kd_Packet :: struct {
	leader:   u32,
	type:     u16,
	length:   u16,
	id:       u32,
	checksum: u32,
}

// Mirrors kd_stc_64 with the data of an exception. winkd_wait_packet() checks
// that the packet is large enough for its state.
Kd_State_Change :: struct {
	state:     u32,
	cpu_level: u16,
	cpu:       u16,
	cpu_count: u32,
	_:         u32,
	thread:    u64,
	pc:        u64,
	exception: struct {
		code:   u32,
		flags:  u32,
		record: u64,
		addr:   u64,
	},
}

// Mirrors TARGET_*, the address space which a dump file is accessed in.
DUMP_TARGET_BACKEND :: 0
DUMP_TARGET_PHYSICAL :: 1
DUMP_TARGET_KERNEL :: 2
DUMP_TARGET_VIRTUAL :: 3

// Mirrors DMP_DUMPTYPE_TRIAGE.
DUMP_TYPE_TRIAGE :: 4

// Mirrors DmpCtx, the data of a descriptor for a dump file.
Dump_Context :: struct {
	windows:                Windows_Context,
	type:                   u32,
	// DUMP_TARGET_*
	target:                 u64,
	kernel_directory_table: u64,
	backend:                ^io.Descriptor,
	// Addresses of the KPRCB, elements are u64.
	processor_blocks:       util.Vector,
	context_offset:         u32,
	switch_frame_offset:    u32,
	thread_process_offset:  u32,
	// Owned, the registers in the header of the dump.
	thread_context:         [^]u8,
	thread_context_size:    c.size_t,
	binary_file:            ^binary.Bin_File,
}

// The part of dmp64_header which is used here. Always use it through a pointer.
Dump_Header :: struct {
	_:                      [2]u32,
	major_version:          u32,
	minor_version:          u32,
	directory_table_base:   u64,
	_:                      u64,
	ps_loaded_module_list:  u64,
	ps_active_process_head: u64,
	machine_type:           u32,
	number_processors:      u32,
	_:                      [9]u64,
	kd_debugger_data_block: u64,
	_:                      [3856]u8,
	dump_type:              u32,
}

// The part of dmp64_triage which is used here. Always use it through a pointer.
Dump_Triage :: struct {
	service_pack_build: u32,
	_:                  [7]u32,
	process_offset:     u32,
	thread_offset:      u32,
	call_stack_offset:  u32,
	call_stack_size:    u32,
	_:                  [6]u32,
	top_of_stack:       u64,
}

// Mirrors dmp_driver_desc.
Dump_Driver :: struct {
	file:      cstring,
	size:      u32,
	timestamp: u32,
	addr:      u64,
}

// Mirrors struct rz_bin_dmp64_obj_t up to drivers.
Dump_Object :: struct {
	header:        ^Dump_Header,
	bitmap_header: rawptr,
	// nil unless the type is DUMP_TYPE_TRIAGE.
	triage:        ^Dump_Triage,
	runs:          rawptr,
	bitmap:        rawptr,
	dtb:           u64,
	pages:         ^util.List,
	data_blocks:   ^util.List,
	// Elements are ^Dump_Driver.
	drivers:       ^util.List,
}

// Mirrors PE_IMAGE_FILE_MACHINE_*.
MACHINE_AMD64 :: 0x8664
MACHINE_ARMNT :: 0x1c4
MACHINE_ARM64 :: 0xaa64

// Mirrors struct context_type_i386, the registers in the memory of the target.
Context_I386 :: struct {
	flags:              u32,
	dr0, dr1, dr2, dr3: u32,
	dr6, dr7:           u32,
	control_word:       u32,
	status_word:        u32,
	tag_word:           u32,
	error_offset:       u32,
	error_selector:     u32,
	data_offset:        u32,
	data_selector:      u32,
	st:                 [8][10]u8,
	spare:              u32,
	gs, fs, es, ds:     u32,
	edi, esi, ebx, edx: u32,
	ecx, eax, ebp, eip: u32,
	cs, eflags:         u32,
	esp, ss:            u32,
	xmm:                [8][16]u8,
	_:                  [384]u8,
}

// Mirrors struct context_type_amd64.
Context_Amd64 :: struct {
	_:                      [6]u64,
	flags:                  u32,
	mxcsr:                  u32,
	cs, ds, es, fs, gs, ss: u16,
	eflags:                 u32,
	dr0, dr1, dr2, dr3:     u64,
	dr6, dr7:               u64,
	rax, rcx, rdx, rbx:     u64,
	rsp, rbp, rsi, rdi:     u64,
	r8, r9, r10, r11:       u64,
	r12, r13, r14, r15:     u64,
	rip:                    u64,
	_:                      [976]u8,
}

// Mirrors struct context_type_arm.
Context_Arm :: struct {
	flags: u32,
	r:     [13]u32,
	sp:    u32,
	lr:    u32,
	pc:    u32,
	cpsr:  u32,
	fpscr: u32,
	_:     u32,
	q:     [16][2]u64,
	bvr:   [8]u32,
	bcr:   [8]u32,
	wvr:   [1]u32,
	wcr:   [1]u32,
	_:     [2]u32,
}

// Mirrors struct context_type_arm64.
Context_Arm64 :: struct {
	flags: u32,
	cpsr:  u32,
	x:     [29]u64,
	fp:    u64,
	lr:    u64,
	sp:    u64,
	pc:    u64,
	v:     [32][2]u64,
	fpcr:  u32,
	fpsr:  u32,
	bcr:   [8]u32,
	bvr:   [8]u64,
	wcr:   [2]u32,
	wvr:   [2]u64,
}

@(default_calling_convention = "c")
foreign {
	// From subprojects/rzwinkd. The caller frees returned lists and objects.
	winkd_get_bits :: proc(windows: ^Windows_Context) -> c.int ---
	winkd_get_sp :: proc(windows: ^Windows_Context) -> c.int ---
	winkd_get_profile :: proc(bits, build, service_pack: c.int) -> ^Windows_Profile ---
	winkd_get_target_base :: proc(windows: ^Windows_Context) -> u64 ---
	winkd_get_target :: proc(windows: ^Windows_Context) -> u32 ---
	winkd_get_target_thread :: proc(windows: ^Windows_Context) -> u32 ---
	winkd_set_target :: proc(windows: ^Windows_Context, pid, tid: u32) -> c.bool ---
	winkd_get_process_at :: proc(windows: ^Windows_Context, addr: u64) -> ^Windows_Process ---
	winkd_get_thread_at :: proc(windows: ^Windows_Context, addr: u64) -> ^Windows_Thread ---
	winkd_list_process :: proc(windows: ^Windows_Context) -> ^util.List ---
	winkd_list_threads :: proc(windows: ^Windows_Context) -> ^util.List ---
	winkd_list_modules :: proc(windows: ^Windows_Context) -> ^util.List ---
	winkd_list_maps :: proc(windows: ^Windows_Context) -> ^util.List ---
	winkd_windmodule_free :: proc(module: rawptr) ---
}

// Reads a little endian value from memory of any alignment.
read_le :: #force_inline proc "contextless" ($T: typeid, data: rawptr) -> T {
	return T(intrinsics.unaligned_load((^T)(data)))
}

// Counterpart of the inline function winkd_read_ptr_at(). Returns 0 if the
// pointer cannot be read.
read_windows_pointer :: proc "contextless" (windows: ^Windows_Context, addr: u64) -> u64 {
	data: [8]u8
	if windows.read_kernel_virtual(windows.user, addr, raw_data(&data), 8 if windows.is_64bit else 4) == 0 {
		return 0
	}
	return read_le(u64, &data) if windows.is_64bit else u64(read_le(u32, &data))
}

// Counterpart of rz_vector_foreach() for u64.
processor_blocks_of :: proc "contextless" (dump: ^Dump_Context) -> []u64 {
	return ([^]u64)(dump.processor_blocks.a)[:dump.processor_blocks.len]
}

#assert(offset_of(Kd_Packet, length) == 6)
#assert(size_of(Kd_Packet) == 16)
#assert(offset_of(Kd_State_Change, cpu) == 6)
#assert(offset_of(Kd_State_Change, thread) == 16)
#assert(offset_of(Kd_State_Change, exception) == 32)
#assert(offset_of(Dump_Header, minor_version) == 12)
#assert(offset_of(Dump_Header, ps_loaded_module_list) == 32)
#assert(offset_of(Dump_Header, number_processors) == 52)
#assert(offset_of(Dump_Header, kd_debugger_data_block) == 0x80)
#assert(offset_of(Dump_Header, dump_type) == 0xf98)
#assert(offset_of(Dump_Triage, process_offset) == 32)
#assert(offset_of(Dump_Triage, call_stack_size) == 44)
#assert(offset_of(Dump_Triage, top_of_stack) == 72)
#assert(offset_of(Context_I386, st) == 56)
#assert(offset_of(Context_I386, gs) == 140)
#assert(offset_of(Context_I386, xmm) == 204)
#assert(size_of(Context_I386) == 716)
#assert(offset_of(Context_Amd64, mxcsr) == 0x34)
#assert(offset_of(Context_Amd64, eflags) == 0x44)
#assert(offset_of(Context_Amd64, rip) == 0xf8)
#assert(size_of(Context_Amd64) == 0x4d0)
#assert(offset_of(Context_Arm, q) == 80)
#assert(offset_of(Context_Arm, wcr) == 404)
#assert(size_of(Context_Arm) == 416)
#assert(offset_of(Context_Arm64, v) == 0x110)
#assert(offset_of(Context_Arm64, bcr) == 0x318)
#assert(offset_of(Context_Arm64, wvr) == 0x380)
#assert(size_of(Context_Arm64) == 0x390)
#assert(offset_of(Windows_Profile, offsets) == 16)
#assert(size_of(Windows_Profile) == 76)
when size_of(rawptr) == 8 {
	#assert(offset_of(Windows_Process, directory_table) == 24)
	#assert(size_of(Windows_Process) == 64)
	#assert(size_of(Windows_Thread) == 24)
	#assert(size_of(Windows_Module) == 24)
	#assert(offset_of(Windows_Map, perm) == 24)
	#assert(size_of(Windows_Map) == 32)
	#assert(offset_of(Windows_Context, target) == 72)
	#assert(size_of(Windows_Context) == 160)
	#assert(offset_of(Kd_Context, is_synced) == 176)
	#assert(offset_of(Kd_Context, processes) == 192)
	#assert(offset_of(Kd_Context, kernel_module) == 216)
	#assert(offset_of(Kd_Context, context_cache_valid) == 252)
	#assert(size_of(Kd_Context) == 264)
	#assert(offset_of(Dump_Context, target) == 168)
	#assert(offset_of(Dump_Context, processor_blocks) == 192)
	#assert(offset_of(Dump_Context, thread_process_offset) == 256)
	#assert(offset_of(Dump_Context, thread_context) == 264)
	#assert(size_of(Dump_Context) == 288)
	#assert(size_of(Dump_Driver) == 24)
	#assert(offset_of(Dump_Object, triage) == 16)
	#assert(offset_of(Dump_Object, drivers) == 64)
}
