// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_core, exported through the C ABI declared in
// librz/include/rz_core.h. See doc/odin.md for the porting rules.
//
// This file has the types of rz_core.h which the files of the package share, and
// command_abi.odin those of rz_cmd.h. test_core_layout.c checks the C side of all
// layouts.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import crypto "rz:crypto/odin"
import debug "rz:debug/odin"
import egg "rz:egg/odin"
import flag "rz:flag/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import lang "rz:lang/odin"
import mark "rz:mark/odin"
import search "rz:search/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("rz_core was only ported for Linux")
}

// Mirrors RzCorePlugin. The callbacks get the state of the plugin for this core.
Core_Plugin :: struct {
	name:     cstring,
	desc:     cstring,
	license:  cstring,
	author:   cstring,
	version:  cstring,
	init:     proc "c" (core: ^Core, user: ^rawptr) -> c.bool,
	fini:     proc "c" (core: ^Core, user: rawptr) -> c.bool,
	analysis: proc "c" (core: ^Core, user: rawptr) -> c.bool,
}

#assert(offset_of(Core_Plugin, analysis) == 56)
#assert(size_of(Core_Plugin) == 64)

// Mirrors RzCoreSeekItem.
Seek_Item :: struct {
	offset:     u64,
	cursor:     c.int,
	is_current: c.bool,
	// Relative to the current item: < 0 for undos, > 0 for redos
	idx:        c.int,
}

#assert(offset_of(Seek_Item, idx) == 16)
#assert(size_of(Seek_Item) == 24)

// Mirrors RzCoreFile.
Core_File :: struct {
	core:        ^Core,
	dbg:         c.int,
	fd:          c.int,
	// The address of rizin -m
	loadaddr:    u64,
	// Of ^binary.Bin_File
	binfiles:    util.Pointer_Vector,
	// Of ^io.Descriptor, which were opened while mapping, for example for zeroed maps
	extra_files: util.Pointer_Vector,
	// Of ^io.Map
	maps:        util.Pointer_Vector,
}

#assert(offset_of(Core_File, maps) == 136)
#assert(offset_of(Core_File, maps) == 136)
#assert(size_of(Core_File) == 192)

// Mirrors RzCoreIOMapInfo, the user data of io.Map.
Io_Map_Info :: struct {
	cf:        ^Core_File,
	// The permissions of the binary, which can differ from those of the map if the file is
	// read-only
	perm_orig: c.int,
}

#assert(offset_of(Io_Map_Info, perm_orig) == 8)
#assert(size_of(Io_Map_Info) == 16)

// Mirrors RzCoreTimes.
Core_Times :: struct {
	loadlibs_init_time: u64,
	loadlibs_time:      u64,
	file_open_time:     u64,
}

#assert(offset_of(Core_Times, file_open_time) == 16)
#assert(size_of(Core_Times) == 24)

// Mirrors RZ_CORE_ASMQJMPS_*.
ASMQJMPS_NUM :: 10
ASMQJMPS_LETTERS :: 26
ASMQJMPS_MAX_LETTERS :: 26 * 26 * 26 * 26 * 26
ASMQJMPS_LEN_LETTERS :: 5

// Mirrors RzCoreAutocomplete.
Autocomplete :: struct {
	cmd:       cstring,
	length:    c.int,
	n_subcmds: c.int,
	locked:    c.bool,
	type:      c.int,
	subcmds:   [^]^Autocomplete,
}

#assert(offset_of(Autocomplete, subcmds) == 24)
#assert(size_of(Autocomplete) == 32)

// Mirrors RzCoreGadget.
Screen_Gadget :: struct {
	x:   c.int,
	y:   c.int,
	w:   c.int,
	h:   c.int,
	cmd: cstring,
}

#assert(offset_of(Screen_Gadget, cmd) == 16)
#assert(size_of(Screen_Gadget) == 24)

// Mirrors RzCoreAddrOptions.
Address_Options :: struct {
	show_offset:             c.bool,
	prefer_function:         c.bool,
	show_flag:               c.bool,
	use_decimal:             c.bool,
	show_color:              c.bool,
	show_source_info:        c.bool,
	use_realnames:           c.bool,
	// 0 for no limit, negative for the default
	max_flag_delta:          i64,
	use_spaces_around_delta: c.bool,
}

#assert(offset_of(Address_Options, use_spaces_around_delta) == 16)
#assert(size_of(Address_Options) == 24)

// Mirrors RzCoreAddr.
Address_Description :: struct {
	addr:          u64,
	name:          cstring,
	fcn_name:      cstring,
	fcn_addr:      u64,
	fcn_delta:     i64,
	flag_name:     cstring,
	flag_offset:   u64,
	flag_delta:    i64,
	source_file:   cstring,
	source_line:   u32,
	source_column: u32,
}

#assert(offset_of(Address_Description, source_column) == 76)
#assert(size_of(Address_Description) == 80)

// Mirrors RzTaskState.
Task_State :: enum c.int {
	Before_Start,
	Running,
	Sleeping,
	Done,
}

// Mirrors RzCoreTask.
Task :: struct {
	sched:         ^Task_Scheduler,
	id:            c.int,
	state:         Task_State,
	transient:     c.bool,
	refcount:      c.int,
	running_sem:   ^util.Thread_Semaphore,
	dispatched:    c.bool,
	dispatch_cond: ^util.Thread_Condition,
	dispatch_lock: ^util.Thread_Lock,
	thread:        ^util.Thread,
	breaked:       c.bool,
	// nil for the main task
	runner:        proc "c" (sched: ^Task_Scheduler, user: rawptr),
	runner_free:   proc "c" (user: rawptr),
	runner_user:   rawptr,
}

#assert(offset_of(Task, thread) == 56)
#assert(offset_of(Task, runner_user) == 88)
#assert(size_of(Task) == 96)

// Mirrors RzCoreTaskScheduler.
Task_Scheduler :: struct {
	ctx_switch:       proc "c" (next: ^Task, user: rawptr),
	ctx_switch_user:  rawptr,
	break_cb:         proc "c" (task: ^Task, user: rawptr),
	break_cb_user:    rawptr,
	task_id_next:     c.int,
	// Of ^Task
	tasks:            ^util.List,
	tasks_queue:      ^util.List,
	oneshot_queue:    ^util.List,
	oneshots_enqueued: c.int,
	current_task:     ^Task,
	main_task:        ^Task,
	lock:             ^util.Thread_Lock,
	tasks_running:    c.int,
	oneshot_running:  c.bool,
}

#assert(offset_of(Task_Scheduler, oneshot_running) == 100)
#assert(size_of(Task_Scheduler) == 104)

// Mirrors RzCoreSeekHistory. The vectors are of Seek_Item.
Seek_History :: struct {
	undos:      util.Vector,
	redos:      util.Vector,
	saved_set:  c.bool,
	saved_item: Seek_Item,
}

#assert(offset_of(Seek_History, saved_item) == 120)
#assert(size_of(Seek_History) == 144)

// Main procedure of a program, like rz_main_rz_ax().
Main :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int

// Mirrors RzCore. rz_arch and rz_debug have own views of its first members.
Core :: struct {
	rasm:                ^arch.Asm,
	ptr_alignment_I:     u8,
	analysis:            ^arch.Analysis,
	ptr_alignment_II:    u8,
	bin:                 ^binary.Bin,
	ptr_alignment_III:   u8,
	io:                  ^io.Io,
	// Name => ^Core_Plugin
	plugins:             ^util.HtSP,
	plugin_contexts:     ^util.HtSP,
	config:              ^config.Config,
	// Name => ^config.Config
	plugin_configs:      ^util.HtSP,
	offset:              u64,
	// The offset for $$, which temporary seeks do not change
	prompt_offset:       u64,
	blocksize:           u32,
	blocksize_max:       u32,
	// The bytes at the offset. loaded_block() reads them again if block_stale is set.
	block:               [^]u8,
	yank_buf:            ^util.Buffer,
	yank_addr:           u64,
	tmpseek:             c.bool,
	vmode:               c.bool,
	// The memory can have changed since block was read. It is set before each command.
	block_stale:         c.bool,
	interrupted:         c.int,
	cons:                ^cons.Cons,
	file:                ^Core_File,
	// Of ^Core_File
	files:               ^util.List,
	num:                 ^util.Num,
	rc:                  u64,
	lib:                 ^util.Lib,
	rcmd:                ^Command_Registry,
	root_cmd_descriptor: Legacy_Command_Descriptor,
	// Of ^Legacy_Command_Descriptor
	cmd_descriptors:     ^util.List,
	times:               ^Core_Times,
	parser:              ^arch.Parse,
	print:               ^util.Print,
	lang:                ^lang.Lang,
	dbg:                 ^debug.Debug,
	flags:               ^flag.Flag,
	marks:               ^mark.Mark,
	lastsearch:          cstring,
	search:              ^search.Search,
	egg:                 ^egg.Egg,
	crypto:              ^crypto.Crypto,
	// RzAGraph
	graph:               ^Ascii_Graph,
	cmdqueue:            cstring,
	lastcmd:             cstring,
	is_lastcmd:          c.bool,
	is_pipe:             c.bool,
	cmdlog:              cstring,
	last_cmd_status:     Command_Status,
	cmdrepeat:           c.int,
	cmdtimes:            cstring,
	cmd_in_backticks:    c.bool,
	rtr_n:               c.int,
	// Array of RzCoreRtrHost
	rtr_host:            rawptr,
	asmqjmps:            [^]u64,
	asmqjmps_count:      c.int,
	asmqjmps_size:       c.int,
	is_asmqjmps_letter:  c.bool,
	keep_asmqjmps:       c.bool,
	// RzCoreVisual
	visual:              rawptr,
	http_up:             c.int,
	gdbserver_up:        c.int,
	stkcmd:              cstring,
	in_search:           c.bool,
	// Of RzCoreCmpWatcher
	watchers:            ^util.List,
	// Of cstring
	scriptstack:         ^util.List,
	tasks:               Task_Scheduler,
	max_cmd_depth:       c.int,
	switch_file_view:    u8,
	sdb:                 ^util.Sdb,
	incomment:           c.int,
	curtab:              c.int,
	seltab:              c.int,
	cmdremote:           cstring,
	curtheme:            cstring,
	break_loop:          c.bool,
	binat:               c.bool,
	fixedbits:           c.bool,
	fixedarch:           c.bool,
	fixedblock:          c.bool,
	table_query:         cstring,
	c2:                  ^Core,
	autocomplete:        ^Autocomplete,
	autocomplete_type:   c.int,
	maxtab:              c.int,
	ev:                  ^util.Event,
	// Of ^Screen_Gadget
	gadgets:             ^util.List,
	scr_gadgets:         c.bool,
	log_events:          c.bool,
	// Of cstring
	ropchain:            ^util.List,
	seek_history:        Seek_History,
	hash:                ^hash.Hash,
	// Of cstring
	warnings_after:      ^util.List,
	sys_path:            ^util.Path,
	intr:                ^util.Interrupt,
	vmarks_init:         c.bool,
	vmarks:              [256]u64,
	rz_main_rizin:       Main,
	rz_main_rz_find:     Main,
	rz_main_rz_diff:     Main,
	rz_main_rz_bin:      Main,
	rz_main_rz_run:      Main,
	rz_main_rz_gg:       Main,
	rz_main_rz_asm:      Main,
	rz_main_rz_ax:       Main,
	offname_cache:       cstring,
	temporary_profile:   cstring,
}

#assert(offset_of(Core, config) == 72)
#assert(offset_of(Core, offset) == 88)
#assert(offset_of(Core, cons) == 144)
#assert(offset_of(Core, root_cmd_descriptor) == 200)
#assert(offset_of(Core, parser) == 1264)
#assert(offset_of(Core, last_cmd_status) == 1384)
#assert(offset_of(Core, rtr_host) == 1408)
#assert(offset_of(Core, tasks) == 1488)
#assert(offset_of(Core, seek_history) == 1712)
#assert(offset_of(Core, vmarks) == 1896)
#assert(offset_of(Core, temporary_profile) == 4016)
#assert(offset_of(Core, offname_cache) == 4008)
#assert(size_of(Core) == 4024)

// Mirrors RzBinSymNames.
Symbol_Names :: struct {
	// Prefix of flags
	pfx:        cstring,
	name:       cstring,
	symbolname: cstring,
	libname:    cstring,
	nameflag:   cstring,
	demname:    cstring,
	demflag:    cstring,
	classname:  cstring,
	classflag:  cstring,
	methname:   cstring,
	methflag:   cstring,
}

#assert(offset_of(Symbol_Names, methflag) == 80)
#assert(size_of(Symbol_Names) == 88)

// Mirrors RzAnalysisDisasmText.
Disassembly_Text :: struct {
	offset: u64,
	// Destination of a jump, or max(u64)
	arrow:  u64,
	text:   cstring,
}

#assert(offset_of(Disassembly_Text, text) == 16)
#assert(size_of(Disassembly_Text) == 24)

// Mirrors RzCoreMathOptions.
Math_Options :: struct {
	// 0 for no limit
	timeout_ms: u64,
}

#assert(size_of(Math_Options) == 8)

// Mirrors RzCoreAnalysisNameType.
Analysis_Name_Type :: enum c.int {
	Var,
	Function,
	Flag,
	Address,
}

// Mirrors RzCoreAnalysisName.
Analysis_Name :: struct {
	name:     cstring,
	realname: cstring,
	type:     Analysis_Name_Type,
	offset:   u64,
}

#assert(offset_of(Analysis_Name, offset) == 24)
#assert(size_of(Analysis_Name) == 32)

// Mirrors RzCoreAnalysisType.
Analysis_Type :: enum c.int {
	Simple,
	Deep,
	Experimental,
}

// Mirrors RzCoreDecodedBytes.
Decoded_Bytes :: struct {
	an_op:       arch.Analysis_Op,
	as_op:       arch.Asm_Op,
	hint:        ^arch.Analysis_Hint,
	opcode:      cstring,
	disasm:      cstring,
	pseudo:      cstring,
	mnemonic:    cstring,
	description: cstring,
	mask:        cstring,
	bytes:       cstring,
	oplen:       c.int,
}

#assert(offset_of(Decoded_Bytes, as_op) == 1008)
#assert(offset_of(Decoded_Bytes, oplen) == 1248)
#assert(size_of(Decoded_Bytes) == 1256)

// Mirrors RzCoreGraphFormat.
Graph_Format :: enum c.int {
	Visual,
	Sdb,
	Gml,
	Dot,
	Json,
	Json_Disasm,
	Cmd,
	Ascii_Art,
	Unknown,
}

// Mirrors RzCoreGraphType.
Graph_Type :: enum c.int {
	Dataref,
	Funcall,
	Diff,
	Block_Fun,
	Import,
	Ref,
	Line,
	Xref,
	Custom,
	Normal,
	Il,
	Icfg,
	Cfg,
	Unknown,
}

// Mirrors RzCoreILPrintOptions.
Il_Print_Options :: struct {
	// If false, print exactly n_lines and ignore the number of bytes
	cbytes:   c.bool,
	pretty:   c.bool,
	colorize: c.bool,
	unicode:  c.bool,
	// Of ^Disassembly_Text
	vec:      ^util.Pointer_Vector,
}

#assert(offset_of(Il_Print_Options, vec) == 8)
#assert(size_of(Il_Print_Options) == 16)

// Mirrors RZ_MIDFLAGS_*.
MIDFLAGS_HIDE :: 0
MIDFLAGS_SHOW :: 1
MIDFLAGS_REALIGN :: 2
MIDFLAGS_SYMALIGN :: 3

// Mirrors RzCoreAsmHit.
Asm_Hit :: struct {
	addr:  u64,
	code:  cstring,
	len:   c.int,
	valid: u8,
}

#assert(offset_of(Asm_Hit, valid) == 20)
#assert(size_of(Asm_Hit) == 24)

// Mirrors RzCoreDisasmOptions.
Disassembly_Options :: struct {
	invbreak: c.int,
	// If 0, print exactly nlines instructions and ignore the length
	cbytes:   c.int,
	function: ^arch.Analysis_Function,
	// Of ^Disassembly_Text. Not nil: append here instead of printing
	vec:      ^util.Pointer_Vector,
}

#assert(offset_of(Disassembly_Options, vec) == 16)
#assert(size_of(Disassembly_Options) == 24)

// Mirrors RZ_CORE_MAX_DISASM.
MAX_DISASM :: 1024 * 1024 * 8

// Mirrors RzCoreDisasmOp.
Disassembly_Op :: struct {
	offset:           u64,
	size:             u64,
	hex:              cstring,
	assembly:         cstring,
	assembly_colored: cstring,
}

#assert(offset_of(Disassembly_Op, assembly_colored) == 32)
#assert(size_of(Disassembly_Op) == 40)

// Mirrors RzCoreBinFilter.
Bin_Filter :: struct {
	offset: u64,
	name:   cstring,
}

#assert(offset_of(Bin_Filter, name) == 8)
#assert(size_of(Bin_Filter) == 16)

// Mirrors RzCorePrintFormatType.
Print_Format_Type :: enum c.int {
	Octal,
	Integer,
	Hexadecimal,
	Invalid,
}

// Mirrors RzCorePrintDisasmStringsMode.
Disassembly_Strings_Mode :: enum c.int {
	Bytes,
	Inst,
	Block,
	Function,
}

// Mirrors RzCoreAnalysisStatsItem.
Statistics_Item :: struct {
	youarehere:   u32,
	flags:        u32,
	comments:     u32,
	functions:    u32,
	blocks:       u32,
	in_functions: u32,
	symbols:      u32,
	strings:      u32,
	signatures:   u32,
	imports:      u32,
	perm:         u32,
}

#assert(offset_of(Statistics_Item, perm) == 40)
#assert(size_of(Statistics_Item) == 44)

// Mirrors RzCoreAnalysisStats. blocks is of Statistics_Item.
Statistics :: struct {
	from:   u64,
	to:     u64,
	step:   u64,
	blocks: util.Vector,
}

#assert(offset_of(Statistics, blocks) == 24)
#assert(size_of(Statistics) == 80)

// Mirrors rz_str_get().
text_or_empty :: proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else ""
}

// Enables messages like RZ_LOG_DEBUG(). Mirrors RZ_BUILD_DEBUG in rz_userconf.h.
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)
