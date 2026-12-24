// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import demangler "rz:demangler/odin"
import hash "rz:hash/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Procedures of files which are still in C.
@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_file_delete :: proc(bin: ^Bin, file: ^Bin_File) -> c.bool ---
	rz_bin_file_find_by_arch_bits :: proc(bin: ^Bin, arch: cstring, bits: c.int, machine, filename: cstring) -> ^Bin_File ---
	rz_bin_file_find_by_id :: proc(bin: ^Bin, id: u32) -> ^Bin_File ---
	rz_bin_file_free :: proc(file: rawptr) ---
	rz_bin_file_get_baddr :: proc(file: ^Bin_File) -> u64 ---
	rz_bin_file_new_from_buffer :: proc(bin: ^Bin, filename: cstring, buffer: ^util.Buffer, options: ^Bin_Object_Load_Options, fd: c.int, plugin_name: cstring) -> ^Bin_File ---
	rz_bin_file_set_obj :: proc(file: ^Bin_File, object: ^Bin_Object) -> c.bool ---
	rz_bin_file_set_xtr_data_as_current_obj :: proc(bin: ^Bin, file: ^Bin_File, options: ^Bin_Object_Load_Options, data: ^Bin_Xtr_Data) -> c.bool ---
	rz_bin_file_xtr_load_buffer :: proc(bin: ^Bin, xtr: ^Bin_Xtr_Plugin, filename: cstring, buffer: ^util.Buffer, options: ^Bin_Object_Load_Options, index, fd: c.int) -> ^Bin_File ---
	rz_bin_set_cur_binfile :: proc(bin: ^Bin, file: ^Bin_File) -> c.bool ---
	rz_bin_string_search_opt_init :: proc(options: ^Bin_String_Search_Options) ---
}

// Mirrors O_RDONLY.
@(private = "file")
OPEN_READ_ONLY :: 0

@(private = "file")
OPEN_MODE :: 0o644

@(export)
rz_bin_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(export)
rz_bin_new :: proc "c" () -> ^Bin {
	bin := (^Bin)(util.calloc(1, size_of(Bin)))
	if bin == nil {
		return nil
	}
	bin.demangler = demangler.rz_demangler_new()
	if bin.demangler == nil {
		util.free(bin)
		return nil
	}
	if !util.rz_str_constpool_init(&bin.constpool) {
		demangler.rz_demangler_free(bin.demangler)
		util.free(bin)
		return nil
	}
	bin.event = util.rz_event_new(bin)
	bin.hash = hash.rz_hash_new()
	if bin.event == nil || bin.hash == nil {
		rz_bin_free(bin)
		return nil
	}
	rz_bin_string_search_opt_init(&bin.str_search_cfg)
	bin.filter_rules = BIN_REQ_ALL
	bin.sdb = util.sdb_new0()
	bin.cb_printf = util.rz_cb_default_printf
	bin.want_dbginfo = true
	bin.ids = util.rz_id_storage_new(0, u32(max(i32)))
	bin.binfiles = util.rz_list_newf(rz_bin_file_free)
	bin.plugins = new_plugin_table(&rz_bin_static_plugins, rz_bin_static_plugins_count)
	bin.binxtrs = new_plugin_table(&rz_bin_xtr_static_plugins, rz_bin_xtr_static_plugins_count)
	return bin
}

@(export)
rz_bin_free :: proc "c" (bin: ^Bin) {
	if bin == nil {
		return
	}
	bin.file = nil
	util.free(rawptr(bin.force))
	util.free(rawptr(bin.prefix))
	util.free(rawptr(bin.srcdir))
	util.free(rawptr(bin.strpurge))
	util.rz_vector_free(bin.str_search_cfg.user_unprintable)
	util.rz_list_free(bin.binfiles)
	free_plugin_tables(bin)
	util.rz_list_free(bin.default_hashes)
	util.sdb_free(bin.sdb)
	util.rz_id_storage_free(bin.ids)
	hash.rz_hash_free(bin.hash)
	util.rz_event_free(bin.event)
	util.rz_str_constpool_fini(&bin.constpool)
	demangler.rz_demangler_free(bin.demangler)
	util.free(bin)
}

@(export)
rz_bin_options_init :: proc "c" (options: ^Bin_Options, fd: c.int, baseaddr, loadaddr: u64, patch_relocs: c.bool) {
	options^ = Bin_Options {
		obj_opts = {
			baseaddr = baseaddr,
			loadaddr = loadaddr,
			patch_relocs = patch_relocs,
			elf_load_sections = true,
		},
		fd = fd,
	}
}

// Opens the file unless options.fd is open already.
@(export)
rz_bin_open :: proc "c" (bin: ^Bin, filename: cstring, options: ^Bin_Options) -> ^Bin_File {
	if !util.precondition(bin != nil && bin.iob.io != nil && options != nil) {
		return nil
	}
	if bin.iob.desc_get(bin.iob.io, options.fd) == nil {
		options.fd = bin.iob.fd_open(bin.iob.io, filename, io.PERM_R, OPEN_MODE)
	}
	if options.fd < 0 {
		log_text(.Error, "Couldn't open bin for file '%s'\n", filename, "rz_bin_open")
		return nil
	}
	options.sz = 0
	return rz_bin_open_io(bin, options)
}

// Loads the file again and deletes the old one, also if this fails.
@(export)
rz_bin_reload :: proc "c" (bin: ^Bin, file: ^Bin_File, baseaddr: u64) -> ^Bin_File {
	if !util.precondition(bin != nil && file != nil) {
		return nil
	}
	options: Bin_Options
	rz_bin_options_init(&options, file.fd, baseaddr, file.loadaddr, false)
	options.obj_opts.elf_load_sections = false
	if file.o != nil {
		previous := &file.o.opts
		options.obj_opts.patch_relocs = previous.patch_relocs
		options.obj_opts.elf_load_sections = previous.elf_load_sections
		options.obj_opts.elf_checks_sections = previous.elf_checks_sections
		options.obj_opts.elf_checks_segments = previous.elf_checks_segments
		options.obj_opts.big_endian = previous.big_endian
	}
	options.filename = file.file
	util.rz_buf_seek(file.buf, 0, util.BUFFER_SEEK_SET)
	new_file := rz_bin_open_buf(bin, file.buf, &options)
	// An extract plugin reuses the file with the same name.
	if new_file != file {
		rz_bin_file_delete(bin, file)
	}
	return new_file
}

@(private = "file")
load_archive :: proc "contextless" (bin: ^Bin, buffer: ^util.Buffer, options: ^Bin_Options) -> (file: ^Bin_File, ok: bool) {
	iterator: util.Iterator
	if !util.ht_sp_as_iter(bin.binxtrs, &iterator) {
		return nil, false
	}
	defer util.rz_iterator_fini(&iterator)
	if !bin.use_xtr || options.pluginname != nil {
		return nil, true
	}
	for {
		value := (^^Bin_Xtr_Plugin)(util.rz_iterator_next(&iterator))
		if value == nil {
			break
		}
		xtr := value^
		if xtr.check_buffer == nil {
			log_text(.Error, "Missing check_buffer callback for '%s'\n", xtr.name, "rz_bin_open_buf")
			continue
		}
		if !xtr.check_buffer(buffer) {
			continue
		}
		if xtr.extract_from_buffer != nil ||
		   xtr.extractall_from_buffer != nil ||
		   xtr.extract_from_bytes != nil ||
		   xtr.extractall_from_bytes != nil {
			file = rz_bin_file_xtr_load_buffer(
				bin,
				xtr,
				bin.file,
				buffer,
				&options.obj_opts,
				options.xtr_idx,
				options.fd,
			)
		}
	}
	return file, true
}

// Loads the first file of an archive or the buffer itself, and makes the file
// the current one.
@(export)
rz_bin_open_buf :: proc "c" (bin: ^Bin, buffer: ^util.Buffer, options: ^Bin_Options) -> ^Bin_File {
	if !util.precondition(bin != nil && options != nil) {
		return nil
	}
	bin.file = options.filename
	if options.obj_opts.loadaddr == max(u64) {
		options.obj_opts.loadaddr = 0
	}
	file, ok := load_archive(bin, buffer, options)
	if !ok {
		return nil
	}
	if file == nil {
		file = rz_bin_file_new_from_buffer(
			bin,
			bin.file,
			buffer,
			&options.obj_opts,
			options.fd,
			options.pluginname,
		)
		if file == nil {
			return nil
		}
	}
	rz_bin_file_set_obj(file, file.o)
	rz_bin_set_cur_binfile(bin, file)
	util.rz_id_storage_set(bin.ids, bin.cur, file.id)
	return file
}

@(export)
rz_bin_open_io :: proc "c" (bin: ^Bin, options: ^Bin_Options) -> ^Bin_File {
	if !util.precondition(bin != nil && options != nil && bin.iob.io != nil) {
		return nil
	}
	if !util.precondition(options.fd >= 0 && i64(options.sz) >= 0) {
		return nil
	}
	filename := bin.iob.fd_get_name(bin.iob.io, options.fd)
	if options.obj_opts.loadaddr == max(u64) {
		options.obj_opts.loadaddr = 0
	}

	// The memory of a debugged process lacks parts of the file, so prefer the
	// file itself. This is not possible if the process is on another machine.
	buffer: ^util.Buffer
	if bin.iob.fd_is_dbg(bin.iob.io, options.fd) {
		buffer = util.rz_buf_new_file(filename, OPEN_READ_ONLY, 0)
	}
	if buffer == nil {
		buffer = util.rz_buf_new_with_io_fd(&bin.iob, options.fd)
	}
	if buffer == nil {
		return nil
	}

	if options.sz == 0 {
		options.sz = util.rz_buf_size(buffer)
	}
	if options.obj_opts.loadaddr != 0 || options.sz != util.rz_buf_size(buffer) {
		slice := util.rz_buf_new_slice(buffer, options.obj_opts.loadaddr, options.sz)
		util.rz_buf_free(buffer)
		buffer = slice
	}

	options.filename = filename
	file := rz_bin_open_buf(bin, buffer, options)
	util.rz_buf_free(buffer)
	return file
}

// Returns max(u64) if it is unknown.
@(export)
rz_bin_get_baddr :: proc "c" (bin: ^Bin) -> u64 {
	if !util.precondition(bin != nil) {
		return max(u64)
	}
	return rz_bin_file_get_baddr(bin.cur)
}

// Returns max(u64) if it is unknown.
@(export)
rz_bin_get_laddr :: proc "c" (bin: ^Bin) -> u64 {
	if !util.precondition(bin != nil) {
		return max(u64)
	}
	object := rz_bin_cur_object(bin)
	return object.opts.loadaddr if object != nil else max(u64)
}

// Moves the current object to the address, or back to the one of the file if
// the address is max(u64).
@(export)
rz_bin_set_baddr :: proc "c" (bin: ^Bin, baddr: u64) {
	if !util.precondition(bin != nil) {
		return
	}
	object := rz_bin_cur_object(bin)
	if object == nil || object.plugin == nil || object.plugin.baddr == nil {
		return
	}
	file_baddr := object.plugin.baddr(bin.cur)
	if baddr == max(u64) {
		object.opts.baseaddr = file_baddr
		object.baddr_shift = 0
	} else if file_baddr != max(u64) {
		object.opts.baseaddr = baddr
		object.baddr_shift = i64(baddr - file_baddr)
	}
}

@(export)
rz_bin_is_static :: proc "c" (bin: ^Bin) -> c.int {
	if !util.precondition(bin != nil) {
		return 0
	}
	object := rz_bin_cur_object(bin)
	return c.int(object != nil && rz_bin_object_is_static(object))
}

@(export)
rz_bin_use_arch :: proc "c" (bin: ^Bin, arch: cstring, bits: c.int, machine, filename: cstring) -> c.bool {
	if !util.precondition(bin != nil && arch != nil) {
		return false
	}
	file := rz_bin_file_find_by_arch_bits(bin, arch, bits, machine, filename)
	if file == nil {
		util.rz_log(
			"rz_bin_use_arch",
			#file,
			#line,
			.Warn,
			nil,
			"Cannot find binfile with arch/bits %s/%d\n",
			arch,
			bits,
		)
		return false
	}

	object := object_with_arch(file, arch, bits, machine, filename)
	if object == nil && file.xtr_data != nil {
		data := (^Bin_Xtr_Data)(util.rz_list_get_n(file.xtr_data, 0))
		if data != nil && data.loaded == 0 {
			options := Bin_Object_Load_Options {
				baseaddr = max(u64),
				loadaddr = rz_bin_get_laddr(bin),
			}
			if !rz_bin_file_set_xtr_data_as_current_obj(bin, file, &options, data) {
				return false
			}
		}
		object = file.o
	}
	return rz_bin_file_set_obj(file, object) && rz_bin_set_cur_binfile(bin, file)
}

// Makes the matching file the current one. The machine and the filename are optional.
@(export)
rz_bin_select :: proc "c" (bin: ^Bin, arch: cstring, bits: c.int, machine, filename: cstring) -> c.bool {
	if !util.precondition(bin != nil && arch != nil) {
		return false
	}
	file := rz_bin_file_find_by_arch_bits(bin, arch, bits, machine, filename)
	if file == nil {
		return false
	}
	object := object_with_arch(file, arch, bits, machine, filename)
	return rz_bin_file_set_obj(file, object) && rz_bin_set_cur_binfile(bin, file)
}

@(export)
rz_bin_select_bfid :: proc "c" (bin: ^Bin, id: u32) -> c.bool {
	if !util.precondition(bin != nil) {
		return false
	}
	file := rz_bin_file_find_by_id(bin, id)
	return file != nil && rz_bin_file_set_obj(file, file.o) && rz_bin_set_cur_binfile(bin, file)
}

@(export)
rz_bin_set_user_ptr :: proc "c" (bin: ^Bin, user: rawptr) {
	bin.user = user
}

@(export)
rz_bin_get_size :: proc "c" (bin: ^Bin) -> u64 {
	if !util.precondition(bin != nil) {
		return max(u64)
	}
	object := rz_bin_cur_object(bin)
	return object.size if object != nil else 0
}

@(export)
rz_bin_cur :: proc "c" (bin: ^Bin) -> ^Bin_File {
	if !util.precondition(bin != nil) {
		return nil
	}
	return bin.cur
}

@(export)
rz_bin_cur_object :: proc "c" (bin: ^Bin) -> ^Bin_Object {
	if !util.precondition(bin != nil) {
		return nil
	}
	return bin.cur.o if bin.cur != nil else nil
}

@(export)
rz_bin_load_filter :: proc "c" (bin: ^Bin, rules: u64) {
	bin.filter_rules = rules
}

// Returns the first file which has the address.
@(export)
rz_bin_file_at :: proc "c" (bin: ^Bin, address: u64) -> ^Bin_File {
	node := bin.binfiles.head if bin.binfiles != nil else nil
	for value in next_value(&node) {
		file := (^Bin_File)(value)
		if file.o == nil {
			continue
		}
		if rz_bin_object_get_map_at(file.o, address, true) != nil {
			return file
		}
		start := file.o.opts.baseaddr
		if address >= start && address < start + u64(file.size) {
			return file
		}
	}
	return nil
}

// Demangles the names again if the flags change.
@(export)
rz_bin_demangle_with_flags :: proc "c" (bin: ^Bin, flags: demangler.Demangler_Flags) {
	if !util.precondition(bin != nil && bin.binfiles != nil) {
		return
	}
	if demangler.rz_demangler_get_flags(bin.demangler) == flags {
		return
	}
	demangler.rz_demangler_set_flags(bin.demangler, flags)
	if !bin.demangle {
		return
	}
	node := bin.binfiles.head
	for value in next_value(&node) {
		file := (^Bin_File)(value)
		if file != nil && file.o != nil {
			demangle_object_again(file.o, demangler_of_language(bin, file.o.lang), flags)
		}
	}
}

// Logs a message with a format for one string.
log_text :: #force_no_inline proc "contextless" (
	level: util.Log_Level,
	format, text, procedure: cstring,
	location := #caller_location,
) {
	util.rz_log(procedure, #file, u32(location.line), level, nil, format, text)
}
