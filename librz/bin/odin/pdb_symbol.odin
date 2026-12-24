// SPDX-FileCopyrightText: 2014-2020 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// The first number in the symbols of a module, whose names end with a NUL.
@(private = "file")
SIGNATURE_C13 :: 4

// Mirrors cvpsf* in symbol_enum.h.
@(private = "file")
Public_Flag :: enum u32 {
	Code,
	Function,
	Managed,
	Msil,
}

@(private = "file")
free_symbol_data :: proc "contextless" (kind: Pdb_Symbol_Kind, data: rawptr) {
	if data == nil {
		return
	}
	switch kind {
	case .Data:
		util.free((^Pdb_Data_Symbol)(data).name)
	case .Public:
		util.free((^Pdb_Public_Symbol)(data).name)
	}
	util.free(data)
}

@(private = "file")
free_symbol :: proc "c" (data: rawptr) {
	symbol := (^Pdb_Symbol)(data)
	if symbol != nil {
		free_symbol_data(symbol.kind, symbol.data)
		util.free(symbol)
	}
}

@(private = "file")
parse_section_offset :: proc "contextless" (r: ^Pdb_Reader, offset: ^Pdb_Section_Offset) -> bool {
	return pdb_read(r, &offset.offset) && pdb_read(r, &offset.section_index)
}

@(private = "file")
parse_name :: proc "contextless" (r: ^Pdb_Reader, record: Pdb_Symbol_Record, name: ^[^]u8) -> bool {
	return pdb_read_pascal_string(r, name) if record < .St_Max else pdb_read_string(r, name)
}

@(private = "file")
parse_data_symbol :: proc "contextless" (r: ^Pdb_Reader, record: Pdb_Symbol_Record) -> ^Pdb_Data_Symbol {
	data: Pdb_Data_Symbol
	if !pdb_read(r, &data.type_index) || !parse_section_offset(r, &data.offset) || !parse_name(r, record, &data.name) {
		return nil
	}
	#partial switch record {
	case .Global_Managed_Data, .Global_Managed_Data_St:
		data.managed = true
		data.global = true
	case .Global_Data, .Global_Data_St:
		data.global = true
	case .Local_Managed_Data, .Local_Managed_Data_St:
		data.managed = true
	}
	return keep_symbol(data)
}

@(private = "file")
parse_public_symbol :: proc "contextless" (r: ^Pdb_Reader, record: Pdb_Symbol_Record) -> ^Pdb_Public_Symbol {
	flags: bit_set[Public_Flag; u32]
	data: Pdb_Public_Symbol
	if !pdb_read(r, &flags) || !parse_section_offset(r, &data.offset) || !parse_name(r, record, &data.name) {
		return nil
	}
	data.code = .Code in flags
	data.function = .Function in flags
	data.managed = .Managed in flags
	data.msil = .Msil in flags
	return keep_symbol(data)
}

// Returns a copy on the heap which takes ownership of the name.
@(private = "file")
keep_symbol :: proc "contextless" (data: $T) -> ^T {
	kept := (^T)(util.calloc(1, size_of(T)))
	if kept == nil {
		util.free(data.name)
		return nil
	}
	kept^ = data
	return kept
}

// Returns a vector of ^Pdb_Symbol, or nil if there is no memory. Records of an
// unknown type are skipped, a malformed one ends the list.
@(private = "file")
parse_symbols :: proc "contextless" (r: Pdb_Reader) -> ^util.Pointer_Vector {
	symbols := util.rz_pvector_new(free_symbol)
	if symbols == nil {
		return nil
	}
	r := r
	for !pdb_at_end(&r) {
		index := u32(r.offset)
		length: u16
		if !pdb_read(&r, &length) || length < size_of(Pdb_Symbol_Record) {
			break
		}
		content := pdb_take(&r, int(length))
		record: Pdb_Symbol_Record
		if !pdb_read(&content, &record) {
			break
		}
		kind: Pdb_Symbol_Kind
		data: rawptr
		#partial switch record {
		case .Local_Data,
		     .Local_Data_St,
		     .Global_Data,
		     .Global_Data_St,
		     .Local_Managed_Data,
		     .Local_Managed_Data_St,
		     .Global_Managed_Data,
		     .Global_Managed_Data_St:
			kind = .Data
			data = parse_data_symbol(&content, record)
		case .Public, .Public_St:
			kind = .Public
			data = parse_public_symbol(&content, record)
		case:
			when BUILD_DEBUG {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"unimplemented symbol kind: 0x%x\n",
					c.uint(record),
				)
			}
			continue
		}
		if data == nil {
			break
		}
		symbol := (^Pdb_Symbol)(util.malloc(size_of(Pdb_Symbol)))
		if symbol == nil {
			free_symbol_data(kind, data)
			util.rz_pvector_free(symbols)
			return nil
		}
		symbol^ = {index, record, length, kind, data}
		util.rz_vector_push(&symbols.v, &symbol)
	}
	return symbols
}

pdb_parse_global_symbols :: proc "contextless" (pdb: ^Pdb, stream: ^Pdb_Stream) -> bool {
	pdb.global_symbols = (^Pdb_Global_Symbols)(util.calloc(1, size_of(Pdb_Global_Symbols)))
	if pdb.global_symbols == nil {
		log_error("Error allocating memory.\n", #procedure)
		return false
	}
	pdb.global_symbols.symbols = parse_symbols({data = pdb_stream_bytes(stream.data)})
	return pdb.global_symbols.symbols != nil
}

pdb_free_global_symbols :: proc "contextless" (stream: ^Pdb_Global_Symbols) {
	if stream != nil {
		util.rz_pvector_free(stream.symbols)
		util.free(stream)
	}
}

@(private = "file")
free_module_info :: proc "c" (data: rawptr) {
	info := (^Pdb_Module_Info)(data)
	if info != nil {
		util.rz_pvector_free(info.symbols)
		util.free(info)
	}
}

@(private = "file")
parse_module_info :: proc "contextless" (pdb: ^Pdb, module: ^Pdb_Dbi_Module, info: ^Pdb_Module_Info) -> bool {
	info.stream_index = module.stream
	info.symbols_size = module.symbols_size
	if info.symbols_size == 0 {
		return true
	}
	stream := pdb_stream_at(pdb, info.stream_index)
	if stream == nil {
		return false
	}
	info.data = stream.data
	bytes := pdb_stream_bytes(stream.data)
	r := Pdb_Reader {
		data = bytes[:min(len(bytes), int(info.symbols_size))],
	}
	signature: u32
	pdb_read(&r, &signature) or_return
	if signature != SIGNATURE_C13 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Unsupported symbol data format: 0x%x\n",
			signature,
		)
		return false
	}
	info.symbols = parse_symbols(r)
	return info.symbols != nil
}

// Parse the symbols of all modules, which need the DBI stream.
pdb_parse_module_infos :: proc "contextless" (pdb: ^Pdb) -> bool {
	pdb.module_infos = util.rz_pvector_new(free_module_info)
	if pdb.module_infos == nil {
		return false
	}
	for module in elements(pdb.dbi.modules, Pdb_Dbi_Module) {
		info := (^Pdb_Module_Info)(util.calloc(1, size_of(Pdb_Module_Info)))
		if info == nil {
			return false
		}
		if !parse_module_info(pdb, module, info) {
			free_module_info(info)
			return false
		}
		util.rz_vector_push(&pdb.module_infos.v, &info)
	}
	return true
}

@(private = "file")
visit_symbols :: proc "contextless" (
	pdb: ^Pdb,
	symbols: ^util.Pointer_Vector,
	callback: Pdb_Symbol_Callback,
	user: rawptr,
) -> bool {
	for symbol in elements(symbols, Pdb_Symbol) {
		if !callback(pdb, symbol, user) {
			return false
		}
	}
	return true
}

// Call callback for the global symbols, then for those of each module, until it
// returns false. Then the result is false, too.
@(export)
rz_pdb_all_symbols_foreach :: proc "c" (pdb: ^Pdb, callback: Pdb_Symbol_Callback, user: rawptr) -> c.bool {
	if !util.precondition(pdb != nil && callback != nil) {
		return false
	}
	if pdb.global_symbols == nil || pdb.global_symbols.symbols == nil {
		return true
	}
	visit_symbols(pdb, pdb.global_symbols.symbols, callback, user) or_return
	for info in elements(pdb.module_infos, Pdb_Module_Info) {
		visit_symbols(pdb, info.symbols, callback, user) or_return
	}
	return true
}
