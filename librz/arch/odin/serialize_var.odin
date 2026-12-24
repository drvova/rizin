// SPDX-FileCopyrightText: 2020-2021 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import "core:c/libc"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_function_add_var :: proc(function: ^Analysis_Function, var: ^Analysis_Var) -> ^Analysis_Var ---
	rz_analysis_function_set_var :: proc(function: ^Analysis_Function, storage: ^Analysis_Var_Storage, type: ^types.Type, size: c.int, name: cstring) -> ^Analysis_Var ---
	rz_analysis_var_add_constraint :: proc(var: ^Analysis_Var, constraint: ^types.Constraint) ---
	rz_analysis_var_new :: proc() -> ^Analysis_Var ---
	rz_analysis_var_set_access :: proc(var: ^Analysis_Var, reg: cstring, access_addr: u64, access_type: c.int, reg_addend: i64) ---

	rz_analysis_var_storage_dump_pj :: proc(j: ^util.Pj, var: ^Analysis_Var, storage: ^Analysis_Var_Storage) ---
	rz_analysis_var_storage_fini :: proc(storage: ^Analysis_Var_Storage) ---
	rz_analysis_var_storage_free :: proc(storage: ^Analysis_Var_Storage) ---
	rz_analysis_var_storage_init_composite :: proc(storage: ^Analysis_Var_Storage) ---
	rz_analysis_var_storage_piece_fini :: proc(piece: ^Analysis_Var_Storage_Piece) ---
	rz_analysis_var_storage_poolify :: proc(analysis: ^Analysis, storage: ^Analysis_Var_Storage) ---
	rz_analysis_var_storage_type_from_string :: proc(name: cstring, type: ^Analysis_Var_Storage_Type) -> c.bool ---

	rz_analysis_var_global_add :: proc(analysis: ^Analysis, var: ^Analysis_Var_Global) -> c.bool ---
	rz_analysis_var_global_add_constraint :: proc(var: ^Analysis_Var_Global, constraint: ^types.Constraint) ---
	rz_analysis_var_global_free :: proc(var: ^Analysis_Var_Global) ---
	rz_analysis_var_global_get_byaddr_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Var_Global ---
	rz_analysis_var_global_get_byaddr_in :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Var_Global ---
	rz_analysis_var_global_get_byname :: proc(analysis: ^Analysis, name: cstring) -> ^Analysis_Var_Global ---
	rz_analysis_var_global_new :: proc(name: cstring, addr: u64) -> ^Analysis_Var_Global ---
	rz_analysis_var_global_set_type :: proc(var: ^Analysis_Var_Global, type: ^types.Type) ---
}

// The part of RzCore up to num. Always use it through a pointer.
@(private = "file")
Core :: struct {
	_:   [21]u64,
	num: ^util.Num,
}

@(private = "file", rodata)
kind_names := [3]cstring{"invalid", "formal_parameter", "variable"}

@(private = "file", rodata)
origin_names := [2]cstring{"none", "DWARF"}

// The first one stands for unknown names.
@(private = "file")
index_of :: proc "contextless" (names: []cstring, name: cstring) -> u32 {
	for candidate, i in names {
		if libc.strcmp(candidate, name) == 0 {
			return u32(i)
		}
	}
	return 0
}

// The parsers are tables from the names of the fields to their values. Those which
// belong to variables are created only once for all functions of a project.
@(private = "file")
Var_Field :: enum {
	Name,
	Type,
	Stack,
	Reg,
	Comment,
	Accesses,
	Constraints,
	Storage,
	Kind,
	Origin,
	Dwarf_Var,
}

@(private = "file", rodata)
var_fields := [Var_Field]cstring {
	.Name        = "name",
	.Type        = "type",
	.Stack       = "stack",
	.Reg         = "reg",
	.Comment     = "cmt",
	.Accesses    = "accs",
	.Constraints = "constrs",
	.Storage     = "storage",
	.Kind        = "kind",
	.Origin      = "origin",
	.Dwarf_Var   = "dw_var",
}

@(private = "file")
Storage_Field :: enum {
	Type,
	Stack,
	Reg,
	Composite,
	Eval_Pending,
}

@(private = "file", rodata)
storage_fields := [Storage_Field]cstring {
	.Type         = "type",
	.Stack        = "stack",
	.Reg          = "reg",
	.Composite    = "composite",
	.Eval_Pending = "eval_pending",
}

@(private = "file")
Piece_Field :: enum {
	Offset,
	Size,
	Storage,
}

@(private = "file", rodata)
piece_fields := [Piece_Field]cstring {
	.Offset  = "offset_in_bits",
	.Size    = "size_in_bits",
	.Storage = "storage",
}

@(private = "file")
Global_Field :: enum {
	Name,
	Addr,
	Type,
	Constraints,
}

@(private = "file", rodata)
global_fields := [Global_Field]cstring {
	.Name        = "name",
	.Addr        = "addr",
	.Type        = "type",
	.Constraints = "constrs",
}

@(private = "file")
parser_new :: proc "contextless" (names: ^[$Field]cstring) -> ^util.HtSP {
	parser := util.ht_sp_new(.Duplicate, nil, nil)
	if parser != nil {
		for name, field in names {
			util.ht_sp_insert(parser, name, rawptr(uintptr(field)))
		}
	}
	return parser
}

@(private = "file")
find_field :: #force_inline proc "contextless" (
	parser: ^util.HtSP,
	json: ^util.Json,
	$Field: typeid,
) -> (
	field: Field,
	found: bool,
) {
	is_known: c.bool
	value := util.ht_sp_find(parser, json.key, &is_known)
	return Field(uintptr(value)), bool(is_known)
}

@(export)
rz_serialize_analysis_var_parser_new :: proc "c" () -> Serialize_Analysis_Var_Parser {
	return parser_new(&var_fields)
}

@(export)
rz_serialize_analysis_var_parser_free :: proc "c" (parser: Serialize_Analysis_Var_Parser) {
	util.ht_sp_free((^util.HtSP)(parser))
}

@(export)
rz_serialize_analysis_var_storage_parser_new :: proc "c" () -> Serialize_Analysis_Var_Parser {
	return parser_new(&storage_fields)
}

serialize_piece_parser_new :: proc "contextless" () -> ^util.HtSP {
	return parser_new(&piece_fields)
}

@(export)
rz_serialize_analysis_global_var_parser_new :: proc "c" () -> Serialize_Analysis_Global_Var_Parser {
	return parser_new(&global_fields)
}

@(export)
rz_serialize_analysis_global_var_parser_free :: proc "c" (parser: Serialize_Analysis_Global_Var_Parser) {
	util.ht_sp_free((^util.HtSP)(parser))
}

@(private = "file")
save_constraints :: proc "contextless" (j: ^util.Pj, constraints: ^util.Vector) {
	if constraints.len == 0 {
		return
	}
	util.pj_ka(j, "constrs")
	for constraint in ([^]types.Constraint)(constraints.a)[:constraints.len] {
		util.pj_i(j, c.int(constraint.cond))
		util.pj_n(j, constraint.val)
	}
	util.pj_end(j)
}

// Append the pairs of condition and value, without those whose condition is unknown.
@(private = "file")
load_constraints :: proc "contextless" (constraints: ^util.Vector, json: ^util.Json) {
	if json.type != .Array {
		return
	}
	for condition := json.children.first; condition != nil && condition.next != nil; {
		value := condition.next
		if condition.type != .Integer || value.type != .Integer {
			return
		}
		constraint := types.Constraint {
			cond = types.Condition(u32(condition.number.unsigned)),
			val  = value.number.unsigned,
		}
		if constraint.cond <= .Ls {
			util.rz_vector_push(constraints, &constraint)
		}
		condition = value.next
	}
}

@(private = "file")
save_access :: proc "contextless" (j: ^util.Pj, access: ^Analysis_Var_Access) {
	util.pj_o(j)
	util.pj_kn(j, "off", u64(access.offset))
	switch access.type {
	case VAR_ACCESS_TYPE_READ:
		util.pj_ks(j, "type", "r")
	case VAR_ACCESS_TYPE_WRITE:
		util.pj_ks(j, "type", "w")
	case VAR_ACCESS_TYPE_READ | VAR_ACCESS_TYPE_WRITE:
		util.pj_ks(j, "type", "rw")
	}
	if access.reg_addend != 0 {
		util.pj_kN(j, "sp", access.reg_addend)
	}
	if access.reg != nil {
		util.pj_ks(j, "reg", access.reg)
	} else {
		util.warn_if_reached()
	}
	util.pj_end(j)
}

@(private = "file")
load_accesses :: proc "contextless" (accesses: ^util.Vector, json: ^util.Json) {
	for element := json.children.first; element != nil; element = element.next {
		if element.type != .Object {
			continue
		}
		offset := util.rz_json_get(element, "off")
		type := util.rz_json_get(element, "type")
		addend := util.rz_json_get(element, "sp")
		reg := util.rz_json_get(element, "reg")
		if offset == nil ||
		   offset.type != .Integer ||
		   type == nil ||
		   type.type != .String ||
		   addend != nil && addend.type != .Integer ||
		   reg == nil ||
		   reg.type != .String {
			continue
		}
		access := Analysis_Var_Access {
			offset     = offset.number.signed,
			reg        = reg.text,
			reg_addend = addend.number.signed if addend != nil else 0,
		}
		switch string(type.text) {
		case "r":
			access.type = VAR_ACCESS_TYPE_READ
		case "w":
			access.type = VAR_ACCESS_TYPE_WRITE
		case "rw":
			access.type = VAR_ACCESS_TYPE_READ | VAR_ACCESS_TYPE_WRITE
		case:
			continue
		}
		util.rz_vector_push(accesses, &access)
	}
}

@(export)
rz_serialize_analysis_var_save :: proc "c" (j: ^util.Pj, var: ^Analysis_Var) {
	if !util.precondition(j != nil && var != nil) {
		return
	}
	type := types.rz_type_as_string(var.fcn.analysis.typedb, var.type)
	if type == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Variable \"%s\" has undefined type\n", var.name)
		return
	}
	util.pj_o(j)
	util.pj_ks(j, "name", var.name)
	// The C representation, which is parsed again
	util.pj_ks(j, "type", type)
	util.free(rawptr(type))

	if var.kind != .Invalid {
		kind := u32(var.kind)
		util.pj_ks(j, "kind", kind_names[kind] if kind < len(kind_names) else nil)
	}
	rz_analysis_var_storage_dump_pj(j, var, &var.storage)
	if var.origin.kind != .None {
		origin := u32(var.origin.kind)
		util.pj_ks(j, "origin", origin_names[origin] if origin < len(origin_names) else nil)
		if var.origin.kind == .Dwarf {
			util.pj_kn(j, "dw_var", var.origin.dw_var.offset)
		}
	}
	if var.comment != nil {
		util.pj_ks(j, "cmt", var.comment)
	}
	if var.accesses.len != 0 {
		util.pj_ka(j, "accs")
		for &access in ([^]Analysis_Var_Access)(var.accesses.a)[:var.accesses.len] {
			save_access(j, &access)
		}
		util.pj_end(j)
	}
	save_constraints(j, &var.constraints)
	util.pj_end(j)
}

// Whether a part of the storage can only be evaluated with the debug info.
@(private = "file")
is_pending :: proc "contextless" (storage: ^Analysis_Var_Storage) -> bool {
	if storage.type != .Composite {
		return storage.type == .Eval_Pending
	}
	for piece in ([^]Analysis_Var_Storage_Piece)(storage.composite.a)[:storage.composite.len] {
		if is_pending(piece.storage) {
			return true
		}
	}
	return false
}

@(private = "file")
load_piece :: proc "contextless" (
	ctx: ^Serialize_Analysis_Function_Load_Ctx,
	piece: ^Analysis_Var_Storage_Piece,
	json: ^util.Json,
) -> bool {
	for child := json.children.first; child != nil; child = child.next {
		field, is_known := find_field(ctx.piece_parser, child, Piece_Field)
		if !is_known {
			util.rz_log(
				"piece_load",
				#file,
				#line,
				.Warn,
				nil,
				"Unimplemented field \"%s\" in variable storage piece\n",
				child.key,
			)
			continue
		}
		switch field {
		case .Offset:
			if child.type != .Integer {
				return false
			}
			piece.offset_in_bits = u32(child.number.unsigned)
		case .Size:
			if child.type != .Integer {
				return false
			}
			piece.size_in_bits = u32(child.number.unsigned)
		case .Storage:
			if child.type != .Object {
				return false
			}
			rz_analysis_var_storage_free(piece.storage)
			piece.storage = (^Analysis_Var_Storage)(util.calloc(1, size_of(Analysis_Var_Storage)))
			if piece.storage == nil || !rz_serialize_analysis_var_storage_load(ctx, child, piece.storage) {
				return false
			}
		}
	}
	return piece.storage != nil
}

@(private = "file")
load_composite :: proc "contextless" (
	ctx: ^Serialize_Analysis_Function_Load_Ctx,
	storage: ^Analysis_Var_Storage,
	json: ^util.Json,
) -> bool {
	rz_analysis_var_storage_fini(storage)
	rz_analysis_var_storage_init_composite(storage)
	for element := json.children.first; element != nil; element = element.next {
		message: cstring = "Composite variable storage piece is not an object\n"
		if element.type == .Object {
			piece: Analysis_Var_Storage_Piece
			if load_piece(ctx, &piece, element) {
				util.rz_vector_push(storage.composite, &piece)
				continue
			}
			rz_analysis_var_storage_piece_fini(&piece)
			message = "Failed to load composite variable storage piece\n"
		}
		util.rz_log("var_storage_load", #file, #line, .Warn, nil, "%s", message)
		return false
	}
	return true
}

// The type must be in front of the value. Fini the storage in any case.
@(private = "file")
load_storage :: proc "contextless" (
	ctx: ^Serialize_Analysis_Function_Load_Ctx,
	storage: ^Analysis_Var_Storage,
	json: ^util.Json,
) -> bool {
	if json.type != .Object {
		return false
	}
	for child := json.children.first; child != nil; child = child.next {
		field, is_known := find_field(ctx.storage_parser, child, Storage_Field)
		if !is_known {
			util.rz_log(
				"var_storage_load",
				#file,
				#line,
				.Warn,
				nil,
				"Unimplemented field \"%s\" in variable storage\n",
				child.key,
			)
			continue
		}
		switch field {
		case .Type:
			type: Analysis_Var_Storage_Type
			if child.type != .String || !rz_analysis_var_storage_type_from_string(child.text, &type) {
				return false
			}
			if type != storage.type {
				// The value belongs to the previous type
				rz_analysis_var_storage_fini(storage)
				storage^ = {
					type = type,
				}
			}
		case .Stack:
			if child.type != .Integer || storage.type != .Stack {
				return false
			}
			storage.stack_off = child.number.signed
		case .Reg:
			if child.type != .String || storage.type != .Reg {
				return false
			}
			storage.reg = child.text
		case .Composite:
			if child.type != .Array || storage.type != .Composite || !load_composite(ctx, storage, child) {
				return false
			}
		case .Eval_Pending:
			if child.type != .Integer || storage.type != .Eval_Pending {
				return false
			}
			storage.dw_var_off = child.number.unsigned
		}
	}
	#partial switch storage.type {
	case .Reg:
		return storage.reg != nil
	case .Composite:
		return storage.composite != nil
	}
	return true
}

// The storage is only written on success, and what it had before is not freed.
@(export)
rz_serialize_analysis_var_storage_load :: proc "c" (
	ctx: ^Serialize_Analysis_Function_Load_Ctx,
	json: ^util.Json,
	storage: ^Analysis_Var_Storage,
) -> c.bool {
	loaded: Analysis_Var_Storage
	if !load_storage(ctx, &loaded, json) {
		rz_analysis_var_storage_fini(&loaded)
		return false
	}
	rz_analysis_var_storage_poolify(ctx.analysis, &loaded)
	storage^ = loaded
	return true
}

// What a document contains. The strings belong to it.
@(private = "file")
Loaded_Var :: struct {
	name:        cstring,
	type:        cstring,
	comment:     cstring,
	has_storage: bool,
	storage:     Analysis_Var_Storage,
	accesses:    util.Vector,
	constraints: util.Vector,
	kind:        Analysis_Var_Kind,
	origin:      Analysis_Var_Origin_Kind,
	dwarf_var:   u64,
}

@(private = "file")
set_storage :: proc "contextless" (loaded: ^Loaded_Var, storage: Analysis_Var_Storage) {
	rz_analysis_var_storage_fini(&loaded.storage)
	loaded.storage = storage
	loaded.has_storage = true
}

// Hot: called for each variable of the project.
@(private = "file")
load_var_fields :: proc "contextless" (
	ctx: ^Serialize_Analysis_Function_Load_Ctx,
	loaded: ^Loaded_Var,
	json: ^util.Json,
) {
	for child := json.children.first; child != nil; child = child.next {
		field, is_known := find_field((^util.HtSP)(ctx.var_parser), child, Var_Field)
		if !is_known {
			continue
		}
		#partial switch child.type {
		case .String:
			#partial switch field {
			case .Name:
				loaded.name = child.text
			case .Type:
				loaded.type = child.text
			case .Reg:
				set_storage(loaded, {type = .Reg, reg = child.text})
			case .Comment:
				loaded.comment = child.text
			case .Kind:
				loaded.kind = Analysis_Var_Kind(index_of(kind_names[:], child.text))
			case .Origin:
				loaded.origin = Analysis_Var_Origin_Kind(index_of(origin_names[:], child.text))
			}
		case .Integer:
			#partial switch field {
			case .Stack:
				set_storage(loaded, {type = .Stack, stack_off = child.number.signed})
			case .Dwarf_Var:
				if loaded.origin == .Dwarf {
					loaded.dwarf_var = child.number.unsigned
				}
			}
		case .Array:
			#partial switch field {
			case .Accesses:
				load_accesses(&loaded.accesses, child)
			case .Constraints:
				load_constraints(&loaded.constraints, child)
			}
		case .Object:
			storage: Analysis_Var_Storage
			if field == .Storage && rz_serialize_analysis_var_storage_load(ctx, child, &storage) {
				set_storage(loaded, storage)
			}
		}
	}
}

@(private = "file")
parse_type :: proc "contextless" (analysis: ^Analysis, name, text: cstring) -> ^types.Type {
	message: cstring
	type := types.rz_type_parse_string_single(analysis.typedb.parser, text, &message)
	if type != nil && message == nil {
		return type
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"Fail to parse the function variable (\"%s\") type: %s\n",
		name,
		text,
	)
	util.free(rawptr(message))
	types.rz_type_free(type)
	return nil
}

// Takes the storage if the variable was added.
@(private = "file")
add_var :: proc "contextless" (
	ctx: ^Serialize_Analysis_Function_Load_Ctx,
	function: ^Analysis_Function,
	loaded: ^Loaded_Var,
) -> (
	var: ^Analysis_Var,
) {
	type := parse_type(function.analysis, loaded.name, loaded.type)
	if type == nil {
		return nil
	}
	debug_var: ^Analysis_Dwarf_Variable
	if loaded.origin == .Dwarf {
		debug_var = (^Analysis_Dwarf_Variable)(
			util.ht_up_find(ctx.analysis.debug_info.variable_by_offset, loaded.dwarf_var, nil),
		)
	}
	if debug_var == nil {
		// All users of a variable from DWARF need the one of the debug info, which is
		// missing if only the project was loaded
		if !is_pending(&loaded.storage) {
			var = rz_analysis_function_set_var(function, &loaded.storage, type, 0, loaded.name)
		}
		types.rz_type_free(type)
	} else {
		var = rz_analysis_var_new()
		if var == nil {
			types.rz_type_free(type)
			return nil
		}
		var.name = util.rz_str_dup(loaded.name)
		var.type = type
		var.fcn = function
		var.storage = loaded.storage
		var.origin.kind = loaded.origin
		var.origin.dw_var = debug_var
		// Owned by the variable, even if it can not be added
		loaded.storage = {}
		var = rz_analysis_function_add_var(function, var)
	}
	if var != nil {
		loaded.storage = {}
	}
	return
}

// Returns the variable, which belongs to the function, or nil if it is not valid.
@(export)
rz_serialize_analysis_var_load :: proc "c" (
	ctx: ^Serialize_Analysis_Function_Load_Ctx,
	function: ^Analysis_Function,
	json: ^util.Json,
) -> (
	var: ^Analysis_Var,
) {
	if json.type != .Object {
		return nil
	}
	loaded := Loaded_Var {
		dwarf_var = max(u64),
	}
	util.rz_vector_init(&loaded.accesses, size_of(Analysis_Var_Access), nil, nil)
	util.rz_vector_init(&loaded.constraints, size_of(types.Constraint), nil, nil)
	defer {
		rz_analysis_var_storage_fini(&loaded.storage)
		util.rz_vector_fini(&loaded.accesses)
		util.rz_vector_fini(&loaded.constraints)
	}
	load_var_fields(ctx, &loaded, json)
	if loaded.name == nil || loaded.type == nil || !loaded.has_storage {
		return nil
	}
	var = add_var(ctx, function, &loaded)
	if var == nil {
		return nil
	}
	var.kind = loaded.kind
	if loaded.comment != nil {
		util.free(rawptr(var.comment))
		var.comment = util.rz_str_dup(loaded.comment)
	}
	for access in ([^]Analysis_Var_Access)(loaded.accesses.a)[:loaded.accesses.len] {
		rz_analysis_var_set_access(
			var,
			access.reg,
			function.addr + u64(access.offset),
			c.int(access.type),
			access.reg_addend,
		)
	}
	for &constraint in ([^]types.Constraint)(loaded.constraints.a)[:loaded.constraints.len] {
		rz_analysis_var_add_constraint(var, &constraint)
	}
	return var
}

@(export)
rz_serialize_analysis_global_var_save :: proc "c" (db: ^util.Sdb, analysis: ^Analysis) {
	if !util.precondition(db != nil && analysis != nil) {
		return
	}
	j := util.pj_new()
	if j == nil {
		return
	}
	defer util.pj_free(j)
	iterator := util.rz_rbtree_first(analysis.global_var_tree)
	for node in serialize_next_node(&iterator) {
		var := container_of(node, Analysis_Var_Global, "rb")
		type := types.rz_type_as_string(analysis.typedb, var.type)
		if type == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"Global variable \"%s\" has undefined type\n",
				var.name,
			)
			return
		}
		buffer: [32]u8 = ---
		key := serialize_address_key(&buffer, var.addr)
		util.pj_o(j)
		util.pj_ks(j, "name", var.name)
		util.pj_ks(j, "addr", key)
		// The C representation, which is parsed again
		util.pj_ks(j, "type", type)
		util.free(rawptr(type))
		save_constraints(j, &var.constraints)
		util.pj_end(j)
		util.sdb_set(db, key, cstring(util.pj_string(j)))
		util.pj_reset(j)
	}
}

@(private = "file")
Global_Loading :: struct {
	analysis: ^Analysis,
	parser:   ^util.HtSP,
}

@(private = "file")
load_global :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	loading := (^Global_Loading)(user)
	analysis := loading.analysis
	document, is_valid := serialize_open(pair, .Object)
	defer serialize_close(&document)
	if !is_valid {
		return document.text == nil
	}

	name, type_text, addr_text: cstring
	constraints: util.Vector
	util.rz_vector_init(&constraints, size_of(types.Constraint), nil, nil)
	defer util.rz_vector_fini(&constraints)
	for child := document.json.children.first; child != nil; child = child.next {
		field, is_known := find_field(loading.parser, child, Global_Field)
		if !is_known {
			continue
		}
		if field == .Constraints {
			load_constraints(&constraints, child)
		} else if child.type == .String {
			#partial switch field {
			case .Name:
				name = child.text
			case .Addr:
				addr_text = child.text
			case .Type:
				type_text = child.text
			}
		}
	}
	if name == nil || type_text == nil {
		return false
	}
	type := parse_type(analysis, name, type_text)
	if type == nil {
		return false
	}
	core := (^Core)(analysis.core)
	addr := util.rz_num_math_ut64(core.num if core != nil else nil, addr_text)
	// A variable whose type has no size does not contain its own address
	if rz_analysis_var_global_get_byaddr_in(analysis, addr) != nil ||
	   rz_analysis_var_global_get_byaddr_at(analysis, addr) != nil ||
	   rz_analysis_var_global_get_byname(analysis, name) != nil {
		types.rz_type_free(type)
		return true
	}
	var := rz_analysis_var_global_new(name, addr)
	if var == nil {
		types.rz_type_free(type)
		return false
	}
	rz_analysis_var_global_set_type(var, type)
	for &constraint in ([^]types.Constraint)(constraints.a)[:constraints.len] {
		rz_analysis_var_global_add_constraint(var, &constraint)
	}
	if !rz_analysis_var_global_add(analysis, var) {
		rz_analysis_var_global_free(var)
		return false
	}
	return true
}

@(export)
rz_serialize_analysis_global_var_load :: proc "c" (
	db: ^util.Sdb,
	analysis: ^Analysis,
	result: ^util.List,
) -> c.bool {
	loading := Global_Loading{analysis, parser_new(&global_fields)}
	if loading.parser == nil {
		serialize_report(result, "parser init failed")
		return false
	}
	ok := util.sdb_foreach(db, load_global, &loading)
	util.ht_sp_free(loading.parser)
	if !ok {
		serialize_report(result, "global var parsing failed")
	}
	return ok
}
