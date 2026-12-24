// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019 mrmacete <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The library rz_syscall is still in C. test_kernelcache_layout checks the C side
// of these layouts.

// Mirrors RzSyscallItem.
@(private = "file")
Syscall_Item :: struct {
	name:  cstring,
	swi:   c.int,
	num:   c.int,
	args:  c.int,
	sargs: cstring,
}

// Mirrors RzSyscall.
@(private = "file")
Syscall :: struct {
	fd:     rawptr,
	arch:   cstring,
	os:     cstring,
	bits:   c.int,
	cpu:    cstring,
	sysptr: ^Syscall_Item,
	// nil if there is no database for the system.
	db:     ^util.Sdb,
	srdb:   rawptr,
	refs:   c.int,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Syscall_Item, sargs) == 24)
	#assert(size_of(Syscall_Item) == 32)
	#assert(offset_of(Syscall, db) == 48)
	#assert(size_of(Syscall) == 72)
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_syscall_new :: proc() -> ^Syscall ---
	rz_syscall_free :: proc(syscall: ^Syscall) ---
	rz_syscall_setup :: proc(syscall: ^Syscall, path: ^util.Path, arch: cstring, bits: c.int, cpu, os: cstring) -> c.bool ---
	// Returns an item for the caller to free, or nil.
	rz_syscall_get :: proc(syscall: ^Syscall, number, swi: c.int) -> ^Syscall_Item ---
	rz_syscall_item_free :: proc(item: ^Syscall_Item) ---

	// Returns an array which belongs to the object, the last element has last set.
	get_symbols_64 :: proc(object: ^Mach0_Object(u64)) -> [^]Mach0_Symbol ---
}

// Add a symbol without a size. Takes the ownership of the name. Returns nil if
// there is no memory.
@(private = "file")
add_symbol :: proc "contextless" (result: ^util.Pointer_Vector, name: cstring, vaddr, paddr: u64) -> ^Bin_Symbol {
	symbol := cache_new(Bin_Symbol)
	if symbol == nil {
		util.free(rawptr(name))
		return nil
	}
	symbol.name = name
	symbol.vaddr = vaddr
	symbol.paddr = paddr
	symbol.forwarder = "NONE"
	symbol.bind = BIN_BIND_GLOBAL_STR
	symbol.type = BIN_TYPE_FUNC_STR
	append_pointer(result, symbol)
	return symbol
}

// Add the symbols of a Mach-O file. paddr is added to their offsets.
@(private = "file")
add_mach0_symbols :: proc "contextless" (result: ^util.Pointer_Vector, object: ^Mach0_Object(u64), paddr: u64) {
	// Lower addresses are special values.
	MINIMUM_ADDRESS :: 100
	symbols := get_symbols_64(object)
	if symbols == nil {
		return
	}
	ordinal := u32(vector_length(result))
	for i := 0; !symbols[i].last; i += 1 {
		symbol := &symbols[i]
		if util.str_is_empty(symbol.name) || symbol.addr < MINIMUM_ADDRESS {
			continue
		}
		added := add_symbol(result, util.rz_str_dup(symbol.name), symbol.addr, symbol.offset + paddr)
		if added == nil {
			return
		}
		if symbol.type == MACH0_SYMBOL_TYPE_LOCAL {
			added.bind = BIN_BIND_LOCAL_STR
		}
		added.size = u32(symbol.size)
		added.ordinal = ordinal + u32(i)
	}
}

@(private = "file")
IS_KERNEL_MASK :: 0xfffffff000000000

@(private = "file")
is_kernel_address :: #force_inline proc "contextless" (address: u64) -> bool {
	return address & IS_KERNEL_MASK == IS_KERNEL_MASK
}

// A section of the kernel with a decoded address.
@(private = "file")
Kernel_Section :: struct {
	offset: u64,
	size:   u64,
	vaddr:  u64,
}

@(private = "file")
is_valid :: proc "contextless" (section: Kernel_Section) -> bool {
	return section.offset != 0 && section.size != 0 && section.vaddr != 0
}

// Returns the content to be released with free(), or nil if it is not completely
// in the file.
@(private = "file")
load_content :: proc "contextless" (cache: ^Kernelcache, offset, size: u64) -> []u8 {
	if size == 0 || !cache_in_buffer(util.rz_buf_size(cache.cache_buf), offset, size) {
		return nil
	}
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		return nil
	}
	if !cache_read_slice(cache.cache_buf, offset, data[:size]) {
		util.free(data)
		return nil
	}
	return data[:size]
}

// The size of struct sysent, whose first member points to the handler.
@(private = "file")
SYSENT_SIZE :: 24

// Find struct sysent sysent[] by a member which refers to enosys(). Returns its
// offset.
@(private = "file")
find_sysent :: proc "contextless" (data: []u8, enosys: u64) -> (start: int, ok: bool) {
	offset := 0
	for ; ; offset += size_of(u64) {
		if offset + size_of(u64) > len(data) {
			return 0, false
		}
		if cache_load(data[offset:], u64) == enosys {
			break
		}
	}
	// Go back to the first value which is definitely not an element.
	for offset >= SYSENT_SIZE {
		offset -= SYSENT_SIZE
		handler := cache_load(data[offset:], u64)
		munger := cache_load(data[offset + 8:], u64)
		types := cache_load(data[offset + 16:], u64)
		if !is_kernel_address(handler) ||
		   (munger != 0 && !is_kernel_address(munger)) ||
		   types == 0 ||
		   is_kernel_address(types) {
			return offset + SYSENT_SIZE, true
		}
	}
	return 0, false
}

// Returns the system calls of iOS, or nil.
@(private = "file")
new_syscalls :: proc "contextless" () -> ^Syscall {
	syscall := rz_syscall_new()
	if syscall == nil {
		return nil
	}
	path := util.rz_path_new()
	if path != nil {
		rz_syscall_setup(syscall, path, "arm", 64, nil, "ios")
		util.rz_path_free(path)
	}
	if syscall.db == nil {
		rz_syscall_free(syscall)
		return nil
	}
	return syscall
}

// Add the handlers of all system calls in the array sysent of the kernel.
@(private = "file")
add_syscalls :: proc "contextless" (result: ^util.Pointer_Vector, cache: ^Kernelcache, enosys: u64) {
	// The number of the interrupt for system calls.
	SVC_NUMBER :: 0x80
	constants := find_constants(cache)
	if !is_valid(constants) {
		return
	}
	data := load_content(cache, constants.offset, constants.size)
	defer util.free(raw_data(data))
	start, ok := find_sysent(data, enosys)
	if !ok {
		return
	}
	syscall := new_syscalls()
	if syscall == nil {
		return
	}
	defer rz_syscall_free(syscall)
	table := add_symbol(result, util.rz_str_dup("sysent"), u64(start) + constants.vaddr, u64(start) + constants.offset)
	if table == nil {
		return
	}
	table.type = "OBJECT"
	count := util.sdb_count(syscall.db)
	offset := start + SYSENT_SIZE
	for number := c.int(1); number < count && offset + size_of(u64) <= len(data); number += 1 {
		handler := cache_load(data[offset:], u64)
		if item := rz_syscall_get(syscall, number, SVC_NUMBER); item != nil {
			if item.name != nil {
				add_symbol(result, util.rz_str_newf("syscall.%d.%s", number, item.name), handler, handler)
			}
			rz_syscall_item_free(item)
		}
		offset += SYSENT_SIZE
	}
}

@(private = "file")
find_constants :: proc "contextless" (cache: ^Kernelcache) -> Kernel_Section {
	sections := cache_sections(cache.mach0)
	defer cache_free_sections(sections)
	for &section in sections {
		if cache_section_name_has(&section, "__DATA_CONST.__const") {
			return {section.offset, section.size, kernelcache_decode(cache, section.addr)}
		}
	}
	return {}
}

// Find the constants and the code. If a section occurs twice the other one is not
// found.
@(private = "file")
find_constants_and_code :: proc "contextless" (cache: ^Kernelcache) -> (constants, code: Kernel_Section) {
	sections := cache_sections(cache.mach0)
	defer cache_free_sections(sections)
	missing := 2
	for &section in sections {
		if missing <= 0 {
			break
		}
		found := Kernel_Section{section.offset, section.size, kernelcache_decode(cache, section.addr)}
		if cache_section_name_has(&section, "__DATA_CONST.__const") {
			constants = found
			missing -= 1
		}
		if cache_section_name_has(&section, "__TEXT_EXEC.__text") {
			code = found
			missing -= 1
		}
	}
	return
}

// Mirrors struct mig_subsystem of XNU up to its routines.
@(private = "file")
Mig_Subsystem :: struct {
	server: u64,
	// Numbers of the first routine, and of the end.
	start:  u32,
	end:    u32,
	rest:   [2]u64,
}

// Mirrors struct routine_descriptor of XNU.
@(private = "file")
Mig_Descriptor :: struct {
	implementation: u64,
	stub:           u64,
	rest:           [3]u64,
}

@(private = "file")
is_in_code :: #force_inline proc "contextless" (code: Kernel_Section, address: u64) -> bool {
	return address >= code.vaddr && address < code.vaddr + code.size
}

// Whether all routines have no implementation and are nil or in the code.
@(private = "file")
is_routine_array :: proc "contextless" (cache: ^Kernelcache, code: Kernel_Section, routines: []u8) -> bool {
	for offset := 0; offset < len(routines); offset += size_of(Mig_Descriptor) {
		routine := cache_load(routines[offset:], Mig_Descriptor)
		stub := kernelcache_decode(cache, routine.stub)
		if routine.implementation != 0 || (stub != 0 && !is_in_code(code, stub)) {
			return false
		}
	}
	return true
}

@(private = "file")
add_routines :: proc "contextless" (
	result: ^util.Pointer_Vector,
	cache: ^Kernelcache,
	code: Kernel_Section,
	routines: []u8,
	first_number: u32,
) {
	number := i32(first_number)
	for offset := 0; offset < len(routines); offset += size_of(Mig_Descriptor) {
		stub := kernelcache_decode(cache, cache_load(routines[offset:], Mig_Descriptor).stub)
		if stub != 0 {
			name := kernelcache_mig_name(number)
			text := util.rz_str_newf("mig.%d.%s", number, name) if name != nil else util.rz_str_newf("mig.%d", number)
			symbol := add_symbol(result, text, stub, stub - code.vaddr + code.offset)
			if symbol == nil {
				return
			}
			symbol.type = "OBJECT"
		}
		number += 1
	}
}

// Search the constants for subsystems of the Mach interface generator, and add
// their routines.
@(private = "file")
add_mig_subsystems :: proc "contextless" (result: ^util.Pointer_Vector, cache: ^Kernelcache) {
	MAX_ROUTINES :: 100
	HEADER_SIZE :: int(offset_of(Mig_Subsystem, rest))
	constants, code := find_constants_and_code(cache)
	if !is_valid(constants) || !is_valid(code) {
		return
	}
	data := load_content(cache, constants.offset, constants.size)
	defer util.free(raw_data(data))
	for offset := 0; offset + HEADER_SIZE <= len(data); {
		if !is_in_code(code, kernelcache_decode(cache, cache_load(data[offset:], u64))) {
			offset += size_of(u64)
			continue
		}
		start := cache_load(data[offset + int(offset_of(Mig_Subsystem, start)):], u32)
		end := cache_load(data[offset + int(offset_of(Mig_Subsystem, end)):], u32)
		routines_at := offset + size_of(Mig_Subsystem)
		routines_end := routines_at + (int(end) - int(start)) * size_of(Mig_Descriptor)
		if start >= end || end - start > MAX_ROUTINES || routines_end > len(data) {
			offset += HEADER_SIZE
			continue
		}
		routines := data[routines_at:routines_end]
		if !is_routine_array(cache, code, routines) {
			offset += size_of(u64)
			continue
		}
		add_routines(result, cache, code, routines, start)
		offset = routines_end
	}
}

// The functions in the sections __kmod_init and __kmod_term of the kernel.
@(private = "file")
Module_Functions :: struct {
	is_loaded: bool,
	// Released with free().
	inits:     []u64,
	terms:     []u64,
}

// Load the decoded pointers of a section up to the first nil or the end of the
// file.
@(private = "file")
load_pointers :: proc "contextless" (cache: ^Kernelcache, section: ^Mach0_Section) -> []u64 {
	buffer_size := util.rz_buf_size(cache.cache_buf)
	if section.offset >= buffer_size {
		return nil
	}
	count := min(section.size, buffer_size - section.offset) / size_of(u64)
	data := load_content(cache, section.offset, count * size_of(u64))
	if data == nil {
		return nil
	}
	pointers := ([^]u64)(raw_data(data))[:count]
	for &pointer, i in pointers {
		pointer = kernelcache_decode(cache, pointer)
		if pointer == 0 {
			return pointers[:i]
		}
	}
	return pointers
}

@(private = "file")
load_module_functions :: proc "contextless" (cache: ^Kernelcache, functions: ^Module_Functions) {
	functions.is_loaded = true
	sections := cache_sections(cache.mach0)
	defer cache_free_sections(sections)
	has_inits, has_terms: bool
	for &section in sections {
		if section.size < size_of(u64) {
			continue
		}
		is_init := !has_inits && cache_section_name_has(&section, "__kmod_init")
		is_term := !has_terms && cache_section_name_has(&section, "__kmod_term")
		if is_init {
			has_inits = true
		}
		if is_term {
			// Is preferred if the name of the segment is that of the other one.
			has_terms = true
			functions.terms = load_pointers(cache, &section)
		} else if is_init {
			functions.inits = load_pointers(cache, &section)
		}
	}
}

// Add those functions which are in the code of a kext.
@(private = "file")
add_module_functions :: proc "contextless" (result: ^util.Pointer_Vector, kext: ^Kext, kind: cstring, functions: []u64) {
	number: c.int
	for function in functions {
		if function < kext.vaddr || function >= kext.vaddr + kext.text_range.size {
			continue
		}
		name := util.rz_str_newf("%s.%s.%d", kernelcache_short_name(kext), kind, number)
		if add_symbol(result, name, function, function - kext.pa2va_exec) == nil {
			return
		}
		number += 1
	}
}

// Calls callback for each section with constructors or destructors. It gets the
// encoded pointers, their offset in the file and the type of the function. Stops
// at a section which is not completely in the file.
@(private = "file")
for_each_constructor :: proc "contextless" (
	cache: ^Kernelcache,
	object: ^Mach0_Object(u64),
	paddr: u64,
	is_program: bool,
	callback: proc "contextless" (cache: ^Kernelcache, pointers: []u8, paddr: u64, type: Bin_Entry_Type, user: rawptr),
	user: rawptr,
) {
	sections := cache_sections(object)
	defer cache_free_sections(sections)
	is_first := is_program
	for &section in sections {
		if section.size == 0 {
			continue
		}
		type: Bin_Entry_Type
		if cache_section_name_has(&section, "_mod_fini_func") || cache_section_name_has(&section, "_mod_term_func") {
			type = .Fini
		} else if cache_section_name_has(&section, "_mod_init_func") {
			type = .Program if is_first else .Init
			is_first = false
		} else {
			continue
		}
		data := load_content(cache, section.offset + paddr, section.size)
		if data == nil {
			return
		}
		callback(cache, data[:len(data) &~ (size_of(u64) - 1)], section.offset + paddr, type, user)
		util.free(raw_data(data))
	}
}

// Add an entry point, which is a ^Bin_Addr, to a vector.
kernelcache_add_entry :: proc "contextless" (result: ^util.Pointer_Vector, paddr, vaddr: u64, type: Bin_Entry_Type) {
	entry := cache_new(Bin_Addr)
	if entry == nil {
		return
	}
	entry^ = {
		paddr  = paddr,
		vaddr  = vaddr,
		hpaddr = paddr,
		bits   = 64,
		type   = c.int(type),
	}
	append_pointer(result, entry)
}

// Add the constructors and destructors of the kernel, the first one is its start.
kernelcache_add_constructor_entries :: proc "contextless" (result: ^util.Pointer_Vector, cache: ^Kernelcache) {
	add :: proc "contextless" (cache: ^Kernelcache, pointers: []u8, paddr: u64, type: Bin_Entry_Type, user: rawptr) {
		for offset := 0; offset < len(pointers); offset += size_of(u64) {
			address := kernelcache_decode(cache, cache_load(pointers[offset:], u64))
			kernelcache_add_entry((^util.Pointer_Vector)(user), paddr + u64(offset), address, type)
		}
	}
	for_each_constructor(cache, cache.mach0, 0, true, add, result)
}

@(private = "file")
add_constructor_symbols :: proc "contextless" (result: ^util.Pointer_Vector, cache: ^Kernelcache, kext: ^Kext) {
	User :: struct {
		result: ^util.Pointer_Vector,
		name:   cstring,
	}
	add :: proc "contextless" (cache: ^Kernelcache, pointers: []u8, paddr: u64, type: Bin_Entry_Type, user: rawptr) {
		user := (^User)(user)
		kind: cstring = "init" if type == .Init else "fini"
		for offset := 0; offset < len(pointers); offset += size_of(u64) {
			name := util.rz_str_newf("%s.%s.%d", user.name, kind, c.int(offset / size_of(u64)))
			address := kernelcache_decode(cache, cache_load(pointers[offset:], u64))
			if add_symbol(user.result, name, address, paddr + u64(offset)) == nil {
				return
			}
		}
	}
	user := User{result, kernelcache_short_name(kext)}
	for_each_constructor(cache, kext.mach0, kext.range.offset, false, add, &user)
}

// Find the stubs of a kext. Fails if it has no global offset table.
@(private = "file")
find_stubs :: proc "contextless" (kext: ^Kext) -> (stubs: Kernelcache_Range, ok: bool) {
	sections := cache_sections(kext.mach0)
	defer cache_free_sections(sections)
	missing := 2
	for &section in sections {
		if cache_section_name_has(&section, "__DATA_CONST.__got") {
			missing -= 1
		}
		if missing != 0 && cache_section_name_has(&section, "__TEXT_EXEC.__stubs") {
			stubs = {section.offset + kext.range.offset, section.size}
			missing -= 1
		}
		if missing == 0 {
			return stubs, true
		}
	}
	return {}, false
}

// A stub consists of ADRP, LDR and BR.
@(private = "file")
STUB_SIZE :: 12

// Returns the address of the pointer which the stub at an address loads.
@(private = "file")
stub_pointer_address :: proc "contextless" (code: [2]u32, vaddr: u64) -> u64 {
	PAGE_SIZE :: 0x1000
	PAGE_SHIFT :: 12
	adrp, ldr := u64(code[0]), u64(code[1])
	page := ((adrp & 0x60000000) >> 29) | ((adrp & 0xffffe0) >> 3)
	scale := (ldr & 0xc0000000) >> 30
	return (vaddr &~ (PAGE_SIZE - 1)) + (page << PAGE_SHIFT) + (((ldr & 0x3ffc00) >> 10) << scale)
}

// Follow the pointers to a named address. target is the first pointer, max(u64)
// if it cannot be read, and name is nil if there is none.
@(private = "file")
resolve_stub :: proc "contextless" (cache: ^Kernelcache, names: ^util.HtUP, pointer_at: u64) -> (name: cstring, target: u64) {
	MAX_LEVELS :: 3
	target = max(u64)
	address := pointer_at
	for level in 0 ..< MAX_LEVELS {
		if address < cache.pa2va_exec {
			// Not mapped.
			return
		}
		pointer: u64
		if !cache_read(cache.cache_buf, address - cache.pa2va_exec, &pointer) {
			return
		}
		if level == 0 {
			target = pointer
		}
		found: c.bool
		value := util.ht_up_find(names, pointer, &found)
		if found {
			return cstring(value), target
		}
		address = pointer
	}
	return
}

// Add the stubs of a kext, and their targets in other kexts. names has the
// symbols of the kernel by their address.
@(private = "file")
add_stubs :: proc "contextless" (result: ^util.Pointer_Vector, cache: ^Kernelcache, names: ^util.HtUP, kext: ^Kext) {
	stubs, ok := find_stubs(kext)
	if !ok {
		return
	}
	ordinal := u32(vector_length(result))
	end := stubs.offset + stubs.size
	for paddr := stubs.offset; paddr < end; paddr += STUB_SIZE {
		code: [2]u32
		if !cache_read(cache.cache_buf, paddr, &code) {
			return
		}
		vaddr := paddr + cache.pa2va_exec
		name, target := resolve_stub(cache, names, stub_pointer_address(code, vaddr))
		if name != nil {
			stub := add_symbol(result, util.rz_str_newf("stub.%s", name), vaddr, paddr)
			if stub == nil {
				return
			}
			stub.size = STUB_SIZE
			stub.bind = BIN_BIND_LOCAL_STR
			stub.ordinal = ordinal
			ordinal += 1
			continue
		}
		remote := kernelcache_find_kext(kernelcache_kexts(cache), target) if target != max(u64) else nil
		if remote == nil {
			continue
		}
		short_name := kernelcache_short_name(remote)
		exported := add_symbol(
			result,
			util.rz_str_newf("exp.%s.0x%llx", short_name, c.ulonglong(target)),
			target,
			target - cache.pa2va_exec,
		)
		stub := add_symbol(result, util.rz_str_newf("stub.%s.0x%llx", short_name, c.ulonglong(target)), vaddr, paddr)
		if exported == nil || stub == nil {
			return
		}
		exported.ordinal = ordinal
		stub.ordinal = ordinal + 1
		stub.size = STUB_SIZE
		ordinal += 2
	}
}

// Whether there is a Mach-O file at the start of a kext. Reports if not.
kernelcache_has_mach0 :: proc "contextless" (cache: ^Kernelcache, kext: ^Kext) -> bool {
	magic: Mach0_Magic
	if cache_read(cache.cache_buf, kext.range.offset, &magic) && magic == .Mach_64 {
		return true
	}
	libc.fprintf(libc.stderr, "Unknown sub-bin\n")
	return false
}

@(private = "file")
copy_name :: proc "c" (name: rawptr) -> rawptr {
	return rawptr(util.rz_str_dup(cstring(name)))
}

// Add the symbols of the kernel and all kexts, which have to be loaded.
// base is added to the offsets of the symbols in symbol tables.
kernelcache_add_symbols :: proc "contextless" (result: ^util.Pointer_Vector, cache: ^Kernelcache, base: u64) -> bool {
	add_mach0_symbols(result, cache.mach0, base)

	// The first name of an address is kept.
	names := util.ht_up_new(copy_name, util.free)
	if names == nil {
		return false
	}
	defer util.ht_up_free(names)
	enosys: u64
	for symbol in elements(result, Bin_Symbol) {
		util.ht_up_insert(names, symbol.vaddr, rawptr(symbol.name))
		if enosys == 0 && util.strstr(symbol.name, "enosys") != nil {
			enosys = symbol.vaddr
		}
	}
	known := vector_length(result)
	add_syscalls(result, cache, enosys)
	add_mig_subsystems(result, cache)
	for symbol in elements(result, Bin_Symbol)[known:] {
		util.ht_up_insert(names, symbol.vaddr, rawptr(symbol.name))
	}

	functions: Module_Functions
	defer util.free(raw_data(functions.inits))
	defer util.free(raw_data(functions.terms))
	for kext in kernelcache_kexts(cache) {
		if !kernelcache_has_mach0(cache, kext) {
			continue
		}
		add_mach0_symbols(result, kext.mach0, base + kext.range.offset)
		add_stubs(result, cache, names, kext)
		add_constructor_symbols(result, cache, kext)
		if !functions.is_loaded {
			load_module_functions(cache, &functions)
		}
		add_module_functions(result, kext, "init", functions.inits)
		add_module_functions(result, kext, "fini", functions.terms)
	}
	return true
}
