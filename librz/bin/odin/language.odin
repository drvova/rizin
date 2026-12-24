// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2018-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import util "rz:util/odin"

@(private = "file")
WITH_BLOCKS :: " with blocks"

@(private = "file")
contains :: #force_inline proc "contextless" (text, part: cstring) -> bool {
	return util.strstr(text, part) != nil
}

@(private = "file")
starts_with :: #force_inline proc "contextless" (text: cstring, prefix: string) -> bool {
	bytes := ([^]u8)(text)
	for character, i in transmute([]u8)prefix {
		if bytes[i] != character {
			return false
		}
	}
	return true
}

@(private = "file")
starts_with_and_digit :: #force_inline proc "contextless" (text: cstring, prefix: string) -> bool {
	return starts_with(text, prefix) && ([^]u8)(text)[len(prefix)] - '0' < 10
}

@(private = "file")
with_blocks :: #force_inline proc "contextless" (language: Bin_Language, blocks: bool) -> Bin_Language {
	return Bin_Language(i32(language) | i32(Bin_Language.Blocks)) if blocks else language
}

// Returns the language of which the name of a symbol is typical, or .Unknown.
@(private = "file")
language_of_symbol :: proc "contextless" (name: cstring) -> Bin_Language {
	switch {
	case contains(name, "_$LT$"), contains(name, "rust_oom"):
		return .Rust
	case starts_with(name, "go."), contains(name, "gopclntab"):
		return .Go
	case contains(name, "swift_once"):
		return .Swift
	case starts_with(name, "_Z"), starts_with(name, "__Z"):
		return .Cxx
	case starts_with(name, "_OBJC_"):
		return .Objc
	case starts_with_and_digit(name, "_D"), starts_with_and_digit(name, "__D"):
		return .Dlang
	case contains(name, "kotlin_"):
		return .Kotlin
	case contains(name, "_groovy"):
		return .Groovy
	case ([^]u8)(name)[0] == '?':
		return .Msvc
	case contains(name, "io_flutter_"):
		return .Dart
	case contains(name, "$_$"), contains(name, "_$$_"):
		return .Pascal
	case starts_with(name, "NimMain"), bool(util.rz_str_endswith(name, ".nim.c")):
		return .Nim
	}
	return .Unknown
}

@(private = "file")
Detection :: struct {
	info:            ^Bin_Info,
	is_macho:        bool,
	// Only these have imports which tell something about the language.
	is_macho_or_elf: bool,
	is_known_format: bool,
	is_objc:         bool,
	is_cxx:          bool,
	blocks:          bool,
}

@(private = "file")
start_detection :: proc "contextless" (info: ^Bin_Info) -> (state: Detection) {
	state.info = info
	if info.rclass != nil {
		state.is_macho = contains(info.rclass, "mach")
		state.is_macho_or_elf = state.is_macho || contains(info.rclass, "elf")
		state.is_known_format =
			state.is_macho_or_elf || contains(info.rclass, "pe") || contains(info.rclass, "class")
	}
	if info.bclass != nil && (contains(info.bclass, "dyldcache") || contains(info.bclass, "kernelcache")) {
		state.is_known_format = true
	}
	return
}

@(private = "file")
detect_by_import :: proc "contextless" (state: ^Detection, object: ^Bin_Object) {
	if !state.is_macho_or_elf {
		return
	}
	for import_ in elements(object.imports, Bin_Import) {
		if import_.name == nil {
			continue
		}
		if starts_with(import_.name, "objc_") {
			state.is_objc = true
		} else if string(import_.name) == "_NSConcreteGlobalBlock" {
			state.blocks = true
		}
	}
}

@(private = "file")
detect_by_library :: proc "contextless" (state: ^Detection, object: ^Bin_Object) -> Bin_Language {
	for library in elements(object.libs, u8) {
		library := cstring(library)
		switch {
		case state.is_macho && contains(library, "swift"):
			state.info.lang = "swift"
			return with_blocks(.Swift, state.blocks)
		case contains(library, "c++"):
			state.is_cxx = true
		case contains(library, "msvcp"):
			state.info.lang = "msvc"
			return .Msvc
		case contains(library, "phobos"):
			state.info.lang = "dlang"
			return .Dlang
		}
	}
	return .Unknown
}

@(private = "file")
detect_by_symbol :: proc "contextless" (state: ^Detection, object: ^Bin_Object) -> Bin_Language {
	for symbol in elements(object.symbols, Bin_Symbol) {
		if symbol.name == nil {
			continue
		}
		language := language_of_symbol(symbol.name)
		#partial switch language {
		case .Unknown:
		case .Cxx:
			// Other languages have libraries which are written in C++.
			state.is_cxx = true
		case .Swift, .Objc:
			state.info.lang = rz_bin_language_to_string(language)
			return with_blocks(language, state.blocks)
		case .Msvc:
			state.info.lang = "c"
			return language
		case:
			state.info.lang = rz_bin_language_to_string(language)
			return language
		}
	}
	return .Unknown
}

@(private = "file")
has_go_section :: proc "contextless" (object: ^Bin_Object) -> bool {
	for section in elements(object.sections, Bin_Section) {
		if section.name == nil {
			continue
		}
		if contains(section.name, "note.go.buildid") ||
		   contains(section.name, "gopclntab") ||
		   contains(section.name, "go_export") {
			return true
		}
	}
	return false
}

// Returns the language of the object, unless its plugin set one other than C or
// Objective-C, and sets the one in its information.
@(export)
rz_bin_language_detect :: proc "c" (file: ^Bin_File) -> Bin_Language {
	if !util.precondition(file != nil && file.o != nil) {
		return .Unknown
	}
	object := file.o
	info := object.info
	if info == nil {
		return .Unknown
	}
	// With blocks, it is not detected again.
	#partial switch language := rz_bin_language_to_id(info.lang); language {
	case .Unknown, .C, .Objc:
	case:
		return language
	}

	state := start_detection(info)
	if !state.is_known_format {
		return .Unknown
	}
	detect_by_import(&state, object)
	if language := detect_by_library(&state, object); language != .Unknown {
		return language
	}
	if state.is_objc {
		info.lang = "objc"
		return with_blocks(.Objc, state.blocks)
	}
	if language := detect_by_symbol(&state, object); language != .Unknown {
		return language
	}
	if state.is_macho_or_elf && has_go_section(object) {
		info.lang = "go"
		return .Go
	}
	if state.is_cxx {
		info.lang = "c++"
		return with_blocks(.Cxx, state.blocks)
	}
	if info.lang == nil {
		info.lang = "c"
	}
	return with_blocks(.C, state.blocks)
}

@(private = "file")
Language_Name :: struct {
	part:       cstring,
	language:   Bin_Language,
	has_blocks: bool,
}

// These are found anywhere in the name of a language, in this order.
@(rodata, private = "file")
LANGUAGE_NAMES := [?]Language_Name {
	{"swift", .Swift, true},
	{"java", .Java, false},
	{"groovy", .Groovy, false},
	{"kotlin", .Kotlin, false},
	{"objc", .Objc, true},
	{"cxx", .Cxx, true},
	{"c++", .Cxx, true},
	{"dlang", .Dlang, false},
	{"msvc", .Msvc, false},
	{"rust", .Rust, false},
	{"dart", .Dart, false},
}

@(export)
rz_bin_language_to_id :: proc "c" (name: cstring) -> Bin_Language {
	if util.str_is_empty(name) {
		return .Unknown
	}
	for &entry in LANGUAGE_NAMES {
		if contains(name, entry.part) {
			return with_blocks(entry.language, entry.has_blocks && contains(name, WITH_BLOCKS))
		}
	}
	switch string(name) {
	case "c":
		return .C
	case "c" + WITH_BLOCKS:
		return with_blocks(.C, true)
	case "go":
		return .Go
	case "pascal":
		return .Pascal
	case "nim":
		return .Nim
	}
	return .Unknown
}

// Returns nil if the language is unknown.
@(export)
rz_bin_language_to_string :: proc "c" (language: Bin_Language) -> cstring {
	blocks := language_has_blocks(language)
	#partial switch language_without_blocks(language) {
	case .Swift:
		return "swift" + WITH_BLOCKS if blocks else "swift"
	case .Go:
		return "go"
	case .Java:
		return "java"
	case .Kotlin:
		return "kotlin"
	case .C:
		return "c" + WITH_BLOCKS if blocks else "c"
	case .Cxx:
		return "c++" + WITH_BLOCKS if blocks else "c++"
	case .Dlang:
		return "dlang"
	case .Objc:
		return "objc" + WITH_BLOCKS if blocks else "objc"
	case .Msvc:
		return "msvc"
	case .Rust:
		return "rust"
	case .Groovy:
		return "groovy"
	case .Dart:
		return "dart"
	case .Pascal:
		return "pascal"
	case .Nim:
		return "nim"
	}
	return nil
}
