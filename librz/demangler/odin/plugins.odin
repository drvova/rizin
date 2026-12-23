// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_demangler

// From libdemangle, which stays in C. RzDemangleOpts has the same values as
// RzDemanglerFlag.
@(private = "file", default_calling_convention = "c")
foreign _ {
	libdemangle_handler_cxx :: proc(symbol: cstring, flags: Demangler_Flags) -> cstring ---
	libdemangle_handler_d :: proc(symbol: cstring, flags: Demangler_Flags) -> cstring ---
	libdemangle_handler_java :: proc(symbol: cstring, flags: Demangler_Flags) -> cstring ---
	libdemangle_handler_msvc :: proc(symbol: cstring, flags: Demangler_Flags) -> cstring ---
	libdemangle_handler_objc :: proc(symbol: cstring, flags: Demangler_Flags) -> cstring ---
	libdemangle_handler_pascal :: proc(symbol: cstring, flags: Demangler_Flags) -> cstring ---
	libdemangle_handler_rust :: proc(symbol: cstring, flags: Demangler_Flags) -> cstring ---
	libdemangle_handler_swift :: proc(symbol: cstring, flags: Demangler_Flags) -> cstring ---
}

@(export)
rz_demangler_plugin_cpp: Demangler_Plugin = {
	language = "c++",
	license  = "LGPL3",
	author   = "billow",
	demangle = libdemangle_handler_cxx,
}

@(export)
rz_demangler_plugin_rust: Demangler_Plugin = {
	language = "rust",
	license  = "LGPL3",
	author   = "Dhruv Maroo/RizinOrg",
	demangle = libdemangle_handler_rust,
}

@(export)
rz_demangler_plugin_java: Demangler_Plugin = {
	language = "java",
	license  = "LGPL3",
	author   = "deroad",
	demangle = libdemangle_handler_java,
}

@(export)
rz_demangler_plugin_msvc: Demangler_Plugin = {
	language = "msvc",
	license  = "LGPL3",
	author   = "inisider",
	demangle = libdemangle_handler_msvc,
}

@(export)
rz_demangler_plugin_objc: Demangler_Plugin = {
	language = "objc",
	license  = "LGPL3",
	author   = "pancake",
	demangle = libdemangle_handler_objc,
}

@(export)
rz_demangler_plugin_pascal: Demangler_Plugin = {
	language = "pascal",
	license  = "LGPL3",
	author   = "deroad",
	demangle = libdemangle_handler_pascal,
}

@(export)
rz_demangler_plugin_swift: Demangler_Plugin = {
	language = "swift",
	license  = "LGPL3",
	author   = "deroad",
	demangle = libdemangle_handler_swift,
}

@(export)
rz_demangler_plugin_dlang: Demangler_Plugin = {
	language = "dlang",
	license  = "LGPL3",
	author   = "historicattle",
	demangle = libdemangle_handler_d,
}

// The following functions return a string for the caller to free, or nil if the
// symbol is not mangled. Only some of the languages accept a symbol of nil, among
// them Java.

@(export)
rz_demangler_java :: proc "c" (symbol: cstring, flags: Demangler_Flags) -> cstring {
	return libdemangle_handler_java(symbol, flags)
}

@(export)
rz_demangler_cxx :: proc "c" (symbol: cstring, flags: Demangler_Flags) -> cstring {
	return libdemangle_handler_cxx(symbol, flags)
}

@(export)
rz_demangler_objc :: proc "c" (symbol: cstring, flags: Demangler_Flags) -> cstring {
	return libdemangle_handler_objc(symbol, flags)
}

@(export)
rz_demangler_pascal :: proc "c" (symbol: cstring, flags: Demangler_Flags) -> cstring {
	return libdemangle_handler_pascal(symbol, flags)
}

@(export)
rz_demangler_rust :: proc "c" (symbol: cstring, flags: Demangler_Flags) -> cstring {
	return libdemangle_handler_rust(symbol, flags)
}

@(export)
rz_demangler_msvc :: proc "c" (symbol: cstring, flags: Demangler_Flags) -> cstring {
	return libdemangle_handler_msvc(symbol, flags)
}

@(export)
rz_demangler_dlang :: proc "c" (symbol: cstring, flags: Demangler_Flags) -> cstring {
	return libdemangle_handler_d(symbol, flags)
}

@(export)
rz_demangler_swift :: proc "c" (symbol: cstring, flags: Demangler_Flags) -> cstring {
	return libdemangle_handler_swift(symbol, flags)
}
