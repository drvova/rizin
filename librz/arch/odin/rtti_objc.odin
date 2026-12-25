// SPDX-FileCopyrightText: 2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-FileCopyrightText: 2026 historicattle <sirigere.naren@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Recovers the inheritance of Objective-C classes from the symbols of their
// metaclasses, whose second member points to the metaclass of the superclass.
package rz_arch

import binary "rz:bin/odin"
import util "rz:util/odin"

@(private = "file")
METACLASS_PREFIX :: "_OBJC_METACLASS_$_"

@(private = "file")
is_metaclass :: proc "contextless" (symbol: ^binary.Bin_Symbol) -> bool {
	return symbol != nil && symbol.name != nil && util.strstr(symbol.name, METACLASS_PREFIX) != nil
}

@(private = "file")
class_name :: #force_inline proc "contextless" (metaclass: ^binary.Bin_Symbol) -> cstring {
	return cstring(([^]u8)(metaclass.name)[len(METACLASS_PREFIX):])
}

// Returns the first symbol at the address, or nil.
@(private = "file")
symbol_at :: proc "contextless" (symbols: []^binary.Bin_Symbol, addr: u64) -> ^binary.Bin_Symbol {
	for symbol in symbols {
		if symbol != nil && symbol.vaddr == addr {
			return symbol
		}
	}
	return nil
}

@(export)
rz_analysis_rtti_objc :: proc "c" (analysis: ^Analysis) {
	object := binary.rz_bin_cur_object(analysis.binb.bin)
	if object == nil {
		return
	}
	symbols := binary.elements(binary.rz_bin_object_get_symbols(object), binary.Bin_Symbol)
	for metaclass in symbols {
		if !is_metaclass(metaclass) {
			continue
		}
		addr, ok := rtti_read_u64(analysis, metaclass.vaddr + size_of(u64))
		if !ok {
			continue
		}
		if superclass := symbol_at(symbols, addr); is_metaclass(superclass) {
			rtti_add_base(analysis, class_name(metaclass), util.rz_str_dup(class_name(superclass)), 0)
		}
	}
}
