// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of rz_core which are still written in C and which several files call.
package rz_core

@(default_calling_convention = "c")
foreign _ {
	getcommapath :: proc(core: ^Core) -> cstring ---
}
