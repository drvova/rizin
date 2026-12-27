// SPDX-FileCopyrightText: 2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Completion of commands in the prompt. completion_target.odin finds out what is expected at the
// cursor, then the options are proposed which start with the text in front of the cursor.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The options for a part of the line, which is not terminated.
Completion :: struct {
	core:   ^Core,
	result: ^cons.Line_Ns_Completion_Result,
	text:   cstring,
	length: c.size_t,
}

// The modifiers which change the state for a command, and the ones which repeat it.
@(rodata, private = "file")
MODIFIERS := [?]cstring {
	"@ ",
	"@!",
	"@(",
	"@a:",
	"@b:",
	"@B:",
	"@e:",
	"@f:",
	"@F:",
	"@i:",
	"@k:",
	"@o:",
	"@r:",
	"@s:",
	"@v:",
	"@x:",
	"@@.",
	"@@=",
	"@@@=",
	"@@",
	"@@c:",
	"@@@c:",
	"@@C",
	"@@C:",
	"@@dbt",
	"@@dbtb",
	"@@dbts",
	"@@t",
	"@@b",
	"@@i",
	"@@ii",
	"@@iS",
	"@@iSS",
	"@@is",
	"@@iz",
	"@@f",
	"@@f:",
	"@@F",
	"@@F:",
	"@@om",
	"@@dm",
	"@@r",
	"@@s:",
}

// Returns the options for the text at the cursor, or nil if nothing is known about it.
@(export)
rz_core_autocomplete_rzshell :: proc "c" (
	core: ^Core,
	buffer: ^cons.Line_Buffer,
	prompt_type: cons.Line_Prompt_Type,
) -> ^cons.Line_Ns_Completion_Result {
	text := cstring(raw_data(&buffer.data))
	if prompt_type != .Default {
		completion := Completion {
			core   = core,
			result = cons.rz_line_ns_completion_result_new(0, c.size_t(buffer.length), nil),
			text   = text,
			length = c.size_t(len(text)),
		}
		#partial switch prompt_type {
		case .Offset:
			complete_number(completion)
		case .File:
			complete_file(completion)
		}
		return completion.result
	}

	target, found := find_completion_target(core, buffer)
	if !found {
		return nil
	}
	result := cons.rz_line_ns_completion_result_new(c.size_t(target.start), c.size_t(target.end), nil)
	if target.end_string != nil {
		result.end_string = target.end_string
	}
	complete_target(
		{
			core = core,
			result = result,
			text = cstring(raw_data(buffer.data[target.start:])),
			length = c.size_t(target.end - target.start),
		},
		target,
	)
	return result
}

@(private = "file")
complete_target :: proc "contextless" (completion: Completion, target: Completion_Target) {
	switch target.kind {
	case .Command:
		complete_command(completion)
	case .Argument:
		complete_argument(completion, target.descriptor, target.argument_index)
	case .Modifier:
		for modifier in MODIFIERS {
			propose(completion, modifier)
		}
		completion.result.end_string = ""
	case .Number:
		complete_number(completion)
	case .Architecture:
		complete_architecture(completion)
	case .Bits:
		propose_bits(completion, arch.rz_asm_plugin_current(completion.core.rasm))
	case .File:
		complete_file(completion)
	case .Flag_Space:
		complete_flag_space(completion)
	case .Register:
		registers := rz_core_reg_default(completion.core)
		propose_registers(completion, regs.rz_reg_get_list(registers, c.int(regs.Register_Type.Any)))
	case .Evaluation:
		complete_evaluation(completion)
	case .Flag:
		complete_flag(completion)
	case .Function:
		complete_function(completion)
	}
}

// Adds the option if it starts with the text.
propose :: proc "contextless" (completion: Completion, option: cstring) {
	if option != nil {
		cons.rz_line_ns_completion_result_propose(completion.result, option, completion.text, completion.length)
	}
}

// The completion for the text after the first bytes, which are kept.
skip_text :: proc "contextless" (completion: Completion, length: c.size_t) -> Completion {
	completion.result.start += length
	return {
		core = completion.core,
		result = completion.result,
		text = cstring(([^]u8)(completion.text)[length:]),
		length = completion.length - length,
	}
}

completion_text :: proc "contextless" (completion: Completion) -> string {
	return string(([^]u8)(completion.text)[:completion.length])
}

// Position of the first byte in the text, or -1.
find_byte :: proc "contextless" (text: string, byte: u8) -> int {
	for i in 0 ..< len(text) {
		if text[i] == byte {
			return i
		}
	}
	return -1
}

@(private = "file")
complete_command :: proc "contextless" (completion: Completion) {
	propose_command :: proc "c" (
		registry: ^Command_Registry,
		descriptor: ^Command_Descriptor,
		user: rawptr,
	) -> c.bool {
		completion := (^Completion)(user)
		if libc.strncmp(descriptor.name, completion.text, completion.length) == 0 {
			if descriptor.help.args != nil && descriptor.help.args[0].no_space {
				completion.result.end_string = ""
			}
			cons.rz_line_ns_completion_result_add(completion.result, descriptor.name)
		}
		return true
	}
	completion := completion
	rz_cmd_foreach_cmdname(completion.core.rcmd, nil, propose_command, &completion)
}

// Completes the name of a plugin, or the bits in "name:bits".
@(private = "file")
complete_architecture :: proc "contextless" (completion: Completion) {
	iterator: util.Iterator
	if !arch.rz_asm_plugin_iterator(completion.core.rasm, &iterator) {
		return
	}
	defer util.rz_iterator_fini(&iterator)

	name_length := find_byte(completion_text(completion), ':')
	if name_length < 0 {
		for plugin := next_plugin(&iterator); plugin != nil; plugin = next_plugin(&iterator) {
			propose(completion, plugin.name)
		}
		completion.result.end_string = ""
		return
	}
	bits := skip_text(completion, c.size_t(name_length + 1))
	for plugin := next_plugin(&iterator); plugin != nil; plugin = next_plugin(&iterator) {
		if libc.strncmp(plugin.name, completion.text, c.size_t(name_length)) == 0 {
			propose_bits(bits, plugin)
			return
		}
	}
}

@(private = "file")
next_plugin :: proc "contextless" (iterator: ^util.Iterator) -> ^arch.Asm_Plugin {
	element := (^^arch.Asm_Plugin)(util.rz_iterator_next(iterator))
	return element^ if element != nil else nil
}

@(private = "file")
propose_bits :: proc "contextless" (completion: Completion, plugin: ^arch.Asm_Plugin) {
	for i in uint(0) ..< 32 {
		bit := u32(1) << i
		if u32(plugin.bits) & bit != 0 {
			text: [16]u8
			libc.snprintf(raw_data(&text), len(text), "%u", bit)
			propose(completion, cstring(raw_data(&text)))
		}
	}
}

@(private = "file")
complete_flag_space :: proc "contextless" (completion: Completion) {
	completion := completion
	util.spaces_foreach(&completion.core.flags.spaces, proc "contextless" (space: ^util.Space, user: rawptr) {
			propose((^Completion)(user)^, space.name)
		}, &completion)
	if completion.length == 0 {
		propose(completion, util.ALL_SPACES)
	}
}

propose_registers :: proc "contextless" (completion: Completion, registers: ^util.List) {
	for item := first_item(registers); item != nil; item = item.next {
		propose(completion, (^regs.Item)(item.val).name)
	}
}

complete_flag :: proc "contextless" (completion: Completion) {
	flags := flag.rz_flag_all_list(completion.core.flags, false)
	for item := first_item(flags); item != nil; item = item.next {
		propose(completion, (^flag.Flag_Item)(item.val).name)
	}
	util.rz_list_free(flags)
}

complete_function :: proc "contextless" (completion: Completion) {
	functions := arch.rz_analysis_function_list(completion.core.analysis)
	for item := first_item(functions); item != nil; item = item.next {
		propose(completion, (^arch.Analysis_Function)(item.val).name)
	}
}

// Completes only the part of an expression after the last operator.
complete_number :: proc "contextless" (completion: Completion) {
	add_flag :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
		cons.rz_line_ns_completion_result_add((^cons.Line_Ns_Completion_Result)(user), item.name)
		return true
	}

	operand: c.size_t
	#reverse for character, i in transmute([]u8)completion_text(completion) {
		if is_operator(character) {
			operand = c.size_t(i + 1)
			break
		}
	}
	number := skip_text(completion, operand)
	complete_function(number)
	flag.rz_flag_foreach_prefix(
		number.core.flags,
		number.text,
		c.int(number.length),
		add_flag,
		number.result,
	)
	complete_help_variable(number)
}

@(private = "file")
is_operator :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '+', '-', '*', '/', '%', '>', '<':
		return true
	}
	return false
}

@(private = "file")
complete_help_variable :: proc "contextless" (completion: Completion) {
	for variable := rz_core_help_vars_get(completion.core); variable[0] != nil; variable = variable[1:] {
		propose(completion, variable[0])
	}
}

first_item :: #force_inline proc "contextless" (list: ^util.List) -> ^util.List_Node {
	return list.head if list != nil else nil
}
