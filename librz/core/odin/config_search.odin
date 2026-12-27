// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables search.*, gadget.*, basefind.* and zoom.*.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The default of search.to needs that of search.from.
@(rodata, private)
SEARCH_SETTINGS := [?]Setting {
	{
		name = "search.contiguous",
		value = "true",
		set = set_search_contiguous,
		description = "Accept contiguous/adjacent search hits",
	},
	{kind = .Integer, name = "search.chunk", description = "Chunk size for /+ (default size is asm.bits/8)"},
	{kind = .Boolean, name = "search.overlap", value = "false", description = "Look for overlapped search hits"},
	{
		kind = .Integer,
		name = "search.max_threads",
		set = set_search_max_threads,
		description = "Maximum core number. '0' for all cores. '?' to show available.",
	},
	{kind = .Integer, name = "search.from", description = "Search start address (inclusive)"},
	{
		kind = .Integer,
		name = "search.to",
		number = -1,
		set = set_search_to,
		description = "Search end address (exclusive)",
	},
	{
		name = "search.in",
		value = "io.maps",
		set = set_search_in,
		description = "Specify search boundaries",
		options = SEARCH_REGIONS,
	},
	{name = "search.prefix", value = "hit", description = "Prefix name in search hits label"},
	{kind = .Integer, name = "search.maxhits", description = "Maximum number of hits ('0' means no limit)"},
	{
		name = "search.show_progress",
		value = "num_hits",
		set = set_search_show_progress,
		description = "Show the search process (false, num_hits, intervals)",
		options = "false,num_hits,intervals",
	},
	{
		kind = .Integer,
		name = "search.str.min_length",
		number = STRING_SEARCH_MIN_LENGTH,
		set = set_search_str_min_length,
		description = "Smallest string length (in number of characters).",
	},
	{
		kind = .Integer,
		name = "search.str.max_length",
		number = STRING_SEARCH_BUFFER_SIZE,
		set = set_search_str_max_length,
		description = "Maximum string length (in number of characters).",
	},
	{
		kind = .Integer,
		name = "search.str.max_region_size",
		number = STRING_SEARCH_MAX_REGION_SIZE,
		set = set_search_str_max_region_size,
		description = "Maximum allowable size for the string search interval between two memory regions.",
	},
	{
		kind = .Integer,
		name = "search.str.raw_alignment",
		number = 0x10000,
		set = set_search_str_raw_alignment,
		description = "Memory search interval alignment used for the raw string search (RzBin only. Use search.align for /z).",
	},
	{
		kind = .Integer,
		name = "search.str.check_ascii_freq",
		number = 1,
		set = set_search_str_check_ascii_freq,
		description = "If true, perform check on ASCII frequencies when looking for false positives during string search",
	},
	{
		kind = .Integer,
		name = "search.align",
		number = 1,
		set = set_search_align,
		description = "Address alignment (searches only if 'address % search.align == 0').",
	},
	{kind = .Integer, name = "search.esilcombo", number = 8, description = "Stop search after N consecutive hits"},
	{kind = .Integer, name = "search.distance", description = "Search string distance"},
	{
		kind = .Boolean,
		name = "search.flags",
		value = "true",
		description = "All search results are flagged, otherwise only printed",
	},
	{kind = .Integer, name = "search.kwidx", set = set_search_kwidx, description = "Store last search index count"},
	{kind = .Boolean, name = "search.show", value = "true", description = "Show search results"},
	{
		name = "search.case_sensitive",
		value = "smart",
		set = set_search_case_sensitive,
		description = "Set grep(~) as case smart/sensitive/insensitive",
		options = "smart,sensitive,insensitive",
	},
	{kind = .Integer, name = "gadget.len", number = 5, description = "Maximum number of instructions per gadget"},
	{kind = .Boolean, name = "gadget.cache", value = "true", description = "Cache gadget search results"},
	{
		kind = .Boolean,
		name = "gadget.subchains",
		value = "false",
		description = "Display every length gadget from gadget.len=X to 2",
	},
	{
		kind = .Boolean,
		name = "gadget.conditional",
		value = "false",
		description = "Include conditional jump, calls and returns in gadget search",
	},
	{
		kind = .Boolean,
		name = "gadget.comments",
		value = "false",
		description = "Display comments in gadget search output",
	},
}

@(rodata, private)
BASEFIND_SETTINGS := [?]Setting {
	{
		kind = .Plain_Boolean,
		name = "basefind.progress",
		value = "false",
		description = "Basefind threads progress (true: enable, false: disable)",
	},
	{kind = .Integer, name = "basefind.search.start", description = "Basefind start search address"},
	{kind = .Integer, name = "basefind.search.end", number = 0xf000_0000, description = "Basefind end search address"},
	{kind = .Integer, name = "basefind.alignment", number = 0x1000, description = "Basefind alignment in bytes"},
	{
		kind = .Integer,
		name = "basefind.min.score",
		number = 1,
		description = "Basefind min score value to consider it valid",
	},
	{
		kind = .Integer,
		name = "basefind.min.string",
		number = 10,
		description = "Basefind min string size to find to consider it valid",
	},
	{
		kind = .Integer,
		name = "basefind.max.threads",
		description = "Basefind max threads number (when 0 uses all available cores)",
	},
}

@(rodata, private)
ZOOM_SETTINGS := [?]Setting {
	{
		name = "zoom.byte",
		value = "h",
		set = set_zoom_byte,
		description = "Zoom callback to calculate each byte (See pz? for help)",
	},
	{kind = .Integer, name = "zoom.from", description = "Zoom start address"},
	{kind = .Integer, name = "zoom.maxsz", number = 512, description = "Zoom max size of block"},
	{kind = .Integer, name = "zoom.to", description = "Zoom end address"},
	{
		name = "zoom.in",
		value = "io.map",
		set = set_zoom_in,
		description = "Specify  boundaries for zoom",
		options = SEARCH_REGIONS,
	},
}

@(private)
set_search_align :: proc "c" (user, data: rawptr) -> c.bool {
	if !is_alignment((^config.Node)(data).i_value, data) {
		return false
	}
	(^Core)(user).search.alignment = node_integer(data)
	return true
}

@(private)
set_search_max_threads :: proc "c" (user, data: rawptr) -> c.bool {
	if node_text(data) != "?" {
		return true
	}
	cons.rz_cons_printf((^Core)(user).cons, "Available cores: %d\n", util.rz_th_physical_core_number())
	return false
}

@(private)
set_search_to :: proc "c" (user, data: rawptr) -> c.bool {
	from := config.rz_config_get_i((^Core)(user).config, "search.from")
	if (^config.Node)(data).i_value < from {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: search.to cannot be smaller than search.from.\n")
		return false
	}
	return true
}

@(private)
set_search_in :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	if node_text(data) == "?" {
		print_regions(core.cons, "search.in")
		return false
	}
	interval := util.Address_Interval {
		addr = config.rz_config_get_i(core.config, "search.from"),
		size = config.rz_config_get_i(core.config, "search.to"),
	}
	boundaries := rz_core_get_boundaries(core, interval, node_text(data))
	util.rz_list_free(boundaries)
	return boundaries != nil
}

@(private)
set_search_show_progress :: proc "c" (user, data: rawptr) -> c.bool {
	node := (^config.Node)(data)
	if util.rz_str_is_false(node.value) {
		replace_value(node, "false")
		return true
	}
	if util.rz_str_cmp_list("num_hits intervals", node.value, ' ') {
		return true
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"search.show_progress: invalid value (%s), supported only `false, num_hits, intervals`\n",
		node.value,
	)
	return false
}

@(private)
set_search_case_sensitive :: proc "c" (user, data: rawptr) -> c.bool {
	console := (^Core)(user).cons
	switch value := node_text(data); value {
	case "smart":
		console.grep_icase = cons.SEARCH_CASE_SMART
	case "insensitive":
		console.grep_icase = cons.SEARCH_CASE_INSENSITIVE
	case "sensitive":
		console.grep_icase = cons.SEARCH_CASE_SENSITIVE
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"grep: search.sensitive: invalid value (%s), support only `smart, sensitive, insensitive`\n",
			value,
		)
		return false
	}
	return true
}

@(private)
set_zoom_byte :: proc "c" (user, data: rawptr) -> c.bool {
	core := (^Core)(user)
	switch mode := ([^]u8)(node_text(data))[0]; mode {
	case 'p', 'f', 's', '0', 'F', 'e', 'h':
		core.print.zoom.mode = c.int(mode)
		return true
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: invalid zoom.byte value. See pz? for help\n")
	cons.rz_cons_printf(core.cons, "pzp\npzf\npzs\npz0\npzF\npze\npzh\n")
	return false
}

@(private)
set_zoom_in :: proc "c" (user, data: rawptr) -> c.bool {
	value := node_text(data)
	if value == "?" {
		print_regions((^Core)(user).cons, "zoom.in")
	}
	return ([^]u8)(value)[0] != '?'
}

@(private)
set_search_contiguous :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).search.is_contiguous = node_integer(data)
	return true
}

@(private)
set_search_kwidx :: proc "c" (user, data: rawptr) -> c.bool {
	(^Core)(user).search.keyword_count = node_integer(data)
	return true
}
