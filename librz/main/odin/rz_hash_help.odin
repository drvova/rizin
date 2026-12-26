// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The help of rz-hash and its list of algorithms.
package rz_main

import "core:c"
import "core:c/libc"
import crypto "rz:crypto/odin"
import hash "rz:hash/odin"
import util "rz:util/odin"

// Flag, argument and description of each option.
@(rodata, private = "file")
OPTIONS := [?]cstring {
	"-v", "", "Show version information",
	"-h", "", "Show this help",
	"-", "", "Input read from stdin instead from a file",
	"-a", "algo", "Hash algorithm to use and you can specify multiple ones by",
	"", "", "Appending a comma (example: sha1,md4,md5,sha256)",
	"-B", "", "Output the calculated value for each block",
	"-b", "size", "Set the block size",
	"-c", "value", "Compare calculated value with a given one (hexadecimal)",
	"-e", "endian", "Set the endianness (default: 'big' accepted: 'big' or 'little')",
	"-D", "algo", "Decrypt the given input; use -S to set key and -I to set IV (if needed)",
	"-E", "algo", "Encrypt the given input; use -S to set key and -I to set IV (if needed)",
	"-f", "from", "Start the calculation at given offset",
	"-t", "to", "Stop the calculation at given offset",
	"-I", "iv", "Set the initialization vector (IV)",
	"-i", "times", "Repeat the calculation N times",
	"-j", "", "Output the result as a JSON structure",
	"-k", "", "Output the calculated value using openssh's randomkey algorithm",
	"-L", "", "List all algorithms",
	"-q", "", "Set quiet mode (use -qq to get only the calculated value)",
	"-S", "seed", "Set the seed for -a, use '^' to append it before the input, use '@'",
	"", "", "Prefix to load it from a file and '-' from read it",
	"-K", "key", "Set the hmac key for -a and the key for -E/-D, use '@' prefix to",
	"", "", "Load it from a file and '-' from read it",
	"", "", "From stdin (you can combine them)",
	"-s", "string", "Input read from a zero-terminated string instead from a file",
	"-x", "hex", "Input read from a hexadecimal value instead from a file",
	"", "", "",
	"", "", "All the input (besides -s/-x/-c) can be hexadecimal or strings",
	"", "", "If 's:' prefix is specified",
}

print_hash_usage :: proc "contextless" () {
	libc.printf(
		TITLE_COLOR + "Usage: " + TITLE_RESET +
		"rz-hash [-vhBkjLq] [-b S] [-a A] [-c H] [-E A] [-D A] [-s S] [-x S] [-f O] [-t O] [files|-] ...\n",
	)
}

print_hash_help :: proc "contextless" () {
	print_hash_usage()
	util.rz_print_colored_help(&OPTIONS[0], len(OPTIONS), false)
}

// Returns the plugins sorted by name, or nil without memory. The caller frees the list.
sorted_hash_plugins :: proc "contextless" (hashes: ^hash.Hash) -> ^util.List {
	compare_names :: proc "c" (value, other, _: rawptr) -> c.int {
		return util.rz_str_cmp((^hash.Hash_Plugin)(value).name, (^hash.Hash_Plugin)(other).name, -1)
	}
	iterator: util.Iterator
	if !util.ht_sp_as_iter(hashes.plugins, &iterator) {
		return nil
	}
	defer util.rz_iterator_fini(&iterator)
	plugins := util.rz_list_new_from_iterator(&iterator)
	if plugins != nil {
		util.rz_list_sort(plugins, compare_names, nil)
	}
	return plugins
}

@(private = "file")
crypto_flags :: proc "contextless" (name: cstring) -> cstring {
	switch {
	case is_encoding(name):
		return "__ed__"
	case name == "rol":
		return "E_____"
	case name == "ror":
		return "_D____"
	}
	return "ED____"
}

print_hash_algorithms :: proc "contextless" (hashes: ^hash.Hash, ciphers: ^crypto.Crypto) {
	ROW :: "%6s %-14s %-10s %-30s %s\n"
	libc.printf("flags  algorithm      license    author\n")
	plugins := sorted_hash_plugins(hashes)
	if plugins == nil {
		return
	}
	for node := plugins.head; node != nil; node = node.next {
		plugin := (^hash.Hash_Plugin)(node.val)
		flags: cstring = "____hm" if plugin.support_hmac else "____h_"
		libc.printf(ROW, flags, plugin.name, plugin.license, plugin.author, plugin.description)
	}
	util.rz_list_free(plugins)
	for i: c.size_t = 0;; i += 1 {
		plugin := crypto.rz_crypto_plugin_by_index(ciphers, i)
		if plugin == nil {
			break
		}
		libc.printf(
			ROW,
			crypto_flags(plugin.name),
			plugin.name,
			plugin.license,
			plugin.author,
			plugin.description,
		)
	}
	libc.printf(
		"\n" +
		"flags legenda:\n" +
		"    E = encryption, D = decryption\n" +
		"    e = encoding, d = encoding\n" +
		"    h = hash/crc, m = hmac\n",
	)
}
