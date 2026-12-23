// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
OUTPUT_SIZE :: 4096

// The configured plugins in crypto_plugins.c, declared as the first element.
@(private = "file")
foreign _ {
	rz_crypto_static_plugins: ^Crypto_Plugin
	rz_crypto_static_plugins_count: c.size_t
}

// Names of the ciphers, by the number of the RZ_CRYPTO_* bit.
@(private = "file", rodata)
CIPHER_NAMES := [?]cstring {
	"rc2",
	"rc4",
	"rc6",
	"aes-ecb",
	"aes-cbc",
	"ror",
	"rol",
	"rot",
	"blowfish",
	"cps2",
	"des-ecb",
	"xor",
	"serpent-ecb",
	"sm4-ecb",
}

// Names of the encodings, by the number of the RZ_CODEC_* bit.
@(private = "file", rodata)
CODEC_NAMES := [?]cstring{"base64", "base91", "punycode", "base85", "base36", "base32", "base16"}

@(private = "file")
name_of_bit :: proc "contextless" (names: []cstring, selector: u64) -> cstring {
	index := intrinsics.count_trailing_zeros(selector)
	if intrinsics.count_ones(selector) != 1 || index >= u64(len(names)) {
		return ""
	}
	return names[index]
}

@(export)
rz_crypto_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(export)
rz_crypto_name :: proc "c" (selector: u64) -> cstring {
	return name_of_bit(CIPHER_NAMES[:], selector)
}

@(export)
rz_crypto_codec_name :: proc "c" (selector: u64) -> cstring {
	return name_of_bit(CODEC_NAMES[:], selector)
}

@(private = "file")
next_plugin :: proc "contextless" (iterator: ^util.Iterator) -> (plugin: ^Crypto_Plugin, ok: bool) {
	value := (^^Crypto_Plugin)(util.rz_iterator_next(iterator))
	if value == nil {
		return nil, false
	}
	return value^, true
}

// The index is the position in the hash table, which changes with its content.
@(export)
rz_crypto_plugin_by_index :: proc "c" (crypto: ^Crypto, index: c.size_t) -> ^Crypto_Plugin {
	if !util.precondition(crypto != nil) {
		return nil
	}
	iterator: util.Iterator
	// The iterator does not outlive this function.
	reference := (^util.Iterator)(rawptr(&iterator))
	if !util.ht_sp_as_iter(crypto.plugins, reference) {
		return nil
	}
	defer util.rz_iterator_fini(reference)
	for position: c.size_t = 0;; position += 1 {
		plugin := next_plugin(reference) or_break
		if position == index {
			return plugin
		}
	}
	return nil
}

@(private = "file")
insert_plugin :: proc "contextless" (crypto: ^Crypto, plugin: ^Crypto_Plugin) {
	if !util.ht_sp_insert(crypto.plugins, plugin.name, plugin) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Plugin '%s' was already added.\n", plugin.name)
	}
}

// Returns true even if another plugin has the same name, which is kept.
@(export)
rz_crypto_plugin_add :: proc "c" (crypto: ^Crypto, plugin: ^Crypto_Plugin) -> c.bool {
	if !util.precondition(crypto != nil && plugin != nil) {
		return false
	}
	insert_plugin(crypto, plugin)
	return true
}

// If the plugin is in use, it is terminated and no algorithm is selected.
@(export)
rz_crypto_plugin_del :: proc "c" (crypto: ^Crypto, plugin: ^Crypto_Plugin) -> c.bool {
	if !util.precondition(crypto != nil && plugin != nil) {
		return false
	}
	if crypto.h == plugin {
		if plugin.fini != nil {
			plugin.fini(crypto)
		}
		crypto.h = nil
	}
	util.ht_sp_delete(crypto.plugins, plugin.name)
	return true
}

@(export)
rz_crypto_new :: proc "c" () -> ^Crypto {
	crypto := (^Crypto)(util.calloc(1, size_of(Crypto)))
	if crypto != nil {
		crypto.output_size = OUTPUT_SIZE
		crypto.output = ([^]u8)(util.malloc(OUTPUT_SIZE))
		crypto.plugins = util.ht_sp_new(.Duplicate, nil, nil)
	}
	if crypto == nil || crypto.output == nil || crypto.plugins == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] crypto: failed to allocate\n")
		rz_crypto_free(crypto)
		return nil
	}
	plugins := ([^]^Crypto_Plugin)(&rz_crypto_static_plugins)[:rz_crypto_static_plugins_count]
	for plugin in plugins {
		insert_plugin(crypto, plugin)
	}
	return crypto
}

// Releases the state of the selected plugin and deselects it.
@(private = "file")
terminate_plugin :: proc "contextless" (crypto: ^Crypto) {
	plugin := crypto.h
	if plugin != nil && plugin.fini != nil && !plugin.fini(crypto) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] crypto: error terminating '%s' plugin\n", plugin.name)
	}
	crypto.h = nil
}

@(export)
rz_crypto_free :: proc "c" (crypto: ^Crypto) {
	if crypto == nil {
		return
	}
	terminate_plugin(crypto)
	util.ht_sp_free(crypto.plugins)
	util.free(crypto.output)
	util.free(crypto.key)
	util.free(crypto.iv)
	util.free(crypto)
}

// Prepares for a new input: resets the plugin, the output, the key and the iv.
@(export)
rz_crypto_reset :: proc "c" (crypto: ^Crypto) {
	if !util.precondition(crypto != nil) {
		return
	}
	terminate_plugin(crypto)
	util.free(crypto.key)
	util.free(crypto.iv)
	crypto.key = nil
	crypto.iv = nil
	crypto.output_len = 0
}

// The previous algorithm is terminated in any case. If the function fails, no
// algorithm is selected afterwards.
@(export)
rz_crypto_use :: proc "c" (crypto: ^Crypto, algorithm: cstring) -> c.bool {
	if !util.precondition(crypto != nil && algorithm != nil) {
		return false
	}
	iterator: util.Iterator
	// The iterator does not outlive this function.
	reference := (^util.Iterator)(rawptr(&iterator))
	if !util.ht_sp_as_iter(crypto.plugins, reference) {
		return false
	}
	defer util.rz_iterator_fini(reference)
	terminate_plugin(crypto)
	for {
		plugin := next_plugin(reference) or_break
		if plugin == nil || plugin.use == nil {
			util.rz_assert_log(
				.Warn,
				"(%s:%d):%s: runtime check failed: (%s)\n",
				cstring(#file),
				c.int(#line),
				cstring(#procedure),
				cstring("plugin && plugin->use"),
			)
			continue
		}
		if !plugin.use(algorithm) {
			continue
		}
		if plugin.init != nil && !plugin.init(crypto) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "[!] crypto: error initializing '%s' plugin\n", plugin.name)
			return false
		}
		crypto.h = plugin
		return true
	}
	return false
}

// A negative length means that the key is a NUL-terminated string.
@(export)
rz_crypto_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	length := length
	if length < 0 {
		length = c.int(util.strlen(cstring(key))) if key != nil else 0
	}
	if crypto == nil || crypto.h == nil || crypto.h.set_key == nil {
		return false
	}
	return crypto.h.set_key(crypto, key, length, mode, direction)
}

@(export)
rz_crypto_set_iv :: proc "c" (crypto: ^Crypto, iv: [^]u8, length: c.int) -> c.bool {
	if crypto == nil || crypto.h == nil || crypto.h.set_iv == nil {
		return false
	}
	return crypto.h.set_iv(crypto, iv, length)
}

// Returns 1 if the plugin processed the data, and 0 otherwise.
@(export)
rz_crypto_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.int {
	if crypto == nil || crypto.h == nil || crypto.h.update == nil {
		return 0
	}
	return c.int(crypto.h.update(crypto, data, length))
}

// Returns 1 if the plugin processed the data, and 0 otherwise.
@(export)
rz_crypto_final :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.int {
	if crypto == nil || crypto.h == nil || crypto.h.final == nil {
		return 0
	}
	return c.int(crypto.h.final(crypto, data, length))
}

// Appends bytes to the output, for the plugins. Returns the length of the
// output, or 0 if the bytes could not be appended. If the output does not fit
// in memory or in an int, all of it is dropped, and nothing can be appended
// before the next reset.
@(export)
rz_crypto_append :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(crypto != nil && data != nil) {
		return -1
	}
	if length < 0 || (crypto.output == nil && crypto.output_len > 0) {
		return 0
	}
	needed := i64(crypto.output_len) + i64(length)
	if crypto.output == nil || needed > i64(crypto.output_size) {
		output: [^]u8
		size := min(i64(crypto.output_size) + OUTPUT_SIZE + i64(length), i64(max(c.int)))
		if needed <= i64(max(c.int)) {
			output = ([^]u8)(util.realloc(crypto.output, c.size_t(size)))
		}
		if output == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"[!] crypto: failed to allocate %lld bytes for the output\n",
				needed,
			)
			util.free(crypto.output)
			crypto.output = nil
			crypto.output_size = 0
			// A length without an output marks it as incomplete.
			crypto.output_len = c.int(min(needed, i64(max(c.int))))
			return 0
		}
		crypto.output = output
		crypto.output_size = c.int(size)
	}
	intrinsics.mem_copy(crypto.output[crypto.output_len:], data, int(length))
	crypto.output_len += length
	return crypto.output_len
}

@(export)
rz_crypto_get_output :: proc "c" (crypto: ^Crypto, size: ^c.int) -> [^]u8 {
	if !util.precondition(crypto != nil) {
		return nil
	}
	output := crypto.output if crypto.output_size > 0 else nil
	if size != nil {
		size^ = crypto.output_len if output != nil else 0
	}
	return output
}
