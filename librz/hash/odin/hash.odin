// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
SSDEEP_DIGEST_SIZE :: 148

// The table of the configured plugins in hash_plugins.c, declared as its first
// element.
@(private = "file")
foreign _ {
	rz_hash_static_plugins: ^Hash_Plugin
	rz_hash_static_plugins_count: c.size_t
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	XXH32 :: proc(input: rawptr, length: c.size_t, seed: u32) -> u32 ---
	XXH64 :: proc(input: rawptr, length: c.size_t, seed: u64) -> u64 ---
	rz_ssdeep_new :: proc() -> rawptr ---
	rz_ssdeep_update :: proc(state: rawptr, data: [^]u8, size: u64) -> c.bool ---
	rz_ssdeep_fini :: proc(state: rawptr, digest: [^]u8) ---
	rz_ssdeep_compare :: proc(hash_a, hash_b: cstring) -> f64 ---
}

// An algorithm of a Hash_Cfg.
@(private = "file")
Configuration :: struct {
	state:       rawptr,
	digest:      [^]u8,
	// The key, padded with zeros to the size of a block. NULL without HMAC.
	hmac_key:    [^]u8,
	digest_size: u32,
	plugin:      ^Hash_Plugin,
}

@(export)
rz_hash_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(export)
rz_hash_ssdeep :: proc "c" (input: [^]u8, size: c.size_t) -> [^]u8 {
	if !util.precondition(input != nil) {
		return nil
	}
	digest := ([^]u8)(util.malloc(SSDEEP_DIGEST_SIZE))
	if digest == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: cannot allocate ssdeep digest buffer\n")
		return nil
	}
	state := rz_ssdeep_new()
	if state == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: cannot allocate ssdeep context\n")
		util.free(digest)
		return nil
	}
	rz_ssdeep_update(state, input, u64(size))
	rz_ssdeep_fini(state, digest)
	util.free(state)
	return digest
}

// Returns the similarity of two ssdeep hashes from 0 to 1, or a negative number
// if one of them is not valid.
@(export)
rz_hash_ssdeep_compare :: proc "c" (hash_a, hash_b: cstring) -> f64 {
	if !util.precondition(hash_a != nil && hash_b != nil) {
		return -1
	}
	return rz_ssdeep_compare(hash_a, hash_b)
}

@(export)
rz_hash_xxhash :: proc "c" (input: [^]u8, size: c.size_t) -> u32 {
	if !util.precondition(input != nil) {
		return 0
	}
	return XXH32(input, size, 0)
}

@(export)
rz_hash_xxhash64 :: proc "c" (input: [^]u8, size: c.size_t) -> u64 {
	if !util.precondition(input != nil) {
		return 0
	}
	return XXH64(input, size, 0)
}

@(export)
rz_hash_new :: proc "c" () -> ^Hash {
	hash := (^Hash)(util.calloc(1, size_of(Hash)))
	if hash == nil {
		return nil
	}
	hash.plugins = util.ht_sp_new(.Duplicate, nil, nil)
	plugins := ([^]^Hash_Plugin)(&rz_hash_static_plugins)[:rz_hash_static_plugins_count]
	for plugin in plugins {
		rz_hash_plugin_add(hash, plugin)
	}
	return hash
}

@(export)
rz_hash_free :: proc "c" (hash: ^Hash) {
	if hash == nil {
		return
	}
	util.ht_sp_free(hash.plugins)
	util.free(hash)
}

// Returns true even if there is a plugin with this name, which is kept.
@(export)
rz_hash_plugin_add :: proc "c" (hash: ^Hash, plugin: ^Hash_Plugin) -> c.bool {
	if !util.precondition(hash != nil && plugin != nil && plugin.name != nil) {
		return false
	}
	if !util.ht_sp_insert(hash.plugins, plugin.name, plugin) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Plugin '%s' was already added.\n", plugin.name)
	}
	return true
}

@(export)
rz_hash_plugin_del :: proc "c" (hash: ^Hash, plugin: ^Hash_Plugin) -> c.bool {
	if !util.precondition(hash != nil && plugin != nil) {
		return false
	}
	return util.ht_sp_delete(hash.plugins, plugin.name)
}

@(export)
rz_hash_plugin_by_name :: proc "c" (hash: ^Hash, name: cstring) -> ^Hash_Plugin {
	if !util.precondition(name != nil && hash != nil) {
		return nil
	}
	return (^Hash_Plugin)(util.ht_sp_find(hash.plugins, name, nil))
}

@(private = "file")
has_name :: proc "c" (name, configuration, user: rawptr) -> c.int {
	return util.strcmp(cstring(name), (^Configuration)(configuration).plugin.name)
}

@(private = "file")
find_configuration :: proc "contextless" (cfg: ^Hash_Cfg, name: cstring) -> ^Configuration {
	node := util.rz_list_find(cfg.configurations, rawptr(name), has_name, nil)
	return node == nil ? nil : (^Configuration)(node.val)
}

@(private = "file")
configuration_free :: proc "c" (configuration: rawptr) {
	configuration := (^Configuration)(configuration)
	if !util.precondition(configuration != nil && configuration.plugin != nil) {
		return
	}
	configuration.plugin.context_free(configuration.state)
	util.free(configuration.hmac_key)
	util.free(configuration.digest)
	util.free(configuration)
}

@(private = "file")
configuration_new :: proc "contextless" (plugin: ^Hash_Plugin) -> ^Configuration {
	if !util.precondition(plugin != nil) {
		return nil
	}
	configuration := (^Configuration)(util.calloc(1, size_of(Configuration)))
	if configuration == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: cannot allocate memory for config.\n")
		return nil
	}
	configuration.state = plugin.context_new()
	if configuration.state == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: cannot allocate memory for context.\n")
		util.free(configuration)
		return nil
	}
	configuration.digest_size = plugin.digest_size(configuration.state)
	if configuration.digest_size == 0 {
		// This check does not depend on the checks level.
		util.rz_assert_log(
			.Warn,
			"(%s:%d):%s: runtime check failed: (digest_size > 0)\n",
			cstring(#file),
			c.int(#line),
			cstring(#procedure),
		)
	}
	configuration.digest = ([^]u8)(util.calloc(c.size_t(configuration.digest_size), 1))
	if configuration.digest == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: cannot allocate memory for digest.\n")
		plugin.context_free(configuration.state)
		util.free(configuration)
		return nil
	}
	configuration.plugin = plugin
	return configuration
}

@(export)
rz_hash_cfg_new :: proc "c" (hash: ^Hash) -> ^Hash_Cfg {
	if !util.precondition(hash != nil) {
		return nil
	}
	cfg := (^Hash_Cfg)(util.calloc(1, size_of(Hash_Cfg)))
	if cfg == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: cannot allocate memory.\n")
		return nil
	}
	cfg.configurations = util.rz_list_newf(configuration_free)
	if cfg.configurations == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"msg digest: cannot allocate memory for the configurations.\n",
		)
		util.free(cfg)
		return nil
	}
	cfg.hash = hash
	return cfg
}

// Returns a configuration which is ready for rz_hash_cfg_update().
@(export)
rz_hash_cfg_new_with_algo :: proc "c" (hash: ^Hash, name: cstring, key: [^]u8, key_size: u64) -> ^Hash_Cfg {
	if !util.precondition(hash != nil && name != nil) {
		return nil
	}
	cfg := rz_hash_cfg_new(hash)
	if cfg == nil {
		return nil
	}
	if !rz_hash_cfg_configure(cfg, name) ||
	   (key != nil && !rz_hash_cfg_hmac(cfg, key, key_size)) ||
	   !rz_hash_cfg_init(cfg) {
		rz_hash_cfg_free(cfg)
		return nil
	}
	return cfg
}

@(export)
rz_hash_cfg_free :: proc "c" (cfg: ^Hash_Cfg) {
	if !util.precondition(cfg != nil) {
		return
	}
	util.rz_list_free(cfg.configurations)
	util.free(cfg)
}

@(private = "file")
add_configuration :: proc "contextless" (cfg: ^Hash_Cfg, plugin: ^Hash_Plugin) -> bool {
	configuration := configuration_new(plugin)
	if configuration == nil {
		return false
	}
	if util.rz_list_append(cfg.configurations, configuration) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: cannot allocate memory for list entry.\n")
		configuration_free(configuration)
		return false
	}
	return true
}

// Adds the algorithm, or all of them with the name "all".
@(export)
rz_hash_cfg_configure :: proc "c" (cfg: ^Hash_Cfg, name: cstring) -> c.bool {
	if !util.precondition(cfg != nil && name != nil) {
		return false
	}
	is_all := name == "all"
	if find_configuration(cfg, name) != nil || (is_all && cfg.configurations.length > 0) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"msg digest: '%s' was already configured; skipping.\n",
			name,
		)
		return false
	}

	iterator: util.Iterator
	if !util.ht_sp_as_iter(cfg.hash.plugins, &iterator) {
		return false
	}
	defer util.rz_iterator_fini(&iterator)
	for {
		value := (^^Hash_Plugin)(util.rz_iterator_next(&iterator))
		if value == nil {
			break
		}
		plugin := value^
		if is_all {
			if !add_configuration(cfg, plugin) {
				return false
			}
		} else if util.strcmp(plugin.name, name) == 0 {
			return c.bool(add_configuration(cfg, plugin))
		}
	}
	if !is_all {
		util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: '%s' does not exist.\n", name)
	}
	return c.bool(is_all)
}

// Sets the key of all algorithms which support HMAC. It has to be called before
// rz_hash_cfg_init().
@(export)
rz_hash_cfg_hmac :: proc "c" (cfg: ^Hash_Cfg, key: [^]u8, key_size: u64) -> c.bool {
	if !util.precondition(cfg != nil && key != nil && key_size != 0 && cfg.status == .Alloc) {
		return false
	}
	for node := cfg.configurations.head; node != nil; node = node.next {
		configuration := (^Configuration)(node.val)
		plugin := configuration.plugin
		if !plugin.support_hmac {
			continue
		}
		block_size := plugin.block_size(configuration.state)
		if block_size < 1 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: hmac block size is < 1.\n")
			return false
		}
		util.free(configuration.hmac_key)
		configuration.hmac_key = ([^]u8)(util.calloc(c.size_t(block_size), 1))
		if configuration.hmac_key == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "msg digest: cannot allocate memory for hmac key.\n")
			return false
		}
		if u64(block_size) >= key_size {
			copy(configuration.hmac_key[:block_size], key[:key_size])
			continue
		}
		digest: [^]u8
		digest_size: u32
		if !plugin.small_block(key, key_size, &digest, &digest_size) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"msg digest: failed to call init for hmac %s key.\n",
				plugin.name,
			)
			return false
		}
		copy(configuration.hmac_key[:block_size], digest[:digest_size])
		util.free(digest)
	}
	return true
}

@(private = "file")
Pad :: enum u8 {
	Inner = 0x36,
	Outer = 0x5c,
}

@(private = "file")
update_with_pad :: proc "contextless" (configuration: ^Configuration, kind: Pad) -> bool {
	name: cstring = kind == .Inner ? "ipad" : "opad"
	block_size := configuration.plugin.block_size(configuration.state)
	pad := ([^]u8)(util.malloc(c.size_t(block_size)))
	if pad == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"msg digest: failed to allocate memory for %s.\n",
			name,
		)
		return false
	}
	defer util.free(pad)
	for i in 0 ..< block_size {
		pad[i] = u8(kind) ~ configuration.hmac_key[i]
	}
	if !configuration.plugin.update(configuration.state, pad, u64(block_size)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"msg digest: failed to call update for hmac %s %s.\n",
			configuration.plugin.name,
			name,
		)
		return false
	}
	return true
}

// Starts the calculation, also after rz_hash_cfg_final().
@(export)
rz_hash_cfg_init :: proc "c" (cfg: ^Hash_Cfg) -> c.bool {
	if !util.precondition(cfg != nil && (cfg.status == .Final || cfg.status == .Alloc)) {
		return false
	}
	for node := cfg.configurations.head; node != nil; node = node.next {
		configuration := (^Configuration)(node.val)
		plugin := configuration.plugin
		if !plugin.init(configuration.state) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"msg digest: failed to call init for %s.\n",
				plugin.name,
			)
			return false
		}
		if configuration.hmac_key != nil && !update_with_pad(configuration, .Inner) {
			return false
		}
	}
	cfg.status = .Init
	return true
}

@(export)
rz_hash_cfg_update :: proc "c" (cfg: ^Hash_Cfg, data: [^]u8, size: u64) -> c.bool {
	if !util.precondition(cfg != nil && (cfg.status == .Init || cfg.status == .Update)) {
		return false
	}
	for node := cfg.configurations.head; node != nil; node = node.next {
		configuration := (^Configuration)(node.val)
		if !configuration.plugin.update(configuration.state, data, size) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"msg digest: failed to call update for %s.\n",
				configuration.plugin.name,
			)
			return false
		}
	}
	cfg.status = .Update
	return true
}

// Replaces the digest of the inner hash with the HMAC.
@(private = "file")
finish_hmac :: proc "contextless" (configuration: ^Configuration) -> bool {
	plugin := configuration.plugin
	if !plugin.init(configuration.state) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"msg digest: failed to call init for hmac %s opad.\n",
			plugin.name,
		)
		return false
	}
	if !update_with_pad(configuration, .Outer) {
		return false
	}
	if !plugin.update(configuration.state, configuration.digest, u64(configuration.digest_size)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"msg digest: failed to call update for hmac %s opad.\n",
			plugin.name,
		)
		return false
	}
	if !plugin.final(configuration.state, configuration.digest) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"msg digest: failed to call final for hmac %s opad.\n",
			plugin.name,
		)
		return false
	}
	return true
}

@(export)
rz_hash_cfg_final :: proc "c" (cfg: ^Hash_Cfg) -> c.bool {
	if !util.precondition(cfg != nil && (cfg.status == .Alloc || cfg.status == .Init || cfg.status == .Update)) {
		return false
	}
	for node := cfg.configurations.head; node != nil; node = node.next {
		configuration := (^Configuration)(node.val)
		if !configuration.plugin.final(configuration.state, configuration.digest) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"msg digest: failed to call final for %s.\n",
				configuration.plugin.name,
			)
			return false
		}
		if configuration.hmac_key != nil && !finish_hmac(configuration) {
			return false
		}
	}
	cfg.status = .Final
	return true
}

// Replaces each digest by its own hash, as many times as given.
@(export)
rz_hash_cfg_iterate :: proc "c" (cfg: ^Hash_Cfg, iterate: c.size_t) -> c.bool {
	if !util.precondition(cfg != nil && cfg.status == .Final) {
		return false
	}
	for node := cfg.configurations.head; node != nil; node = node.next {
		configuration := (^Configuration)(node.val)
		plugin := configuration.plugin
		state := configuration.state
		for _ in 0 ..< iterate {
			failed: cstring
			if !plugin.init(state) {
				failed = "init"
			} else if !plugin.update(state, configuration.digest, u64(configuration.digest_size)) {
				failed = "update"
			} else if !plugin.final(state, configuration.digest) {
				failed = "final"
			} else {
				continue
			}
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"msg digest: failed to call %s %s for iteration.\n",
				failed,
				plugin.name,
			)
			return false
		}
	}
	return true
}

@(private = "file")
find_or_report :: proc "contextless" (cfg: ^Hash_Cfg, name: cstring) -> ^Configuration {
	configuration := find_configuration(cfg, name)
	if configuration == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"msg digest: cannot find configuration for '%s' algorithm.\n",
			name,
		)
	}
	return configuration
}

// The digest belongs to the configuration.
@(export)
rz_hash_cfg_get_result :: proc "c" (cfg: ^Hash_Cfg, name: cstring, size: ^u32) -> [^]u8 {
	if !util.precondition(cfg != nil && name != nil && cfg.status == .Final) {
		return nil
	}
	configuration := find_or_report(cfg, name)
	if configuration == nil {
		return nil
	}
	if size != nil {
		size^ = configuration.digest_size
	}
	return configuration.digest
}

@(private = "file")
is_statistic :: proc "contextless" (name: cstring) -> bool {
	if libc.strncmp(name, "entropy", 7) == 0 || libc.strncmp(name, "temperature", 11) == 0 {
		return true
	}
	switch string(name) {
	case "chisquare", "ioc", "minentropy", "serialcorr":
		return true
	}
	return false
}

// Returns the digest as a string that the caller frees. The size with the NUL
// is only set for a hexadecimal string.
@(private = "file")
digest_to_string :: proc "contextless" (name: cstring, digest: []u8, size: ^u32, invert: bool) -> cstring {
	if is_statistic(name) {
		return util.rz_str_newf("%.8f", read_statistic(raw_data(digest)))
	}
	if name == "ssdeep" {
		return util.rz_str_dup(cstring(raw_data(digest)))
	}
	text := ([^]u8)(util.malloc(c.size_t(len(digest) * 2 + 1)))
	if text == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"msg digest: cannot find allocate memory for string result.\n",
		)
		return nil
	}
	DIGITS := "0123456789abcdef"
	for _, i in digest {
		byte := digest[invert ? len(digest) - 1 - i : i]
		text[2 * i] = DIGITS[byte >> 4]
		text[2 * i + 1] = DIGITS[byte & 0xf]
	}
	text[2 * len(digest)] = 0
	if size != nil {
		size^ = u32(len(digest) * 2 + 1)
	}
	return cstring(text)
}

// Returns a string that the caller frees. The digest is reversed if invert is
// set. The size is not set for algorithms whose result is no hexadecimal string.
@(export)
rz_hash_cfg_get_result_string :: proc "c" (
	cfg: ^Hash_Cfg,
	name: cstring,
	size: ^u32,
	invert: c.bool,
) -> cstring {
	if !util.precondition(cfg != nil && name != nil && cfg.status == .Final) {
		return nil
	}
	configuration := find_or_report(cfg, name)
	if configuration == nil {
		return nil
	}
	return digest_to_string(name, configuration.digest[:configuration.digest_size], size, bool(invert))
}

@(export)
rz_hash_cfg_size :: proc "c" (cfg: ^Hash_Cfg, name: cstring) -> u32 {
	if !util.precondition(cfg != nil && name != nil) {
		return 0
	}
	configuration := find_or_report(cfg, name)
	if configuration == nil {
		return 0
	}
	return configuration.plugin.digest_size(configuration.state)
}

// Returns a digest that the caller frees.
@(export)
rz_hash_cfg_calculate_small_block :: proc "c" (
	hash: ^Hash,
	name: cstring,
	buffer: [^]u8,
	buffer_size: u64,
	digest_size: ^u32,
) -> [^]u8 {
	if !util.precondition(hash != nil && name != nil && buffer != nil) {
		return nil
	}
	plugin := rz_hash_plugin_by_name(hash, name)
	if plugin == nil {
		return nil
	}
	digest: [^]u8
	if !plugin.small_block(buffer, buffer_size, &digest, digest_size) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"msg digest: cannot calculate small block with %s.\n",
			plugin.name,
		)
		return nil
	}
	return digest
}

// See rz_hash_cfg_get_result_string().
@(export)
rz_hash_cfg_calculate_small_block_string :: proc "c" (
	hash: ^Hash,
	name: cstring,
	buffer: [^]u8,
	buffer_size: u64,
	size: ^u32,
	invert: c.bool,
) -> cstring {
	if !util.precondition(hash != nil && name != nil && buffer != nil) {
		return nil
	}
	digest_size: u32
	digest := rz_hash_cfg_calculate_small_block(hash, name, buffer, buffer_size, &digest_size)
	if digest == nil {
		return nil
	}
	defer util.free(digest)
	return digest_to_string(name, digest[:digest_size], size, bool(invert))
}
