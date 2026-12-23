// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2025 Seva <little_scamp@yahoo.comt>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Statistics of the byte values in the data. Their digest is a big-endian f64.
package rz_hash

import "core:encoding/endian"
import util "rz:util/odin"

@(private = "file")
Histogram :: struct {
	count: [256]u64,
	size:  u64,
}

@(private = "file")
histogram_init :: proc "contextless" (state: rawptr) -> bool {
	(^Histogram)(state)^ = {}
	return true
}

@(private = "file")
histogram_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	histogram := (^Histogram)(state)
	for byte in data {
		histogram.count[byte] += 1
	}
	histogram.size += u64(len(data))
	return true
}

// Shannon entropy in bits per byte, from 0 to 8.
@(private = "file")
shannon_entropy :: proc "contextless" (histogram: ^Histogram) -> (entropy: f64) {
	for count in histogram.count {
		if count > 0 {
			p := f64(count) / f64(histogram.size)
			entropy -= p * util.log2(p)
		}
	}
	return
}

@(private = "file")
Entropy :: Algorithm(Histogram, size_of(f64), 0, histogram_init, histogram_update, entropy_final)

@(private = "file")
entropy_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return endian.put_f64(digest, .Big, shannon_entropy((^Histogram)(state)))
}

// The entropy in relation to the maximum that data of this size can have.
@(private = "file")
Entropy_Fraction :: Algorithm(Histogram, size_of(f64), 0, histogram_init, histogram_update, entropy_fraction_final)

@(private = "file")
entropy_fraction_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	histogram := (^Histogram)(state)
	entropy := shannon_entropy(histogram)
	// The logarithm is 0 for a single byte, which has no entropy.
	if histogram.size > 1 {
		entropy /= util.log2(f64(min(histogram.size, 256)))
	}
	return endian.put_f64(digest, .Big, entropy)
}

// The information temperature H / log2(N), with the entropy H and the size N of
// the data. It is at most 1.
@(private = "file")
Temperature :: Algorithm(Histogram, size_of(f64), 0, histogram_init, histogram_update, temperature_final)

@(private = "file")
temperature_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	histogram := (^Histogram)(state)
	temperature: f64
	if histogram.size > 1 {
		temperature = shannon_entropy(histogram) / util.log2(f64(histogram.size))
	}
	return endian.put_f64(digest, .Big, temperature)
}

// Pearson chi-square statistic of the bytes against a uniform distribution. The
// expected value for uniform data is 255, the number of degrees of freedom. Weak
// ciphers, packed tables and the structure left by a compressor have a much
// higher one, even if the entropy is almost 8.
@(private = "file")
Chi_Square :: Algorithm(Histogram, size_of(f64), 0, histogram_init, histogram_update, chisquare_final)

@(private = "file")
chisquare_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	histogram := (^Histogram)(state)
	sum: f64
	if histogram.size > 0 {
		expected := f64(histogram.size) / 256
		for count in histogram.count {
			difference := f64(count) - expected
			sum += (difference * difference) / expected
		}
	}
	return endian.put_f64(digest, .Big, sum)
}

// Index of coincidence: the probability that two bytes drawn from the data are
// equal. It is 1/256 for uniform data, and higher for text, padding and data
// that is encrypted with a short XOR key.
@(private = "file")
Coincidence :: Algorithm(Histogram, size_of(f64), 0, histogram_init, histogram_update, coincidence_final)

@(private = "file")
coincidence_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	histogram := (^Histogram)(state)
	index: f64
	if histogram.size > 1 {
		pairs: f64
		for count in histogram.count {
			pairs += f64(count) * (f64(count) - 1)
		}
		index = pairs / (f64(histogram.size) * (f64(histogram.size) - 1))
	}
	return endian.put_f64(digest, .Big, index)
}

// Min-entropy -log2(max(p)), the worst case used by NIST SP 800-90B. It is 8 for
// uniform data and lower as soon as one value dominates.
@(private = "file")
Min_Entropy :: Algorithm(Histogram, size_of(f64), 0, histogram_init, histogram_update, min_entropy_final)

@(private = "file")
min_entropy_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	histogram := (^Histogram)(state)
	highest: u64
	for count in histogram.count {
		highest = max(highest, count)
	}
	entropy: f64
	if highest > 0 {
		// This order avoids a negative zero for constant data.
		entropy = util.log2(f64(histogram.size) / f64(highest))
	}
	return endian.put_f64(digest, .Big, entropy)
}

read_statistic :: proc "contextless" (digest: [^]u8) -> f64 {
	return transmute(f64)endian.unchecked_get_u64be(digest[:size_of(f64)])
}

// Computes a hash whose digest is a big-endian f64.
hash_statistic :: proc "contextless" ($A: typeid, data: [^]u8, length: u64) -> f64 {
	digest: [size_of(f64)]u8
	hash_data(A, data[:length], digest[:])
	return read_statistic(raw_data(&digest))
}

@(export)
rz_hash_entropy :: proc "c" (data: [^]u8, length: u64) -> f64 {
	if !util.precondition(data != nil) {
		return 0
	}
	return hash_statistic(Entropy, data, length)
}

@(export)
rz_hash_entropy_fraction :: proc "c" (data: [^]u8, length: u64) -> f64 {
	if !util.precondition(data != nil) {
		return 0
	}
	return hash_statistic(Entropy_Fraction, data, length)
}

@(export)
rz_hash_temperature :: proc "c" (data: [^]u8, length: u64) -> f64 {
	if !util.precondition(data != nil) {
		return 0
	}
	return hash_statistic(Temperature, data, length)
}

@(export)
rz_hash_chisquare :: proc "c" (data: [^]u8, length: u64) -> f64 {
	if !util.precondition(data != nil) {
		return 0
	}
	return hash_statistic(Chi_Square, data, length)
}

@(export)
rz_hash_ioc :: proc "c" (data: [^]u8, length: u64) -> f64 {
	if !util.precondition(data != nil) {
		return 0
	}
	return hash_statistic(Coincidence, data, length)
}

@(export)
rz_hash_min_entropy :: proc "c" (data: [^]u8, length: u64) -> f64 {
	if !util.precondition(data != nil) {
		return 0
	}
	return hash_statistic(Min_Entropy, data, length)
}

@(export)
rz_hash_plugin_entropy: Plugin(Entropy) = {
	info = {"entropy", "LGPL3", "deroad", "Entropy [0.0-8.0] range", false},
	procs = {
		proc "c" () -> ^Entropy {return plugin_new(Entropy)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_entropy_fract: Plugin(Entropy_Fraction) = {
	info = {"entropy_fract", "LGPL3", "deroad", "Fractional entropy [0.0-1.0] range", false},
	procs = {
		proc "c" () -> ^Entropy_Fraction {return plugin_new(Entropy_Fraction)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_temperature: Plugin(Temperature) = {
	info = {"temperature", "LGPL3", "Seva", "Binary temperature [0.0-1.0] range", false},
	procs = {
		proc "c" () -> ^Temperature {return plugin_new(Temperature)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_chisquare: Plugin(Chi_Square) = {
	info = {"chisquare", "LGPL3", "xvilka", "Chi-square goodness-of-fit vs uniform", false},
	procs = {
		proc "c" () -> ^Chi_Square {return plugin_new(Chi_Square)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_ioc: Plugin(Coincidence) = {
	info = {"ioc", "LGPL3", "xvilka", "Index of coincidence [0.0-1.0] range", false},
	procs = {
		proc "c" () -> ^Coincidence {return plugin_new(Coincidence)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_minentropy: Plugin(Min_Entropy) = {
	info = {"minentropy", "LGPL3", "xvilka", "Min-entropy [0.0-8.0] range", false},
	procs = {
		proc "c" () -> ^Min_Entropy {return plugin_new(Min_Entropy)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
