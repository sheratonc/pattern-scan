// pattern_scan.hpp — single-header IDA-style signature scanner for C++17.
//
// Parses an IDA-style byte pattern string like "48 8B ?? E8 ?? ?? ?? ?? 85 C0"
// into a compact masked form, then scans a contiguous byte range for the
// first (or all) occurrences. Wildcards may be "?", "??", or "*".
//
// Header-only. No allocations beyond the parsed Signature. No OS dependency.
//
// Example:
//   #include "pattern_scan.hpp"
//   const auto sig = patscan::parse("48 8B ?? E8 ?? ?? ?? ?? 85 C0");
//   const std::byte* hit = patscan::find(buffer, buffer_size, sig);
//
// License: MIT.

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace patscan {

struct Signature {
    std::vector<std::uint8_t> bytes;   // byte values (0 where wildcard)
    std::vector<bool>         mask;    // true = concrete byte, false = wildcard

    std::size_t size() const noexcept { return bytes.size(); }
    bool empty() const noexcept       { return bytes.empty(); }
};

namespace detail {

inline std::optional<std::uint8_t> hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
    return std::nullopt;
}

inline bool is_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

inline bool is_wildcard(char c) noexcept {
    return c == '?' || c == '*';
}

}  // namespace detail

// Parse an IDA-style pattern. Throws std::invalid_argument on malformed input.
inline Signature parse(std::string_view text) {
    Signature sig;
    const auto n = text.size();
    std::size_t i = 0;

    while (i < n) {
        while (i < n && detail::is_space(text[i])) ++i;
        if (i >= n) break;

        if (detail::is_wildcard(text[i])) {
            sig.bytes.push_back(0);
            sig.mask.push_back(false);
            ++i;
            // optional second '?' for "??"
            if (i < n && detail::is_wildcard(text[i])) ++i;
            continue;
        }

        const auto hi = detail::hex_nibble(text[i]);
        if (!hi) {
            throw std::invalid_argument(
                "pattern_scan: unexpected character in pattern");
        }
        ++i;

        if (i >= n || detail::is_space(text[i])) {
            // single-nibble byte, e.g. "A"
            sig.bytes.push_back(*hi);
            sig.mask.push_back(true);
            continue;
        }
        const auto lo = detail::hex_nibble(text[i]);
        if (!lo) {
            throw std::invalid_argument(
                "pattern_scan: expected hex nibble, got non-hex");
        }
        ++i;
        sig.bytes.push_back(static_cast<std::uint8_t>((*hi << 4) | *lo));
        sig.mask.push_back(true);
    }

    if (sig.empty()) {
        throw std::invalid_argument("pattern_scan: empty pattern");
    }
    return sig;
}

// Return pointer to the first match in [data, data+size), or nullptr.
inline const std::uint8_t* find(const std::uint8_t* data, std::size_t size,
                                const Signature& sig) noexcept {
    const auto sig_size = sig.size();
    if (!data || size < sig_size || sig_size == 0) return nullptr;
    const auto last = size - sig_size;
    for (std::size_t i = 0; i <= last; ++i) {
        bool match = true;
        for (std::size_t j = 0; j < sig_size; ++j) {
            if (sig.mask[j] && data[i + j] != sig.bytes[j]) {
                match = false;
                break;
            }
        }
        if (match) return data + i;
    }
    return nullptr;
}

// std::byte convenience overload for callers using the C++17 byte type.
inline const std::byte* find(const std::byte* data, std::size_t size,
                             const Signature& sig) noexcept {
    const auto* found = find(reinterpret_cast<const std::uint8_t*>(data), size, sig);
    return reinterpret_cast<const std::byte*>(found);
}

// Return all match offsets within [data, data+size).
inline std::vector<std::size_t> find_all(const std::uint8_t* data,
                                         std::size_t size,
                                         const Signature& sig) {
    std::vector<std::size_t> hits;
    const auto sig_size = sig.size();
    if (!data || size < sig_size || sig_size == 0) return hits;
    const auto last = size - sig_size;
    for (std::size_t i = 0; i <= last; ++i) {
        bool match = true;
        for (std::size_t j = 0; j < sig_size; ++j) {
            if (sig.mask[j] && data[i + j] != sig.bytes[j]) {
                match = false;
                break;
            }
        }
        if (match) hits.push_back(i);
    }
    return hits;
}

// Convenience: parse and search in one call.
inline const std::uint8_t* find(const std::uint8_t* data, std::size_t size,
                                std::string_view pattern) {
    return find(data, size, parse(pattern));
}

}  // namespace patscan
