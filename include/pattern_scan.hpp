// pattern_scan.hpp — single-header IDA-style signature scanner for C++17.
//
// Parses an IDA-style byte pattern string like "48 8B ?? E8 ?? ?? ?? ?? 85 C0"
// into a compact masked form, then scans a contiguous byte range for the
// first (or all) occurrences. Wildcards may be "?", "??", or "*".
//
// Header-only, no OS dependency. Scanning jumps between occurrences of the
// first concrete byte with memchr, so it only does real work at candidate
// positions; find() allocates nothing beyond the parsed Signature.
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
#include <cstring>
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

inline constexpr std::size_t npos = static_cast<std::size_t>(-1);

// Index of the first concrete (non-wildcard) byte at or after `from`, or npos.
inline std::size_t anchor(const Signature& sig, std::size_t from = 0) noexcept {
    for (std::size_t j = from; j < sig.size(); ++j) {
        if (sig.mask[j]) return j;
    }
    return npos;
}

inline bool matches_at(const std::uint8_t* p, const Signature& sig) noexcept {
    for (std::size_t j = 0; j < sig.size(); ++j) {
        if (sig.mask[j] && p[j] != sig.bytes[j]) return false;
    }
    return true;
}

// Calls visit(offset) for every match, in order, until visit returns false.
// Candidate positions are found with memchr on the anchor byte, so the
// signature is only compared where its first concrete byte already matches.
template <typename Visit>
inline void scan(const std::uint8_t* data, std::size_t size, const Signature& sig,
                 Visit&& visit) {
    const auto n = sig.size();
    if (!data || n == 0 || size < n) return;
    const auto last = size - n;  // last valid start offset
    const auto a = anchor(sig);

    if (a == npos) {  // all wildcards: every position matches
        for (std::size_t i = 0; i <= last; ++i) {
            if (!visit(i)) return;
        }
        return;
    }

    const auto* base = data + a;
    const auto byte = sig.bytes[a];
    // A second concrete byte rejects most false candidates with one compare
    // before the full match runs.
    const auto a2 = anchor(sig, a + 1);
    const auto byte2 = a2 == npos ? std::uint8_t{0} : sig.bytes[a2];
    std::size_t i = 0;
    while (i <= last) {
        // Probe a few bytes inline first: when the anchor byte is common,
        // memchr's per-call overhead would cost more than it saves.
        const auto probe_end = (last - i < 16) ? last : i + 16;
        while (i <= probe_end && base[i] != byte) ++i;
        if (i > probe_end) {
            if (i > last) return;
            const void* hit = std::memchr(base + i, byte, last - i + 1);
            if (!hit) return;
            i = static_cast<std::size_t>(static_cast<const std::uint8_t*>(hit) - base);
        }
        if ((a2 == npos || data[i + a2] == byte2) && matches_at(data + i, sig) && !visit(i)) {
            return;
        }
        ++i;
    }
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
    const std::uint8_t* found = nullptr;
    detail::scan(data, size, sig, [&](std::size_t offset) {
        found = data + offset;
        return false;
    });
    return found;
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
    detail::scan(data, size, sig, [&](std::size_t offset) {
        hits.push_back(offset);
        return true;
    });
    return hits;
}

// Convenience: parse and search in one call.
inline const std::uint8_t* find(const std::uint8_t* data, std::size_t size,
                                std::string_view pattern) {
    return find(data, size, parse(pattern));
}

}  // namespace patscan
