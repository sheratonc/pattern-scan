// bench.cpp — measures scan throughput on a large buffer.
//
// Compares patscan::find with the straightforward byte-by-byte scanner it
// replaced, on random data (the common case) and on data where the anchor
// byte occurs at every position (the worst case for a memchr-anchored scan).
//
//   cmake --build build --config Release --target bench && ./build/bench

#include "pattern_scan.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <random>
#include <vector>

namespace {

const std::uint8_t* naive_find(const std::uint8_t* data, std::size_t size,
                               const patscan::Signature& sig) {
    if (size < sig.size()) return nullptr;
    for (std::size_t i = 0; i + sig.size() <= size; ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < sig.size() && ok; ++j) {
            ok = !sig.mask[j] || data[i + j] == sig.bytes[j];
        }
        if (ok) return data + i;
    }
    return nullptr;
}

template <typename F>
double gib_per_s(std::size_t bytes, F&& scan) {
    double best = 1e9;
    for (int run = 0; run < 5; ++run) {
        const auto t0 = std::chrono::steady_clock::now();
        volatile auto hit = scan();
        (void)hit;
        const std::chrono::duration<double> dt = std::chrono::steady_clock::now() - t0;
        if (dt.count() < best) best = dt.count();
    }
    return static_cast<double>(bytes) / best / (1024.0 * 1024.0 * 1024.0);
}

void report(const char* label, std::vector<std::uint8_t>& buf, const char* pattern) {
    const auto sig = patscan::parse(pattern);
    // Plant the only match at the very end so both scanners read everything.
    const std::size_t at = buf.size() - sig.size();
    for (std::size_t j = 0; j < sig.size(); ++j) {
        if (sig.mask[j]) buf[at + j] = sig.bytes[j];
    }
    const auto naive = gib_per_s(buf.size(), [&] { return naive_find(buf.data(), buf.size(), sig); });
    const auto fast = gib_per_s(buf.size(), [&] { return patscan::find(buf.data(), buf.size(), sig); });
    std::printf("%-12s naive %5.2f GiB/s  patscan %5.2f GiB/s  %4.1fx\n",
                label, naive, fast, fast / naive);
}

}  // namespace

int main() {
    const std::size_t size = 256u << 20;  // 256 MiB
    std::vector<std::uint8_t> buf(size);

    std::mt19937_64 rng(42);
    for (auto& b : buf) b = static_cast<std::uint8_t>(rng());
    report("random data", buf, "48 8B ?? E8 ?? ?? ?? ?? 85 C0");

    // Worst case: the anchor byte (0x48) is at every position, so memchr
    // cannot skip anything.
    std::fill(buf.begin(), buf.end(), std::uint8_t{0x48});
    report("worst case", buf, "48 8B ?? E8 ?? ?? ?? ?? 85 C0");
    return 0;
}
