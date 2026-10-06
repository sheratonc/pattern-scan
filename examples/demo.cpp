// demo.cpp — small example of using patscan on a byte buffer.
//
// Build with CMakeLists.txt in the repository root:
//   cmake -S . -B build
//   cmake --build build --config Release

#include "pattern_scan.hpp"

#include <cstdint>
#include <cstdio>
#include <vector>

int main() {
    const std::vector<std::uint8_t> buffer = {
        0x90, 0x90, 0x48, 0x8B, 0xC4, 0xE8, 0x12, 0x34,
        0x56, 0x78, 0x85, 0xC0, 0x74, 0x08, 0x90, 0x90,
    };

    try {
        const auto sig = patscan::parse("48 8B ?? E8 ?? ?? ?? ?? 85 C0");
        const auto* hit = patscan::find(buffer.data(), buffer.size(), sig);
        if (hit) {
            const auto offset = static_cast<std::size_t>(hit - buffer.data());
            std::printf("match at offset 0x%zx\n", offset);
            return 0;
        }
        std::printf("no match\n");
        return 1;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "error: %s\n", ex.what());
        return 2;
    }
}
