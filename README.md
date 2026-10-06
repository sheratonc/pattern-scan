# pattern-scan

A single-header C++17 library for IDA-style byte signature scanning.

Parse a pattern like `"48 8B ?? E8 ?? ?? ?? ?? 85 C0"` once, scan a byte
range for the first match or all matches. No dependencies, no allocations
beyond the parsed signature, no OS-specific code.

## Use case

Signature scanning is a common technique in binary analysis and reverse
engineering — a human picks a short sequence of opcodes that uniquely
identifies an interesting function or data structure, replaces the parts
that change between builds (addresses, immediates, relative offsets) with
wildcards, and searches a byte range for the pattern. This library handles
the parsing and search; the rest is up to you.

## Install

Header-only. Copy `include/pattern_scan.hpp` into your project, or
consume this repository as a CMake subdirectory:

```cmake
add_subdirectory(pattern-scan)
target_link_libraries(my_target PRIVATE pattern_scan)
```

Then:

```cpp
#include "pattern_scan.hpp"
```

## Usage

```cpp
#include "pattern_scan.hpp"
#include <cstdint>
#include <cstdio>

int main() {
    const std::uint8_t data[] = { /* ... some buffer ... */ };
    const auto sig = patscan::parse("48 8B ?? E8 ?? ?? ?? ?? 85 C0");
    const auto* hit = patscan::find(data, sizeof(data), sig);
    if (hit) {
        std::printf("match at offset %td\n", hit - data);
    }
}
```

### Pattern syntax

| Token | Meaning |
|-------|---------|
| `AB` or `ab` | concrete byte with value `0xAB` |
| `?`, `??`, `*` | wildcard (matches any byte) |
| whitespace | separator (ignored) |

Patterns must be non-empty and contain only hex nibbles, wildcards, and
whitespace. Mixed case is fine. Malformed patterns throw
`std::invalid_argument` from `parse`.

### API

```cpp
namespace patscan {
    struct Signature { /* parsed form */ };

    Signature parse(std::string_view pattern);

    const std::uint8_t* find(const std::uint8_t* data,
                             std::size_t size,
                             const Signature& sig) noexcept;

    const std::byte* find(const std::byte* data,
                          std::size_t size,
                          const Signature& sig) noexcept;

    std::vector<std::size_t> find_all(const std::uint8_t* data,
                                      std::size_t size,
                                      const Signature& sig);

    // Convenience: parse + find in one call.
    const std::uint8_t* find(const std::uint8_t* data,
                             std::size_t size,
                             std::string_view pattern);
}
```

## Build the demo

```powershell
cmake -S . -B build
cmake --build build --config Release
.\build\Release\demo.exe
```

Expected output:

```
match at offset 0x2
```

## Scope

This is deliberately a simple, correct, O(n * m) scanner — no SIMD, no
Boyer–Moore skip tables, no multi-pattern matching. If you need higher
throughput, build on top of it or swap in a specialized engine. For most
RE-adjacent use cases (searching a loaded module, a dumped file, or a
captured buffer), the simple scan is more than fast enough.

## License

MIT — see [LICENSE](LICENSE).
