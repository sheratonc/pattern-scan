// patscan — search files for an IDA-style byte signature.
//
//   patscan [--all|-a] [--context|-C N] [--color auto|always|never] <pattern> <file>...
//
// Prints one line per match: file, offset, and the matched bytes (plus N
// bytes of context on each side). With colors, concrete pattern bytes are
// green, bytes under a wildcard yellow, and context bytes dim.
//
// Exit status: 0 if anything matched, 1 if nothing did, 2 on error.

#include "pattern_scan.hpp"
#include "term.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void usage(const char* argv0) {
    std::fprintf(stderr,
                 "usage: %s [--all|-a] [--context|-C N] [--color auto|always|never] <pattern> <file>...\n"
                 "  pattern: hex bytes and ?? wildcards, e.g. \"48 8B ?? E8 ?? ?? ?? ?? 85 C0\"\n",
                 argv0);
}

bool read_file(const char* path, std::vector<std::uint8_t>& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

void print_match(const char* path, const std::vector<std::uint8_t>& data, std::size_t offset,
                 const patscan::Signature& sig, std::size_t context) {
    const auto begin = offset >= context ? offset - context : 0;
    const auto end = std::min(data.size(), offset + sig.size() + context);
    std::printf("%s%s%s  %s0x%08zx%s ", term::magenta(), path, term::reset(), term::cyan(), offset,
                term::reset());
    for (std::size_t i = begin; i < end; ++i) {
        const char* color = term::dim();
        if (i >= offset && i < offset + sig.size()) {
            color = sig.mask[i - offset] ? term::green() : term::yellow();
        }
        std::printf(" %s%02X%s", color, data[i], term::reset());
    }
    std::printf("\n");
}

}  // namespace

int main(int argc, char** argv) {
    bool all = false;
    std::size_t context = 0;
    term::Mode color = term::Mode::Auto;
    std::vector<const char*> positional;

    for (int i = 1; i < argc; ++i) {
        const int cf = term::parse_flag(argc, argv, i, color);
        if (cf < 0) {
            usage(argv[0]);
            return 2;
        }
        if (cf > 0) continue;
        if (std::strcmp(argv[i], "--all") == 0 || std::strcmp(argv[i], "-a") == 0) {
            all = true;
        } else if ((std::strcmp(argv[i], "--context") == 0 || std::strcmp(argv[i], "-C") == 0) &&
                   i + 1 < argc) {
            context = static_cast<std::size_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            positional.push_back(argv[i]);
        }
    }
    if (positional.size() < 2) {
        usage(argv[0]);
        return 2;
    }
    term::init(color);

    patscan::Signature sig;
    try {
        sig = patscan::parse(positional[0]);
    } catch (const std::invalid_argument& e) {
        std::fprintf(stderr, "patscan: invalid pattern '%s': %s\n", positional[0], e.what());
        return 2;
    }

    bool found = false;
    bool failed = false;
    std::vector<std::uint8_t> data;
    for (std::size_t f = 1; f < positional.size(); ++f) {
        const char* path = positional[f];
        if (!read_file(path, data)) {
            std::fprintf(stderr, "patscan: cannot read '%s'\n", path);
            failed = true;
            continue;
        }
        if (all) {
            for (const auto offset : patscan::find_all(data.data(), data.size(), sig)) {
                print_match(path, data, offset, sig, context);
                found = true;
            }
        } else if (const auto* hit = patscan::find(data.data(), data.size(), sig)) {
            print_match(path, data, static_cast<std::size_t>(hit - data.data()), sig, context);
            found = true;
        }
    }
    if (failed) return 2;
    return found ? 0 : 1;
}
