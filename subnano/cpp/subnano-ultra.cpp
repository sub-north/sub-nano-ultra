#include "decompiler.hpp"
#include <cstdio>
#include <filesystem>
#include <cstring>
#include <exception>
#include <vector>

#ifndef SUBNANO_CPP_ONLY
extern "C" int subnano_rust_decompile(const char*, const char*, char*, std::size_t);
#endif

// IMPL_ORIGINAL is a historical evidence value, not a runnable backend.
enum Implementation { IMPL_ORIGINAL = 0, IMPL_RUST = 1, IMPL_CPP = 2 };
struct SelectionEntry { const char* function; int implementation; };
#include "selection_table.inc"

static int dispatch(const char* path, const char* function, std::vector<char>& buffer) {
    const SelectionEntry* row = SELECTION;
    while (row->function && std::strcmp(row->function, function) != 0) ++row;
    if (row->function && row->implementation == IMPL_ORIGINAL) {
        std::fputs("No native candidate qualified for this selection.\n", stderr);
        return -1;
    }
    auto cpp = [&]() { return subnano_cpp_decompile(path, function, buffer.data(), buffer.size()); };
#ifdef SUBNANO_CPP_ONLY
    return cpp();
#else
    auto rust = [&]() { return subnano_rust_decompile(path, function, buffer.data(), buffer.size()); };
    // An unmeasured symbol is not evidence of a speedup. Try native decoders only.
    if (row->function && row->implementation == IMPL_RUST) {
        int length = rust();
        return length > 0 ? length : cpp();
    }
    int length = cpp();
    return length > 0 ? length : rust();
#endif
}

int main(int argc, char** argv) try {
    const auto command = std::filesystem::path(argv[0]).stem().string();
    if (argc >= 2 && (std::strcmp(argv[1], "--help") == 0 || std::strcmp(argv[1], "-h") == 0)) {
        std::printf("Usage: %s decompile <PE> <FUNCTION> [--text]\n", command.c_str());
        return 0;
    }
    if (argc < 4 || std::strcmp(argv[1], "decompile") != 0) {
        std::fprintf(stderr, "usage: %s decompile <PE> <FUNCTION>\n", command.c_str());
        return 1;
    }
    std::vector<char> buffer(1 << 20);
    int length = dispatch(argv[2], argv[3], buffer);
    if (length <= 0 || std::size_t(length) >= buffer.size()) {
        std::fprintf(stderr, "%s: unsupported or invalid input\n", command.c_str());
        return 1;
    }
    return std::fwrite(buffer.data(), 1, std::size_t(length), stdout) == std::size_t(length)
        && std::fflush(stdout) == 0 ? 0 : 1;
} catch (const std::exception&) {
    std::fputs("Ultra: could not process input\n", stderr);
    return 1;
}
