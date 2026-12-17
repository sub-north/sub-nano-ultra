#include "decompiler.hpp"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#ifdef SUBNANO_TEST_MACHO_ROUTE
int ultra_macho_test_route(int argc, char** argv);
#endif
int main(int argc, char** argv) {
#ifdef SUBNANO_TEST_MACHO_ROUTE
    if (const int routed = ultra_macho_test_route(argc, argv); routed >= 0) return routed;
#endif
    if (argc < 4 || std::strcmp(argv[1], "decompile") != 0) {
        if (argc >= 2 && (std::strcmp(argv[1], "--help") == 0 || std::strcmp(argv[1], "-h") == 0)) {
            std::printf("Usage: subnano-cpp decompile <PE> <FUNCTION> [--text] [options]\n");
            return 0;
        }
        std::fprintf(stderr, "usage: subnano-cpp decompile <PE> <FUNCTION>\n");
        return 1;
    }
    std::vector<char> buffer(1 << 20);
    int length = subnano_cpp_decompile(argv[2], argv[3], buffer.data(), buffer.size());
    if (length < 0) {
        std::fprintf(stderr, "subnano-cpp: could not decompile %s\n", argv[3]);
        return 1;
    }
    std::fwrite(buffer.data(), 1, size_t(length), stdout);
    return 0;
}
