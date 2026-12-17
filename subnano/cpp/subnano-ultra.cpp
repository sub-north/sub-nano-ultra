// CLI paging and ZIP32 listing adapted from sub-north/sub-nano-cpp
// bcb9b8867a52c7860dbb3fbd4bf154f837631c0e (Apache-2.0).
#include <cstring>
#include <exception>
#include "decompiler.hpp"
#include "zip_listing.hpp"
#include "ar_listing.hpp"
#include "elf_listing.hpp"
#include <charconv>
#include <cstdio>
#include <filesystem>
#include <set>
#include <string>
#include <string_view>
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

namespace {
using View = std::string_view;
struct Options {
    std::vector<const char*> operands;
    bool inspect = false;
    std::size_t limit = 100, offset = 0, max_bytes = 256 * 1024;
    std::uint64_t input_limit = 32ULL << 30;
};

template<class T> bool number(View value, T& target) {
    auto end = value.data() + value.size();
    auto [pos, error] = std::from_chars(value.data(), end, target);
    return error == std::errc{} && pos == end;
}

bool parse(int argc, char** argv, Options& opts) {
    std::set<View> seen;
    bool positional = false;
    for (int i = 2; i < argc; ++i) {
        View arg(argv[i]);
        if (positional || !arg.starts_with('-')) {
            opts.operands.push_back(argv[i]);
            continue;
        }
        if (arg == "--") { positional = true; continue; }
        auto sep = arg.find('=');
        View key = arg.substr(0, sep);
        if (!seen.insert(key).second) return false;
        if (opts.inspect && key != "--offset" && key != "--limit" && key != "--pe-detail") return false;
        if (key == "--pe-detail" || key == "--text" || key == "--no-pdb") {
            if (sep != View::npos || (key == "--pe-detail" && !opts.inspect)) return false;
            continue;
        }
        View value;
        if (sep != View::npos) value = arg.substr(sep + 1);
        else if (++i < argc && !View(argv[i]).starts_with('-')) value = argv[i];
        else return false;
        if (value.empty()) return false;
        if (key == "--offset") {
            if (!number(value,opts.offset)) return false;
        } else if (opts.inspect && key == "--limit") {
            if (!number(value,opts.limit)) return false;
        } else if (key == "--max-bytes") {
            if (!number(value,opts.max_bytes) || !opts.max_bytes || opts.max_bytes > 1048576) return false;
        } else if (key == "--max-input-bytes") {
            if (!number(value,opts.input_limit)) return false;
        } else if (key == "--budget-ms") {
            // Compatibility: this backend does not build a persistent index.
            std::uint64_t budget;
            if (!number(value,budget)) return false;
        } else if (key != "--store") return false;
    }
    return opts.operands.size() == (opts.inspect ? 1u : 2u);
}

// Zword onecall.rs: count newline bytes and keep an oversized first line
// so clients requesting one byte at a time can always make progress.
bool page(View& text, const Options& opts) {
    for (std::size_t i = 0; i < opts.offset; ++i) {
        auto nl = text.find('\n');
        if (nl == View::npos) return false;
        text.remove_prefix(nl + 1);
    }
    std::size_t end = 0;
    while (end < text.size()) {
        auto nl = text.find('\n',end);
        auto next = nl == View::npos ? text.size() : nl + 1;
        if (end && next > opts.max_bytes) break;
        end = next;
    }
    text = text.substr(0,end);
    return true;
}
}

#ifdef SUBNANO_TEST_MACHO_ROUTE
int ultra_macho_test_route(int argc, char** argv);
#endif
int main(int argc, char** argv) try {
#ifdef SUBNANO_TEST_MACHO_ROUTE
    if (const int routed = ultra_macho_test_route(argc, argv); routed >= 0) return routed;
#endif
    const auto command = std::filesystem::path(argv[0]).stem().string();
    if (argc >= 2 && (View(argv[1]) == "--help" || View(argv[1]) == "-h" ||
        ((View(argv[1]) == "decompile" || View(argv[1]) == "inspect") && argc == 3 && View(argv[2]) == "--help"))) {
        std::printf("Usage: %s decompile <PE> <FUNCTION> [--text] [--offset LINES] "
                    "[--max-bytes BYTES] [--max-input-bytes BYTES]\n"
                    "Compatibility only: --no-pdb --budget-ms MS --store PATH (no index)\n",command.c_str());
        std::printf("       %s inspect <ZIP32|ar|ELF> [--offset INDEX] [--limit COUNT]\n",command.c_str());
        std::printf("       %s pe-export-names <AMD64-PE> (names only)\n",command.c_str());
        return 0;
    }
    if (argc >= 2 && View(argv[1]) == "pe-export-names") {
        std::string listing;
        if (argc != 3 || !std::filesystem::is_regular_file(argv[2]) ||
            std::filesystem::file_size(argv[2]) > (64ULL << 20) ||
            !subnano_cpp_list_named_exports(argv[2], listing)) {
            std::fputs("Ultra: expected a local AMD64 PE32+ file up to 64 MiB with printable export names\n", stderr);
            return 1;
        }
        return std::fwrite(listing.data(), 1, listing.size(), stdout) == listing.size() &&
            std::fflush(stdout) == 0 ? 0 : 1;
    }
    Options opts;
    opts.inspect = argc >= 2 && View(argv[1]) == "inspect";
    if (argc < 2 || (!opts.inspect && View(argv[1]) != "decompile") || !parse(argc,argv,opts)) {
        std::fprintf(stderr,"Usage: %s decompile <PE> <FUNCTION> [options]; see --help\n",command.c_str());
        return 2;
    }
    std::string text;
    if (opts.inspect) {
        auto path = opts.operands[0];
        std::ifstream input(path,std::ios::binary);
        auto magic = listing::read_at(input,0,4);
        if (magic == "\177ELF")
            text = elf_listing::inspect(path,opts.offset,opts.limit);
        else if (magic == "!<ar" || magic == "!<th")
            text = ar_listing::inspect(path,opts.offset,opts.limit);
        else
            text = listing::inspect(path,opts.offset,opts.limit);
    }
    else {
        const auto path = opts.operands[0];
        if (!std::filesystem::is_regular_file(path) || std::filesystem::file_size(path) > opts.input_limit) {
            std::fputs("Ultra: missing input or input exceeds size limit\n", stderr);
            return 1;
        }
        std::vector<char> buffer(1 << 20);
        const int length = dispatch(path, opts.operands[1], buffer);
        if (length <= 0 || std::size_t(length) >= buffer.size()) {
            std::fputs("Ultra: unsupported or invalid input\n", stderr);
            return 1;
        }
        text.assign(buffer.data(), static_cast<std::size_t>(length));
    }
    View result(text);
    if (!opts.inspect && !page(result,opts)) {
        std::fputs("line offset is beyond the end of the artifact\n",stderr);
        return 1;
    }
    if (std::fwrite(result.data(),1,result.size(),stdout) != result.size() || std::fflush(stdout)) {
        std::fputs("could not write pseudocode\n",stderr);
        return 1;
    }
    return 0;
} catch (const std::exception&) {
    std::fputs("Ultra: input or output error\n",stderr);
    return 1;
}
