#include "../subnano/cpp/pe_verified_export.hpp"
#ifdef _WIN32
#include "../subnano/cpp/snapshot_windows.hpp"
#else
#include "../subnano/cpp/snapshot_posix.hpp"
#endif
#include <iostream>

#ifdef _WIN32
int wmain(int argc,wchar_t** argv) {
#else
int main(int argc,char** argv) {
#endif
    if (argc!=5) return 2;
    try {
        const std::filesystem::path root(argv[1]);
        std::string hex;
        for (auto c : std::basic_string_view(argv[2])) {
            if (c < '0' || c > 'f') return 2;
            hex += char(c);
        }
        const auto id=snapshot::Id::parse(hex);
#ifdef _WIN32
        auto bytes=snapshot::win::resolve(root,id,104857600);
#else
        auto bytes=snapshot::posix::resolve(root,id,104857600);
#endif
        std::cout << pe_verified_export(std::move(bytes),std::stoull(argv[3]),std::stoull(argv[4]));
        return !std::cout;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
