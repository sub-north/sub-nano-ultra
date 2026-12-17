#include "../subnano/cpp/pe_verified_export.hpp"
#ifdef _WIN32
#include "../subnano/cpp/snapshot_windows.hpp"
#else
#include "../subnano/cpp/snapshot_posix.hpp"
#endif
#include <iostream>
#ifdef SUBNANO_TEST_RUST_SNAPSHOT
extern "C" int subnano_rust_test_verified(const uint8_t*,size_t,const char*,uint8_t*,size_t);
#endif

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
#ifdef SUBNANO_TEST_RUST_SNAPSHOT
        std::vector<uint8_t> out(65536);
        const auto& same = bytes.bytes();
#ifdef _WIN32
        const char* name = "zAdd";
#else
        const char* name = "sum";
#endif
        if (subnano_rust_test_verified(same.data(),same.size(),name,out.data(),out.size()) <= 0 ||
            subnano_rust_test_verified(same.data(),same.size(),"missing_export",out.data(),out.size()) != -1 ||
            subnano_rust_test_verified(same.data(),1,name,out.data(),out.size()) != -1) { std::cerr << "retained Rust snapshot acceptance or refusal failed\n"; return 3; }
        std::cerr << "Rust accepted retained bytes and rejected missing/truncated input\n";
#endif
        std::cout << pe_verified_export(std::move(bytes),std::stoull(argv[3]),std::stoull(argv[4]));
        return !std::cout;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
