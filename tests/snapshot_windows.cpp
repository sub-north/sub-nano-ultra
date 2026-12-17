#include "../subnano/cpp/snapshot_windows.hpp"
#include <cassert>
#include <iostream>

int wmain(int argc,wchar_t** argv) {
    if (argc!=4) return 2;
    auto id=snapshot::Id::parse("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    try {
        auto result=std::wstring_view(argv[2])==L"--resolve"
            ? snapshot::win::resolve(argv[1],id,16)
            : snapshot::win::read_candidate(argv[1],id,argv[2],16);
        assert((result.bytes()==std::vector<uint8_t>{'a','b','c'}));
        if (std::wstring_view(argv[3])!=L"ok") return 3;
        std::cout<<"verified good snapshot\n";
    } catch (const std::exception& error) {
        const std::wstring_view expected(argv[3]);
        const std::string what(error.what());
        if (expected==L"mismatch" && !what.starts_with("no verified input snapshot")) return 4;
        if (expected==L"reparse" && what!="snapshot must be a plain disk entry") return 5;
        if (expected!=L"mismatch" && expected!=L"reparse") return 6;
        std::cout<<"rejected: "<<what<<'\n';
    }
}
