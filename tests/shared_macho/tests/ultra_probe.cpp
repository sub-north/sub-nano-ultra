#ifdef _WIN32
#include "../src/snapshot_windows.hpp"
#else
#include "../src/snapshot_posix.hpp"
#endif
#include <iostream>

#include "../src/zip_listing.hpp"
#include "../src/macho_view_bytes.hpp"
#include <charconv>
#include <set>
#include "../src/macho_select_image.hpp"
#define SUBNANO_CAPTURE_LIBRARY
#ifdef _WIN32
#include "capture_test_fixture_windows.cpp"
#else
#include "capture_test_fixture.cpp"
#endif
#undef SUBNANO_CAPTURE_LIBRARY


namespace {
snapshot::VerifiedBytes held(const std::filesystem::path& root,const snapshot::Id& id) {
#ifdef _WIN32
    return snapshot::win::resolve(root,id,104857600);
#else
    return snapshot::posix::resolve(root,id,104857600);
#endif
}
void publish_view_fixture(const std::filesystem::path& root,const snapshot::Id& id,
                          const std::vector<uint8_t>& bytes) {
#ifdef _WIN32
    auto guard=snapshot::win::guard_directory(root.parent_path(),true);
    auto identity=current_identity();
    auto sid=reinterpret_cast<TOKEN_USER*>(identity.data())->User.Sid;
    publish(guard.path/root.filename(),id,bytes,sid);
#else
    using snapshot::posix::Fd;
    snapshot::posix::walk_root(root.parent_path(),[&](int parent){
        struct stat info{};
        if (fstat(parent,&info)<0 || info.st_uid!=geteuid() || (info.st_mode&0077))
            throw std::runtime_error("view fixture root must be private");
        Fd destination(private_dir(parent,root.filename().c_str()));
        Fd pool(private_dir(destination.n,"objects"));
        Fd shard(private_dir(pool.n,id.hex().substr(0,2).c_str()));
        Fd object(private_dir(shard.n,id.hex().c_str()));
        publish(object.n,bytes,id);
    });
#endif
}
std::string capture_macho_fixture(const std::filesystem::path& root) {
    std::vector<uint8_t> bytes;
#ifdef _WIN32
    auto directory=snapshot::win::guard_directory(root,true);
    auto input=snapshot::win::open_plain(directory.path/"fixture.dylib",false);
    LARGE_INTEGER length{};
    if (!GetFileSizeEx(input.get(),&length) || length.QuadPart<32 || uint64_t(length.QuadPart)>bound)
        throw std::runtime_error("invalid Mach-O fixture size");
    bytes.resize(size_t(length.QuadPart));
    DWORD actual=0;
    if (!ReadFile(input.get(),bytes.data(),static_cast<DWORD>(bytes.size()),&actual,nullptr) || actual!=bytes.size())
        throw std::runtime_error("could not read Mach-O fixture");
#else
    snapshot::posix::walk_root(root,[&](int parent){
        Fd input(openat(parent,"fixture.dylib",O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC));
        check_source(input);
        uint8_t buffer[65536];
        for (;;) {
            const auto n=read(input.n,buffer,sizeof buffer);
            if (n<0 && errno==EINTR) continue;
            if (n<0 || uint64_t(n)>bound-bytes.size()) throw std::runtime_error("Mach-O fixture size limit");
            if (!n) break;
            bytes.insert(bytes.end(),buffer,buffer+n);
        }
    });
#endif
    macho_view::slice_of(bytes,0);
#ifdef _WIN32
    const auto id=snapshot::Id::parse(snapshot::win::sha256(bytes));
#else
    const auto id=snapshot::Id::parse(snapshot::posix::sha256(bytes));
#endif
    publish_view_fixture(root/"view-store",id,bytes);
    return id.hex();
}
std::string select_view(std::filesystem::path store,const snapshot::Id& parent,uint64_t index) {
    store=std::filesystem::absolute(store);
    const auto input=held(store,parent);
    const auto selected=macho_view::slice_of(input.bytes(),index);
    const auto report=macho_select::image(input,selected);
    const auto encoded=macho_view::encode_for_gate(input,{parent,index});
    const std::vector<uint8_t> bytes(encoded.begin(),encoded.end());
#ifdef _WIN32
    const auto id=snapshot::Id::parse(snapshot::win::sha256(bytes));
#else
    const auto id=snapshot::Id::parse(snapshot::posix::sha256(bytes));
#endif
    publish_view_fixture(store,id,bytes);
    return macho_select::report(parent,id,index,selected,report);
}

template<class Char>
int pinned_read(int argc,Char** argv) {
    std::filesystem::path store=".zword";
    std::string digest;
    uint64_t offset=0;
    const auto command=std::filesystem::path(argv[1]);
    size_t limit=command=="macho-slice-bytes" ? 4096 : 32;
    bool literal=false;
    std::set<std::string> seen;
    auto usage=[] {
        std::cerr<<"usage: pe-imports|pe-delay-imports|pe-exports|macho-slice-bytes <binary_id> [--offset N] [--limit N] [--store PATH]\n";
        return 2;
    };
    auto number=[](const std::string& word,auto& n) {
        auto result=std::from_chars(word.data(),word.data()+word.size(),n);
        return result.ec==std::errc() && result.ptr==word.data()+word.size();
    };
    try {
        for (int i=2;i<argc;++i) {
            const std::filesystem::path arg(argv[i]);
            const auto ascii=arg.string();
            if (!literal && ascii=="--") {literal=true;continue;}
            if (!literal && ascii.starts_with('-')) {
                const auto equal=ascii.find('=');
                const auto key=ascii.substr(0,equal);
                if ((key!="--offset" && key!="--limit" && key!="--store") || !seen.insert(key).second)
                    return usage();
                const bool split=equal==std::string::npos;
                if (split && (i+1>=argc || std::filesystem::path(argv[i+1]).string().starts_with('-')))
                    return usage();
                const auto value=split ? std::filesystem::path(argv[++i]) :
                                         std::filesystem::path(arg.native().substr(equal+1));
                if (value.empty()) return usage();
                if (key=="--store") store=value;
                else if (key=="--offset" ? !number(value.string(),offset) : !number(value.string(),limit))
                    return usage();
            } else {
                if (!digest.empty() || ascii.empty()) return usage();
                digest=ascii;
            }
        }
        if (digest.empty()) return usage();
        auto verified=held(std::filesystem::absolute(store),snapshot::Id::parse(digest));
        if (command=="macho-slice-bytes") {
            auto view=macho_view::decode(verified);
            const auto parent=held(std::filesystem::absolute(store),view.parent);
            std::cout<<macho_view::bytes_json(parent,view.index,offset,limit);
            return !std::cout;
        }
        return 2;
    } catch (const macho_view::UnsupportedObject& e) {
        std::cout<<"{\"status\":\"unsupported\",\"message\":"<<listing::json_string(e.what())<<"}\n";
        return 1;
    } catch (const std::exception& e) {
        std::cout<<"{\"status\":\"error\",\"message\":"<<listing::json_string(e.what())<<"}\n";
        return 1;
    }
}
}

#ifdef _WIN32
static int probe_main(int argc,wchar_t** argv) {
#else
static int probe_main(int argc,char** argv) {
#endif
    if (argc>1) {
        const auto command=std::filesystem::path(argv[1]);
        if (command=="fixture-macho-capture" || command=="macho-slice-select") {
            try {
                if (command=="fixture-macho-capture") {
                    if (argc!=3) return 2;
                    std::cout<<capture_macho_fixture(argv[2])<<'\n';
                } else {
                    if (argc!=6 || std::filesystem::path(argv[4])!="--store") return 2;
                    const auto number=std::filesystem::path(argv[3]).string();
                    uint64_t index=0;
                    const auto result=std::from_chars(number.data(),number.data()+number.size(),index);
                    if (result.ec!=std::errc() || result.ptr!=number.data()+number.size()) return 2;
                    std::cout<<select_view(argv[5],snapshot::Id::parse(std::filesystem::path(argv[2]).string()),index);
                }
                return !std::cout;
            } catch(const std::exception& e) {
                std::cout<<"{\"status\":\"error\",\"message\":"<<listing::json_string(e.what())<<"}\n";
                return 1;
            }
        }
        if (command=="fixture-macho-descriptor") {
            if (argc!=5) return 2;
            try {
                const auto root=std::filesystem::path(argv[2]);
                const auto id=snapshot::Id::parse(std::filesystem::path(argv[3]).string());
                const auto bytes=macho_view::encode_for_gate(held(root,id),
                    {id,std::stoull(std::filesystem::path(argv[4]).string())});
                constexpr char hex[]="0123456789abcdef";
                for (auto byte:bytes) std::cout<<hex[byte>>4]<<hex[byte&15];
                std::cout<<'\n';
                return !std::cout;
            } catch(const std::exception& e) {
                std::cerr<<e.what()<<'\n';
                return 1;
            }
        }
        if (command=="macho-slice-bytes")
            return pinned_read(argc,argv);
    }
    return 2;
}

int ultra_macho_test_route(int argc, char** argv) {
    if (argc < 2) return -1;
    const std::string_view command(argv[1]);
    if (command != "macho-slice-bytes" && command != "macho-slice-select" &&
        command != "fixture-macho-capture" && command != "fixture-macho-descriptor") return -1;
    std::cerr << "Ultra route: shared verified Mach-O reader\n";
#ifdef _WIN32
    std::vector<std::wstring> wide;
    std::vector<wchar_t*> pointers;
    for (int i=0; i<argc; ++i) wide.push_back(std::filesystem::path(argv[i]).wstring());
    for (auto& arg : wide) pointers.push_back(arg.data());
    return probe_main(argc,pointers.data());
#else
    return probe_main(argc,argv);
#endif
}
