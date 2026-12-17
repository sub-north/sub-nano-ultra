#pragma once
// POSIX reference backend. Not used on Windows or exposed by the CLI.
#include "snapshot_binding.hpp"
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <openssl/evp.h>

namespace snapshot::posix {
struct Fd {
    int n;
    explicit Fd(int handle) : n(handle) {}
    ~Fd() { if (n >= 0) close(n); }
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
};
inline std::string sha256(const std::vector<uint8_t>& bytes) {
    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned length=0;
    if (EVP_Digest(bytes.data(),bytes.size(),digest,&length,EVP_sha256(),nullptr)!=1 || length!=32)
        throw std::runtime_error("snapshot SHA-256 failed");
    std::string out;
    for (unsigned i=0;i<length;++i) {
        out += "0123456789abcdef"[digest[i] >> 4];
        out += "0123456789abcdef"[digest[i] & 15];
    }
    return out;
}
class Buffer : public std::streambuf {
    int fd;
    char buf[65536];
public:
    explicit Buffer(int handle) : fd(handle) {}
    int_type underflow() override {
        ssize_t count;
        do { count=read(fd,buf,sizeof buf); } while (count<0 && errno==EINTR);
        if (count<0) throw std::runtime_error("snapshot read failed");
        if (!count) return traits_type::eof();
        setg(buf,buf,buf+count);
        return traits_type::to_int_type(*gptr());
    }
};
inline void walk_root(const std::filesystem::path& root, const std::function<void(int)>& use) {
    const auto absolute=std::filesystem::absolute(root);
    int current=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (current<0) throw std::runtime_error("could not open store anchor");
    Fd hold(current);
    for (const auto& component : absolute.relative_path()) {
        if (component.empty() || component==".") continue;
        if (component=="..") throw std::runtime_error("noncanonical store root");
        const int next=openat(hold.n,component.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if (next<0) throw std::runtime_error("could not open store path");
        close(hold.n);
        hold.n=next;
    }
    use(hold.n);
}
inline VerifiedBytes resolve(const std::filesystem::path& root,const Id& id,uint64_t maximum) {
    constexpr auto dir_flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW;
    std::optional<VerifiedBytes> winner;
    walk_root(root,[&](int anchor){
        Fd pool(openat(anchor,"objects",dir_flags));
        Fd shard(pool.n<0 ? -1 : openat(pool.n,id.hex().substr(0,2).c_str(),dir_flags));
        Fd object(shard.n<0 ? -1 : openat(shard.n,id.hex().c_str(),dir_flags));
        if (object.n<0) throw std::runtime_error("could not open snapshot object");
        std::vector<std::string> candidates{"input.bin"};
        Fd scan(dup(object.n));
        if (scan.n<0) throw std::runtime_error("could not duplicate snapshot object");
        auto cleanup=[](DIR* d){closedir(d);};
        auto entries=std::unique_ptr<DIR,decltype(cleanup)>(fdopendir(scan.n),cleanup);
        if (!entries) throw std::runtime_error("could not enumerate snapshot object");
        scan.n=-1;
        for (;;) {
            errno=0;
            const auto item=readdir(entries.get());
            if (!item) {
                if (errno) throw std::runtime_error("snapshot listing failed");
                break;
            }
            const std::string_view name(item->d_name);
            if (name.starts_with("input-") && name.ends_with(".bin")) {
                if (candidates.size()>=128) throw std::runtime_error("too many snapshot candidates");
                candidates.emplace_back(name);
            }
        }
        for (const auto& candidate : candidates) {
            Fd file(openat(object.n,candidate.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
            struct stat info {};
            if (file.n<0 || fstat(file.n,&info)<0 || !S_ISREG(info.st_mode) ||
                info.st_size<0 || uint64_t(info.st_size)>maximum) continue;
            Buffer buf(file.n);
            std::istream input(&buf);
            try { winner.emplace(VerifiedBytes::load(input,id,maximum,sha256)); return; }
            catch (const std::runtime_error&) { /* Never admit unchecked data. */ }
        }
    });
    if (!winner) throw std::runtime_error("no verified input snapshot for "+id.hex());
    return std::move(*winner);
}
}
