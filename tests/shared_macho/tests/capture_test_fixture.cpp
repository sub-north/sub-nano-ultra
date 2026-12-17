// Private Linux feasibility gate. Never built into subnano-cpp.
#include "../src/snapshot_posix.hpp"
#include <iostream>

using snapshot::posix::Fd;
namespace {
constexpr uint64_t bound=16*1024*1024;
constexpr int directory_flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW;
int private_dir(int parent,const char* name) {
    if (mkdirat(parent,name,0700)<0 && errno!=EEXIST)
        throw std::runtime_error("could not create private directory");
    Fd d(openat(parent,name,directory_flags));
    struct stat state{};
    if (d.n<0 || fstat(d.n,&state)<0 || state.st_uid!=geteuid() || (state.st_mode&0077))
        throw std::runtime_error("expected owner-only directory");
    return std::exchange(d.n,-1);
}
void check_source(const Fd& fd) {
    struct stat state{};
    if (fd.n<0 || fstat(fd.n,&state)<0 || !S_ISREG(state.st_mode) ||
        state.st_uid!=geteuid() || state.st_size<64 || uint64_t(state.st_size)>bound)
        throw std::runtime_error("expected bounded owner-owned fixture");
}
bool verify(int object,const char* leaf,const snapshot::Id& id) {
    Fd fd(openat(object,leaf,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));
    struct stat state{};
    if (fd.n<0 || fstat(fd.n,&state)<0 || !S_ISREG(state.st_mode)) return false;
    snapshot::posix::Buffer buf(fd.n);
    std::istream input(&buf);
    try {
        snapshot::VerifiedBytes::load(input,id,bound,snapshot::posix::sha256);
        return true;
    } catch (const std::runtime_error&) {
        return false;
    }
}
void publish(int object,const std::vector<uint8_t>& bytes,const snapshot::Id& id) {
    if (verify(object,"input.bin",id)) return;
    Fd scan(dup(object));
    auto clean=[](DIR* dir){closedir(dir);};
    auto directory=std::unique_ptr<DIR,decltype(clean)>(scan.n<0 ? nullptr : fdopendir(scan.n),clean);
    if (!directory) throw std::runtime_error("could not enumerate existing snapshots");
    scan.n=-1;
    size_t repair_count=0;
    std::vector<std::string> repairs;
    for (;;) {
        errno=0;
        auto entry=readdir(directory.get());
        if (!entry) {
            if (errno) throw std::runtime_error("snapshot listing failed");
            break;
        }
        const std::string_view leaf(entry->d_name);
        if (leaf.starts_with("input-") && leaf.ends_with(".bin")) {
            if (++repair_count>=127) throw std::runtime_error("snapshot repair limit");
            repairs.emplace_back(leaf);
        }
    }
    for (const auto& repair : repairs)
        if (verify(object,repair.c_str(),id)) return;
    const std::string nonce=std::to_string(getpid());
    const std::string temporary=".pending-"+nonce;
    Fd output(openat(object,temporary.c_str(),O_WRONLY|O_CLOEXEC|O_CREAT|O_EXCL|O_NOFOLLOW,0600));
    if (output.n<0) throw std::runtime_error("could not create private draft");
    struct Cleanup {
        int fd;
        const std::string& name;
        ~Cleanup(){unlinkat(fd,name.c_str(),0);}
    } cleanup{object,temporary};
    for (size_t written=0;written<bytes.size();) {
        const auto n=write(output.n,bytes.data()+written,bytes.size()-written);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) throw std::runtime_error("snapshot write failed");
        written+=size_t(n);
    }
    if (fchmod(output.n,0400)<0 || fsync(output.n)<0)
        throw std::runtime_error("snapshot seal failed");
    if (linkat(object,temporary.c_str(),object,"input.bin",0)<0) {
        if (errno!=EEXIST) throw std::runtime_error("snapshot publication failed");
        if (verify(object,"input.bin",id)) return;
        const auto repair="input-"+nonce+".bin";
        if (linkat(object,temporary.c_str(),object,repair.c_str(),0)<0)
            throw std::runtime_error("snapshot repair publication refused");
    }
    if (fsync(object)<0) throw std::runtime_error("snapshot directory sync failed");
}
void capture(int root) {
    struct stat state{};
    if (fstat(root,&state)<0 || state.st_uid!=geteuid() || (state.st_mode&0077))
        throw std::runtime_error("expected owner-only test root");
    Fd source(openat(root,"fixture.dll",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
    check_source(source);
    std::vector<uint8_t> bytes;
    uint8_t buffer[65536];
    for (;;) {
        const auto n=read(source.n,buffer,sizeof buffer);
        if (n<0 && errno==EINTR) continue;
        if (n<0 || uint64_t(n)>bound-bytes.size()) throw std::runtime_error("snapshot input limit");
        if (!n) break;
        bytes.insert(bytes.end(),buffer,buffer+n);
    }
    if (bytes.size()<64 || bytes[0]!='M' || bytes[1]!='Z')
        throw std::runtime_error("expected PE fixture");
    const auto id=snapshot::Id::parse(snapshot::posix::sha256(bytes));
    Fd destination(private_dir(root,"store"));
    Fd pool(private_dir(destination.n,"objects"));
    Fd shard(private_dir(pool.n,id.hex().substr(0,2).c_str()));
    Fd object(private_dir(shard.n,id.hex().c_str()));
    publish(object.n,bytes,id);
    std::cout<<id.hex()<<'\n';
}
}
#ifndef SUBNANO_CAPTURE_LIBRARY
int main(int argc,char** argv) {
    if (argc!=2) return 2;
    try { snapshot::posix::walk_root(argv[1],capture); }
    catch (const std::exception& e) { std::cerr<<e.what()<<'\n'; return 1; }
}
#endif
