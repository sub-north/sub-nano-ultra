#pragma once
// Adapted from Zword src/ar_archive.rs and src/coff_obj.rs (Apache-2.0).
// Only reads metadata inside this file. No writes, decompression or path following.
#include "zip_listing.hpp"
#include <charconv>

namespace ar_listing {
using listing::Bytes;
using listing::u16;
using listing::u32;
using listing::read_at;
using listing::json_string;

inline uint64_t decimal(Bytes field) {
    auto end = field.find_last_not_of(" \t\r\n");
    if (end == Bytes::npos) throw std::runtime_error("empty ar value");
    uint64_t value;
    const char* last = field.data()+end+1;
    auto [at,error] = std::from_chars(field.data(),last,value);
    if (error != std::errc{} || at != last) throw std::runtime_error("invalid ar value");
    return value;
}

inline Bytes machine(uint16_t code) {
    switch (code) {
        case 0x8664: return "x86_64";
        case 0xaa64: return "aarch64";
        case 0x014c: return "i386";
        case 0x01c0: case 0x01c4: return "arm";
        case 0xa641: return "arm64ec";
        case 0xa64e: return "arm64x";
        default: return {};
    }
}

inline Bytes role_of(Bytes name, Bytes head, uint64_t length) {
    if (name == "/" || name == "/SYM64/" || name == "/SYM/" ||
        name == "__.SYMDEF" || name == "__.SYMDEF SORTED" ||
        name == "__.SYMDEF_64" || name == "__.SYMDEF_64 SORTED") return "symbol_index";
    if (name == "//" || name == "ARFILENAMES/") return "long_names";
    if (head.starts_with("\x7f" "ELF")) return "elf_object";
    if (head.size()<20) return "other";
    if (u32(head,0)==0xffff0000u && !machine(u16(head,6)).empty()) {
        if (!u16(head,4) && 20ULL+u32(head,12)==length) return "import_object";
        constexpr Bytes big = "\xc7\xa1\xba\xd1\xee\xba\xa9\x4b\xaf\x20\xfa\xf6\x6a\xa4\xdc\xb8";
        if (head.size()>=56 && u16(head,4)>=2 && head.substr(12,16)==big &&
            56+40ULL*u32(head,44)<=length &&
            (!u32(head,48) || u32(head,48)+20ULL*u32(head,52)<=length)) return "coff_object";
        return "other";
    }
    if (machine(u16(head,0)).empty() || !u16(head,2) || u16(head,16) || (u16(head,18)&0x2002) ||
        20ULL+40ULL*u16(head,2)>length || (!u32(head,8) && u32(head,12)) ||
        u32(head,8)+18ULL*u32(head,12)>length) return "other";
    if (head.size()>=60 && u32(head,36) && uint64_t(u32(head,40))+u32(head,36)>length)
        return "other";
    return "coff_object";
}

inline Bytes name_part(Bytes data) {
    data=data.substr(0,4096);
    return data.substr(0,data.find('\0'));
}

inline void declare_import(std::ostream& out, Bytes data) {
    constexpr Bytes kinds[]={"code","data","const","reserved"};
    constexpr Bytes types[]={"ordinal","name","name_noprefix","name_undecorate","name_exportas",
                             "reserved","reserved","reserved"};
    auto symbol=name_part(data.substr(20));
    auto dll=name_part(data.substr(std::min(data.size(),21+symbol.size())));
    auto flags=u16(data,18);
    out << R"(,"import":{"symbol":)" << json_string(symbol) << R"(,"dll":)" << json_string(dll)
        << R"(,"kind":)" << json_string(kinds[flags&3])
        << R"(,"name_type":)" << json_string(types[(flags>>2)&7])
        << R"(,"ordinal_or_hint":)" << u16(data,16)
        << R"(,"machine":)" << json_string(machine(u16(data,6))) << '}';
}

inline std::string inspect(const char* path,size_t offset,size_t limit) {
    if (limit>1000) throw std::runtime_error("archive page limit exceeds 1000");
    std::ifstream file(path,std::ios::binary | std::ios::ate);
    if (!file || file.tellg()<8) throw std::runtime_error("not an ar archive");
    const uint64_t length=static_cast<uint64_t>(file.tellg());
    auto magic=read_at(file,0,8);
    std::ostringstream out;
    out << std::boolalpha << R"({"kind":"ar_archive","path":)" << json_string(path) << R"(,"size":)" << length;
    if (magic=="!<thin>\n") {
        out << R"(,"image_status":{"status":"unsupported","reason":"ar archive could not be read: thin archive (!<thin>): members are stored in separate files that this archive only names, so their bytes cannot be read from it"}})" << '\n';
        return out.str();
    }
    if (magic!="!<arch>\n") throw std::runtime_error("not an ar archive");
    out << R"(,"ar_archive":{"members":[)";
    std::string names;
    bool gnu=false,bsd=false,msvc=false,has_names=false;
    size_t count=0,objects=0,imports=0,shown=0;
    uint64_t at=8;
    while (at<length && length-at!=1) {
        if (length-at<60 || count>=(1u<<20)) throw std::runtime_error("invalid ar header count");
        auto header=read_at(file,at,60);
        if (header.substr(58)!="`\n") throw std::runtime_error("invalid ar header");
        uint64_t size=decimal(Bytes(header).substr(48,10)), data=at+60;
        if (size>length-data) throw std::runtime_error("short ar member");
        const auto next=data+size+(size&1);
        auto name=header.substr(0,16);
        name.resize(name.find_last_not_of(" \r\n\t")+1);
        gnu |= name.size()>1 && name.ends_with('/');
        if (name=="//" || name=="ARFILENAMES/") {
            if (size>64ULL<<20) throw std::runtime_error("long name table too large");
            names=read_at(file,data,size_t(size));
            has_names=true;
        } else if (name.starts_with("#1/")) {
            bsd=true;
            auto n=decimal(Bytes(name).substr(3));
            if (n>size || n>4096) throw std::runtime_error("invalid BSD name length");
            name=std::string(name_part(read_at(file,data,size_t(n))));
            data+=n;
            size-=n;
        } else if (name.size()>1 && name[0]=='/' && name.find_first_not_of("0123456789",1)==std::string::npos) {
            auto n=decimal(Bytes(name).substr(1));
            if (!has_names || n>names.size()) throw std::runtime_error("invalid long name offset");
            auto tail=Bytes(names).substr(size_t(n),4096);
            name=tail.substr(0,tail.find_first_of("\n\0",0,2));
            if (name.ends_with('/')) name.pop_back();
        } else if (name!="/" && name!="/SYM64/" && name.ends_with('/')) name.pop_back();
        bsd |= name.starts_with("__.SYMDEF");
        auto role=role_of(name,read_at(file,data,size_t(std::min<uint64_t>(64,size))),size);
        objects+=role=="elf_object" || role=="coff_object";
        imports+=role=="import_object";
        msvc |= role=="coff_object" || role=="import_object";
        if (count>=offset && shown<limit) {
            if (shown++) out << ',';
            out << R"({"index":)" << count << R"(,"name":)" << json_string(name)
                << R"(,"header_offset":)" << at << R"(,"data_offset":)" << data
                << R"(,"size":)" << size << R"(,"role":)" << json_string(role);
            if (role=="import_object") declare_import(out,read_at(file,data,size_t(std::min<uint64_t>(size,65536))));
            out << '}';
        }
        ++count;
        at=next;
    }
    auto end=offset>=count?count:std::min(count,offset+limit);
    out << R"(],"variant":)" << json_string(msvc?"msvc":bsd?"bsd":gnu?"gnu":"unknown")
        << R"(,"total_members":)" << count << R"(,"object_members":)" << objects
        << R"(,"import_members":)" << imports << R"(,"offset":)" << offset
        << R"(,"has_more":)" << (end<count) << R"(,"next_offset":)"
        << (limit && end<count ? std::to_string(end) : "null") << "}}\n";
    return out.str();
}
}
