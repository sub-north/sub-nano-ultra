#pragma once
// Native port of Zword 040294e8 (Apache-2.0) image::parse_elf,
// artifact::relocatable_note and mcp_json::page_segments for x86 and AArch64.
// No code execution, symbol loading, extraction or synthetic address assignment.
#include "zip_listing.hpp"
#include <limits>
#include <vector>

namespace elf_listing {
using listing::json_string;
using listing::u16;
using listing::u32;

inline bool matches(const char* path) {
    std::ifstream in(path, std::ios::binary);
    char magic[4];
    return in.read(magic, 4) && std::string_view(magic, 4) == "\177ELF";
}

inline uint64_t u64(std::string_view data, size_t p) {
    return u32(data,p) | (uint64_t(u32(data,p+4)) << 32);
}

inline std::string hex(uint64_t n) {
    std::ostringstream text;
    text << "0x" << std::hex << n;
    return text.str();
}

struct Segment {
    size_t index;
    uint32_t flags;
    uint64_t offset, address, bytes, memory;
};

inline std::string inspect(const char* path, size_t offset, size_t limit) {
    if (limit > 1000) throw std::runtime_error("archive page limit exceeds 1000");
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file || file.tellg() < 4) throw std::runtime_error("expected ELF");
    const auto size = static_cast<uint64_t>(file.tellg());
    auto read = [&](uint64_t pos, size_t count) {
        std::string data(count, '\0');
        file.seekg(static_cast<std::streamoff>(pos));
        if (!file.read(data.data(), static_cast<std::streamsize>(count)))
            throw std::runtime_error("short ELF read");
        return data;
    };
    auto h = read(0, static_cast<size_t>(std::min<uint64_t>(size,64)));
    if (h.compare(0,4,"\177ELF") != 0) throw std::runtime_error("expected ELF");
    std::ostringstream out;
    out << std::boolalpha << R"({"path":)" << json_string(path)
        << R"(,"size":)" << size << R"(,"kind":"elf")";
    auto unsupported = [&](const std::string& reason) {
        out << R"(,"image_status":{"status":"unsupported","reason":)"
            << json_string("native image headers could not be parsed: " + reason) << "}}\n";
        return out.str();
    };
    if (size < 52) return unsupported("ELF header is truncated");
    if ((h[4]!=1 && h[4]!=2) || (h[5]!=1 && h[5]!=2))
        return unsupported("unsupported ELF class or byte order");
    const bool wide = h[4]==2;
    if (wide && size < 64) return unsupported("ELF64 header is truncated");
    if (h[5]!=1) throw std::runtime_error("big-endian ELF is outside native scope");
    const auto machine = u16(h,18);
    if (machine == 3 && wide) return unsupported("i386 ELF requires a little-endian ELF32 header");
    if (machine!=3 && machine!=62 && machine!=183)
        throw std::runtime_error("ELF machine is outside native scope");
    const char* arch = machine==3 ? "i386" : machine==62 ? "x86_64" : "aarch64";
    const uint64_t entry = wide ? u64(h,24) : u32(h,24);
    const uint64_t base = wide ? u64(h,32) : u32(h,28);
    const uint64_t stride = u16(h,wide ? 54 : 42);
    const size_t count = u16(h,wide ? 56 : 44);
    const size_t width = wide ? 56 : 32;
    if (count == 65535) return unsupported("ELF extended program-header count is not supported yet");
    if (count>4096 || (count && (stride<width || stride>4096)))
        return unsupported("invalid ELF program-header dimensions");
    constexpr auto max64 = std::numeric_limits<uint64_t>::max();
    if (base > max64-count*stride) return unsupported("ELF program-header overflow");
    if (base+count*stride > size) return unsupported("ELF program headers extend beyond the file");
    std::vector<Segment> loads;
    for (size_t i=0; i<count; ++i) {
        auto ph = read(base+i*stride,width);
        if (u32(ph,0)!=1) continue;
        Segment s{i, u32(ph,wide ? 4 : 24), wide ? u64(ph,8) : u32(ph,4),
                  wide ? u64(ph,16) : u32(ph,8), wide ? u64(ph,32) : u32(ph,16),
                  wide ? u64(ph,40) : u32(ph,20)};
        const auto label = "ELF LOAD segment " + std::to_string(i);
        if (s.bytes>s.memory) return unsupported(label+" file size exceeds its memory size");
        if (s.offset>size || s.bytes>size-s.offset) return unsupported(label+" extends beyond the file");
        if (s.memory>max64-s.address) return unsupported(label+" address overflows");
        if (machine==3 && s.address+s.memory>(1ULL<<32))
            return unsupported("i386 "+label+" exceeds the 32-bit address space");
        loads.push_back(s);
    }
    std::stable_sort(loads.begin(), loads.end(), [](const Segment& a,const Segment& b){
        return a.address<b.address;
    });
    for (size_t i=0; i<loads.size(); ++i) {
        const auto& a = loads[i];
        for (size_t j=i+1; j<loads.size(); ++j) {
            const auto& b = loads[j];
            const auto delta = b.address-a.address;
            if (delta>=a.memory) break;
            if (!b.memory || !((a.flags|b.flags)&1)) continue;
            const auto overlap = std::min(a.memory-delta,b.memory);
            const auto left = delta<a.bytes ? std::min(a.bytes-delta,overlap) : 0;
            if (((a.flags^b.flags)&1) || left!=std::min(b.bytes,overlap) ||
                (left && a.offset+delta!=b.offset))
                return unsupported("ambiguous ELF executable LOAD mapping at "+hex(b.address));
        }
    }
    out << R"(,"image":{"format":"elf","architecture":)" << json_string(arch)
        << R"(,"entry":)" << (entry ? json_string(hex(entry)) : "null") << R"(,"segments":[)";
    const size_t start = std::min(offset,loads.size());
    const size_t end = start+std::min(limit,loads.size()-start);
    for (size_t i=start; i<end; ++i) {
        const auto& s = loads[i];
        if (i!=start) out << ',';
        out << R"({"name":"LOAD_)" << s.index << R"(","address":)" << json_string(hex(s.address))
            << R"(,"memory_size":)" << s.memory << R"(,"file_offset":)" << s.offset
            << R"(,"file_size":)" << s.bytes << R"(,"readable":)" << bool(s.flags&4)
            << R"(,"writable":)" << bool(s.flags&2) << R"(,"executable":)" << bool(s.flags&1) << '}';
    }
    out << "]}";
    if (u16(h,16)==1) {
        out << R"(,"relocatable":{)";
        if (wide) {
            out << R"("status":"laid_out_on_analysis","architecture":)" << json_string(arch)
                << R"JSON(,"message":"relocatable ELF object (ET_REL): its sections have no addresses until it is linked. When it is analyzed from a store (sweep-prepare, decompile, the MCP tools), zword lays it out at synthetic addresses, applies its relocations and analyzes the laid-out image; each analysis reports what the layout synthesized"})JSON";
        } else {
            const auto target = machine==3 ? std::string("i386") : "e_machine "+std::to_string(machine);
            out << R"JSON("status":"unsupported","architecture":"","message":"relocatable ELF object (ET_REL) for )JSON"
                << target << R"JSON( (ELF32, little-endian): zword lays out and relocates little-endian ELF64 x86-64 and AArch64 objects only, so this object's sections have no addresses and its code is not analyzed"})JSON";
        }
    }
    out << R"(,"segments_page":{"offset":)" << offset << R"(,"total":)" << loads.size()
        << R"(,"next_offset":)" << (end<loads.size() ? std::to_string(end) : "null") << "}}\n";
    return out.str();
}
} // namespace elf_listing
