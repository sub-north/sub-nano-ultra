#pragma once
#include "macho_view_bytes.hpp"
#include "zip_listing.hpp"

// Narrow pinned Image::open_macho_slice/parse_object_info route for a plain,
// unencrypted, little-endian 64-bit dylib with no entry-point commands.
// Refuse unported layouts before creating any descriptor.
namespace macho_select {
struct Segment {
    std::string name;
    uint64_t address,memory,offset,size;
    uint32_t protection;
};
inline std::string image(const snapshot::VerifiedBytes& parent,const macho_view::Slice& slice) {
    const auto& bytes=parent.bytes();
    if (slice.size<32) throw std::runtime_error("truncated selected Mach-O header");
    auto read=[&](uint64_t at,unsigned width) {
        if (at>slice.size || width>slice.size-at)
            throw std::runtime_error("Mach-O read outside selected image");
        return macho_view::number(bytes,size_t(slice.offset+at),width,true);
    };
    if (read(0,4)!=0xfeedfacf)
        throw std::runtime_error("unsupported selected Mach-O slice architecture or byte order");
    const auto cpu=read(4,4), subtype=read(8,4)&0xffffff;
    if (cpu!=0x01000007 && cpu!=0x0100000c)
        throw std::runtime_error("unsupported selected Mach-O slice architecture or byte order");
    if (cpu!=slice.cpu || subtype!=(slice.subtype&0xffffff))
        throw std::runtime_error("fat Mach-O CPU type or subtype disagrees with the selected thin header");
    if (read(12,4)!=6 || (cpu==0x0100000c && subtype==2))
        throw std::runtime_error("private selection only supports plain x86-64 and arm64 dylibs");
    const auto count=read(16,4), total=read(20,4);
    if (total>slice.size-32 || count>total/8)
        throw std::runtime_error("invalid load command in Mach-O image");
    uint64_t command=32;
    const auto end=32+total;
    std::vector<Segment> segments;
    for (uint64_t i=0;i<count;++i) {
        if (end-command<8) throw std::runtime_error("invalid load command in Mach-O image");
        const auto kind=read(command,4), size=read(command+4,4);
        if (size<8 || size>end-command || size%8 || kind==1)
            throw std::runtime_error("invalid load command in Mach-O image");
        // Do not manufacture a null entry or omit observed encryption metadata.
        if (kind==4 || kind==5 || kind==0x80000028 || kind==0x21 || kind==0x2c)
            throw std::runtime_error("private selection does not support thread, entry or encryption commands");
        if (kind==0x19) {
            if (size<72) throw std::runtime_error("invalid load command in Mach-O image");
            const auto at=bytes.begin()+size_t(slice.offset+command+8);
            std::string name(at,std::find(at,at+16,uint8_t{0}));
            const auto address=read(command+24,8), memory=read(command+32,8);
            const auto offset=read(command+40,8), file_size=read(command+48,8);
            const auto protection=uint32_t(read(command+60,4));
            const auto sections=read(command+64,4);
            if (sections>(size-72)/80) throw std::runtime_error("invalid segment section count in Mach-O image");
            if (file_size && (offset>slice.size || file_size>slice.size-offset))
                throw std::runtime_error("image segment extends beyond the file");
            if (memory>UINT64_MAX-address) throw std::runtime_error("Mach-O slice segment address overflow");
            for (uint64_t j=0;j<sections;++j) {
                const auto record=command+72+j*80;
                const auto section_size=read(record+40,8), section_offset=read(record+48,4);
                const auto flags=read(record+64,4)&0xff;
                const bool zero_fill=flags==1 || flags==0xc || flags==0x12;
                if (!zero_fill && section_size &&
                    (section_offset>slice.size || section_size>slice.size-section_offset))
                    throw std::runtime_error("Mach-O section extends beyond the selected image");
            }
            segments.push_back({std::move(name),address,memory,file_size ? slice.offset+offset:offset,file_size,protection});
        }
        command+=size;
    }
    if (command!=end) throw std::runtime_error("Mach-O load command sizes disagree with the header");
    std::stable_sort(segments.begin(),segments.end(),[](const auto& a,const auto& b){return a.address<b.address;});
    std::ostringstream json;
    json<<std::boolalpha<<"{\"format\":\"macho\",\"architecture\":\""<<
        (cpu==0x01000007 ? "x86_64":"aarch64")<<"\",\"entry\":null,\"segments\":[";
    bool comma=false;
    for (const auto& s:segments) {
        if (comma) json<<',';
        comma=true;
        json<<"{\"name\":"<<listing::json_string(s.name)<<",\"address\":"<<s.address
            <<",\"memory_size\":"<<s.memory<<",\"file_offset\":"<<s.offset<<",\"file_size\":"<<s.size
            <<",\"readable\":"<<bool(s.protection&1)<<",\"writable\":"<<bool(s.protection&2)
            <<",\"executable\":"<<bool(s.protection&4)<<'}';
    }
    json<<"]}";
    return json.str();
}
inline std::string report(const snapshot::Id& parent,const snapshot::Id& view,uint64_t index,
                          const macho_view::Slice& slice,const std::string& image_json) {
    std::ostringstream o;
    o<<"{\"status\":\"complete\",\"kind\":\"mach_o_slice_view\",\"binary_id\":\""<<view.hex()
     <<"\",\"size\":80,\"macho_slice_view\":{\"parent_binary_id\":\""<<parent.hex()<<"\",\"index\":"<<index
     <<"},\"slice\":{\"index\":"<<index<<",\"cpu_type\":"<<slice.cpu<<",\"cpu_subtype\":"<<slice.subtype
     <<",\"offset\":"<<slice.offset<<",\"size\":"<<slice.size<<"},\"image\":"<<image_json<<"}\n";
    return o.str();
}
}
