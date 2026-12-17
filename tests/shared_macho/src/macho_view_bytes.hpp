#pragma once
#include "snapshot_binding.hpp"
#include <algorithm>
#include <array>
#include <sstream>
#include <tuple>

namespace macho_view {
using Bytes=std::vector<uint8_t>;
struct View { snapshot::Id parent; uint64_t index; };
struct Slice { uint32_t cpu,subtype; uint64_t offset,size; };
inline constexpr std::array<uint8_t,8> magic{'Z','W','M','S','V','0','0','1'};
inline uint64_t number(const Bytes& b,size_t a,unsigned width,bool little) {
    if (a>b.size() || width>b.size()-a) throw std::runtime_error("truncated Mach-O header");
    uint64_t v=0;
    for (unsigned i=0;i<width;++i)
        v=(v<<8)|b[a+(little ? width-1-i : i)];
    return v;
}
inline View decode(const snapshot::VerifiedBytes& descriptor) {
    const auto& b=descriptor.bytes();
    if (b.size()<8 || !std::equal(magic.begin(),magic.end(),b.begin()))
        throw std::runtime_error("binary ID does not identify a Mach-O slice view");
    if (b.size()!=80) throw std::runtime_error("invalid Mach-O slice view size");
    const std::string id(b.begin()+8,b.begin()+72);
    const uint64_t index=number(b,72,8,true);
    if (index>SIZE_MAX) throw std::runtime_error("Mach-O slice index exceeds platform range");
    return {snapshot::Id::parse(id),index};
}
inline Slice slice_of(const Bytes& b,uint64_t wanted) {
    const auto magic_word=number(b,0,4,false);
    const bool little=magic_word==0xbebafeca || magic_word==0xbfbafeca;
    const bool wide=magic_word==0xcafebabf || magic_word==0xbfbafeca;
    if (!little && !wide && magic_word!=0xcafebabe)
        throw std::runtime_error("file is not a fat Mach-O image");
    const auto count=number(b,4,4,little);
    if (count>4096) throw std::runtime_error("Mach-O fat header has too many slices");
    const size_t stride=wide ? 32 : 20, end=8+stride*size_t(count);
    if (end>b.size()) throw std::runtime_error("Mach-O fat table extends beyond the file");
    std::vector<std::tuple<uint64_t,uint64_t,size_t>> ranges;
    Slice chosen{};
    for (size_t i=0;i<count;++i) {
        const auto at=8+i*stride;
        const auto offset=number(b,at+8,wide?8:4,little), size=number(b,at+(wide?16:12),wide?8:4,little);
        const std::string prefix="Mach-O fat slice "+std::to_string(i);
        if (offset>b.size() || size>b.size()-offset) throw std::runtime_error(prefix+" extends beyond the file");
        if (!size) throw std::runtime_error(prefix+" is empty");
        if (offset<end) throw std::runtime_error(prefix+" overlaps its table");
        const auto align=number(b,at+(wide?24:16),4,little);
        if (align>=64 || offset%(uint64_t{1}<<align)) throw std::runtime_error(prefix+" has invalid alignment");
        if (wide && number(b,at+28,4,little)) throw std::runtime_error(prefix+" has a nonzero reserved field");
        ranges.emplace_back(offset,offset+size,i);
        if (i==wanted) chosen={uint32_t(number(b,at,4,little)),uint32_t(number(b,at+4,4,little)),offset,size};
    }
    std::sort(ranges.begin(),ranges.end());
    for (size_t i=1;i<ranges.size();++i)
        if (std::get<1>(ranges[i-1])>std::get<0>(ranges[i]))
            throw std::runtime_error("Mach-O fat slices "+std::to_string(std::get<2>(ranges[i-1]))+
                                     " and "+std::to_string(std::get<2>(ranges[i]))+" overlap");
    if (wanted>=count) throw std::runtime_error("slice index out of range");
    return chosen;
}
struct UnsupportedObject : std::runtime_error {using std::runtime_error::runtime_error;};
inline void refuse_object(const Bytes& b,const Slice& s) {
    // Read only the bounded selected header, not trailing bytes in another slice.
    if (s.size<16) return;
    const auto magic_word=number(b,size_t(s.offset),4,false);
    const bool little=magic_word==0xcffaedfe || magic_word==0xcefaedfe;
    if (!little && magic_word!=0xfeedfacf && magic_word!=0xfeedface) return;
    if (number(b,size_t(s.offset)+12,4,little)!=1) return;
    const auto cpu=number(b,size_t(s.offset)+4,4,little);
    std::string arch;
    switch(cpu) {
    case 0x0100000c:arch="arm64";break;
    case 0x0200000c:arch="arm64_32";break;
    case 0x01000007:arch="x86_64";break;
    case 7:arch="i386";break;
    case 12:arch="arm";break;
    default:{std::ostringstream h; h<<"CPU type 0x"<<std::hex<<cpu; arch=h.str();}
    }
    throw UnsupportedObject("this is a relocatable Mach-O object (MH_OBJECT, "+arch+
        "): its branches and address references stay unrelocated until it is linked, and zword lays out and relocates ELF and COFF objects only, so its code is not analyzed. Analyze the image it is linked into; its symbol table is listed as stored (CLI symbols, MCP read_symbols)");
}
inline std::string bytes_json(const snapshot::VerifiedBytes& parent,uint64_t index,uint64_t offset,size_t limit) {
    const auto& bytes=parent.bytes();
    const auto picked=slice_of(bytes,index);
    refuse_object(bytes,picked);
    if (!limit || limit>65536) throw std::runtime_error("Mach-O slice byte limit must be 1..=65536");
    if (offset>picked.size) throw std::runtime_error("Mach-O slice byte offset out of range");
    const size_t start=size_t(picked.offset+offset), length=size_t(std::min<uint64_t>(picked.size-offset,limit));
    constexpr char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((length+2)/3)*4);
    for (size_t i=0;i<length;i+=3) {
        const uint32_t a=bytes[start+i],b=i+1<length ? bytes[start+i+1]:0,c=i+2<length ? bytes[start+i+2]:0;
        out+=alphabet[a>>2];out+=alphabet[((a&3)<<4)|(b>>4)];
        out+=i+1<length ? alphabet[((b&15)<<2)|(c>>6)]:'=';
        out+=i+2<length ? alphabet[c&63]:'=';
    }
    return "{\"offset\":"+std::to_string(offset)+",\"file_offset\":"+std::to_string(start)+
           ",\"slice_size\":"+std::to_string(picked.size)+",\"next_offset\":"+
           (offset+length<picked.size ? std::to_string(offset+length):"null")+",\"data_base64\":\""+out+"\"}\n";
}
}

namespace macho_view {
inline std::array<uint8_t,80> encode_for_gate(const snapshot::VerifiedBytes& parent,
                                               const View& view) {
    const auto chosen=slice_of(parent.bytes(),view.index);
    refuse_object(parent.bytes(),chosen);
    std::array<uint8_t,80> output{};
    std::copy(magic.begin(),magic.end(),output.begin());
    std::copy(view.parent.hex().begin(),view.parent.hex().end(),output.begin()+8);
    for (unsigned i=0;i<8;++i) output[72+i]=uint8_t(view.index>>(8*i));
    return output;
}
}
