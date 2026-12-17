#pragma once
// Read-only ZIP32 branch of Zword artifact::inspect_page. Never inflate or
// materialize entries. Reject unsupported encodings rather than replacing names.
#include <algorithm>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace listing {
using Bytes = std::string_view;

inline uint16_t u16(Bytes data, size_t pos) {
    return uint8_t(data.at(pos)) | uint16_t(uint8_t(data.at(pos + 1))) << 8;
}
inline uint32_t u32(Bytes data, size_t pos) {
    return u16(data,pos) | uint32_t(u16(data,pos + 2)) << 16;
}

inline std::string read_at(std::ifstream& file, uint64_t offset, size_t n) {
    std::string bytes(n,'\0');
    file.seekg(static_cast<std::streamoff>(offset));
    if (!file.read(bytes.data(),static_cast<std::streamsize>(n)))
        throw std::runtime_error("short ZIP read");
    return bytes;
}

inline bool utf8(Bytes data) {
    size_t i = 0;
    while (i < data.size()) {
        unsigned char c = data[i++];
        if (c < 128) continue;
        if (c < 0xc2 || c > 0xf4) return false;
        unsigned n = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
        if (data.size() - i < n) return false;
        unsigned char second = data[i];
        if ((c == 0xe0 && second < 0xa0) || (c == 0xed && second >= 0xa0) ||
            (c == 0xf0 && second < 0x90) || (c == 0xf4 && second >= 0x90)) return false;
        while (n--) if ((data[i++] & 0xc0) != 0x80) return false;
    }
    return true;
}

inline std::string json_string(Bytes data) {
    if (!utf8(data)) throw std::runtime_error("expected UTF-8");
    std::string result = "\"";
    constexpr char hex[] = "0123456789abcdef";
    for (unsigned char c : data) {
        if (c < 32) {
            result += "\\u00";
            result += hex[c >> 4];
            result += hex[c & 15];
        } else {
            if (c == '"' || c == '\\') result += '\\';
            result += char(c);
        }
    }
    return result + '"';
}

inline std::string inspect(const char* path, size_t offset, size_t limit) {
    if (limit > 1000) throw std::runtime_error("archive page limit exceeds 1000");
    std::ifstream file(path,std::ios::binary | std::ios::ate);
    if (!file || file.tellg() < 22) throw std::runtime_error("expected ZIP");
    const uint64_t size = static_cast<uint64_t>(file.tellg());
    const auto magic = u32(read_at(file,0,4),0);
    if (magic != 0x04034b50 && magic != 0x06054b50 && magic != 0x08074b50)
        throw std::runtime_error("expected ZIP header");
    const auto tail_start = size - std::min<uint64_t>(size,65535+22);
    const auto tail = read_at(file,tail_start,size_t(size - tail_start));
    size_t footer = tail.size() - 22;
    while (u32(tail,footer) != 0x06054b50 || footer + 22 + u16(tail,footer+20) != tail.size()) {
        if (!footer) throw std::runtime_error("missing ZIP directory");
        --footer;
    }
    const size_t total = u16(tail,footer+10);
    uint64_t cursor = u32(tail,footer+16);
    const uint64_t directory_end = tail_start + footer;
    if (u32(tail,footer+4) || u16(tail,footer+8) != total || total == 65535 ||
        cursor + u32(tail,footer+12) != directory_end)
        throw std::runtime_error("expected single-disk ZIP32");
    const size_t end = offset >= total ? total : std::min(total,offset+limit);
    std::ostringstream out;
    out << std::boolalpha << R"({"kind":"zip","path":)" << json_string(path) << R"(,"size":)" << size
        << R"(,"archive":{"total_entries":)" << total << R"(,"offset":)" << offset
        << R"(,"entries":[)";
    for (size_t i = 0; i < end && offset < end; ++i) {
        if (cursor + 46 > directory_end) throw std::runtime_error("truncated directory");
        const auto row = read_at(file,cursor,46);
        const auto count = u16(row,28);
        const auto next = cursor + 46 + count + u16(row,30) + u16(row,32);
        if (u32(row,0) != 0x02014b50 || next > directory_end || u16(row,34) ||
            u32(row,20) == UINT32_MAX || u32(row,24) == UINT32_MAX || u32(row,42) == UINT32_MAX)
            throw std::runtime_error("unsupported or invalid ZIP entry");
        if (i >= offset) {
            if (count > 4096) throw std::runtime_error("member path too long");
            const auto name = read_at(file,cursor+46,count);
            if (!(u16(row,8)&0x800) && std::any_of(name.begin(),name.end(),[](unsigned char c){return c>=128;}))
                throw std::runtime_error("legacy member encoding");
            if (i != offset) out << ',';
            out << R"({"index":)" << i << R"(,"name":)" << json_string(Bytes(name))
                << R"(,"size":)" << u32(row,24) << R"(,"compressed_size":)" << u32(row,20)
                << R"(,"is_directory":)" << (name.ends_with('/') || name.ends_with('\\'))
                << R"(,"headers":{"local_header_offset":)" << u32(row,42)
                << R"(,"central_directory_offset":)" << cursor
                << R"(,"flags":)" << u16(row,8) << R"(,"compression_method":)" << u16(row,10)
                << R"(,"declared_crc32":)" << u32(row,16) << "}}";
        }
        cursor = next;
    }
    out << R"(],"has_more":)" << (end < total) << R"(,"next_offset":)"
        << (limit && end < total ? std::to_string(end) : "null") << "}}\n";
    return out.str();
}
}
