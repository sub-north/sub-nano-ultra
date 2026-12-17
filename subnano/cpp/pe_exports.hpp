#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

// Cursor contract: Zword 040294e, src/pe_metadata.rs::scan_exports.
// The image reader supplies map/get32/get16/ascii/target_file; this layer
// owns neither snapshots nor image files.
namespace pe_exports {
struct Text { std::string text; uint64_t file_offset; };
struct Record {
    uint64_t directory_file_offset, address_table_file_offset;
    uint32_t ordinal, target_rva;
    std::optional<uint64_t> name_pointer_file_offset, name_ordinal_file_offset, target_file_offset;
    std::optional<Text> name, forwarder;
};
struct Page {
    std::optional<uint64_t> next_offset;
    std::vector<Record> records;
    std::string diagnostic;
};
template<class Reader>
void scan(const Reader& image, uint32_t rva, uint32_t size, uint64_t offset,
          size_t limit, Page& page) {
    if (!rva && !size) return;
    if (size < 40) throw std::runtime_error("truncated PE export directory");
    const auto dir = image.map(rva, size);
    const uint64_t end = uint64_t(rva) + size;
    const uint32_t base = image.get32(dir+16);
    const uint64_t ac = image.get32(dir+20), nc = image.get32(dir+24);
    if (!ac) {
        if (nc) throw std::runtime_error("PE export names have no address table");
        return;
    }
    const auto addresses = image.map(image.get32(dir+28),ac*4);
    if (nc > 262144) {
        page.diagnostic = "export name table exceeds scan limit";
        return;
    }
    const auto total = nc + ac;
    if (offset >= total) return;
    uint64_t names = 0, ordinals = 0;
    if (nc) {
        names = image.map(image.get32(dir+32),nc*4);
        ordinals = image.map(image.get32(dir+36),nc*2);
    }
    std::vector<bool> named(size_t(std::min<uint64_t>(ac,65536)),false);
    for (uint64_t i=0; i<nc; ++i) {
        const auto slot = image.get16(ordinals+i*2);
        if (slot >= ac) throw std::runtime_error("PE export name ordinal exceeds address table");
        named[slot] = true;
    }
    const uint64_t stop = std::min(total,offset+16384);
    for (auto cursor=offset; cursor<stop; ++cursor) {
        const bool has_name = cursor < nc;
        const uint64_t slot = has_name ? image.get16(ordinals+cursor*2) : cursor-nc;
        if (!has_name && slot<named.size() && named[size_t(slot)]) continue;
        const auto address_offset = addresses+slot*4;
        const auto target = image.get32(address_offset);
        if (!target) {
            if (has_name) throw std::runtime_error("PE export name references an empty address slot");
            continue;
        }
        if (page.records.size() == limit) {
            page.next_offset=cursor;
            return;
        }
        if (base+slot > std::numeric_limits<uint32_t>::max())
            throw std::runtime_error("PE export ordinal overflow");
        Record record{dir,address_offset,uint32_t(base+slot),target,{},{},image.target_file(target),{},{}};
        if (has_name) {
            record.name_pointer_file_offset = names+cursor*4;
            record.name_ordinal_file_offset = ordinals+cursor*2;
            record.name = image.ascii(image.get32(*record.name_pointer_file_offset),UINT64_MAX);
        }
        if (target>=rva && target<end) record.forwarder = image.ascii(target,end-target);
        page.records.push_back(std::move(record));
    }
    if (stop<total) page.next_offset=stop;
}
}
