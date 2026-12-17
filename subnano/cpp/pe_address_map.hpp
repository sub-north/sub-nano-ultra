#pragma once
#include <algorithm>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <vector>

// File-backed PE address mapping from Zword 040294e src/pe_metadata.rs.
namespace pe_address {
struct Range { uint64_t rva, end, file, size; };
struct Location { uint64_t file, available; };
class Map {
    std::vector<Range> ranges;
    uint64_t file_size;
public:
    explicit Map(uint64_t size) : file_size(size) {}
    void add(uint32_t rva, uint32_t virtual_size, uint32_t file, uint32_t raw_size) {
        const uint64_t extent = std::max(virtual_size, raw_size);
        if (!extent) return;
        if (rva + extent > (uint64_t{1} << 32))
            throw std::runtime_error("PE section RVA overflow");
        if (raw_size && uint64_t(file) + raw_size > file_size)
            throw std::runtime_error("PE section raw extent exceeds file");
        ranges.push_back({rva, rva + extent, file, raw_size});
    }
    void seal() {
        std::sort(ranges.begin(), ranges.end(), [](auto a, auto b){ return a.rva < b.rva; });
        std::vector<Range> raw;
        for (size_t i = 0; i < ranges.size(); ++i) {
            if (i && ranges[i-1].end > ranges[i].rva)
                throw std::runtime_error("overlapping PE virtual mappings");
            if (ranges[i].size) raw.push_back(ranges[i]);
        }
        std::sort(raw.begin(), raw.end(), [](auto a, auto b){ return a.file < b.file; });
        for (size_t i = 1; i < raw.size(); ++i)
            if (raw[i-1].file + raw[i-1].size > raw[i].file)
                throw std::runtime_error("overlapping PE file mappings");
    }
    std::optional<Location> find(uint32_t rva) const {
        const auto pos = std::upper_bound(ranges.begin(), ranges.end(), rva,
            [](uint32_t key, const Range& row){return key < row.rva;});
        if (pos == ranges.begin()) return {};
        const auto& row = *(pos - 1);
        const uint64_t delta = rva - row.rva;
        if (delta >= row.size) return {};
        return Location{row.file + delta, row.size - delta};
    }
};
}
