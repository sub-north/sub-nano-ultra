#pragma once
#include "pe_exports.hpp"
#include "zip_listing.hpp"
#include <sstream>

namespace pe_exports {
inline std::string json(const Page& page, uint64_t offset, size_t limit,
                        std::string_view status) {
    auto number=[](std::optional<uint64_t> value) {
        return value ? std::to_string(*value) : "null";
    };
    auto text=[](const std::optional<Text>& value) {
        return value ? "{\"text\":" + listing::json_string(value->text)
                     + ",\"file_offset\":" + std::to_string(value->file_offset) + "}" : "null";
    };
    std::ostringstream out;
    out << "{\"status\":" << listing::json_string(status)
        << ",\"offset\":" << offset << ",\"limit\":" << limit
        << ",\"next_offset\":" << number(page.next_offset) << ",\"records\":[";
    bool comma=false;
    for (const auto& r : page.records) {
        if (comma) out << ',';
        comma=true;
        out << "{\"directory_file_offset\":" << r.directory_file_offset
            << ",\"ordinal\":" << r.ordinal
            << ",\"address_table_file_offset\":" << r.address_table_file_offset
            << ",\"name_pointer_file_offset\":" << number(r.name_pointer_file_offset)
            << ",\"name_ordinal_file_offset\":" << number(r.name_ordinal_file_offset)
            << ",\"name\":" << text(r.name)
            << ",\"target_rva\":" << r.target_rva
            << ",\"target_file_offset\":" << number(r.target_file_offset)
            << ",\"forwarder\":" << text(r.forwarder) << '}';
    }
    out << "],\"diagnostic\":" << (page.diagnostic.empty() ? "null" : listing::json_string(page.diagnostic))
        << "}\n";
    return out.str();
}
}
