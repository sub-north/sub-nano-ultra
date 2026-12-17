#pragma once
#include <cstdint>
#include <istream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Content identity portion of Zword 040294e src/store.rs
// (validate_binary_id/open_snapshot_with_max_bytes). Platform-safe directory
// resolution and the native digest backend are separate dependencies.
namespace snapshot {
class Id {
    std::string value;
 public:
    const std::string& hex() const { return value; }
    static Id parse(std::string_view candidate) {
        if (candidate.size()!=64)
            throw std::invalid_argument("binary_id must be a 64-character lowercase hexadecimal SHA-256 digest");
        for (char c : candidate)
            if (!(c>='0' && c<='9') && !(c>='a' && c<='f'))
                throw std::invalid_argument("binary_id must be a 64-character lowercase hexadecimal SHA-256 digest");
        return Id{std::string(candidate)};
    }
private:
    explicit Id(std::string id) : value(std::move(id)) {}
};
class VerifiedBytes {
    std::vector<uint8_t> data;
    explicit VerifiedBytes(std::vector<uint8_t>&& verified) : data(std::move(verified)) {}
public:
    const std::vector<uint8_t>& bytes() const { return data; }
    std::vector<uint8_t> take() && { return std::move(data); }
    // Hash is a trusted SHA-256 provider returning lowercase hex. Read and
    // check the exact content returned to consumers, never reopen a path
    // after verifying the old handle.
    template<class Hash>
    static VerifiedBytes load(std::istream& input, const Id& id,
                              uint64_t max_size, Hash&& sha256) {
        const auto& expected = id.hex();
        std::vector<uint8_t> bytes;
        char block[65536];
        while (input.read(block,sizeof block) || input.gcount()) {
            const auto count = static_cast<size_t>(input.gcount());
            if (count > max_size-bytes.size() || count > bytes.max_size()-bytes.size())
                throw std::runtime_error("snapshot exceeds input size limit");
            for (size_t i=0;i<count;++i) bytes.push_back(static_cast<uint8_t>(block[i]));
        }
        if (input.bad() || !input.eof()) throw std::runtime_error("snapshot read failed");
        if (sha256(bytes) != expected)
            throw std::runtime_error("no verified input snapshot for " + expected);
        return VerifiedBytes(std::move(bytes));
    }
};
}
