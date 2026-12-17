// Standalone Ultra amalgamation; regenerate with build.py --only unrestricted.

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




#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct Pe {
    std::vector<uint8_t> bytes;
    uint64_t image_base = 0;
    pe_address::Map addresses{0};
    uint32_t export_dir_rva = 0, export_size = 0;

    uint16_t u16(size_t off) const { return uint16_t(bytes.at(off)) | (uint16_t(bytes.at(off + 1)) << 8); }
    uint32_t u32(size_t off) const {
        return uint32_t(bytes.at(off)) | (uint32_t(bytes.at(off + 1)) << 8) |
               (uint32_t(bytes.at(off + 2)) << 16) | (uint32_t(bytes.at(off + 3)) << 24);
    }
    uint64_t u64(size_t off) const {
        return uint64_t(u32(off)) | (uint64_t(u32(off + 4)) << 32);
    }
    bool read(const char* path, uint64_t limit) {
        std::ifstream in(path, std::ios::binary | std::ios::ate);
        if (!in) return false;
        const std::streamoff len = in.tellg();
        if (len < 0 || uint64_t(len) > limit || uint64_t(len) > bytes.max_size() ||
            len > std::numeric_limits<std::streamsize>::max()) return false;
        bytes.resize(size_t(len));
        if (!in.seekg(0) || !in.read(reinterpret_cast<char*>(bytes.data()),len)) return false;
        return parse(true);
    }
    bool parse(bool require_x64) {
        if (bytes.size() < 0x40 || bytes[0] != 'M' || bytes[1] != 'Z') return false;
        size_t pe = u32(0x3c);
        if (pe + 24 > bytes.size() || bytes[pe] != 'P' || bytes[pe + 1] != 'E') return false;
        size_t nsec = u16(pe + 6), opt_size = u16(pe + 20), opt = pe + 24;
        if (opt_size < 2 || opt + opt_size > bytes.size() || u32(pe) != 0x4550) return false;
        uint16_t magic = u16(opt);
        bool plus = magic == 0x20b;
        if ((magic != 0x10b && !plus) || (require_x64 && (!plus || u16(pe + 4) != 0x8664))) return false;
        const size_t dirs = plus ? 112 : 96;
        if (opt_size < dirs) throw std::runtime_error("truncated PE optional header");
        image_base = plus ? u64(opt + 24) : u32(opt + 28);
        size_t dd = opt + dirs;
        uint32_t ndd = u32(opt + (plus ? 108 : 92));
        if (ndd > 0 && opt_size >= dirs + 8) {
            export_dir_rva = u32(dd); export_size = u32(dd + 4);
        }
        size_t table = opt + opt_size;
        const auto header_size = u32(opt + 60);
        if (pe < 64 || nsec > 96 || table + nsec * 40 > header_size ||
            header_size > bytes.size() || ndd > (opt_size - dirs) / 8) return false;
        addresses = pe_address::Map(bytes.size());
        addresses.add(0, header_size, 0, header_size);
        for (size_t i = 0; i < nsec; ++i) {
            size_t at = table + i * 40;
            addresses.add(u32(at + 12), u32(at + 8), u32(at + 20), u32(at + 16));
        }
        addresses.seal();
        return true;
    }
    uint64_t map(uint32_t rva, uint64_t extent) const {
        const auto location = addresses.find(rva);
        if (!rva) throw std::runtime_error("missing PE metadata RVA");
        if (!location) throw std::runtime_error("unmapped PE metadata RVA");
        if (extent > location->available)
            throw std::runtime_error("PE metadata range exceeds file-backed mapping");
        return location->file;
    }
    uint32_t get32(uint64_t off) const { return u32(size_t(off)); }
    uint16_t get16(uint64_t off) const { return u16(size_t(off)); }
    std::optional<uint64_t> target_file(uint32_t rva) const {
        if (auto location = addresses.find(rva)) return location->file;
        return {};
    }
    pe_exports::Text ascii(uint32_t rva, uint64_t maximum) const {
        const auto offset = map(rva,1);
        const auto bound = std::min({addresses.find(rva)->available,maximum,uint64_t(1024)});
        std::string text;
        for (uint64_t i=0; i<bound; ++i) {
            const auto value = bytes[size_t(offset+i)];
            if (!value && !text.empty()) return {text,offset};
            if (!value) break;
            if (value>127) throw std::runtime_error("non-ASCII PE metadata string");
            text += char(value);
        }
        throw std::runtime_error("invalid or overlong PE string");
    }
    bool export_rva(const char* name, uint32_t& result) const {
        uint64_t offset=0;
        for (;;) {
            pe_exports::Page page;
            pe_exports::scan(*this,export_dir_rva,export_size,offset,256,page);
            for (const auto& record : page.records)
                if (record.name && record.name->text == name) {
                    if (record.forwarder) return false;
                    result = record.target_rva;
                    return true;
                }
            if (!page.next_offset) return false;
            offset = *page.next_offset;
        }
    }
    bool read_code(uint32_t rva, uint64_t& ip, std::vector<uint8_t>& code) const {
        const auto location = addresses.find(rva);
        if (!rva || !location || image_base > UINT64_MAX - rva) return false;
        ip = image_base + rva;
        code.assign(bytes.begin() + size_t(location->file),
                    bytes.begin() + size_t(location->file + location->available));
        return true;
    }
};

enum Mnem {
    M_MOV, M_LEA, M_XOR, M_TEST, M_CMP, M_ADD, M_SUB, M_INC, M_DEC, M_IMUL,
    M_AND, M_OR, M_SHL, M_SHR, M_SAR,
    M_JMP, M_JE, M_JNE, M_JL, M_JLE, M_JG, M_JGE, M_JA, M_JAE, M_JB, M_JBE,
    M_CMOVE, M_CMOVNE, M_CMOVL, M_CMOVLE, M_CMOVG, M_CMOVGE, M_RET, M_NOP
};

struct Operand {
    enum Kind { NONE, REG, IMM, MEM } kind = NONE;
    int reg = -1;
    uint32_t bits = 32;
    uint64_t imm = 0;
    bool has_base = false, has_index = false;
    int base = -1, index = -1, scale = 1;
    int64_t disp = 0;
};

struct Instr {
    uint64_t ip = 0;
    Mnem mnem = M_NOP;
    bool ignored_operand_size = false;
    int count = 0;
    Operand op[3];
};

struct Decoder {
    const std::vector<uint8_t>& code;
    size_t at = 0;
    uint64_t ip = 0;
    Decoder(const std::vector<uint8_t>& c, uint64_t start) : code(c), ip(start) {}
    bool avail(size_t n) const { return at + n <= code.size(); }
    uint8_t next() { return code[at++]; }
    uint32_t u32(size_t off) const {
        if (off + 4 > code.size()) return 0;
        return uint32_t(code[off]) | (uint32_t(code[off + 1]) << 8) |
               (uint32_t(code[off + 2]) << 16) | (uint32_t(code[off + 3]) << 24);
    }

    Operand reg_operand(int reg, uint32_t bits) const {
        Operand o; o.kind = Operand::REG; o.reg = reg; o.bits = bits; return o;
    }
    Operand imm_operand(uint64_t value) const {
        Operand o; o.kind = Operand::IMM; o.imm = value; return o;
    }
    bool decode_modrm(uint8_t rex_r, uint8_t rex_x, uint8_t rex_b, uint32_t bits,
                      Operand& rm, int& reg_field) {
        if (!avail(1)) return false;
        uint8_t modrm = next();
        int mod = (modrm >> 6) & 3;
        int reg = ((modrm >> 3) & 7) | (rex_r << 3);
        int r = (modrm & 7) | (rex_b << 3);
        reg_field = reg;
        if (mod == 3) {
            rm = reg_operand(r, bits);
            return true;
        }
        Operand m; m.kind = Operand::MEM; m.bits = bits;
        bool need_disp32 = false;
        int base = r, index = -1, scale = 1;
        bool has_index = false, has_base = true;
        if ((modrm & 7) == 4) {
            if (!avail(1)) return false;
            uint8_t sib = next();
            scale = 1 << (sib >> 6);
            int idx = ((sib >> 3) & 7) | (rex_x << 3);
            int bas = (sib & 7) | (rex_b << 3);
            if (idx != 4) { index = idx; has_index = true; }
            base = bas;
            if ((sib & 7) == 5 && mod == 0) { has_base = false; need_disp32 = true; }
        } else if ((modrm & 7) == 5 && mod == 0) {
            has_base = false; need_disp32 = true;
        }
        if (mod == 1) {
            if (!avail(1)) return false;
            m.disp = int8_t(next());
        } else if (mod == 2 || need_disp32) {
            if (!avail(4)) return false;
            m.disp = int32_t(u32(at)); at += 4;
        }
        m.has_base = has_base; m.base = base;
        m.has_index = has_index; m.index = index; m.scale = scale;
        rm = m;
        return true;
    }

    bool decode_one(Instr& out, bool& stop) {
        stop = false;
        out = Instr{}; out.ip = ip;
        if (!avail(1)) return false;
        // ENDBR64 is a control-flow marker at function entry. Keep its
        // address in the stream without introducing an arithmetic effect.
        if (avail(4) && u32(at) == 0xfa1e0ff3u) {
            at += 4;
            ip += 4;
            out.mnem = M_NOP;
            return true;
        }
        size_t start = at;
        uint8_t rex_w = 0, rex_r = 0, rex_x = 0, rex_b = 0;
        bool operand16 = false;
        uint8_t b = next();
        for (;;) {
            if (b == 0x66) {
                operand16 = true;
                if (!avail(1)) return false;
                b = next();
                continue;
            }
            if (b >= 0x40 && b <= 0x4f) {
                rex_w = (b >> 3) & 1; rex_r = (b >> 2) & 1; rex_x = (b >> 1) & 1; rex_b = b & 1;
                if (!avail(1)) return false;
                b = next();
                continue;
            }
            break;
        }
        out.ignored_operand_size=operand16;
        uint32_t width = rex_w ? 64 : 32;
        auto fail = [&]() { at = start; return false; };
        if (b == 0xcc) { stop = true; ++ip; return false; }
        if (b == 0xc3) { out.mnem = M_RET; out.count = 0; ++ip; return true; }
        if (b == 0x90) { out.mnem = M_NOP; out.count = 0; ++ip; return true; }
        if (b >= 0x70 && b <= 0x7f) {
            if (!avail(1)) return fail();
            int8_t rel = int8_t(next());
            switch (b) {
            case 0x74: out.mnem = M_JE; break;
            case 0x75: out.mnem = M_JNE; break;
            case 0x7c: out.mnem = M_JL; break;
            case 0x7d: out.mnem = M_JGE; break;
            case 0x7e: out.mnem = M_JLE; break;
            case 0x7f: out.mnem = M_JG; break;
            case 0x72: out.mnem = M_JB; break;
            case 0x73: out.mnem = M_JAE; break;
            case 0x76: out.mnem = M_JBE; break;
            case 0x77: out.mnem = M_JA; break;
            default: return fail();
            }
            out.count = 1; out.op[0] = imm_operand(out.ip + 2 + uint64_t(int64_t(rel)));
            ip += at - start;
            return true;
        }
        if (b == 0xeb) {
            if (!avail(1)) return fail();
            int8_t rel = int8_t(next());
            out.mnem = M_JMP; out.count = 1; out.op[0] = imm_operand(ip + 2 + uint64_t(int64_t(rel)));
            ip += 2; return true;
        }
        if (b == 0x0f) {
            if (!avail(1)) return fail();
            uint8_t op = next();
            if (op == 0x1f) {
                Operand rm; int reg;
                uint32_t dummy = rex_w ? 64 : 32;
                if (!decode_modrm(rex_r, rex_x, rex_b, dummy, rm, reg)) return fail();
                out.mnem = M_NOP; out.count = 0;
                ip += at - start; return true;
            }
            if (op >= 0x40 && op <= 0x4f) {
                int cond = op & 0x0f;
                uint32_t dummy;
                Operand rm; int reg;
                if (!decode_modrm(rex_r, rex_x, rex_b, width, rm, reg)) return fail();
                out.count = 2; out.op[0] = reg_operand(reg, width); out.op[1] = rm;
                switch (cond) {
                case 4: out.mnem = M_CMOVE; break;
                case 5: out.mnem = M_CMOVNE; break;
                case 0xc: out.mnem = M_CMOVL; break;
                case 0xd: out.mnem = M_CMOVGE; break;
                case 0xe: out.mnem = M_CMOVLE; break;
                case 0xf: out.mnem = M_CMOVG; break;
                default: return fail();
                }
                (void)dummy;
                ip += at - start; return true;
            }
            return fail();
        }
        if (b == 0xc1 || b == 0xd1 || b == 0xd3) {
            Operand rm; int ext;
            if (operand16 || !decode_modrm(rex_r,rex_x,rex_b,width,rm,ext) || rm.kind!=Operand::REG)
                return fail();
            ext &= 7;
            if (ext==4) out.mnem=M_SHL;
            else if (ext==5) out.mnem=M_SHR;
            else if (ext==7) out.mnem=M_SAR;
            else return fail();
            Operand count=imm_operand(1);
            if (b==0xc1) {
                if (!avail(1)) return fail();
                count=imm_operand(next());
            } else if (b==0xd3) {
                // Only low five/six bits of CL are consumed, so reading ECX
                // before masking reproduces exactly the architected count.
                count=reg_operand(1,32);
            }
            out.count=2; out.op[0]=rm; out.op[1]=count;
            ip+=at-start; return true;
        }
        if (b==0x21 || b==0x23 || b==0x09 || b==0x0b) {
            Operand rm; int reg;
            if (operand16 || !decode_modrm(rex_r,rex_x,rex_b,width,rm,reg) || rm.kind!=Operand::REG)
                return fail();
            const auto other=reg_operand(reg,width);
            const bool reg_first=b==0x23 || b==0x0b;
            out.mnem=(b==0x21 || b==0x23) ? M_AND : M_OR;
            out.count=2;
            out.op[0]=reg_first ? other : rm;
            out.op[1]=reg_first ? rm : other;
            ip+=at-start; return true;
        }
        if (b==0x25 || b==0x0d) {
            if (operand16 || !avail(4)) return fail();
            const uint64_t value=uint64_t(int64_t(int32_t(u32(at))));
            at+=4;
            out.mnem=b==0x25 ? M_AND : M_OR;
            out.count=2;
            out.op[0]=reg_operand(0,width);
            out.op[1]=imm_operand(value);
            ip+=at-start; return true;
        }
        if (b == 0x8d) {
            Operand rm; int reg;
            if (!decode_modrm(rex_r, rex_x, rex_b, width, rm, reg) || rm.kind != Operand::MEM) return fail();
            out.mnem = M_LEA; out.count = 2; out.op[0] = reg_operand(reg, width); out.op[1] = rm;
            ip += at - start; return true;
        }
        if (b == 0x01 || b == 0x29 || b == 0x85 || b == 0x89 || b == 0x8b || b == 0x2b || b == 0x03 ||
            b == 0x31 || b == 0x33 || b == 0x3b) {
            Operand rm; int reg;
            if (!decode_modrm(rex_r, rex_x, rex_b, width, rm, reg)) return fail();
            switch (b) {
            case 0x01: case 0x29:
                if (rm.kind != Operand::REG) return fail();
                out.mnem = b == 0x01 ? M_ADD : M_SUB;
                out.op[0] = rm; out.op[1] = reg_operand(reg, width); break;
            case 0x85: out.mnem = M_TEST; out.op[0] = rm; out.op[1] = reg_operand(reg, width); break;
            case 0x89: out.mnem = M_MOV; out.op[0] = rm; out.op[1] = reg_operand(reg, width); break;
            case 0x8b: out.mnem = M_MOV; out.op[0] = reg_operand(reg, width); out.op[1] = rm; break;
            case 0x2b: out.mnem = M_SUB; out.op[0] = reg_operand(reg, width); out.op[1] = rm; break;
            case 0x03: out.mnem = M_ADD; out.op[0] = reg_operand(reg, width); out.op[1] = rm; break;
            case 0x31:
                // Same pinned lift_binary XOR semantics, reversed encoding:
                // ModRM r/m is the destination. Keep the new path register-only.
                if (operand16 || rm.kind!=Operand::REG) return fail();
                out.mnem=M_XOR; out.op[0]=rm; out.op[1]=reg_operand(reg,width); break;
            case 0x33: out.mnem = M_XOR; out.op[0] = reg_operand(reg, width); out.op[1] = rm; break;
            case 0x3b: out.mnem = M_CMP; out.op[0] = reg_operand(reg, width); out.op[1] = rm; break;
            }
            out.count = 2; ip += at - start; return true;
        }
        if (b == 0x69) {
            Operand rm; int reg;
            if (!decode_modrm(rex_r, rex_x, rex_b, width, rm, reg)) return fail();
            if (!avail(4)) return fail();
            uint32_t imm = u32(at); at += 4;
            out.mnem = M_IMUL; out.count = 3;
            out.op[0] = reg_operand(reg, width); out.op[1] = rm; out.op[2] = imm_operand(imm);
            ip += at - start; return true;
        }
        if (b == 0x83 || b == 0x81) {
            Operand rm; int reg;
            if (!decode_modrm(rex_r, rex_x, rex_b, width, rm, reg)) return fail();
            uint64_t imm;
            if (b == 0x83) {
                if (!avail(1)) return fail();
                imm = uint64_t(int64_t(int8_t(next())));
            } else {
                if (!avail(4)) return fail();
                uint32_t v = u32(at); at += 4;
                imm = uint64_t(int64_t(int32_t(v)));
            }
            int ext = reg & 7;
            if (ext == 0) out.mnem = M_ADD;
            else if (ext == 5) out.mnem = M_SUB;
            else if (ext == 7) out.mnem = M_CMP;
            else if (!operand16 && rm.kind==Operand::REG && (ext==1 || ext==4))
                out.mnem=ext==1 ? M_OR : M_AND;
            else return fail();
            out.count = 2; out.op[0] = rm; out.op[1] = imm_operand(imm);
            ip += at - start; return true;
        }
        if (b == 0xff) {
            Operand rm; int reg;
            if (!decode_modrm(rex_r, rex_x, rex_b, width, rm, reg)) return fail();
            int ext = reg & 7;
            if (ext == 0) out.mnem = M_INC;
            else if (ext == 1) out.mnem = M_DEC;
            else return fail();
            out.count = 1; out.op[0] = rm;
            ip += at - start; return true;
        }
        if (b >= 0xb8 && b <= 0xbf) {
            if (!avail(4)) return fail();
            int reg = (b - 0xb8) | (rex_b << 3);
            uint32_t imm = u32(at); at += 4;
            out.mnem = M_MOV; out.count = 2; out.op[0] = reg_operand(reg, width); out.op[1] = imm_operand(imm);
            ip += at - start; return true;
        }
        return fail();
    }
};

static const char* const REG_NAMES[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
};

struct Flags {
    enum Kind { NONE, ZERO, TEST, COMPARE } kind = NONE;
    int reg = -1; uint32_t bits = 32;
    std::string expr, left, right;
};

std::string reg_expr(const Operand& o) {
    std::string name = REG_NAMES[o.reg];
    return o.bits == 64 ? name : "(uint32_t)" + name;
}
std::string set_reg(const Operand& o, const std::string& expr) {
    std::string name = REG_NAMES[o.reg];
    if (o.bits == 64) return name + " = " + expr + ";";
    return name + " = (uint64_t)(uint32_t)(" + expr + ");";
}
std::string mem_addr(const Operand& m) {
    std::vector<std::string> terms;
    if (m.has_base) terms.push_back(std::string("(uint64_t)") + REG_NAMES[m.base]);
    if (m.has_index) terms.push_back(std::string("(uint64_t)") + REG_NAMES[m.index] + " * " + std::to_string(m.scale) + "ULL");
    if (m.disp != 0) terms.push_back(std::to_string(uint64_t(m.disp)) + "ULL");
    if (terms.empty()) terms.push_back("0ULL");
    std::string out = "(";
    for (size_t i = 0; i < terms.size(); ++i) { if (i) out += " + "; out += terms[i]; }
    return out + ")";
}
std::string operand_expr(const Operand& o) {
    if (o.kind == Operand::REG) return reg_expr(o);
    if (o.kind == Operand::IMM) {
        std::ostringstream s; s << "0x" << std::hex << o.imm << "ULL"; return s.str();
    }
    if (o.kind == Operand::MEM) {
        const char* ty = o.bits == 64 ? "uint64_t" : o.bits == 16 ? "uint16_t" : o.bits == 8 ? "uint8_t" : "uint32_t";
        return "(*(const " + std::string(ty) + " *)(uintptr_t)" + mem_addr(o) + ")";
    }
    return "0";
}
std::string signed_cast(const std::string& v, uint32_t bits) {
    return (bits == 64 ? "(int64_t)(" : "(int32_t)(") + v + ")";
}
bool condition(const Flags& f, Mnem m, std::string& out) {
    const char* kind = "";
    switch (m) {
    case M_JE: kind = "eq"; break; case M_JNE: kind = "ne"; break;
    case M_JL: kind = "l"; break; case M_JLE: kind = "le"; break;
    case M_JG: kind = "g"; break; case M_JGE: kind = "ge"; break;
    case M_JA: kind = "a"; break; case M_JAE: kind = "ae"; break;
    case M_JB: kind = "b"; break; case M_JBE: kind = "be"; break;
    case M_CMOVE: kind = "eq"; break; case M_CMOVNE: kind = "ne"; break;
    case M_CMOVL: kind = "l"; break; case M_CMOVLE: kind = "le"; break;
    case M_CMOVG: kind = "g"; break; case M_CMOVGE: kind = "ge"; break;
    default: return false;
    }
    std::string k = kind;
    if (f.kind == Flags::NONE) return false;
    if (f.kind == Flags::ZERO) {
        std::string v = f.bits == 64 ? REG_NAMES[f.reg] : std::string("(uint32_t)") + REG_NAMES[f.reg];
        if (k == "eq") out = "(" + v + " == 0)";
        else if (k == "ne") out = "(" + v + " != 0)";
        else return false;
        return true;
    }
    if (f.kind == Flags::TEST) {
        if (k == "eq") out = "((" + f.expr + ") == 0)";
        else if (k == "ne") out = "((" + f.expr + ") != 0)";
        else return false;
        return true;
    }
    if (k == "eq") out = "(" + f.left + " == " + f.right + ")";
    else if (k == "ne") out = "(" + f.left + " != " + f.right + ")";
    else if (k == "l") out = "(" + signed_cast(f.left, f.bits) + " < " + signed_cast(f.right, f.bits) + ")";
    else if (k == "le") out = "(" + signed_cast(f.left, f.bits) + " <= " + signed_cast(f.right, f.bits) + ")";
    else if (k == "g") out = "(" + signed_cast(f.left, f.bits) + " > " + signed_cast(f.right, f.bits) + ")";
    else if (k == "ge") out = "(" + signed_cast(f.left, f.bits) + " >= " + signed_cast(f.right, f.bits) + ")";
    else if (k == "a") out = "(" + f.left + " > " + f.right + ")";
    else if (k == "ae") out = "(" + f.left + " >= " + f.right + ")";
    else if (k == "b") out = "(" + f.left + " < " + f.right + ")";
    else if (k == "be") out = "(" + f.left + " <= " + f.right + ")";
    else return false;
    return true;
}

// Bounded forward CFG for the width-aware bit-operation subset.  A
// join receives the intersection of known incoming registers and flag
// validity, while the generated C preserves the path's actual ZF value.
// The pinned FlagRule::X86Shift preserves flags when the masked count is 0.
bool prove_zero_flow(const std::vector<Instr>& insns) {
    struct State { bool reached=false,zero=false; unsigned regs=0; };
    std::vector<State> before(insns.size());
    before[0]={true,false,(1u<<1)|(1u<<2)|(1u<<8)|(1u<<9)};
    auto merge=[&](size_t at,State incoming) {
        if (!before[at].reached) before[at]=incoming;
        else {
            before[at].zero&=incoming.zero;
            before[at].regs&=incoming.regs;
        }
    };
    auto initialized=[](State state,const Operand& operand) {
        return operand.kind==Operand::IMM ||
            (operand.kind==Operand::REG && (state.regs&(1u<<operand.reg)));
    };
    for (size_t i=0;i<insns.size();++i) {
        const auto& in=insns[i];
        if (in.ignored_operand_size && in.mnem!=M_NOP) return false;
        const bool branch=in.mnem>=M_JMP && in.mnem<=M_JBE;
        size_t target=0;
        if (branch) {
            auto pos=std::lower_bound(insns.cbegin(),insns.cend(),in.op[0].imm,
                                     [](const Instr& row,uint64_t pc){return row.ip<pc;});
            if (pos==insns.cend() || pos->ip!=in.op[0].imm) return false;
            target=size_t(pos-insns.cbegin());
            if (target<=i) return false;
        }
        if (!before[i].reached) return false;
        auto state=before[i];
        const auto& a=in.op[0];const auto& b=in.op[1];
        auto set=[&] {
            if (a.kind!=Operand::REG || (a.bits!=32 && a.bits!=64)) return false;
            // This scalar lane excludes stack and frame storage.
            if (a.reg==4 || a.reg==5) return false;
            state.regs|=1u<<a.reg;
            return true;
        };
        auto ready=[&](const Operand& x){return initialized(state,x);};
        switch(in.mnem) {
        case M_RET: if (!(state.regs&1u)) return false; continue;
        case M_NOP: break;
        case M_JMP: break;
        case M_JE: case M_JNE: if (!state.zero) return false; break;
        case M_CMOVE: case M_CMOVNE:
            if (!state.zero || a.kind!=Operand::REG || b.kind!=Operand::REG ||
                !ready(a) || !ready(b) || !set()) return false;
            break;
        case M_MOV:
            if (!ready(b) || !set()) return false;
            break;
        case M_LEA:
            if (b.kind!=Operand::MEM || !b.has_base || !(state.regs&(1u<<b.base)) ||
                (b.has_index && !(state.regs&(1u<<b.index))) || !set()) return false;
            break;
        case M_TEST: case M_CMP:
            if (!ready(a) || !ready(b)) return false;
            state.zero=true;
            break;
        case M_XOR:
            if (a.kind==Operand::REG && b.kind==Operand::REG && a.reg==b.reg) {
                if (!set()) return false;
                state.zero=true;
                break;
            }
            [[fallthrough]];
        case M_ADD: case M_SUB: case M_AND: case M_OR:
            if (!ready(a) || !ready(b) || !set()) return false;
            state.zero=true;
            break;
        case M_INC: case M_DEC:
            if (!ready(a) || !set()) return false;
            state.zero=true;
            break;
        case M_SHL: case M_SHR: case M_SAR:
            if (!ready(a) || !ready(b) || !set()) return false;
            if (b.kind==Operand::IMM && (b.imm&(a.bits-1))) state.zero=true;
            break;
        default:return false;
        }
        if (branch) merge(target,state);
        if (in.mnem!=M_JMP) {
            if (i+1==insns.size()) return false;
            merge(i+1,state);
        }
    }
    return true;
}

bool compile_function(const char* name, const std::vector<uint8_t>& code, uint64_t ip, std::string& result) {
    Decoder dec(code, ip);
    std::vector<Instr> insns;
    uint64_t last_target = ip;
    while (dec.at < code.size()) {
        Instr ins; bool stop = false;
        if (!dec.decode_one(ins, stop)) return false;
        if (ins.mnem >= M_JMP && ins.mnem <= M_JBE && ins.op[0].imm > last_target)
            last_target = ins.op[0].imm;
        insns.push_back(ins);
        if (insns.size() > 100000) return false;
        if (ins.mnem == M_RET && ins.ip >= last_target) break;
    }
    if (insns.empty() || insns.back().mnem != M_RET || insns.back().ip < last_target) return false;
    bool typed_bits=false, control=false;
    for (const auto& ins:insns) {
        if (ins.mnem>=M_AND && ins.mnem<=M_SAR) typed_bits=true;
        if (ins.mnem>=M_JMP && ins.mnem!=M_NOP && ins.mnem!=M_RET) control=true;
    }
    const bool modeled_join=typed_bits && control;
    if (modeled_join && !prove_zero_flow(insns)) return false;
    std::vector<uint64_t> targets;
    for (const auto& ins : insns) {
        if (ins.mnem == M_JMP || (ins.mnem >= M_JE && ins.mnem <= M_JBE)) {
            targets.push_back(ins.op[0].imm);
        }
    }
    std::ostringstream out;
    out << "uint64_t " << name << "(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9) {\n";
    out << "    uint64_t rax = 0, rbx = 0, rsi = 0, rdi = 0, rbp = 0, rsp = 0;\n";
    out << "    uint64_t r10 = 0, r11 = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0;\n";
    Flags flags;
    if (modeled_join) out<<"    uint32_t zf = 0;\n";
    for (const auto& ins : insns) {
        bool is_target = false;
        for (uint64_t t : targets) if (t == ins.ip) { is_target = true; break; }
        if (is_target) { out << "L_" << std::hex << ins.ip << std::dec << ":\n"; }
        auto op = [&](int i) { return ins.op[i]; };
        auto update_zero=[&](const Operand& d) {
            if (modeled_join) out<<"    zf = ("<<reg_expr(d)<<" == 0);\n";
        };
        switch (ins.mnem) {
        case M_NOP: break;
        case M_RET: out << "    return rax;\n"; break;
        case M_MOV: {
            const Operand& d = op(0); const Operand& s = op(1);
            if (d.kind == Operand::REG) {
                std::string expr = operand_expr(s);
                if (d.bits == 32) expr = "(uint32_t)(" + expr + ")";
                out << "    " << set_reg(d, expr) << "\n";
            } else if (d.kind == Operand::MEM) {
                const char* ty = d.bits == 64 ? "uint64_t" : d.bits == 16 ? "uint16_t" : d.bits == 8 ? "uint8_t" : "uint32_t";
                out << "    *(" << ty << " *)(uintptr_t)(" << mem_addr(d) << ") = (" << ty << ")(" << operand_expr(s) << ");\n";
            } else return false;
            break;
        }
        case M_LEA: {
            const Operand& d = op(0);
            std::string expr = mem_addr(op(1));
            if (d.bits == 32) expr = "(uint32_t)" + expr;
            out << "    " << set_reg(d, expr) << "\n";
            break;
        }
        case M_XOR: {
            const Operand& d = op(0);
            std::string left = reg_expr(d), right = operand_expr(op(1));
            std::string expr = d.bits == 32 ? "(uint32_t)((uint32_t)(" + left + ") ^ (uint32_t)(" + right + "))" : "(" + left + " ^ " + right + ")";
            out << "    " << set_reg(d, expr) << "\n";
            update_zero(d);
            flags = Flags{}; flags.kind = Flags::ZERO; flags.reg = d.reg; flags.bits = d.bits;
            break;
        }
        case M_AND: case M_OR: {
            const Operand& d=op(0);
            const std::string type=d.bits==64 ? "uint64_t" : "uint32_t";
            const std::string sign=ins.mnem==M_AND ? "&" : "|";
            const std::string expr="("+type+")(("+type+")("+reg_expr(d)+") "+sign+
                                   " ("+type+")("+operand_expr(op(1))+"))";
            out<<"    "<<set_reg(d,expr)<<"\n";
            update_zero(d);
            flags=Flags{};
            break;
        }
        case M_SHL: case M_SHR: case M_SAR: {
            const Operand& d=op(0);
            const std::string type=d.bits==64 ? "uint64_t" : "uint32_t";
            const std::string mask=d.bits==64 ? "63u" : "31u";
            const std::string value="(("+type+")("+reg_expr(d)+"))";
            const std::string raw_count="((uint32_t)("+operand_expr(op(1))+") & "+mask+")";
            if (modeled_join) out<<"    { uint32_t shift_count = "<<raw_count<<";\n";
            const std::string count=modeled_join ? "shift_count" : raw_count;
            std::string expr="("+value+(ins.mnem==M_SHL ? " << " : " >> ")+count+")";
            if (ins.mnem==M_SAR) {
                const std::string all="(("+type+")"+(d.bits==64 ? "0xffffffffffffffffULL" : "0xffffffffu")+")";
                const std::string high="("+value+" >> "+mask+")";
                expr="("+expr+" | ((("+type+")0 - "+high+") & ("+all+" ^ ("+all+" >> "+count+"))))";
            }
            out<<"    "<<set_reg(d,"("+type+")("+expr+")")<<"\n";
            if (modeled_join) out<<"    if (shift_count != 0) zf = ("<<reg_expr(d)<<" == 0); }\n";
            flags=Flags{};
            break;
        }
        case M_TEST: case M_CMP: {
            std::string left = operand_expr(op(0)), right = operand_expr(op(1));
            uint32_t bits = op(0).bits;
            if (modeled_join) {
                const std::string type=bits==64 ? "uint64_t" : "uint32_t";
                const std::string l="(("+type+")("+left+"))",r="(("+type+")("+right+"))";
                out<<"    zf = ("<<l<<(ins.mnem==M_TEST ? " & " : " == ")<<r<<")"<<
                    (ins.mnem==M_TEST ? " == 0;\n" : ";\n");
            }
            flags = Flags{};
            if (ins.mnem == M_TEST) {
                flags.kind = Flags::TEST; flags.expr = "(" + left + ") & (" + right + ")"; flags.bits = bits;
            } else {
                flags.kind = Flags::COMPARE; flags.left = left; flags.right = right; flags.bits = bits;
            }
            break;
        }
        case M_ADD: case M_SUB: {
            const Operand& d = op(0);
            std::string left = reg_expr(d), right = operand_expr(op(1));
            std::string sign = ins.mnem == M_ADD ? "+" : "-";
            std::string expr = d.bits == 32
                ? "(uint32_t)((uint32_t)(" + left + ") " + sign + " (uint32_t)(" + right + "))"
                : "(" + left + " " + sign + " " + right + ")";
            out << "    " << set_reg(d, expr) << "\n";
            update_zero(d);
            flags = Flags{}; flags.kind = Flags::ZERO; flags.reg = d.reg; flags.bits = d.bits;
            break;
        }
        case M_INC: case M_DEC: {
            const Operand& d = op(0);
            std::string left = reg_expr(d);
            std::string sign = ins.mnem == M_INC ? "+" : "-";
            std::string expr = d.bits == 32
                ? "(uint32_t)((uint32_t)(" + left + ") " + sign + " 1u)"
                : "(" + left + " " + sign + " 1ULL)";
            out << "    " << set_reg(d, expr) << "\n";
            update_zero(d);
            flags = Flags{}; flags.kind = Flags::ZERO; flags.reg = d.reg; flags.bits = d.bits;
            break;
        }
        case M_IMUL: {
            const Operand& d = op(0);
            std::string left = operand_expr(op(1)), right = operand_expr(op(2));
            std::string expr = d.bits == 32
                ? "(uint32_t)((uint32_t)(" + left + ") * (uint32_t)(" + right + "))"
                : "(" + left + " * " + right + ")";
            out << "    " << set_reg(d, expr) << "\n";
            break;
        }
        case M_JMP:
            out << "    goto L_" << std::hex << op(0).imm << std::dec << ";\n";
            break;
        case M_JE: case M_JNE: case M_JL: case M_JLE: case M_JG: case M_JGE:
        case M_JA: case M_JAE: case M_JB: case M_JBE: {
            std::string cond;
            if (modeled_join) {
                cond=(ins.mnem==M_JE || ins.mnem==M_CMOVE) ? "zf" : "!zf";
            } else if (!condition(flags, ins.mnem, cond)) return false;
            out << "    if (" << cond << ") goto L_" << std::hex << op(0).imm << std::dec << ";\n";
            break;
        }
        case M_CMOVE: case M_CMOVNE: case M_CMOVL: case M_CMOVLE: case M_CMOVG: case M_CMOVGE: {
            std::string cond;
            if (modeled_join) {
                cond=ins.mnem==M_CMOVE ? "zf" : "!zf";
            } else if (!condition(flags, ins.mnem, cond)) return false;
            const Operand& d = op(0);
            std::string expr = operand_expr(op(1));
            if (d.bits == 32) expr = "(uint32_t)(" + expr + ")";
            out << "    if (" << cond << ") { " << set_reg(d, expr) << " }";
            if (modeled_join && d.bits==32)
                out<<" else { "<<set_reg(d,"(uint32_t)("+std::string(REG_NAMES[d.reg])+")")<<" }";
            out<<"\n";
            break;
        }
        }
    }
    out << "}\n";
    result = out.str();
    return true;
}

} // namespace

int subnano_cpp_decompile(const char* path, const char* function, char* out, std::size_t cap) try {
    if (!path || !function || !out || cap == 0) return -1;
    Pe pe;
    if (!pe.read(path, 64ULL << 20)) return -1;
    uint32_t rva = 0;
    if (!pe.export_rva(function, rva)) return -1;
    uint64_t ip = 0;
    std::vector<uint8_t> code;
    if (!pe.read_code(rva, ip, code)) return -1;
    std::string text;
    if (!compile_function(function, code, ip, text)) return -1;
    if (text.size() + 1 > cap) return -1;
    std::memcpy(out, text.data(), text.size());
    out[text.size()] = '\0';
    return int(text.size());
} catch (const std::exception&) { return -1; }


bool subnano_cpp_list_named_exports(const char* path, std::string& result) {
    Pe pe;
    std::ostringstream out;
    if (!pe.read(path, 64ULL << 20)) return false;
    uint64_t offset = 0;
    for (;;) {
        pe_exports::Page page;
        pe_exports::scan(pe, pe.export_dir_rva, pe.export_size, offset, 256, page);
        for (const auto& record : page.records) {
            if (!record.name) continue;
            if (record.name->text.find_first_not_of(
                " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~")
                != std::string::npos) return false;
            out << record.name->text << '\n';
        }
        if (!page.next_offset) break;
        offset = *page.next_offset;
    }
    result = out.str();
    return true;
}

#ifdef SUBNANO_TEST_VERIFIED_EXPORT
#include "pe_verified_export.hpp"
#include "pe_export_json.hpp"
std::string pe_verified_export(snapshot::VerifiedBytes&& verified, uint64_t offset, size_t limit) {
    if (!limit || limit > 256) throw std::invalid_argument("PE page limit must be in 1..=256");
    Pe pe;
    pe.bytes=std::move(verified).take();
    pe_exports::Page page;
    std::string_view status="complete";
    try {
        if (!pe.parse(false)) {
            status="unsupported";
            page.diagnostic="expected a PE32 or PE32+ image";
        } else {
            pe_exports::scan(pe,pe.export_dir_rva,pe.export_size,offset,limit,page);
            if (!page.diagnostic.empty()) status="partial";
        }
    } catch (const std::runtime_error& e) {
        status=page.records.empty() ? "malformed" : "partial";
        page.diagnostic=e.what();
        page.next_offset.reset();
    }
    return pe_exports::json(page,offset,limit,status);
}

#endif

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#ifdef SUBNANO_TEST_MACHO_ROUTE
int ultra_macho_test_route(int argc, char** argv);
#endif
int main(int argc, char** argv) {
#ifdef SUBNANO_TEST_MACHO_ROUTE
    if (const int routed = ultra_macho_test_route(argc, argv); routed >= 0) return routed;
#endif
    if (argc < 4 || std::strcmp(argv[1], "decompile") != 0) {
        if (argc >= 2 && (std::strcmp(argv[1], "--help") == 0 || std::strcmp(argv[1], "-h") == 0)) {
            std::printf("Usage: subnano-unrestricted decompile <PE> <FUNCTION> [--text] [options]\n");
            return 0;
        }
        std::fprintf(stderr, "usage: subnano-unrestricted decompile <PE> <FUNCTION>\n");
        return 1;
    }
    std::vector<char> buffer(1 << 20);
    int length = subnano_cpp_decompile(argv[2], argv[3], buffer.data(), buffer.size());
    if (length < 0) {
        std::fprintf(stderr, "subnano-unrestricted: could not decompile %s\n", argv[3]);
        return 1;
    }
    std::fwrite(buffer.data(), 1, size_t(length), stdout);
    return 0;
}
