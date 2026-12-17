// Standalone Ultra amalgamation; regenerate with build.py --only unrestricted.


#include <algorithm>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct Section { uint32_t va, vsize, rsize, roff; };

struct Pe {
    std::vector<uint8_t> bytes;
    uint64_t image_base = 0;
    std::vector<Section> sections;
    bool has_exports = false;
    uint32_t export_dir_rva = 0, export_size = 0;

    uint16_t u16(size_t off) const { return uint16_t(bytes.at(off)) | (uint16_t(bytes.at(off + 1)) << 8); }
    uint32_t u32(size_t off) const {
        return uint32_t(bytes.at(off)) | (uint32_t(bytes.at(off + 1)) << 8) |
               (uint32_t(bytes.at(off + 2)) << 16) | (uint32_t(bytes.at(off + 3)) << 24);
    }
    uint64_t u64(size_t off) const {
        return uint64_t(u32(off)) | (uint64_t(u32(off + 4)) << 32);
    }
    bool read(const char* path) {
        std::ifstream in(path, std::ios::binary);
        if (!in) return false;
        bytes.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        if (bytes.size() < 0x40 || bytes[0] != 'M' || bytes[1] != 'Z') return false;
        size_t pe = u32(0x3c);
        if (pe + 24 > bytes.size() || u32(pe) != 0x4550 || u16(pe + 4) != 0x8664) return false;
        size_t nsec = u16(pe + 6), opt_size = u16(pe + 20), opt = pe + 24;
        if (opt_size < 120 || opt + opt_size + nsec * 40 > bytes.size()) return false;
        if (u16(opt) != 0x20b) return false;
        image_base = u64(opt + 24);
        size_t dd = opt + 112;
        uint32_t ndd = u32(opt + 108);
        if (ndd > 0 && dd + 8 <= bytes.size()) {
            export_dir_rva = u32(dd); export_size = u32(dd + 4);
            has_exports = export_dir_rva != 0 && export_size != 0;
        }
        size_t table = opt + opt_size;
        for (size_t i = 0; i < nsec && table + (i + 1) * 40 <= bytes.size(); ++i) {
            size_t at = table + i * 40;
            sections.push_back({u32(at + 12), u32(at + 8), u32(at + 16), u32(at + 20)});
        }
        return true;
    }
    bool rva_to_off(uint32_t rva, size_t& off) const {
        for (const auto& s : sections) {
            uint32_t span = s.vsize > s.rsize ? s.vsize : s.rsize;
            if (rva >= s.va && rva - s.va < span) {
                uint32_t delta = rva - s.va;
                if (delta >= s.rsize) return false;
                off = uint64_t(s.roff) + delta;
                return off < bytes.size();
            }
        }
        return false;
    }
    bool list_named_exports(std::ostream& out) const {
        if (!has_exports) return true;
        size_t dir, names;
        if (!rva_to_off(export_dir_rva, dir) || dir + 40 > bytes.size()) return false;
        size_t count = u32(dir + 24);
        if (!count) return true;
        if (!rva_to_off(u32(dir + 32), names) || count > (bytes.size() - names) / 4) return false;
        for (size_t i = 0; i < count; ++i) {
            size_t at;
            if (!rva_to_off(u32(names + 4*i), at)) return false;
            size_t end = at;
            while (end < bytes.size() && bytes[end] >= 32 && bytes[end] < 127 && end-at < 4096) ++end;
            if (end == bytes.size() || end == at || bytes[end] != 0) return false;
            std::string name(reinterpret_cast<const char*>(bytes.data() + at), end-at);
            out << name << '\n';
        }
        return true;
    }
    bool export_rva(const char* name, uint32_t& result) const {
        if (!has_exports) return false;
        size_t dir; if (!rva_to_off(export_dir_rva, dir) || dir + 40 > bytes.size()) return false;
        uint32_t nnames = u32(dir + 24), funcs = u32(dir + 28), names = u32(dir + 32), ords = u32(dir + 36);
        for (size_t i = 0; i < nnames; ++i) {
            size_t at, name_at; uint32_t name_rva, func_rva;
            if (!rva_to_off(names, at) || at + i * 4 + 4 > bytes.size()) return false;
            name_rva = u32(at + i * 4);
            if (!rva_to_off(name_rva, name_at)) return false;
            size_t end = name_at;
            while (end < bytes.size() && bytes[end]) ++end;
            std::string candidate(reinterpret_cast<const char*>(bytes.data() + name_at), end - name_at);
            if (candidate == name) {
                size_t fn_at, ord_at;
                uint16_t ordinal;
                if (!rva_to_off(funcs, fn_at) || !rva_to_off(ords, ord_at)) return false;
                if (ord_at + i * 2 + 2 > bytes.size() || fn_at + (size_t)u16(ord_at + i * 2) * 4 + 4 > bytes.size()) return false;
                ordinal = u16(ord_at + i * 2);
                if (ordinal >= u32(dir + 20)) return false;
                func_rva = u32(fn_at + (size_t)ordinal * 4);
                if (!func_rva || (func_rva >= export_dir_rva && func_rva - export_dir_rva < export_size))
                    return false; // forwarders name another library, not local code
                result = func_rva;
                return true;
            }
        }
        return false;
    }
    bool read_code(uint32_t rva, uint64_t& ip, std::vector<uint8_t>& code) const {
        size_t off; if (!rva_to_off(rva, off)) return false;
        size_t end = bytes.size();
        for (const auto& s : sections) {
            size_t start = s.roff, finish = size_t(s.roff) + s.rsize;
            if (off >= start && off < finish && finish < end) end = finish;
        }
        if (end > bytes.size()) end = bytes.size();
        ip = image_base + rva;
        code.assign(bytes.begin() + off, bytes.begin() + end);
        return true;
    }
};

enum Mnem {
    M_MOV, M_LEA, M_XOR, M_TEST, M_CMP, M_ADD, M_SUB, M_INC, M_DEC, M_IMUL,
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
        size_t start = at;
        uint8_t rex_w = 0, rex_r = 0, rex_x = 0, rex_b = 0;
        uint8_t b = next();
        for (;;) {
            if (b == 0x66) {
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
        if (b == 0x8d) {
            Operand rm; int reg;
            if (!decode_modrm(rex_r, rex_x, rex_b, width, rm, reg) || rm.kind != Operand::MEM) return fail();
            out.mnem = M_LEA; out.count = 2; out.op[0] = reg_operand(reg, width); out.op[1] = rm;
            ip += at - start; return true;
        }
        if (b == 0x85 || b == 0x89 || b == 0x8b || b == 0x2b || b == 0x03 ||
            b == 0x33 || b == 0x3b || b == 0x01 || b == 0x29 || b == 0x31) {
            Operand rm; int reg;
            if (!decode_modrm(rex_r, rex_x, rex_b, width, rm, reg)) return fail();
            switch (b) {
            case 0x01: case 0x29: case 0x31:
                if (rm.kind != Operand::REG) return fail();
                out.mnem = b == 0x01 ? M_ADD : b == 0x29 ? M_SUB : M_XOR;
                out.op[0] = rm; out.op[1] = reg_operand(reg, width); break;
            case 0x85: out.mnem = M_TEST; out.op[0] = rm; out.op[1] = reg_operand(reg, width); break;
            case 0x89: out.mnem = M_MOV; out.op[0] = rm; out.op[1] = reg_operand(reg, width); break;
            case 0x8b: out.mnem = M_MOV; out.op[0] = reg_operand(reg, width); out.op[1] = rm; break;
            case 0x2b: out.mnem = M_SUB; out.op[0] = reg_operand(reg, width); out.op[1] = rm; break;
            case 0x03: out.mnem = M_ADD; out.op[0] = reg_operand(reg, width); out.op[1] = rm; break;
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

bool compile_function(const char* name, const std::vector<uint8_t>& code, uint64_t ip, std::string& result) {
    Decoder dec(code, ip);
    std::vector<Instr> insns;
    while (dec.at < code.size()) {
        Instr ins; bool stop = false;
        if (!dec.decode_one(ins, stop)) break;
        insns.push_back(ins);
        if (insns.size() > 100000) return false;
    }
    // A partial decode is not a successful function.
    if (insns.empty() || insns.back().mnem != M_RET) return false;
    std::vector<uint64_t> targets;
    for (const auto& ins : insns) {
        if (ins.mnem == M_JMP || (ins.mnem >= M_JE && ins.mnem <= M_JBE)) {
            targets.push_back(ins.op[0].imm);
        }
    }
    for (auto target : targets) {
        const auto it = std::lower_bound(insns.begin(), insns.end(), target,
            [](const Instr& instruction, uint64_t address) { return instruction.ip < address; });
        if (it == insns.end() || it->ip != target) return false;
    }
    std::sort(targets.begin(), targets.end());
    std::ostringstream out;
    out << "uint64_t " << name << "(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9) {\n";
    out << "    uint64_t rax = 0, rbx = 0, rsi = 0, rdi = 0, rbp = 0, rsp = 0;\n";
    out << "    uint64_t r10 = 0, r11 = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0;\n";
    Flags flags;
    for (const auto& ins : insns) {
        bool is_target = std::binary_search(targets.begin(), targets.end(), ins.ip);
        if (is_target) { out << "L_" << std::hex << ins.ip << std::dec << ":\n"; }
        auto op = [&](int i) { return ins.op[i]; };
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
            flags = Flags{}; flags.kind = Flags::ZERO; flags.reg = d.reg; flags.bits = d.bits;
            break;
        }
        case M_TEST: case M_CMP: {
            std::string left = operand_expr(op(0)), right = operand_expr(op(1));
            uint32_t bits = op(0).kind == Operand::REG ? op(0).bits : op(0).bits;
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
            if (!condition(flags, ins.mnem, cond)) return false;
            out << "    if (" << cond << ") goto L_" << std::hex << op(0).imm << std::dec << ";\n";
            break;
        }
        case M_CMOVE: case M_CMOVNE: case M_CMOVL: case M_CMOVLE: case M_CMOVG: case M_CMOVGE: {
            std::string cond;
            if (!condition(flags, ins.mnem, cond)) return false;
            const Operand& d = op(0);
            std::string expr = operand_expr(op(1));
            if (d.bits == 32) expr = "(uint32_t)(" + expr + ")";
            out << "    if (" << cond << ") { " << set_reg(d, expr) << " }\n";
            break;
        }
        }
    }
    out << "}\n";
    result = out.str();
    return true;
}

} // namespace

int subnano_cpp_decompile(const char* path, const char* function, char* out, std::size_t cap) {
    if (!path || !function || !out || cap == 0) return -1;
    Pe pe;
    if (!pe.read(path)) return -1;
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
}


bool subnano_cpp_list_named_exports(const char* path, std::string& result) {
    Pe pe;
    std::ostringstream out;
    if (!pe.read(path) || !pe.list_named_exports(out)) return false;
    result = out.str();
    return true;
}

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

int main(int argc, char** argv) {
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
