#include "common.hpp"
#include "mbedtls/base64.h"
#include "miniz.h"
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <mutex>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <direct.h>
  #include <io.h>
  #include <windows.h>
#else
  #include <dirent.h>
  #include <sys/stat.h>
  #include <unistd.h>
  #if defined(__APPLE__)
    #include <mach-o/dyld.h>
  #endif
#endif

namespace ctq {

namespace {

void append_utf8_codepoint(std::string& out, uint32_t cp) {
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

bool valid_utf8_seq(const unsigned char* p, size_t rem, size_t& len_out) {
    unsigned char b0 = p[0];
    if (b0 < 0x80U) { len_out = 1; return true; }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
        if (rem < 2 || (p[1] & 0xC0U) != 0x80U) return false;
        len_out = 2;
        return true;
    }
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
        if (rem < 3 || (p[1] & 0xC0U) != 0x80U || (p[2] & 0xC0U) != 0x80U) return false;
        if (b0 == 0xE0U && p[1] < 0xA0U) return false;
        if (b0 == 0xEDU && p[1] >= 0xA0U) return false; /* UTF-16 surrogates */
        len_out = 3;
        return true;
    }
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
        if (rem < 4 || (p[1] & 0xC0U) != 0x80U || (p[2] & 0xC0U) != 0x80U || (p[3] & 0xC0U) != 0x80U) return false;
        if (b0 == 0xF0U && p[1] < 0x90U) return false;
        if (b0 == 0xF4U && p[1] >= 0x90U) return false;
        len_out = 4;
        return true;
    }
    return false;
}

} // namespace

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    const auto* bytes = reinterpret_cast<const unsigned char*>(s.data());
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = bytes[i];
        switch (c) {
            case '"': out.append("\\\""); ++i; break;
            case '\\': out.append("\\\\"); ++i; break;
            case '\b': out.append("\\b"); ++i; break;
            case '\f': out.append("\\f"); ++i; break;
            case '\n': out.append("\\n"); ++i; break;
            case '\r': out.append("\\r"); ++i; break;
            case '\t': out.append("\\t"); ++i; break;
            default:
                if (c < 0x20U) {
                    char u[8];
                    std::snprintf(u, sizeof(u), "\\u%04x", c);
                    out.append(u);
                    ++i;
                } else if (c < 0x80U) {
                    out.push_back(static_cast<char>(c));
                    ++i;
                } else {
                    size_t ulen = 0;
                    if (valid_utf8_seq(bytes + i, s.size() - i, ulen)) {
                        out.append(s.substr(i, ulen));
                        i += ulen;
                    } else {
                        out.append("\\ufffd");
                        ++i;
                    }
                }
                break;
        }
    }
    return out;
}

void JsonWriter::val_i64(int64_t v) {
    comma();
    char tmp[32];
    std::snprintf(tmp, sizeof(tmp), "%lld", static_cast<long long>(v));
    buf.append(tmp);
}

void JsonWriter::val_u64(uint64_t v) {
    comma();
    char tmp[32];
    std::snprintf(tmp, sizeof(tmp), "%llu", static_cast<unsigned long long>(v));
    buf.append(tmp);
}

void JsonWriter::val_f64(double v) {
    comma();
    if (!std::isfinite(v)) {
        buf.push_back('0');
        return;
    }
    char tmp[48];
    std::snprintf(tmp, sizeof(tmp), "%.2f", v);
    buf.append(tmp);
}

namespace {

constexpr size_t kMaxJsonInputBytes = 8 * 1024 * 1024;
constexpr size_t kMaxJsonStringBytes = 4 * 1024 * 1024;
constexpr size_t kMaxJsonKeyBytes = 4096;
constexpr size_t kMaxJsonNodes = 100000;
constexpr int kMaxJsonDepth = 48;

struct JParser {
    std::string_view s;
    size_t p = 0;
    size_t nodes = 0;

    void ws() noexcept {
        while (p < s.size() && (s[p] == ' ' || s[p] == '\t' || s[p] == '\r' || s[p] == '\n')) ++p;
    }

    bool read_hex4(uint32_t& out) noexcept {
        if (p + 4 > s.size()) return false;
        uint32_t cp = 0;
        for (int i = 0; i < 4; ++i) {
            char hc = s[p++];
            cp <<= 4;
            if (hc >= '0' && hc <= '9') cp |= static_cast<uint32_t>(hc - '0');
            else if (hc >= 'a' && hc <= 'f') cp |= static_cast<uint32_t>(hc - 'a' + 10);
            else if (hc >= 'A' && hc <= 'F') cp |= static_cast<uint32_t>(hc - 'A' + 10);
            else return false;
        }
        out = cp;
        return true;
    }

    bool parse_str(std::string& out, size_t max_len) {
        if (p >= s.size() || s[p] != '"') return false;
        ++p;
        out.clear();
        while (p < s.size()) {
            unsigned char uc = static_cast<unsigned char>(s[p]);
            if (uc == '"') {
                ++p;
                return true;
            }
            /* RFC 8259 Section 7: unescaped control characters U+0000..U+001F are forbidden */
            if (uc < 0x20U) return false;
            if (uc == '\\') {
                ++p;
                if (p >= s.size()) return false;
                char e = s[p++];
                switch (e) {
                    case '"': case '\\': case '/': out.push_back(e); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!read_hex4(cp)) return false;
                        /* Reject embedded NUL byte injection */
                        if (cp == 0) return false;
                        if (cp >= 0xD800U && cp <= 0xDBFFU) {
                            /* High UTF-16 surrogate must be followed by \uDC00..\uDFFF */
                            if (p + 2 > s.size() || s[p] != '\\' || s[p + 1] != 'u') return false;
                            p += 2;
                            uint32_t lo = 0;
                            if (!read_hex4(lo) || lo < 0xDC00U || lo > 0xDFFFU) return false;
                            cp = 0x10000U + (((cp - 0xD800U) << 10) | (lo - 0xDC00U));
                        } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
                            /* Lone low surrogate is invalid */
                            return false;
                        }
                        append_utf8_codepoint(out, cp);
                        break;
                    }
                    default:
                        return false;
                }
            } else {
                const auto* raw = reinterpret_cast<const unsigned char*>(s.data() + p);
                size_t ulen = 0;
                if (!valid_utf8_seq(raw, s.size() - p, ulen)) return false;
                out.append(s.substr(p, ulen));
                p += ulen;
            }
            if (out.size() > max_len) return false;
        }
        return false;
    }

    bool parse_num(JsonVal& v) {
        size_t start = p;
        if (p < s.size() && s[p] == '-') ++p;
        if (p >= s.size()) return false;
        if (s[p] == '0') {
            ++p;
            /* Leading zeros like 01 are forbidden in RFC 8259 */
            if (p < s.size() && s[p] >= '0' && s[p] <= '9') return false;
        } else if (s[p] >= '1' && s[p] <= '9') {
            while (p < s.size() && s[p] >= '0' && s[p] <= '9') ++p;
        } else {
            return false;
        }

        bool is_float = false;
        if (p < s.size() && s[p] == '.') {
            is_float = true;
            ++p;
            if (p >= s.size() || s[p] < '0' || s[p] > '9') return false;
            while (p < s.size() && s[p] >= '0' && s[p] <= '9') ++p;
        }
        if (p < s.size() && (s[p] == 'e' || s[p] == 'E')) {
            is_float = true;
            ++p;
            if (p < s.size() && (s[p] == '+' || s[p] == '-')) ++p;
            if (p >= s.size() || s[p] < '0' || s[p] > '9') return false;
            while (p < s.size() && s[p] >= '0' && s[p] <= '9') ++p;
        }

        size_t tok_len = p - start;
        if (tok_len == 0 || tok_len > 128) return false;
        std::string num_s(s.substr(start, tok_len));

        errno = 0;
        char* end_d = nullptr;
        double dv = std::strtod(num_s.c_str(), &end_d);
        if (end_d != num_s.c_str() + num_s.size() || !std::isfinite(dv)) return false;

        v.type = JsonVal::NUM;
        v.num = dv;
        v.is_int = !is_float;
        if (!is_float) {
            errno = 0;
            char* end_i = nullptr;
            long long iv = std::strtoll(num_s.c_str(), &end_i, 10);
            if (errno == ERANGE || end_i != num_s.c_str() + num_s.size()) {
                v.is_int = false;
                if (dv >= static_cast<double>(std::numeric_limits<int64_t>::max())) v.i64 = std::numeric_limits<int64_t>::max();
                else if (dv <= static_cast<double>(std::numeric_limits<int64_t>::min())) v.i64 = std::numeric_limits<int64_t>::min();
                else v.i64 = static_cast<int64_t>(dv);
            } else {
                v.i64 = static_cast<int64_t>(iv);
            }
        } else {
            if (dv >= static_cast<double>(std::numeric_limits<int64_t>::max())) v.i64 = std::numeric_limits<int64_t>::max();
            else if (dv <= static_cast<double>(std::numeric_limits<int64_t>::min())) v.i64 = std::numeric_limits<int64_t>::min();
            else v.i64 = static_cast<int64_t>(dv);
        }
        return true;
    }

    bool parse_val(JsonVal& v, int depth = 0) {
        if (depth > kMaxJsonDepth || ++nodes > kMaxJsonNodes) return false;
        ws();
        if (p >= s.size()) return false;
        char c = s[p];
        if (c == '"') {
            v.type = JsonVal::STR;
            return parse_str(v.str, kMaxJsonStringBytes);
        }
        if (c == '{') {
            v.type = JsonVal::OBJ;
            v.obj.clear();
            ++p;
            ws();
            if (p < s.size() && s[p] == '}') { ++p; return true; }
            while (p < s.size()) {
                ws();
                std::string k;
                if (!parse_str(k, kMaxJsonKeyBytes)) return false;
                ws();
                if (p >= s.size() || s[p] != ':') return false;
                ++p;
                JsonVal child;
                if (!parse_val(child, depth + 1)) return false;
                v.set_key(k, std::move(child));
                ws();
                if (p < s.size() && s[p] == ',') { ++p; continue; }
                if (p < s.size() && s[p] == '}') { ++p; return true; }
                return false;
            }
            return false;
        }
        if (c == '[') {
            v.type = JsonVal::ARR;
            v.arr.clear();
            ++p;
            ws();
            if (p < s.size() && s[p] == ']') { ++p; return true; }
            while (p < s.size()) {
                JsonVal child;
                if (!parse_val(child, depth + 1)) return false;
                v.arr.push_back(std::move(child));
                ws();
                if (p < s.size() && s[p] == ',') { ++p; continue; }
                if (p < s.size() && s[p] == ']') { ++p; return true; }
                return false;
            }
            return false;
        }
        if (s.substr(p, 4) == "true") { v.type = JsonVal::BOOL; v.b = true; p += 4; return true; }
        if (s.substr(p, 5) == "false") { v.type = JsonVal::BOOL; v.b = false; p += 5; return true; }
        if (s.substr(p, 4) == "null") { v.type = JsonVal::NUL; p += 4; return true; }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return parse_num(v);
        }
        return false;
    }
};

void write_pretty_rec(const JsonVal& v, std::string& out, int indent, int step) {
    switch (v.type) {
        case JsonVal::NUL:
            out.append("null");
            break;
        case JsonVal::BOOL:
            out.append(v.b ? "true" : "false");
            break;
        case JsonVal::NUM: {
            char tmp[64];
            if (v.is_int) {
                std::snprintf(tmp, sizeof(tmp), "%lld", static_cast<long long>(v.i64));
            } else if (std::isfinite(v.num)) {
                std::snprintf(tmp, sizeof(tmp), "%.15g", v.num);
            } else {
                std::snprintf(tmp, sizeof(tmp), "0");
            }
            out.append(tmp);
            break;
        }
        case JsonVal::STR:
            out.push_back('"');
            out.append(json_escape(v.str));
            out.push_back('"');
            break;
        case JsonVal::ARR: {
            if (v.arr.empty()) {
                out.append("[]");
                break;
            }
            bool all_prim = v.arr.size() <= 8;
            for (const auto& el : v.arr) {
                if (el.type == JsonVal::OBJ || el.type == JsonVal::ARR) { all_prim = false; break; }
            }
            if (all_prim) {
                out.push_back('[');
                for (size_t i = 0; i < v.arr.size(); ++i) {
                    if (i > 0) out.append(", ");
                    write_pretty_rec(v.arr[i], out, 0, step);
                }
                out.push_back(']');
            } else {
                out.append("[\n");
                for (size_t i = 0; i < v.arr.size(); ++i) {
                    out.append(static_cast<size_t>(indent + step), ' ');
                    write_pretty_rec(v.arr[i], out, indent + step, step);
                    if (i + 1 < v.arr.size()) out.push_back(',');
                    out.push_back('\n');
                }
                out.append(static_cast<size_t>(indent), ' ');
                out.push_back(']');
            }
            break;
        }
        case JsonVal::OBJ: {
            if (v.obj.empty()) {
                out.append("{}");
                break;
            }
            out.append("{\n");
            for (size_t i = 0; i < v.obj.size(); ++i) {
                out.append(static_cast<size_t>(indent + step), ' ');
                out.push_back('"');
                out.append(json_escape(v.obj[i].first));
                out.append("\": ");
                write_pretty_rec(v.obj[i].second, out, indent + step, step);
                if (i + 1 < v.obj.size()) out.push_back(',');
                out.push_back('\n');
            }
            out.append(static_cast<size_t>(indent), ' ');
            out.push_back('}');
            break;
        }
    }
}

} // namespace

bool parse_json(std::string_view src, JsonVal& out) {
    out = JsonVal{};
    if (src.empty() || src.size() > kMaxJsonInputBytes) return false;
    /* Strip optional UTF-8 BOM */
    if (src.size() >= 3 &&
        static_cast<unsigned char>(src[0]) == 0xEFU &&
        static_cast<unsigned char>(src[1]) == 0xBBU &&
        static_cast<unsigned char>(src[2]) == 0xBFU) {
        src.remove_prefix(3);
    }
    if (src.find('\0') != std::string_view::npos) return false;
    JParser jp{src, 0, 0};
    if (!jp.parse_val(out, 0)) return false;
    jp.ws();
    return jp.p == src.size();
}

std::string serialize_json_pretty(const JsonVal& v, int indent_spaces) {
    std::string out;
    out.reserve(512);
    write_pretty_rec(v, out, 0, std::max(0, indent_spaces));
    out.push_back('\n');
    return out;
}

char* dup_cstr(std::string_view s) {
    char* p = static_cast<char*>(std::malloc(s.size() + 1));
    if (!p) return nullptr;
    if (!s.empty()) std::memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

std::string trim_sv(std::string_view s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return std::string(s.substr(a, b - a));
}

std::string to_lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string to_upper_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return out;
}

bool icontains(std::string_view hay, std::string_view needle) {
    if (needle.empty()) return true;
    if (needle.size() > hay.size()) return false;
    for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        bool ok = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            if (std::tolower(static_cast<unsigned char>(hay[i + j])) != std::tolower(static_cast<unsigned char>(needle[j]))) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) return false;
    }
    return true;
}

bool istarts_with(std::string_view s, std::string_view pfx) {
    if (pfx.size() > s.size()) return false;
    return iequals(s.substr(0, pfx.size()), pfx);
}

std::string human_bytes(int64_t b) {
    char buf[48];
    if (b < 1024) {
        std::snprintf(buf, sizeof(buf), "%lld B", static_cast<long long>(b));
    } else if (b < 1024 * 1024) {
        std::snprintf(buf, sizeof(buf), "%.1f KiB", static_cast<double>(b) / 1024.0);
    } else if (b < 1024LL * 1024 * 1024) {
        std::snprintf(buf, sizeof(buf), "%.2f MiB", static_cast<double>(b) / (1024.0 * 1024.0));
    } else {
        std::snprintf(buf, sizeof(buf), "%.2f GiB", static_cast<double>(b) / (1024.0 * 1024.0 * 1024.0));
    }
    return buf;
}

bool base64_decode(std::string_view in, std::vector<uint8_t>& out) {
    std::string clean;
    clean.reserve(in.size());
    for (char c : in) {
        if (!std::isspace(static_cast<unsigned char>(c))) clean.push_back(c);
    }
    if (clean.empty()) { out.clear(); return true; }
    size_t olen = 0;
    out.resize((clean.size() * 3) / 4 + 4);
    int rc = mbedtls_base64_decode(out.data(), out.size(), &olen,
                                   reinterpret_cast<const unsigned char*>(clean.data()), clean.size());
    if (rc != 0) return false;
    out.resize(olen);
    return true;
}

std::string base64_encode(const uint8_t* data, size_t len) {
    if (len == 0) return "";
    size_t olen = 0;
    std::vector<unsigned char> buf((len * 4) / 3 + 8);
    if (mbedtls_base64_encode(buf.data(), buf.size(), &olen, data, len) != 0) return "";
    return std::string(reinterpret_cast<const char*>(buf.data()), olen);
}

std::string der_to_pem(const uint8_t* der, size_t len, std::string_view label) {
    std::string b64 = base64_encode(der, len);
    std::string pem;
    pem.reserve(b64.size() + 96);
    pem.append("-----BEGIN ");
    pem.append(label);
    pem.append("-----\n");
    for (size_t i = 0; i < b64.size(); i += 64) {
        pem.append(b64.substr(i, 64));
        pem.push_back('\n');
    }
    pem.append("-----END ");
    pem.append(label);
    pem.append("-----\n");
    return pem;
}

bool pem_or_der_to_der(const uint8_t* raw, size_t len, std::vector<uint8_t>& der_out) {
    if (!raw || len < 4) return false;
    std::string_view sv(reinterpret_cast<const char*>(raw), len);
    size_t bpos = sv.find("-----BEGIN ");
    if (bpos != std::string_view::npos) {
        size_t eol = sv.find('\n', bpos);
        size_t epos = sv.find("-----END ", eol == std::string_view::npos ? bpos : eol);
        if (eol != std::string_view::npos && epos != std::string_view::npos && epos > eol) {
            return base64_decode(sv.substr(eol + 1, epos - (eol + 1)), der_out);
        }
    }
    if (raw[0] == 0x30) {
        der_out.assign(raw, raw + len);
        return true;
    }
    return false;
}

bool gunzip_decompress(const uint8_t* src, size_t src_len, std::vector<uint8_t>& out) {
    out.clear();
    if (src_len < 18 || src[0] != 0x1f || src[1] != 0x8b || src[2] != 8) return false;
    uint8_t flg = src[3];
    size_t pos = 10;
    if (flg & 0x04) {
        if (pos + 2 > src_len) return false;
        uint16_t xlen = static_cast<uint16_t>(src[pos] | (src[pos + 1] << 8));
        pos += 2 + xlen;
    }
    if (flg & 0x08) {
        while (pos < src_len && src[pos] != 0) ++pos;
        ++pos;
    }
    if (flg & 0x10) {
        while (pos < src_len && src[pos] != 0) ++pos;
        ++pos;
    }
    if (flg & 0x02) pos += 2;
    if (pos + 8 > src_len) return false;

    size_t deflate_len = src_len - pos - 8;
    size_t out_len = 0;
    void* heap_buf = tinfl_decompress_mem_to_heap(src + pos, deflate_len, &out_len, 0);
    if (!heap_buf) return false;
    const uint8_t* p = static_cast<const uint8_t*>(heap_buf);
    out.assign(p, p + out_len);
    std::free(heap_buf);
    return true;
}

int64_t now_unix_sec() noexcept {
    return static_cast<int64_t>(std::time(nullptr));
}

int64_t now_mono_us() noexcept {
    auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::microseconds>(now).count();
}

static void gmtime_safe(time_t t, struct tm& out_tm) noexcept {
#if defined(_WIN32)
    gmtime_s(&out_tm, &t);
#else
    gmtime_r(&t, &out_tm);
#endif
}

std::string format_utc_iso(int64_t unix_sec) {
    if (unix_sec <= 0) return "";
    struct tm tmv{};
    gmtime_safe(static_cast<time_t>(unix_sec), tmv);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                  tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return buf;
}

std::string format_utc_iso_ms(int64_t unix_ms) {
    if (unix_ms <= 0) return "";
    return format_utc_iso(unix_ms / 1000);
}

std::string format_utc_date(int64_t unix_sec) {
    if (unix_sec <= 0) return "-";
    struct tm tmv{};
    gmtime_safe(static_cast<time_t>(unix_sec), tmv);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d",
                  tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday);
    return buf;
}

bool parse_flexible_date_ms(std::string_view s, bool end_of_day, int64_t& out_ms) {
    std::string t = trim_sv(s);
    if (t.empty()) { out_ms = 0; return true; }
    int y = 0, m = 0, d = 0;
    if (std::sscanf(t.c_str(), "%d-%d-%d", &y, &m, &d) != 3) return false;
    if (y < 1970 || y > 2999 || m < 1 || m > 12 || d < 1 || d > 31) return false;
    int yr = y - (m <= 2 ? 1 : 0);
    int era = (yr >= 0 ? yr : yr - 399) / 400;
    unsigned yoe = static_cast<unsigned>(yr - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + static_cast<unsigned>(d) - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
    out_ms = days * 86400000LL + (end_of_day ? 86399999LL : 0LL);
    return true;
}

bool parse_ipv4(std::string_view s, uint32_t& out_u32) {
    int parts[4] = {0, 0, 0, 0};
    int idx = 0, val = 0, digits = 0;
    for (size_t i = 0; i <= s.size(); ++i) {
        if (i == s.size() || s[i] == '.') {
            if (digits == 0 || digits > 3 || val > 255 || idx >= 4) return false;
            parts[idx++] = val;
            val = 0;
            digits = 0;
        } else if (s[i] >= '0' && s[i] <= '9') {
            val = val * 10 + (s[i] - '0');
            ++digits;
        } else {
            return false;
        }
    }
    if (idx != 4) return false;
    out_u32 = (static_cast<uint32_t>(parts[0]) << 24) |
              (static_cast<uint32_t>(parts[1]) << 16) |
              (static_cast<uint32_t>(parts[2]) << 8) |
              static_cast<uint32_t>(parts[3]);
    return true;
}

bool parse_ipv6(std::string_view s, std::array<uint8_t, 16>& out16) {
    out16.fill(0);
    if (!s.empty() && s.front() == '[' && s.back() == ']') {
        s.remove_prefix(1);
        s.remove_suffix(1);
    }
    if (s.find(':') == std::string_view::npos) return false;
    std::vector<uint16_t> head, tail;
    size_t dc = s.find("::");
    auto parse_side = [](std::string_view part, std::vector<uint16_t>& dst) -> bool {
        if (part.empty()) return true;
        size_t pos = 0;
        while (pos <= part.size()) {
            size_t nxt = part.find(':', pos);
            std::string_view tok = (nxt == std::string_view::npos) ? part.substr(pos) : part.substr(pos, nxt - pos);
            if (tok.empty()) return false;
            if (nxt == std::string_view::npos && tok.find('.') != std::string_view::npos) {
                uint32_t v4 = 0;
                if (!parse_ipv4(tok, v4)) return false;
                dst.push_back(static_cast<uint16_t>(v4 >> 16));
                dst.push_back(static_cast<uint16_t>(v4 & 0xFFFFU));
                break;
            }
            if (tok.size() > 4) return false;
            uint32_t v = 0;
            for (char c : tok) {
                v <<= 4;
                if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
                else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
                else return false;
            }
            dst.push_back(static_cast<uint16_t>(v));
            if (nxt == std::string_view::npos) break;
            pos = nxt + 1;
        }
        return true;
    };
    if (dc != std::string_view::npos) {
        if (s.find("::", dc + 2) != std::string_view::npos) return false;
        if (!parse_side(s.substr(0, dc), head)) return false;
        if (!parse_side(s.substr(dc + 2), tail)) return false;
        if (head.size() + tail.size() >= 8) return false;
    } else {
        if (!parse_side(s, head) || head.size() != 8) return false;
    }
    for (size_t i = 0; i < head.size(); ++i) {
        out16[i * 2] = static_cast<uint8_t>(head[i] >> 8);
        out16[i * 2 + 1] = static_cast<uint8_t>(head[i] & 0xFF);
    }
    size_t tail_off = 8 - tail.size();
    for (size_t i = 0; i < tail.size(); ++i) {
        out16[(tail_off + i) * 2] = static_cast<uint8_t>(tail[i] >> 8);
        out16[(tail_off + i) * 2 + 1] = static_cast<uint8_t>(tail[i] & 0xFF);
    }
    return true;
}

std::string format_ipv4(uint32_t v4) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (v4 >> 24) & 255U, (v4 >> 16) & 255U, (v4 >> 8) & 255U, v4 & 255U);
    return buf;
}

std::string format_ipv6(const std::array<uint8_t, 16>& v6) {
    uint16_t w[8];
    for (int i = 0; i < 8; ++i) {
        w[i] = static_cast<uint16_t>((static_cast<uint16_t>(v6[i * 2]) << 8) | v6[i * 2 + 1]);
    }
    int best_s = -1, best_l = 0, cur_s = -1, cur_l = 0;
    for (int i = 0; i < 8; ++i) {
        if (w[i] == 0) {
            if (cur_s < 0) { cur_s = i; cur_l = 1; }
            else ++cur_l;
            if (cur_l > best_l && cur_l >= 2) { best_s = cur_s; best_l = cur_l; }
        } else {
            cur_s = -1;
            cur_l = 0;
        }
    }
    std::string out;
    for (int i = 0; i < 8; ++i) {
        if (best_s >= 0 && i >= best_s && i < best_s + best_l) {
            if (i == best_s) out.append("::");
            continue;
        }
        if (!out.empty() && out.back() != ':') out.push_back(':');
        char hb[8];
        std::snprintf(hb, sizeof(hb), "%x", w[i]);
        out.append(hb);
    }
    return out;
}

bool canonicalize_ip(std::string_view s, std::string& out_ip, bool& is_v6) {
    std::string t = trim_sv(s);
    if (!t.empty() && t.front() == '[' && t.back() == ']') {
        t = t.substr(1, t.size() - 2);
    }
    uint32_t v4 = 0;
    if (parse_ipv4(t, v4)) {
        out_ip = format_ipv4(v4);
        is_v6 = false;
        return true;
    }
    std::array<uint8_t, 16> v6{};
    if (parse_ipv6(t, v6)) {
        out_ip = format_ipv6(v6);
        is_v6 = true;
        return true;
    }
    return false;
}

bool is_ip_literal(std::string_view s) {
    std::string tmp;
    bool v6 = false;
    return canonicalize_ip(s, tmp, v6);
}

bool parse_cidr(std::string_view s, CidrNet& out) {
    std::string q = trim_sv(s);
    if (istarts_with(q, "ip:")) q.erase(0, 3);
    size_t sl = q.find('/');
    if (sl == std::string::npos || sl == 0 || sl + 1 >= q.size()) return false;
    std::string addr = q.substr(0, sl);
    std::string pfx_s = q.substr(sl + 1);
    for (char c : pfx_s) if (c < '0' || c > '9') return false;
    int plen = std::atoi(pfx_s.c_str());

    uint32_t v4 = 0;
    if (parse_ipv4(addr, v4)) {
        if (plen < 0 || plen > 32) return false;
        out.is_ipv6 = false;
        out.prefix_len = plen;
        out.v4_mask = (plen == 0) ? 0U : (0xFFFFFFFFU << (32 - plen));
        out.v4_net = v4 & out.v4_mask;
        char pbuf[48];
        if (plen >= 24) std::snprintf(pbuf, sizeof(pbuf), "ip:%u.%u.%u.", (out.v4_net >> 24) & 255, (out.v4_net >> 16) & 255, (out.v4_net >> 8) & 255);
        else if (plen >= 16) std::snprintf(pbuf, sizeof(pbuf), "ip:%u.%u.", (out.v4_net >> 24) & 255, (out.v4_net >> 16) & 255);
        else if (plen >= 8) std::snprintf(pbuf, sizeof(pbuf), "ip:%u.", (out.v4_net >> 24) & 255);
        else std::snprintf(pbuf, sizeof(pbuf), "ip:");
        out.scan_prefix = pbuf;
        return true;
    }
    std::array<uint8_t, 16> v6{};
    if (parse_ipv6(addr, v6)) {
        if (plen < 0 || plen > 128) return false;
        out.is_ipv6 = true;
        out.prefix_len = plen;
        out.v6_mask.fill(0);
        int rem = plen;
        for (int i = 0; i < 16 && rem > 0; ++i) {
            int bits = rem >= 8 ? 8 : rem;
            out.v6_mask[i] = static_cast<uint8_t>(0xFF << (8 - bits));
            rem -= bits;
        }
        for (int i = 0; i < 16; ++i) out.v6_net[i] = v6[i] & out.v6_mask[i];
        if (plen >= 16) {
            uint16_t seg0 = (static_cast<uint16_t>(out.v6_net[0]) << 8) | out.v6_net[1];
            char pbuf[32];
            std::snprintf(pbuf, sizeof(pbuf), "ip:%x:", seg0);
            out.scan_prefix = pbuf;
        } else {
            out.scan_prefix = "ip:";
        }
        return true;
    }
    return false;
}

bool match_ip_in_cidr(std::string_view san_item, const CidrNet& net) {
    if (istarts_with(san_item, "ip:")) san_item.remove_prefix(3);
    /* Also handle CIDR entries in san_item (e.g. CA NameConstraint ip:1.1.1.0/24 overlapping net) */
    size_t sl = san_item.find('/');
    if (sl != std::string_view::npos) {
        CidrNet sub;
        if (parse_cidr(san_item, sub) && sub.is_ipv6 == net.is_ipv6) {
            if (!net.is_ipv6) {
                uint32_t common_mask = net.v4_mask & sub.v4_mask;
                return (net.v4_net & common_mask) == (sub.v4_net & common_mask);
            } else {
                for (int i = 0; i < 16; ++i) {
                    uint8_t cm = net.v6_mask[i] & sub.v6_mask[i];
                    if ((net.v6_net[i] & cm) != (sub.v6_net[i] & cm)) return false;
                }
                return true;
            }
        }
    }
    if (!net.is_ipv6) {
        uint32_t v4 = 0;
        if (!parse_ipv4(san_item, v4)) return false;
        return (v4 & net.v4_mask) == net.v4_net;
    } else {
        std::array<uint8_t, 16> v6{};
        if (!parse_ipv6(san_item, v6)) return false;
        for (int i = 0; i < 16; ++i) {
            if ((v6[i] & net.v6_mask[i]) != net.v6_net[i]) return false;
        }
        return true;
    }
}

/* Directories, File Helpers & HF Token Management (~/.ctq / %USERPROFILE%\.ctq) */
static std::mutex g_tok_mu;
static std::string g_tok_override;
static bool g_tok_override_set = false;

std::string get_user_home_dir() {
#if defined(_WIN32)
    const char* up = std::getenv("USERPROFILE");
    if (up && *up) return up;
    const char* hd = std::getenv("HOMEDRIVE");
    const char* hp = std::getenv("HOMEPATH");
    if (hd && hp) return std::string(hd) + std::string(hp);
    return ".";
#else
    const char* h = std::getenv("HOME");
    return (h && *h) ? h : "/tmp";
#endif
}

void mkdir_p_path(const std::string& path, bool private_dir) {
    std::string cur;
    for (size_t i = 0; i <= path.size(); ++i) {
        if (i == path.size() || path[i] == '/' || path[i] == '\\') {
            if (!cur.empty() && cur != "." && cur.back() != ':') {
#if defined(_WIN32)
                (void)private_dir;
                _mkdir(cur.c_str());
#else
                mkdir(cur.c_str(), private_dir ? 0700 : 0755);
#endif
            }
        }
        if (i < path.size()) cur.push_back(path[i]);
    }
}

bool path_exists(const std::string& path) {
    if (path.empty()) return false;
#if defined(_WIN32)
    DWORD attr = GetFileAttributesA(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES;
#else
    struct stat st{};
    return stat(path.c_str(), &st) == 0;
#endif
}

bool read_file_bounded(const std::string& path, size_t max_bytes, std::string& out) {
    out.clear();
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    if (std::fseek(f, 0, SEEK_END) != 0) { std::fclose(f); return false; }
    long sz = std::ftell(f);
    if (sz < 0 || static_cast<size_t>(sz) > max_bytes) { std::fclose(f); return false; }
    std::fseek(f, 0, SEEK_SET);
    out.resize(static_cast<size_t>(sz));
    if (sz > 0) {
        size_t n = std::fread(out.data(), 1, static_cast<size_t>(sz), f);
        out.resize(n);
    }
    std::fclose(f);
    return true;
}

bool write_file_atomic(const std::string& path, std::string_view content, bool private_file) {
    size_t slash = path.find_last_of("/\\");
    if (slash != std::string::npos && slash > 0) {
        mkdir_p_path(path.substr(0, slash), private_file);
    }
    std::string tmp = path + ".tmp";
    FILE* f = std::fopen(tmp.c_str(), "wb");
    if (!f) return false;
    size_t w = content.empty() ? 0 : std::fwrite(content.data(), 1, content.size(), f);
    std::fflush(f);
    std::fclose(f);
    if (w != content.size()) {
        std::remove(tmp.c_str());
        return false;
    }
#if !defined(_WIN32)
    if (private_file) chmod(tmp.c_str(), 0600);
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        return false;
    }
    if (private_file) chmod(path.c_str(), 0600);
#else
    (void)private_file;
    if (!MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::remove(tmp.c_str());
        return false;
    }
#endif
    return true;
}

std::string get_self_exe_path() {
#if defined(_WIN32)
    char buf[4096];
    DWORD n = GetModuleFileNameA(nullptr, buf, sizeof(buf));
    if (n > 0 && n < sizeof(buf)) return std::string(buf, n);
    return "ctq.exe";
#elif defined(__APPLE__)
    char buf[4096];
    uint32_t sz = sizeof(buf);
    if (_NSGetExecutablePath(buf, &sz) == 0) {
        char real_b[4096];
        if (realpath(buf, real_b)) return real_b;
        return buf;
    }
    return "ctq";
#else
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        return std::string(buf, static_cast<size_t>(n));
    }
    return "ctq";
#endif
}

std::string get_ctq_home_dir() {
    const char* env_h = std::getenv("CTQ_HOME");
    if (env_h && *env_h) {
        mkdir_p_path(env_h, true);
        return env_h;
    }
#if defined(_WIN32)
    std::string d = get_user_home_dir() + "\\.ctq";
#else
    std::string d = get_user_home_dir() + "/.ctq";
#endif
    mkdir_p_path(d, true);
    return d;
}

std::string get_ctq_cache_dir() {
    const char* env_c = std::getenv("CTQ_CACHE_DIR");
    if (env_c && *env_c) {
        mkdir_p_path(env_c, true);
        return env_c;
    }
#if defined(_WIN32)
    std::string d = get_ctq_home_dir() + "\\cache";
#else
    std::string d = get_ctq_home_dir() + "/cache";
#endif
    mkdir_p_path(d, true);
    return d;
}

std::string get_ctq_config_path() {
#if defined(_WIN32)
    return get_ctq_home_dir() + "\\config.json";
#else
    return get_ctq_home_dir() + "/config.json";
#endif
}

static std::string mask_token(std::string_view t) {
    if (t.empty()) return "not set";
    if (t.size() <= 8) return "****";
    return std::string(t.substr(0, 4)) + "****" + std::string(t.substr(t.size() - 4));
}

void set_hf_token_override(std::string_view tok) {
    std::lock_guard<std::mutex> lk(g_tok_mu);
    std::string t = trim_sv(tok);
    if (t.empty()) {
        g_tok_override.clear();
        g_tok_override_set = false;
    } else {
        g_tok_override = t;
        g_tok_override_set = true;
    }
}

int save_hf_token_config(std::string_view tok) {
    std::string t = trim_sv(tok);
    std::string cfg_path = get_ctq_config_path();
    JsonVal root = JsonVal::make_obj();
    std::string existing;
    if (read_file_bounded(cfg_path, 256 * 1024, existing) && !existing.empty()) {
        JsonVal parsed;
        if (parse_json(existing, parsed) && parsed.type == JsonVal::OBJ) {
            root = std::move(parsed);
        }
    }
    if (t.empty()) root.erase_key("hf_token");
    else root.set_key("hf_token", JsonVal::make_str(t));

    if (!write_file_atomic(cfg_path, serialize_json_pretty(root, 2), true)) return -1;
    set_hf_token_override(t);
    return 0;
}

HFTokenInfo resolve_hf_token() {
    HFTokenInfo info;
    {
        std::lock_guard<std::mutex> lk(g_tok_mu);
        if (g_tok_override_set && !g_tok_override.empty()) {
            info.token = g_tok_override;
            info.source = "override";
            info.masked = mask_token(info.token);
            return info;
        }
    }
    const char* e1 = std::getenv("HF_TOKEN");
    if (e1 && *e1) {
        info.token = trim_sv(e1);
        if (!info.token.empty()) {
            info.source = "HF_TOKEN";
            info.masked = mask_token(info.token);
            return info;
        }
    }
    const char* e2 = std::getenv("HUGGING_FACE_HUB_TOKEN");
    if (e2 && *e2) {
        info.token = trim_sv(e2);
        if (!info.token.empty()) {
            info.source = "HUGGING_FACE_HUB_TOKEN";
            info.masked = mask_token(info.token);
            return info;
        }
    }
    std::string cfg_raw;
    if (read_file_bounded(get_ctq_config_path(), 256 * 1024, cfg_raw) && !cfg_raw.empty()) {
        JsonVal jv;
        if (parse_json(cfg_raw, jv)) {
            std::string ct = trim_sv(jv.get_str("hf_token"));
            if (!ct.empty()) {
                info.token = ct;
                info.source = "config";
                info.masked = mask_token(info.token);
                return info;
            }
        }
    }
#if defined(_WIN32)
    std::string hfc = get_user_home_dir() + "\\.cache\\huggingface\\token";
#else
    std::string hfc = get_user_home_dir() + "/.cache/huggingface/token";
#endif
    std::string hf_raw;
    if (read_file_bounded(hfc, 16 * 1024, hf_raw)) {
        hf_raw = trim_sv(hf_raw);
        if (!hf_raw.empty()) {
            info.token = hf_raw;
            info.source = "huggingface";
            info.masked = mask_token(info.token);
            return info;
        }
    }
    info.source = "none";
    info.masked = "not set";
    return info;
}

void get_ctq_cache_stats(int& file_count_out, int64_t& total_bytes_out) {
    file_count_out = 0;
    total_bytes_out = 0;
    std::string dir = get_ctq_cache_dir();
#if defined(_WIN32)
    std::string pat = dir + "\\*.bin";
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                ++file_count_out;
                total_bytes_out += (static_cast<int64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
#else
    DIR* d = opendir(dir.c_str());
    if (d) {
        while (auto* ent = readdir(d)) {
            std::string fn = ent->d_name;
            if (fn.size() > 4 && fn.substr(fn.size() - 4) == ".bin") {
                std::string fp = dir + "/" + fn;
                struct stat st{};
                if (stat(fp.c_str(), &st) == 0) {
                    ++file_count_out;
                    total_bytes_out += static_cast<int64_t>(st.st_size);
                }
            }
        }
        closedir(d);
    }
#endif
}

int clear_local_footer_cache() {
    std::string dir = get_ctq_cache_dir();
    int removed = 0;
#if defined(_WIN32)
    std::string pat = dir + "\\*.bin";
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                std::string fp = dir + "\\" + fd.cFileName;
                if (DeleteFileA(fp.c_str())) ++removed;
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
#else
    DIR* d = opendir(dir.c_str());
    if (d) {
        while (auto* ent = readdir(d)) {
            std::string fn = ent->d_name;
            if (fn.size() > 4 && fn.substr(fn.size() - 4) == ".bin") {
                std::string fp = dir + "/" + fn;
                if (unlink(fp.c_str()) == 0) ++removed;
            }
        }
        closedir(d);
    }
#endif
    return removed;
}

} // namespace ctq
