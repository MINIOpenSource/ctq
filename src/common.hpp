#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ctq {

struct JsonVal {
    enum Type { NUL, BOOL, NUM, STR, ARR, OBJ } type = NUL;
    bool b = false;
    double num = 0.0;
    int64_t i64 = 0;
    bool is_int = true;
    std::string str;
    std::vector<JsonVal> arr;
    std::vector<std::pair<std::string, JsonVal>> obj;

    static JsonVal make_obj() { JsonVal v; v.type = OBJ; return v; }
    static JsonVal make_arr() { JsonVal v; v.type = ARR; return v; }
    static JsonVal make_str(std::string_view s) { JsonVal v; v.type = STR; v.str = std::string(s); return v; }
    static JsonVal make_bool(bool x) { JsonVal v; v.type = BOOL; v.b = x; return v; }

    const JsonVal* get(std::string_view key) const {
        if (type != OBJ) return nullptr;
        for (const auto& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
    JsonVal* get_mut(std::string_view key) {
        if (type != OBJ) return nullptr;
        for (auto& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
    JsonVal& set_key(std::string_view key, JsonVal val) {
        if (type != OBJ) {
            *this = make_obj();
        }
        for (auto& kv : obj) {
            if (kv.first == key) {
                kv.second = std::move(val);
                return kv.second;
            }
        }
        obj.emplace_back(std::string(key), std::move(val));
        return obj.back().second;
    }
    bool erase_key(std::string_view key) {
        if (type != OBJ) return false;
        for (auto it = obj.begin(); it != obj.end(); ++it) {
            if (it->first == key) {
                obj.erase(it);
                return true;
            }
        }
        return false;
    }
    std::string get_str(std::string_view key, std::string_view def = "") const {
        const auto* v = get(key);
        return (v && v->type == STR) ? v->str : std::string(def);
    }
    int64_t get_i64(std::string_view key, int64_t def = 0) const {
        const auto* v = get(key);
        return (v && v->type == NUM) ? v->i64 : def;
    }
    bool get_bool(std::string_view key, bool def = false) const {
        const auto* v = get(key);
        if (!v) return def;
        if (v->type == BOOL) return v->b;
        if (v->type == NUM) return v->i64 != 0;
        return def;
    }
};

bool parse_json(std::string_view src, JsonVal& out);
std::string json_escape(std::string_view s);
std::string serialize_json_pretty(const JsonVal& v, int indent_spaces = 2);

struct JsonWriter {
    std::string buf;
    std::vector<bool> need_comma;

    JsonWriter() { buf.reserve(4096); }
    void comma() {
        if (!need_comma.empty()) {
            if (need_comma.back()) buf.push_back(',');
            need_comma.back() = true;
        }
    }
    void begin_obj() { comma(); buf.push_back('{'); need_comma.push_back(false); }
    void end_obj() { if (!need_comma.empty()) need_comma.pop_back(); buf.push_back('}'); }
    void begin_arr() { comma(); buf.push_back('['); need_comma.push_back(false); }
    void end_arr() { if (!need_comma.empty()) need_comma.pop_back(); buf.push_back(']'); }

    void key(std::string_view k) {
        comma();
        buf.push_back('"');
        buf.append(json_escape(k));
        buf.append("\":");
        if (!need_comma.empty()) need_comma.back() = false;
    }
    void val_null() { comma(); buf.append("null"); }
    void val_bool(bool v) { comma(); buf.append(v ? "true" : "false"); }
    void val_i64(int64_t v);
    void val_u64(uint64_t v);
    void val_f64(double v);
    void val_str(std::string_view s) {
        comma();
        buf.push_back('"');
        buf.append(json_escape(s));
        buf.push_back('"');
    }
    void val_raw_json(std::string_view raw) {
        comma();
        buf.append(raw);
    }

    void kv_str(std::string_view k, std::string_view v) { key(k); val_str(v); }
    void kv_str_opt(std::string_view k, std::string_view v) { if (!v.empty()) { key(k); val_str(v); } }
    void kv_i64(std::string_view k, int64_t v) { key(k); val_i64(v); }
    void kv_f64(std::string_view k, double v) { key(k); val_f64(v); }
    void kv_bool(std::string_view k, bool v) { key(k); val_bool(v); }
};

char* dup_cstr(std::string_view s);

std::string trim_sv(std::string_view s);
std::string to_lower_ascii(std::string_view s);
std::string to_upper_ascii(std::string_view s);
bool icontains(std::string_view hay, std::string_view needle);
bool iequals(std::string_view a, std::string_view b);
bool istarts_with(std::string_view s, std::string_view pfx);
std::string human_bytes(int64_t b);

bool base64_decode(std::string_view in, std::vector<uint8_t>& out);
std::string base64_encode(const uint8_t* data, size_t len);
std::string der_to_pem(const uint8_t* der, size_t len, std::string_view label = "CERTIFICATE");
bool pem_or_der_to_der(const uint8_t* raw, size_t len, std::vector<uint8_t>& der_out);
bool gunzip_decompress(const uint8_t* src, size_t src_len, std::vector<uint8_t>& out);

int64_t now_unix_sec() noexcept;
int64_t now_mono_us() noexcept;
std::string format_utc_iso(int64_t unix_sec);
std::string format_utc_iso_ms(int64_t unix_ms);
std::string format_utc_date(int64_t unix_sec);
bool parse_flexible_date_ms(std::string_view s, bool end_of_day, int64_t& out_ms);

struct CidrNet {
    bool is_ipv6 = false;
    int prefix_len = 0;
    uint32_t v4_net = 0;
    uint32_t v4_mask = 0;
    std::array<uint8_t, 16> v6_net{};
    std::array<uint8_t, 16> v6_mask{};
    std::string scan_prefix;
};

bool parse_ipv4(std::string_view s, uint32_t& out_be_u32);
bool parse_ipv6(std::string_view s, std::array<uint8_t, 16>& out16);
std::string format_ipv4(uint32_t be_u32);
std::string format_ipv6(const std::array<uint8_t, 16>& v6);
bool canonicalize_ip(std::string_view s, std::string& out_ip, bool& is_v6);
bool is_ip_literal(std::string_view s);
bool parse_cidr(std::string_view s, CidrNet& out);
bool match_ip_in_cidr(std::string_view ip_str, const CidrNet& net);

struct HFTokenInfo {
    std::string token;
    std::string source;
    std::string masked;
};

void set_hf_token_override(std::string_view tok);
int save_hf_token_config(std::string_view tok);
HFTokenInfo resolve_hf_token();

std::string get_user_home_dir();
std::string get_ctq_home_dir();
std::string get_ctq_cache_dir();
std::string get_ctq_config_path();
void get_ctq_cache_stats(int& file_count_out, int64_t& total_bytes_out);
int clear_local_footer_cache();

void mkdir_p_path(const std::string& path, bool private_dir = false);
bool path_exists(const std::string& path);
bool read_file_bounded(const std::string& path, size_t max_bytes, std::string& out);
bool write_file_atomic(const std::string& path, std::string_view content, bool private_file = false);
std::string get_self_exe_path();

} // namespace ctq
