#pragma once
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ctq {

struct CTLogEntry {
    const char* op;
    const char* name;
    const char* protocol;
    int64_t tree_size;
    const char* hex_prefix_8;
    const char* base64_log_id;
    const char* base_url;
    bool excluded;
    const char* excluded_reason;
    uint16_t log_id_16;
};

struct KnownCAEntry {
    const char* alias;
    const char* display_name;
    const char* issuer_sha256;
};

struct RouteInfo {
    std::string input_domain;
    std::string clean_domain;
    std::string rev_domain;
    std::string rev_prefix_lo;
    std::string rev_prefix_hi;
    std::string root_key;
    std::string md5_hex;
    int shard_id = 0;
    std::string shard_path;
};

uint64_t duckdb_hash_bytes(const uint8_t* data, size_t len) noexcept;
uint64_t xxh64_bytes(const uint8_t* data, size_t len, uint64_t seed = 0) noexcept;
void md5_sum(const uint8_t* data, size_t len, uint8_t out16[16]) noexcept;
void sha256_sum(const uint8_t* data, size_t len, uint8_t out32[32]) noexcept;

std::string to_hex_lower(const uint8_t* data, size_t len);
std::string to_hex_upper(const uint8_t* data, size_t len);
bool decode_hex_clean(std::string_view raw, std::string& clean_lower_hex, std::vector<uint8_t>& even_bytes);
std::vector<uint8_t> next_prefix_bytes(const std::vector<uint8_t>& pfx);

std::string clean_domain(std::string_view raw, bool* had_wildcard = nullptr);
std::string reverse_utf8_codepoints(std::string_view s);
RouteInfo route_domain(std::string_view domain);
bool route_hex_nibble(std::string_view raw_hex, std::string_view index_dir,
                      std::string& clean_hex, std::vector<uint8_t>& prefix_bytes,
                      bool& full_even, int& nibble, std::string& rel_path);

const std::vector<CTLogEntry>& all_ct_logs();
const CTLogEntry* lookup_log_by_id16(uint16_t id);
const CTLogEntry* lookup_log_by_prefix(std::string_view hex_prefix);

const std::vector<KnownCAEntry>& all_known_cas();
std::string lookup_ca_name_by_digest_prefix(std::string_view hex_digest_or_prefix);
std::string resolve_issuer_input(std::string_view in);

} // namespace ctq
