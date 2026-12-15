#include "registry.hpp"
#include "mbedtls/sha256.h"
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <unordered_map>

namespace ctq {

uint64_t duckdb_hash_bytes(const uint8_t* b, size_t len) noexcept {
    constexpr uint64_t c1 = 0xc6a4a7935bd1e995ULL;
    constexpr uint64_t c2 = 0xd6e8feb86659fd93ULL;
    uint64_t h = 0xe17a1465ULL ^ (static_cast<uint64_t>(len) * c1);
    size_t nblocks = len / 8;
    for (size_t i = 0; i < nblocks; ++i) {
        uint64_t blk = 0;
        std::memcpy(&blk, b + i * 8, 8);
        h ^= blk;
        h *= c2;
    }
    size_t rem = len & 7;
    if (rem > 0) {
        uint64_t last = 0;
        const uint8_t* tail = b + nblocks * 8;
        for (size_t i = 0; i < rem; ++i) {
            last |= static_cast<uint64_t>(tail[i]) << (8 * i);
        }
        h ^= last;
        h *= c2;
    }
    h ^= h >> 32;
    h *= c2;
    h ^= h >> 32;
    h *= c2;
    h ^= h >> 32;
    return h;
}

static inline uint64_t rotl64(uint64_t x, int r) noexcept {
    return (x << r) | (x >> (64 - r));
}

uint64_t xxh64_bytes(const uint8_t* p, size_t len, uint64_t seed) noexcept {
    constexpr uint64_t P1 = 11400714785074694791ULL;
    constexpr uint64_t P2 = 14029467366897019727ULL;
    constexpr uint64_t P3 =  1609587929392839161ULL;
    constexpr uint64_t P4 =  9650029242287828579ULL;
    constexpr uint64_t P5 =  2870177450012600261ULL;
    const uint8_t* const end = p + len;
    uint64_t h64 = 0;

    auto round64 = [&](uint64_t acc, uint64_t val) noexcept {
        acc += val * P2;
        acc = rotl64(acc, 31);
        acc *= P1;
        return acc;
    };
    auto merge64 = [&](uint64_t acc, uint64_t val) noexcept {
        val = round64(0, val);
        acc ^= val;
        acc = acc * P1 + P4;
        return acc;
    };

    if (len >= 32) {
        const uint8_t* const limit = end - 32;
        uint64_t v1 = seed + P1 + P2;
        uint64_t v2 = seed + P2;
        uint64_t v3 = seed + 0;
        uint64_t v4 = seed - P1;
        do {
            uint64_t k1, k2, k3, k4;
            std::memcpy(&k1, p, 8);
            std::memcpy(&k2, p + 8, 8);
            std::memcpy(&k3, p + 16, 8);
            std::memcpy(&k4, p + 24, 8);
            v1 = round64(v1, k1);
            v2 = round64(v2, k2);
            v3 = round64(v3, k3);
            v4 = round64(v4, k4);
            p += 32;
        } while (p <= limit);
        h64 = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18);
        h64 = merge64(h64, v1);
        h64 = merge64(h64, v2);
        h64 = merge64(h64, v3);
        h64 = merge64(h64, v4);
    } else {
        h64 = seed + P5;
    }
    h64 += static_cast<uint64_t>(len);
    while (p + 8 <= end) {
        uint64_t k1;
        std::memcpy(&k1, p, 8);
        k1 = round64(0, k1);
        h64 ^= k1;
        h64 = rotl64(h64, 27) * P1 + P4;
        p += 8;
    }
    if (p + 4 <= end) {
        uint32_t k1;
        std::memcpy(&k1, p, 4);
        h64 ^= static_cast<uint64_t>(k1) * P1;
        h64 = rotl64(h64, 23) * P2 + P3;
        p += 4;
    }
    while (p < end) {
        h64 ^= static_cast<uint64_t>(*p) * P5;
        h64 = rotl64(h64, 11) * P1;
        ++p;
    }
    h64 ^= h64 >> 33;
    h64 *= P2;
    h64 ^= h64 >> 29;
    h64 *= P3;
    h64 ^= h64 >> 32;
    return h64;
}

/* Compact RFC 1321 MD5 used exclusively for deterministic 256-shard routing MD5(root_key)[0] */
void md5_sum(const uint8_t* msg, size_t len, uint8_t out16[16]) noexcept {
    static constexpr uint32_t K[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
    };
    static constexpr uint8_t S[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5, 9,14,20,5, 9,14,20,5, 9,14,20,5, 9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    size_t new_len = ((len + 8) / 64 + 1) * 64;
    std::vector<uint8_t> buf(new_len, 0);
    if (len > 0) std::memcpy(buf.data(), msg, len);
    buf[len] = 0x80;
    uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    std::memcpy(buf.data() + new_len - 8, &bit_len, 8);

    uint32_t a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (size_t off = 0; off < new_len; off += 64) {
        uint32_t M[16];
        std::memcpy(M, buf.data() + off, 64);
        uint32_t A = a0, B = b0, C = c0, D = d0;
        for (uint32_t i = 0; i < 64; ++i) {
            uint32_t F, g;
            if (i < 16) { F = (B & C) | ((~B) & D); g = i; }
            else if (i < 32) { F = (D & B) | ((~D) & C); g = (5 * i + 1) & 15; }
            else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) & 15; }
            else { F = C ^ (B | (~D)); g = (7 * i) & 15; }
            F = F + A + K[i] + M[g];
            A = D;
            D = C;
            C = B;
            B = B + ((F << S[i]) | (F >> (32 - S[i])));
        }
        a0 += A; b0 += B; c0 += C; d0 += D;
    }
    std::memcpy(out16 + 0, &a0, 4);
    std::memcpy(out16 + 4, &b0, 4);
    std::memcpy(out16 + 8, &c0, 4);
    std::memcpy(out16 + 12, &d0, 4);
}

void sha256_sum(const uint8_t* data, size_t len, uint8_t out32[32]) noexcept {
    mbedtls_sha256(data, len, out32, 0);
}

std::string to_hex_lower(const uint8_t* data, size_t len) {
    static constexpr char lut[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = lut[data[i] >> 4];
        out[i * 2 + 1] = lut[data[i] & 0x0f];
    }
    return out;
}

std::string to_hex_upper(const uint8_t* data, size_t len) {
    static constexpr char lut[] = "0123456789ABCDEF";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = lut[data[i] >> 4];
        out[i * 2 + 1] = lut[data[i] & 0x0f];
    }
    return out;
}

static inline int hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool decode_hex_clean(std::string_view raw, std::string& clean_lower_hex, std::vector<uint8_t>& even_bytes) {
    clean_lower_hex.clear();
    even_bytes.clear();
    size_t s = 0, e = raw.size();
    while (s < e && std::isspace(static_cast<unsigned char>(raw[s]))) ++s;
    while (e > s && std::isspace(static_cast<unsigned char>(raw[e - 1]))) --e;
    raw = raw.substr(s, e - s);
    if (raw.size() >= 2 && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')) raw.remove_prefix(2);
    for (char c : raw) {
        if (c == ':' || c == '-' || c == ' ') continue;
        int v = hex_val(c);
        if (v < 0) return false;
        clean_lower_hex.push_back(static_cast<char>(v < 10 ? ('0' + v) : ('a' + v - 10)));
    }
    if (clean_lower_hex.empty()) return false;
    size_t pairs = clean_lower_hex.size() / 2;
    even_bytes.resize(pairs);
    for (size_t i = 0; i < pairs; ++i) {
        even_bytes[i] = static_cast<uint8_t>((hex_val(clean_lower_hex[i * 2]) << 4) | hex_val(clean_lower_hex[i * 2 + 1]));
    }
    return true;
}

std::vector<uint8_t> next_prefix_bytes(const std::vector<uint8_t>& pfx) {
    if (pfx.empty()) return {};
    std::vector<uint8_t> out = pfx;
    for (int i = static_cast<int>(out.size()) - 1; i >= 0; --i) {
        if (out[i] < 0xFF) {
            out[i]++;
            out.resize(static_cast<size_t>(i + 1));
            return out;
        }
    }
    return {};
}

std::string clean_domain(std::string_view raw, bool* had_wildcard) {
    if (had_wildcard) *had_wildcard = false;
    size_t s = 0, e = raw.size();
    while (s < e && std::isspace(static_cast<unsigned char>(raw[s]))) ++s;
    while (e > s && std::isspace(static_cast<unsigned char>(raw[e - 1]))) --e;
    std::string out;
    out.reserve(e - s);
    for (size_t i = s; i < e; ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(raw[i]))));
    }
    while (out.size() >= 2 && (out.rfind("*.", 0) == 0 || out.rfind("%.", 0) == 0)) {
        if (had_wildcard) *had_wildcard = true;
        out.erase(0, 2);
    }
    while (!out.empty() && out.back() == '.') out.pop_back();
    return out;
}

std::string reverse_utf8_codepoints(std::string_view s) {
    std::vector<std::string_view> cps;
    cps.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t len = 1;
        if ((c & 0x80) == 0) len = 1;
        else if ((c & 0xE0) == 0xC0) len = 2;
        else if ((c & 0xF0) == 0xE0) len = 3;
        else if ((c & 0xF8) == 0xF0) len = 4;
        if (i + len > s.size()) len = 1;
        cps.push_back(s.substr(i, len));
        i += len;
    }
    std::string out;
    out.reserve(s.size());
    for (auto it = cps.rbegin(); it != cps.rend(); ++it) {
        out.append(*it);
    }
    return out;
}

RouteInfo route_domain(std::string_view domain) {
    RouteInfo ri;
    ri.input_domain = std::string(domain);
    ri.clean_domain = clean_domain(domain);
    ri.rev_domain = reverse_utf8_codepoints(ri.clean_domain);
    ri.rev_prefix_lo = ri.rev_domain + ".";
    ri.rev_prefix_hi = ri.rev_domain + "/";

    size_t dot1 = ri.rev_domain.find('.');
    if (dot1 == std::string::npos) {
        ri.root_key = ri.rev_domain + ".";
    } else {
        size_t dot2 = ri.rev_domain.find('.', dot1 + 1);
        if (dot2 == std::string::npos) ri.root_key = ri.rev_domain;
        else ri.root_key = ri.rev_domain.substr(0, dot2);
    }
    uint8_t digest[16];
    md5_sum(reinterpret_cast<const uint8_t*>(ri.root_key.data()), ri.root_key.size(), digest);
    ri.md5_hex = to_hex_lower(digest, 16);
    ri.shard_id = static_cast<int>(digest[0]);

    char sp[64];
    std::snprintf(sp, sizeof(sp), "base/v1/data/shard-%03d.parquet", ri.shard_id);
    ri.shard_path = sp;
    return ri;
}

bool route_hex_nibble(std::string_view raw_hex, std::string_view index_dir,
                      std::string& clean_hex, std::vector<uint8_t>& prefix_bytes,
                      bool& full_even, int& nibble, std::string& rel_path) {
    if (!decode_hex_clean(raw_hex, clean_hex, prefix_bytes)) return false;
    full_even = (clean_hex.size() % 2 == 0);
    nibble = hex_val(clean_hex[0]);
    char buf[128];
    std::snprintf(buf, sizeof(buf), "base/v1/index/%.*s/part-%02d.parquet",
                  static_cast<int>(index_dir.size()), index_dir.data(), nibble);
    rel_path = buf;
    return true;
}

static std::once_flag g_reg_once;
static std::vector<CTLogEntry> g_logs;
static std::unordered_map<uint16_t, size_t> g_log_by_id16;
static std::unordered_map<std::string, size_t> g_log_by_pfx;
static std::vector<KnownCAEntry> g_cas;

static void init_registry() {
    g_logs = {
        {"DigiCert", "Sphinx2026h2", "rfc6962", 2227052626LL, "944e4387faecc1ef", "lE5Dh/rswe+B8xkkJqgYZQHH0184AgE/cmd9VTcuGdg=", "https://sphinx.ct.digicert.com/2026h2", false, "", 0},
        {"DigiCert", "Sphinx2027h1", "rfc6962", 989818597LL, "46a23967c60db646", "RqI5Z8YNtkaHxm89+ZmUdpOmphEghFfVVefj0KHZtkY=", "https://sphinx.ct.digicert.com/2027h1", false, "", 0},
        {"DigiCert", "Sphinx2027h2", "rfc6962", 42119LL, "1fb0f8a92d8adda1", "H7D4qS2K3aEhd2wF4qouFbrLxitlOTaVV2qqtS4R0R0=", "https://sphinx.ct.digicert.com/2027h2", false, "", 0},
        {"DigiCert", "Wyvern2026h2", "rfc6962", 2277250295LL, "c2317e574519a345", "wjF+V0UZo0XufzjespBB68fCIVoiv3/Vta12mtkOUs0=", "https://wyvern.ct.digicert.com/2026h2", false, "", 0},
        {"DigiCert", "Wyvern2027h1", "rfc6962", 1094698259LL, "001a5d1a1c2d9375", "ABpdGhwtk3W2SFV4+C9xoa5u7zl9KXyK4xV7yt7hoB4=", "https://wyvern.ct.digicert.com/2027h1", false, "", 0},
        {"DigiCert", "Wyvern2027h2", "rfc6962", 42184LL, "37aa07cc216f2e6d", "N6oHzCFvLm2RnHCdJNj3MbAPKxR8YhzAkaX6GoTYFt0=", "https://wyvern.ct.digicert.com/2027h2", false, "", 0},
        {"Geomys", "Trastevere2026h2", "static_ct", 71635810LL, "c8c683ba1a79bca3", "yMaDuhp5vKPNGyZsbZ6MzSf0hFEMerHyV59nUhBYOgM=", "https://trastevere2026h2.skylight.geomys.org", false, "", 0},
        {"Geomys", "Trastevere2027h1", "static_ct", 237242570LL, "176dd142bf0aacbc", "F23RQr8KrLyBjUUTu9zDCtteWTJiU5KLmtfLdg/247k=", "https://trastevere2027h1.skylight.geomys.org", false, "", 0},
        {"Geomys", "Trastevere2027h2", "static_ct", 132288LL, "75920828af3a6355", "dZIIKK86Y1XymO0JfjR1dfm5hDwR4TkfV0QpnxyujO4=", "https://trastevere2027h2.skylight.geomys.org", false, "", 0},
        {"Geomys", "Trastevere2028h1", "static_ct", 132224LL, "8f972de9cf53d9ea", "j5ct6c9T2eqhZDHY6vWLWGZ8/QysT5c0VLGZaVHvlYc=", "https://trastevere2028h1.skylight.geomys.org", false, "", 0},
        {"Geomys", "Trastevere2028h2", "static_ct", 132202LL, "cba559e01483c99f", "y6VZ4BSDyZ+U7N2er0ezmWM1bZ/1wShe6un50SqgTMc=", "https://trastevere2028h2.skylight.geomys.org", false, "", 0},
        {"Geomys", "Tuscolo2026h2", "static_ct", 1108569759LL, "46af863d3b3ee59f", "Rq+GPTs+5Z+ld96oJF02sNntIqIj9GF3QSKUUu6VUF8=", "https://tuscolo2026h2.skylight.geomys.org", false, "", 0},
        {"Geomys", "Tuscolo2027h1", "static_ct", 1114332935LL, "596e6c338694b259", "WW5sM4aUsllyolbIoOjdkEp26Ag92oc7AQg4KBQ87lk=", "https://tuscolo2027h1.skylight.geomys.org", false, "", 0},
        {"Geomys", "Tuscolo2027h2", "static_ct", 155704LL, "d5de55eeba08b60c", "1d5V7roItgyf/BjFE75qYLoARga8WVuWu0T2LMV9Ofo=", "https://tuscolo2027h2.skylight.geomys.org", false, "", 0},
        {"Geomys", "Tuscolo2028h1", "static_ct", 132302LL, "4de7c3efe537669a", "TefD7+U3ZpoMsB44OPqv3PCMmoBWM55wK1iVm9FxiS4=", "https://tuscolo2028h1.skylight.geomys.org", false, "", 0},
        {"Geomys", "Tuscolo2028h2", "static_ct", 132249LL, "035f1e6109e7e386", "A18eYQnn44YBqbhkHlfl9aePeIcnUy/PQlPx68mqDzk=", "https://tuscolo2028h2.skylight.geomys.org", false, "", 0},
        {"GoDaddy", "Aquamarine2026h2", "static_ct", 64426406LL, "ea3006949d42ba7b", "6jAGlJ1CunsD2FCB4yYsua5xil5vUDT3ePE4BU6CdFw=", "https://ct-log-api.godaddy.com/aquamarine2026h2", false, "", 0},
        {"GoDaddy", "Aquamarine2027h1", "static_ct", 416584272LL, "fdc2e805b884f3f0", "/cLoBbiE8/CzcwbEliJzk9OExUIiB/1Aj+4CBc6jVhY=", "https://ct-log-api.godaddy.com/aquamarine2027h1", false, "", 0},
        {"GoDaddy", "Aquamarine2027h2", "static_ct", 5427LL, "f0b0c1868d4a26a2", "8LDBho1KJqIqj/7ghUOplCvvi7u69tYBqyHdvnFJ/68=", "https://ct-log-api.godaddy.com/aquamarine2027h2", false, "", 0},
        {"GoDaddy", "Aquamarine2028h1", "static_ct", 5430LL, "361d8f346f7eda06", "Nh2PNG9+2gYj4hlfNqqVGKiHKCEzvpzppruUJGPrTaY=", "https://ct-log-api.godaddy.com/aquamarine2028h1", false, "", 0},
        {"GoDaddy", "Aquamarine2028h2", "static_ct", 5350LL, "fe3c32c52dd1d6d5", "/jwyxS3R1tXbsRUdYe6iH5EhBfIZa1UNh/as89aPnFM=", "https://ct-log-api.godaddy.com/aquamarine2028h2", false, "", 0},
        {"Google", "Argon2026h2", "rfc6962", 3501950757LL, "d76d7d10d1a7f577", "1219ENGn9XfCx+lf1wC/+YLJM1pl4dCzAXMXwMjFaXc=", "https://ct.googleapis.com/logs/us1/argon2026h2", false, "", 0},
        {"Google", "Argon2027h1", "rfc6962", 1003958630LL, "d6d58da9d01753f3", "1tWNqdAXU/NqSqDHV0kCr+vH3CzTjNn3ZMgMiRkenwI=", "https://ct.googleapis.com/logs/us1/argon2027h1", false, "", 0},
        {"Google", "ParcelYard2026h2", "static_ct", 1697694308LL, "badb88a46f9cafa4", "utuIpG+cr6QJDoLlk1bbbni0pT9YLbCBl5UkLym2jJg=", "https://storage.googleapis.com/parcelyard2026h2.prod.certificate.transparency.goog", false, "", 0},
        {"Google", "ParcelYard2027h1", "static_ct", 1371025564LL, "1c897407e6010a01", "HIl0B+YBCgEpO7Z439ejaM6xjMpSHcyk04bkoy5bXQQ=", "https://storage.googleapis.com/parcelyard2027h1.prod.certificate.transparency.goog", false, "", 0},
        {"Google", "ParcelYard2027h2", "static_ct", 12460LL, "6984b7233cb274b2", "aYS3IzyydLLRRn2l4EDXH+upCiHniGU3Srn5vPhocjc=", "https://storage.googleapis.com/parcelyard2027h2.prod.certificate.transparency.goog", false, "", 0},
        {"Google", "PlumbersArms2026h2", "static_ct", 1697097759LL, "20f05faaa3a492fc", "IPBfqqOkkvxqwUjMM6ICNhhrSfqpfmuzkk+yXsNrHDU=", "https://storage.googleapis.com/plumbersarms2026h2.prod.certificate.transparency.goog", false, "", 0},
        {"Google", "PlumbersArms2027h1", "static_ct", 1371678669LL, "5ff9c0fba42dac78", "X/nA+6QtrHjOZELrGazggaKb1OL7U68MYzB55QWCBMk=", "https://storage.googleapis.com/plumbersarms2027h1.prod.certificate.transparency.goog", false, "", 0},
        {"Google", "PlumbersArms2027h2", "static_ct", 12494LL, "337a9ec7cae6a904", "M3qex8rmqQSLdS8tk65+SyqQLSG0lxKdg+J5x1PJL4w=", "https://storage.googleapis.com/plumbersarms2027h2.prod.certificate.transparency.goog", false, "", 0},
        {"Google", "Xenon2026h2", "rfc6962", 3037394949LL, "d809553b944f7aff", "2AlVO5RPev/IFhlvlE+Fq7D4/F6HVSYPFdEucrtFSxQ=", "https://ct.googleapis.com/logs/eu1/xenon2026h2", false, "", 0},
        {"Google", "Xenon2027h1", "rfc6962", 844984485LL, "44c2bd0ce9140e64", "RMK9DOkUDmSlyUoBkwpaobs1lw4A7hEWiWgqHETXtWY=", "https://ct.googleapis.com/logs/eu1/xenon2027h1", false, "", 0},
        {"IPng Networks", "Gouda2026h2", "static_ct", 1294825141LL, "1a8b9d6b0ffebf81", "Goudaw/+v4G0eTnG0jEKhtbRAtTwRuIYLJ3jX14mJe8=", "https://gouda2026h2.mon.ct.ipng.ch", false, "", 0},
        {"IPng Networks", "Gouda2027h1", "static_ct", 767673261LL, "1a8b9d6b8dd791d1", "Gouda43XkdHNBUnttgNV1ga2T60w23H+eI8Px8j7xLE=", "https://gouda2027h1.mon.ct.ipng.ch", false, "", 0},
        {"IPng Networks", "Gouda2027h2", "static_ct", 23133LL, "1a8b9d695362d864", "GoudaVNi2GSSp7niI2BuNOzp4xC6NPuTBXhdKc5XV+s=", "https://gouda2027h2.mon.ct.ipng.ch", false, "", 0},
        {"IPng Networks", "Gouda2028h1", "static_ct", 5656LL, "1205d0255ac1893c", "EgXQJVrBiTyuVBBwPE8Sc/yXAOErWEp/gGrcVVWAwLE=", "https://gouda2028h1.mon.ct.ipng.ch", false, "", 0},
        {"IPng Networks", "Gouda2028h2", "static_ct", 5617LL, "00d5c252a669cdfe", "ANXCUqZpzf6O0sgXpi5M/O2SyHSR7pccmv3bUoh4hag=", "https://gouda2028h2.mon.ct.ipng.ch", false, "", 0},
        {"IPng Networks", "Halloumi2026h2a", "static_ct", 1348852896LL, "26e3646e58692123", "JuNkblhpISO8ND9HJDWbN5LNJFqI2BXTkzP9mRirRyM=", "https://halloumi2026h2a.mon.ct.ipng.ch", false, "", 0},
        {"IPng Networks", "Halloumi2027h1", "static_ct", 1000029026LL, "44e822fc2bab0e92", "ROgi/CurDpLu0On61pZkYCd20Bdg4IkFCckjobA/w38=", "https://halloumi2027h1.mon.ct.ipng.ch", false, "", 0},
        {"IPng Networks", "Halloumi2027h2", "static_ct", 22933LL, "09157f632d46c7f7", "CRV/Yy1Gx/dtlSZUk7wPALOVrF2zorJr+wQ9ukrGOJM=", "https://halloumi2027h2.mon.ct.ipng.ch", false, "", 0},
        {"IPng Networks", "Halloumi2028h1", "static_ct", 5693LL, "ebe6bd0bea893a44", "6+a9C+qJOkTtPzg+2/4QzZnxhphufXsmsBqEMk57934=", "https://halloumi2028h1.mon.ct.ipng.ch", false, "", 0},
        {"IPng Networks", "Halloumi2028h2", "static_ct", 5615LL, "00b356cfdde524b4", "ALNWz93lJLRlXUxjZTxSUMQ04goEhRA5uv1kzlyFq2s=", "https://halloumi2028h2.mon.ct.ipng.ch", false, "", 0},
        {"Let's Encrypt", "Sycamore2026h2", "static_ct", 1146147751LL, "6cfe501943a85ea9", "bP5QGUOoXqkWvFLRM+TcyR7xQRx9JYQg0XOAnhgY6zo=", "https://mon.sycamore.ct.letsencrypt.org/2026h2", false, "", 0},
        {"Let's Encrypt", "Sycamore2027h1", "static_ct", 1784554283LL, "8eca470bacde6af3", "jspHC6zeavOiBrCkeoS3Rv4fxr+VPiXmm07kAkjzxug=", "https://mon.sycamore.ct.letsencrypt.org/2027h1", false, "", 0},
        {"Let's Encrypt", "Sycamore2027h2", "static_ct", 27273344LL, "e5e36247d92ef4ad", "5eNiR9ku9K2jhYO1NZHbcp/C8ArktnRRdNPd/GqiU4g=", "https://mon.sycamore.ct.letsencrypt.org/2027h2", false, "", 0},
        {"Let's Encrypt", "Willow2026h2", "static_ct", 1091969959LL, "a826cbe30ac63512", "qCbL4wrGNRJGUz/gZfFPGdluGQgTxB3ZbXkAsxI8VSc=", "https://mon.willow.ct.letsencrypt.org/2026h2", false, "", 0},
        {"Let's Encrypt", "Willow2027h1", "static_ct", 1717489894LL, "a2810018734e176e", "ooEAGHNOF24dR+CVQPOBulRml81jqENQcW64CU7a8Q0=", "https://mon.willow.ct.letsencrypt.org/2027h1", false, "", 0},
        {"Let's Encrypt", "Willow2027h2", "static_ct", 29621148LL, "a695a2ad926d6f99", "ppWirZJtb5lujvxJAUJX2LvwRqfWJYm4jcLXh2x45S8=", "https://mon.willow.ct.letsencrypt.org/2027h2", false, "", 0},
        {"Microsec", "Eszigno2026h2", "static_ct", 99098578LL, "28d3c68ea183636f", "KNPGjqGDY293g5DLHjiKzpOgTpFpnQdXNunGFtEf4Gc=", "https://eszigno2026h2.mon.ct.e-szigno.hu", false, "", 0},
        {"Microsec", "Eszigno2027h1", "static_ct", 490696592LL, "781026620c57ae70", "eBAmYgxXrnCeBgs/iwSfqrh6aXhhDP+YpDWqAgNwe9k=", "https://eszigno2027h1.mon.ct.e-szigno.hu", false, "", 0},
        {"Microsec", "Eszigno2027h2", "static_ct", 5228LL, "1ab9e9a45fc2b784", "GrnppF/Ct4QLH+fciv7lRpXau5p8I9NfpTclu4k6md0=", "https://eszigno2027h2.mon.ct.e-szigno.hu", false, "", 0},
        {"Microsec", "Eszigno2028h1", "static_ct", 5217LL, "6ddc9de98b19810a", "bdyd6YsZgQp1oXcR+tZVoOVbdYzpKkXZg27d9PznIBM=", "https://eszigno2028h1.mon.ct.e-szigno.hu", false, "", 0},
        {"Microsec", "Eszigno2028h2", "static_ct", 5157LL, "da22a348ef1bbb31", "2iKjSO8buzFuV+ARSkqcdAe1DxOmJTk9JtLe4joj4hY=", "https://eszigno2028h2.mon.ct.e-szigno.hu", false, "", 0},
        {"Sectigo", "Elephant2026h2", "rfc6962", 2139270276LL, "af67883b57b04edd", "r2eIO1ewTt2Pptl+9i6o64EKx3Fg8CReVdYML+eFhzo=", "https://elephant2026h2.ct.sectigo.com", false, "", 0},
        {"Sectigo", "Elephant2027h2", "rfc6962", 35110LL, "a2490cdcdb8e33a4", "okkM3NuOM6QAMhdg1tTVGiA2GR6nfZaL4mqKAPb///c=", "https://elephant2027h2.ct.sectigo.com", false, "", 0},
        {"Sectigo", "Mammoth2026h2", "rfc6962", 57634084LL, "94b1c18ab0d057c4", "lLHBirDQV8R74KwEDh8svI3DdXJ7yVHyClJhJoY7pzw=", "https://mammoth2026h2.ct.sectigo.com", false, "", 0},
        {"Sectigo", "Sabre2026h2", "rfc6962", 68732793LL, "1f56d1ab94704a41", "H1bRq5RwSkHdP+r99GmTVTAsFDG/5hNGCJ//rnldzC8=", "https://sabre2026h2.ct.sectigo.com", false, "", 0},
        {"Sectigo", "Tiger2026h2", "rfc6962", 2541120970LL, "c8a3c47fc7b3adb9", "yKPEf8ezrbk1awE/anoSbeM6TkOlxkb5l605dZkdz5o=", "https://tiger2026h2.ct.sectigo.com", false, "", 0},
        {"Sectigo", "Tiger2027h1", "rfc6962", 1453778118LL, "1c9f682ce9faf045", "HJ9oLOn68EVpUPgbloqH3dsyENhM5siy44JSSsTPWZ8=", "https://tiger2027h1.ct.sectigo.com", false, "", 0},
        {"Sectigo", "Tiger2027h2", "rfc6962", 34313LL, "03802ac262f6e05e", "A4AqwmL24F4D+Lxve5hRMk/Xaj31t1lRdeIi+46b1fY=", "https://tiger2027h2.ct.sectigo.com", false, "", 0},
        {"TrustAsia", "Luoshu2027", "static_ct", 1048911322LL, "573448cc6e1d2c0d", "VzRIzG4dLA3JS2nyh9Hv5IPHolxQxTILuzrep29usEE=", "https://luoshu2027.trustasia.com/luoshu2027", false, "", 0},
        {"Cloudflare", "Nimbus2026", "rfc6962", 6889022847LL, "cb38f715897c84a1", "yzj3FYl8hKFEX1vB3fvJbvKaWc1HCmkFhbDLFMMUWOc=", "https://ct.cloudflare.com/logs/nimbus2026", true, "64-entry get-entries cap + WAF rate limit", 0},
        {"Cloudflare", "Nimbus2027", "rfc6962", 1677197999LL, "4c63dc98e59c1dab", "TGPcmOWcHauI9h6KPd6uj6tEozd7X5uUw/uhnPzBviY=", "https://ct.cloudflare.com/logs/nimbus2027", true, "64-entry get-entries cap + WAF rate limit", 0},
        {"Sectigo", "Elephant2027h1", "rfc6962", 1399777233LL, "604c9aaf7a7f775f", "YEyar3p/d18B1Ab8kg3ImesLHH34yVIb+voXdzuXi8k=", "https://elephant2027h1.ct.sectigo.com", true, "HTTP 429 throttling", 0},
        {"TrustAsia", "HETU2027", "rfc6962", 1050653974LL, "eddaeb815c632134", "7drrgVxjITRJtHvlB3kFq9DZMUfCesUUazvFjkPptsc=", "https://hetu2027.trustasia.com/hetu2027", true, "HTTP 429 throttling", 0},
        {"TrustAsia", "log2026a", "rfc6962", 3096410875LL, "74db9d58f7d47e9d", "dNudWPfUfp39eHoWKpkcGM9pjafHKZGMmhiwRQ26RLw=", "https://ct2026-a.trustasia.com/log2026a", true, "Origin database read latency", 0},
        {"TrustAsia", "log2026b", "rfc6962", 3117362865LL, "25b7efdea1130193", "Jbfv3qETAZPtkweXcKoyKiZiDeNayKp8dRl94LGp4GU=", "https://ct2026-b.trustasia.com/log2026b", true, "Origin database read latency", 0},
    };
    for (size_t i = 0; i < g_logs.size(); ++i) {
        std::string pfx = g_logs[i].hex_prefix_8;
        for (char& c : pfx) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        uint16_t lid = static_cast<uint16_t>(duckdb_hash_bytes(reinterpret_cast<const uint8_t*>(pfx.data()), pfx.size()) % 65535ULL);
        g_logs[i].log_id_16 = lid;
        g_log_by_pfx[pfx] = i;
        g_log_by_id16[lid] = i;

        std::string u = g_logs[i].base_url;
        while (!u.empty() && u.back() == '/') u.pop_back();
        const std::string cands[3] = {g_logs[i].base_url, u, u + "/"};
        for (const auto& cand : cands) {
            uint8_t sum[32];
            sha256_sum(reinterpret_cast<const uint8_t*>(cand.data()), cand.size(), sum);
            std::string upfx = to_hex_lower(sum, 8);
            uint16_t ulid = static_cast<uint16_t>(duckdb_hash_bytes(reinterpret_cast<const uint8_t*>(upfx.data()), upfx.size()) % 65535ULL);
            if (g_log_by_pfx.find(upfx) == g_log_by_pfx.end()) g_log_by_pfx[upfx] = i;
            if (g_log_by_id16.find(ulid) == g_log_by_id16.end()) g_log_by_id16[ulid] = i;
        }
    }
    g_cas = {
        {"gts-we1", "Google Trust Services WE1", "90a7b951552ca0f111a277067b8f1a7e1b3994b50c0f59712587ffc9927554f7"},
        {"gts-we2", "Google Trust Services WE2", "a57976372d2b987f880b3a41e36aa642681aa0c02b13b72259ac7e21a2ee8a2f"},
        {"gts-we3", "Google Trust Services WE3", "cb707ed1f1ad20b0f89597f5faf32ae6c808c0604600401cf38cb3115013275f"},
        {"gts-we4", "Google Trust Services WE4", "a2a0daf78a2cc982fda8e227727311e5ac7776e65af68a56dba80dabab15da63"},
        {"gts-we5", "Google Trust Services WE5", "b876efc3d3ba5618c326f379f05ea394258992670c98ce9e36c45efd88addb8e"},
        {"gts-wr1", "Google Trust Services WR1", "db387f458d3fb3fd0438294a654d469a7aad5aa4fefc3de37f403e13df94eb29"},
        {"gts-wr2", "Google Trust Services WR2", "9512af142ed5fbdd52cd376edab5f6f78b89fcf41af7409ad9fdd31c4e827d09"},
        {"gts-wr3", "Google Trust Services WR3", "da2573b9c9f2a16c1d6c74fc8193151fe53bbd75130af497d231c55d864a3f8d"},
        {"gts-wr4", "Google Trust Services WR4", "78eb41f230dbddc7fe29ef8d13a0d8a9ab249be7c3b59b558732e09e79cd99f2"},
        {"gts-wr5", "Google Trust Services WR5", "347fca44ab7cd09ad672b85fc7d0954c07d543c0b672f0ec99ac3f2a635440e4"},
        {"letsencrypt-e5", "Let's Encrypt E5", "d01b82188bed9dfb11e697bcf1c7dc5c76ac3580435a6c936a5fd62e5c7b9849"},
        {"letsencrypt-e6", "Let's Encrypt E6", "0e734e72a6029bd3e3230f49d1c05a2b2fd3deb493aba3218edf41135d01a017"},
        {"letsencrypt-e7", "Let's Encrypt E7", "f904e680fbc556a099d9ea0d95fb3119df2206376603dea537a7ceb281ddd8c4"},
        {"letsencrypt-e8", "Let's Encrypt E8", "3f4a6656f094f218b337f3c4024a2b780ad280f1b90c1a94dc7a2c1ed295c19c"},
        {"letsencrypt-e9", "Let's Encrypt E9", "17edb9fceeec06c11ccb0ff4be082f2da5e8a9a3f8df199e3801ed1d4cc36f13"},
        {"letsencrypt-r10", "Let's Encrypt R10", "ac5686c58de1ae210453c722ea98f5e4408601ab6fe99c0e49cb9d52c38b2de9"},
        {"letsencrypt-r11", "Let's Encrypt R11", "5a01ff54d36e9897d95bbf0610433fba57e24e2e36e382ae7081f1153fbc1541"},
        {"letsencrypt-r12", "Let's Encrypt R12", "4484a719410a6ada7b9bcc6d763a0c7b5f13ec9c67b71dba394274bac0d3229d"},
        {"letsencrypt-r13", "Let's Encrypt R13", "b5d43201f79753c98bb459170e614d07177fd3ac565f3f3578b9a0e8d5b35959"},
        {"letsencrypt-r14", "Let's Encrypt R14", "57e86b53d01fdd624f869ca5068abd1916df01c324bf41732156f84839d50efa"},
        {"letsencrypt-r3", "Let's Encrypt R3", "bde18ac64b30e7e33c6407fcc625b80a8be4e59000aefe703506d2bf7645f810"},
    };
}

const std::vector<CTLogEntry>& all_ct_logs() {
    std::call_once(g_reg_once, init_registry);
    return g_logs;
}

const CTLogEntry* lookup_log_by_id16(uint16_t id) {
    std::call_once(g_reg_once, init_registry);
    auto it = g_log_by_id16.find(id);
    return it == g_log_by_id16.end() ? nullptr : &g_logs[it->second];
}

const CTLogEntry* lookup_log_by_prefix(std::string_view hex_prefix) {
    std::call_once(g_reg_once, init_registry);
    std::string k(hex_prefix);
    for (char& c : k) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    auto it = g_log_by_pfx.find(k);
    return it == g_log_by_pfx.end() ? nullptr : &g_logs[it->second];
}

const std::vector<KnownCAEntry>& all_known_cas() {
    std::call_once(g_reg_once, init_registry);
    return g_cas;
}

std::string lookup_ca_name_by_digest_prefix(std::string_view hex_digest_or_prefix) {
    std::call_once(g_reg_once, init_registry);
    std::string h;
    for (char c : hex_digest_or_prefix) {
        if (!std::isspace(static_cast<unsigned char>(c)))
            h.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (h.size() < 8) return "";
    std::string matched;
    for (const auto& ca : g_cas) {
        std::string_view full(ca.issuer_sha256);
        if (full.substr(0, h.size()) == h) {
            if (!matched.empty()) return "";
            matched = ca.display_name;
        }
    }
    return matched;
}

std::string resolve_issuer_input(std::string_view in) {
    std::call_once(g_reg_once, init_registry);
    std::string k;
    for (char c : in) {
        if (!std::isspace(static_cast<unsigned char>(c)))
            k.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    for (const auto& ca : g_cas) {
        if (k == ca.alias || ("letsencrypt-" + k) == ca.alias || ("gts-" + k) == ca.alias) {
            return ca.issuer_sha256;
        }
    }
    return std::string(in);
}

} // namespace ctq
