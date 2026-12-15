#pragma once
#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ctq {

struct HttpRangeReq {
    int64_t start = -1;
    int64_t end = -1;
};

struct HttpResp {
    int status = 0;
    int64_t total_file_size = -1;
    std::string location;
    std::string protocol;
    std::vector<uint8_t> body;
    std::string error;
};

struct ParsedCertInfo {
    std::string cert_sha256;
    std::string spki_sha256;
    std::string issuer_sha256;
    std::string cert_serial;
    std::string ski;
    std::string aki;
    std::string subject_dn;
    std::string issuer_dn;
    std::string subject_cn;
    std::string subject_org;
    std::string subject_ou;
    std::string subject_country;
    std::string issuer_cn;
    std::string issuer_org;
    std::string issuer_country;
    std::string sig_alg;
    std::string pubkey_alg;
    int pubkey_bits = 0;
    int version = 0;
    bool is_ca = false;
    bool has_path_len = false;
    int path_len = 0;
    uint16_t key_usage = 0;
    std::string ext_key_usage;
    int64_t not_before_unix = 0;
    int64_t not_after_unix = 0;
    std::vector<std::string> dns_sans;
    std::vector<std::string> ip_sans;
    std::vector<std::string> ip_name_constraints;
    std::vector<std::string> other_sans;
    std::string text_dump;
    std::string pem;
};

struct LiveTLSProbeResult {
    bool ok = false;
    std::string error;
    std::string host;
    int port = 443;
    std::string tls_version;
    std::string ciphersuite;
    std::string alpn;
    bool verify_ok = false;
    double elapsed_ms = 0.0;
    ParsedCertInfo leaf;
    std::vector<std::string> chain_subjects;
    std::vector<std::string> chain_pems;
};

bool parse_x509_der_info(const uint8_t* der, size_t len, ParsedCertInfo& out);

LiveTLSProbeResult probe_live_tls(std::string_view host_port, int timeout_ms = 8000);

class HttpPool {
public:
    static HttpPool& instance();

    HttpResp fetch_single(std::string_view url, HttpRangeReq range = {}, int timeout_ms = 15000,
                          bool strict_verify = true, bool bypass_hf_cache = false);

    std::vector<HttpResp> fetch_ranges_batch(std::string_view url, const std::vector<HttpRangeReq>& ranges,
                                             int timeout_ms = 20000, bool strict_verify = true,
                                             bool bypass_hf_cache = false);

    void clear_redirect_cache();

    int64_t total_requests() const noexcept { return total_reqs_.load(std::memory_order_relaxed); }
    int64_t total_bytes() const noexcept { return total_bytes_.load(std::memory_order_relaxed); }
    std::string last_protocol() const;

private:
    HttpPool() = default;
    std::atomic<int64_t> total_reqs_{0};
    std::atomic<int64_t> total_bytes_{0};
};

} // namespace ctq
