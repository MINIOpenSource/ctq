#pragma once
#include "common.hpp"
#include "net_h2.hpp"
#include "parquet.hpp"
#include "registry.hpp"
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace ctq {

inline constexpr const char* kHFMainBaseURL = "https://huggingface.co/datasets/miniopendata/tls-ct/resolve/main";
inline constexpr const char* kHFMainDatasetPage = "https://huggingface.co/datasets/miniopendata/tls-ct";

struct CTSighting {
    uint16_t log_id = 0;
    std::string log_operator;
    std::string log_name;
    std::string log_protocol;
    std::string log_base_url;
    uint8_t entry_type = 0;
    int64_t leaf_index = 0;
    int64_t delta_ms = 0;
    std::string timestamp_iso;
};

struct CertRecord {
    std::string domain;
    std::string rev_domain;
    std::string cert_sha256;
    std::string cert_serial;
    std::string spki_sha256;
    std::string issuer_sha256;
    std::string issuer_known_ca;
    std::string ski;
    std::string aki;
    uint8_t cert_version = 0;
    std::string issuer_cn;
    std::string issuer_org;
    std::string issuer_ou;
    std::string issuer_country;
    std::string subject_cn;
    std::string subject_org;
    std::string subject_ou;
    std::string subject_country;
    std::string subject_state;
    std::string subject_locality;
    std::string subject_street_or_postal;
    std::string subject_serial_number;
    std::string business_category;
    std::string jurisdiction_info;
    int64_t not_before_unix = 0;
    int64_t not_after_unix = 0;
    uint32_t validity_hours = 0;
    std::string sig_alg;
    std::string pubkey_alg;
    uint16_t pubkey_bits = 0;
    uint32_t pubkey_exponent = 0;
    bool has_pubkey_exponent = false;
    uint16_t key_usage = 0;
    std::vector<std::string> key_usage_names;
    std::string ext_key_usage;
    uint8_t is_ca = 0;
    int16_t path_len_constraint = 0;
    bool has_path_len = false;
    std::string validation_level;
    std::string policy_oids;
    bool must_staple = false;
    bool ct_poison = false;
    std::string critical_ext_oids;
    std::string aia_ocsp_urls;
    std::string aia_ca_issuers;
    std::string crl_dp_urls;
    uint16_t san_dns_count = 0;
    std::string san_other_names;
    uint16_t embedded_sct_count = 0;
    std::vector<uint16_t> embedded_sct_logs;
    std::string first_log_id_prefix;
    std::string first_log_name;
    int64_t first_ct_timestamp_ms = 0;
    std::vector<CTSighting> ct_sightings;
    std::string matched_via;
};

struct CertificateDetail {
    CertRecord cert;
    std::string primary_domain;
    std::vector<std::string> all_domains;
    std::string paired_final_sha256;
    std::string paired_precert_sha256;
    std::string paired_domain;
    bool can_fetch_from_ct_origin = false;
};

struct OriginFetchResult {
    std::string log_operator;
    std::string log_name;
    std::string log_protocol;
    std::string origin_url;
    int64_t leaf_index = 0;
    uint8_t entry_type = 0;
    int64_t leaf_timestamp_ms = 0;
    std::string leaf_timestamp_iso;
    std::string cert_sha256;
    bool sha256_verified = false;
    int der_size_bytes = 0;
    std::string cert_pem;
    std::vector<std::string> chain_pem;
    std::vector<std::string> chain_subjects;
    std::string openssl_text;
    double elapsed_ms = 0.0;
};

struct SubdomainEntry {
    std::string domain;
    int cert_rows = 0;
    int distinct_certs = 0;
    int64_t first_seen_ms = 0;
    std::string first_seen_iso;
    int64_t last_seen_ms = 0;
    int64_t max_not_after_unix = 0;
};

struct QueryMeta {
    std::string detected_type;
    std::string target_path;
    std::string protocol;
    int64_t file_size_bytes = 0;
    int total_row_groups = 0;
    int scanned_row_groups = 0;
    int pruned_row_groups = 0;
    int candidate_rows = 0;
    int matched_rows = 0;
    int resolved_shards = 0;
    bool footer_cache_hit = false;
    bool disk_cache_hit = false;
    int64_t range_requests = 0;
    int64_t range_bytes = 0;
    double elapsed_ms = 0.0;
};

struct LookupProgress {
    std::string phase;
    std::string target_path;
    std::string detail;
    int scanned_rgs = 0;
    int total_rgs = 0;
    int pruned_rgs = 0;
    int candidate_rows = 0;
    int matched_rows = 0;
    int hydrated_done = 0;
    int hydrated_total = 0;
    int64_t range_requests = 0;
    int64_t range_bytes = 0;
    double elapsed_ms = 0.0;
};

using ProgressCallback = std::function<void(const LookupProgress&)>;

struct SearchOptions {
    bool include_subdomains = false;
    bool exact_only = false;
    bool deduplicate = true;
    bool valid_only = false;
    bool expired_only = false;
    bool precert_only = false;
    bool final_only = false;
    bool ca_only = false;
    bool leaf_only = false;
    bool keep_wildcards = false;
    bool with_stats = false;
    bool full_columns = false;
    std::string validation_level;
    std::string pubkey_alg;
    std::string issuer_contains;
    std::string country;
    std::string spki_hex;
    std::string aki_hex;
    std::string grep;
    int64_t since_ms = 0;
    int64_t until_ms = 0;
    int limit = 100;

    static SearchOptions from_json(std::string_view j);
};

struct AutoSearchResult {
    bool ok = false;
    std::string error;
    std::string query;
    std::string detected_type;
    std::vector<CertRecord> certs;
    LiveTLSProbeResult live_tls;
    bool has_live_tls = false;
    QueryMeta meta;
};

std::vector<std::string> decode_key_usage_names(uint16_t mask);
bool grep_matches(std::string_view pattern, std::string_view text);

class Engine {
public:
    static Engine& instance();

    ParquetStore& main_store() { return main_store_; }

    void set_progress_callback(ProgressCallback cb);
    void report_progress(const LookupProgress& p);

    AutoSearchResult auto_search(std::string_view raw_query, SearchOptions opts = {});

    bool query_domain(std::string_view raw_domain, const std::vector<std::vector<uint8_t>>& tag8_filters,
                      SearchOptions opts, std::vector<CertRecord>& out, QueryMeta& qm, std::string& err,
                      bool emit_progress = true);

    bool enumerate_subdomains(std::string_view apex, SearchOptions opts,
                              std::vector<SubdomainEntry>& out, QueryMeta& qm, std::string& err);

    bool inspect_certificate(std::string_view primary_domain, std::string_view sha256_or_tag8,
                             CertificateDetail& out, QueryMeta& qm, std::string& err);

    bool fetch_origin_certificate(const CertificateDetail& detail, int preferred_sighting_idx,
                                  OriginFetchResult& out, std::string& err);

    void clear_caches();

private:
    Engine();
    ParquetStore main_store_;
    std::mutex prog_mu_;
    ProgressCallback prog_cb_;
    int64_t last_prog_us_ = 0;
};

void write_query_meta_json(JsonWriter& jw, const QueryMeta& qm);
void write_cert_record_json(JsonWriter& jw, const CertRecord& c);
void write_cert_detail_json(JsonWriter& jw, const CertificateDetail& d);
void write_origin_result_json(JsonWriter& jw, const OriginFetchResult& o);

} // namespace ctq
