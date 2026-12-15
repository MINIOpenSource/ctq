#include "engine.hpp"
#include "../include/ctq.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace ctq {

std::vector<std::string> decode_key_usage_names(uint16_t mask) {
    if (mask == 0) return {};
    static constexpr struct { uint16_t bit; const char* name; } kBits[] = {
        {1 << 0, "DigitalSignature"},
        {1 << 1, "ContentCommitment"},
        {1 << 2, "KeyEncipherment"},
        {1 << 3, "DataEncipherment"},
        {1 << 4, "KeyAgreement"},
        {1 << 5, "CertSign"},
        {1 << 6, "CRLSign"},
        {1 << 7, "EncipherOnly"},
        {1 << 8, "DecipherOnly"},
    };
    std::vector<std::string> out;
    for (const auto& b : kBits) {
        if (mask & b.bit) out.emplace_back(b.name);
    }
    return out;
}

namespace {

std::string resolve_hf_main_base_url() {
    const char* ep = std::getenv("HF_ENDPOINT");
    if (ep && *ep) {
        std::string base = trim_sv(ep);
        while (!base.empty() && base.back() == '/') base.pop_back();
        if (!base.empty()) return base + "/datasets/miniopendata/tls-ct/resolve/main";
    }
    return kHFMainBaseURL;
}

bool glob_match_ci(std::string_view pat, std::string_view txt) {
    size_t p = 0, t = 0, star_p = std::string_view::npos, star_t = 0;
    while (t < txt.size()) {
        if (p < pat.size() && (pat[p] == '?' ||
            std::tolower(static_cast<unsigned char>(pat[p])) == std::tolower(static_cast<unsigned char>(txt[t])))) {
            ++p; ++t;
        } else if (p < pat.size() && pat[p] == '*') {
            star_p = p++;
            star_t = t;
        } else if (star_p != std::string_view::npos) {
            p = star_p + 1;
            t = ++star_t;
        } else {
            return false;
        }
    }
    while (p < pat.size() && pat[p] == '*') ++p;
    return p == pat.size();
}

bool single_grep_atom(std::string_view atom, std::string_view txt) {
    atom = trim_sv(atom);
    if (atom.empty()) return true;
    bool anchor_start = !atom.empty() && atom.front() == '^';
    bool anchor_end = !atom.empty() && atom.back() == '$';
    if (anchor_start) atom.remove_prefix(1);
    if (anchor_end && !atom.empty()) atom.remove_suffix(1);

    if (atom.find('*') != std::string_view::npos || atom.find('?') != std::string_view::npos || anchor_start || anchor_end) {
        std::string g;
        if (!anchor_start) g.push_back('*');
        g.append(atom);
        if (!anchor_end) g.push_back('*');
        return glob_match_ci(g, txt);
    }
    return icontains(txt, atom);
}

} // namespace

bool grep_matches(std::string_view pattern, std::string_view text) {
    if (pattern.empty()) return true;
    size_t pos = 0;
    while (pos <= pattern.size()) {
        size_t bar = pattern.find('|', pos);
        std::string_view sub = (bar == std::string_view::npos) ? pattern.substr(pos) : pattern.substr(pos, bar - pos);
        if (single_grep_atom(sub, text)) return true;
        if (bar == std::string_view::npos) break;
        pos = bar + 1;
    }
    return false;
}

static bool cert_matches_grep(const CertRecord& r, std::string_view pat) {
    if (pat.empty()) return true;
    return grep_matches(pat, r.domain) ||
           grep_matches(pat, r.cert_sha256) ||
           grep_matches(pat, r.cert_serial) ||
           grep_matches(pat, r.spki_sha256) ||
           grep_matches(pat, r.ski) ||
           grep_matches(pat, r.aki) ||
           grep_matches(pat, r.issuer_cn) ||
           grep_matches(pat, r.issuer_org) ||
           grep_matches(pat, r.issuer_known_ca) ||
           grep_matches(pat, r.subject_cn) ||
           grep_matches(pat, r.subject_org) ||
           grep_matches(pat, r.san_other_names) ||
           grep_matches(pat, r.matched_via);
}

SearchOptions SearchOptions::from_json(std::string_view j) {
    SearchOptions o;
    JsonVal v;
    if (!parse_json(j, v) || v.type != JsonVal::OBJ) return o;
    o.include_subdomains = v.get_bool("include_subdomains", false);
    o.exact_only = v.get_bool("exact_only", false);
    o.deduplicate = v.get_bool("deduplicate", true);
    o.valid_only = v.get_bool("valid_only", false);
    o.expired_only = v.get_bool("expired_only", false);
    o.precert_only = v.get_bool("precert_only", false);
    o.final_only = v.get_bool("final_only", false);
    o.ca_only = v.get_bool("ca_only", false);
    o.leaf_only = v.get_bool("leaf_only", false);
    o.keep_wildcards = v.get_bool("keep_wildcards", false);
    o.with_stats = v.get_bool("with_stats", false);
    o.full_columns = v.get_bool("full_columns", false);
    o.validation_level = v.get_str("validation_level");
    o.pubkey_alg = v.get_str("pubkey_alg");
    o.issuer_contains = v.get_str("issuer_contains");
    o.country = v.get_str("country");
    o.spki_hex = v.get_str("spki");
    o.aki_hex = v.get_str("aki");
    o.grep = v.get_str("grep");
    o.since_ms = v.get_i64("since_ms", 0);
    o.until_ms = v.get_i64("until_ms", 0);
    int lim = static_cast<int>(v.get_i64("limit", 100));
    if (lim > 0) o.limit = lim;
    return o;
}

namespace {

bool has_post_hydration_filters(const SearchOptions& opts) {
    return opts.valid_only || opts.expired_only || opts.precert_only || opts.final_only ||
           opts.ca_only || opts.leaf_only || !opts.validation_level.empty() ||
           !opts.pubkey_alg.empty() || !opts.issuer_contains.empty() || !opts.country.empty() ||
           !opts.spki_hex.empty() || !opts.aki_hex.empty() || !opts.grep.empty() ||
           opts.since_ms > 0 || opts.until_ms > 0;
}

void hydrate_record_from_parsed_x509(CertRecord& cr, const ParsedCertInfo& pci, std::string_view fallback_domain) {
    if (cr.domain.empty()) {
        if (!pci.dns_sans.empty()) cr.domain = pci.dns_sans[0];
        else if (!pci.ip_sans.empty()) cr.domain = pci.ip_sans[0];
        else if (!pci.subject_cn.empty()) cr.domain = pci.subject_cn;
        else if (!pci.ip_name_constraints.empty()) cr.domain = pci.ip_name_constraints[0];
        else cr.domain = std::string(fallback_domain);
    }
    if (!pci.cert_sha256.empty()) cr.cert_sha256 = pci.cert_sha256;
    if (!pci.spki_sha256.empty()) cr.spki_sha256 = pci.spki_sha256;
    if (!pci.issuer_sha256.empty()) {
        cr.issuer_sha256 = pci.issuer_sha256;
        if (cr.issuer_known_ca.empty()) cr.issuer_known_ca = lookup_ca_name_by_digest_prefix(cr.issuer_sha256);
    }
    if (!pci.cert_serial.empty()) cr.cert_serial = pci.cert_serial;
    if (!pci.ski.empty()) cr.ski = pci.ski;
    if (!pci.aki.empty()) cr.aki = pci.aki;
    if (pci.version > 0) cr.cert_version = static_cast<uint8_t>(pci.version);
    if (!pci.subject_cn.empty()) cr.subject_cn = pci.subject_cn;
    if (!pci.subject_org.empty()) cr.subject_org = pci.subject_org;
    if (!pci.subject_ou.empty()) cr.subject_ou = pci.subject_ou;
    if (!pci.subject_country.empty()) cr.subject_country = pci.subject_country;
    if (!pci.issuer_cn.empty()) cr.issuer_cn = pci.issuer_cn;
    if (!pci.issuer_org.empty()) cr.issuer_org = pci.issuer_org;
    if (!pci.issuer_country.empty()) cr.issuer_country = pci.issuer_country;
    if (!pci.sig_alg.empty()) cr.sig_alg = pci.sig_alg;
    if (!pci.pubkey_alg.empty()) cr.pubkey_alg = pci.pubkey_alg;
    if (pci.pubkey_bits > 0) cr.pubkey_bits = static_cast<uint16_t>(pci.pubkey_bits);
    if (pci.not_before_unix > 0) cr.not_before_unix = pci.not_before_unix;
    if (pci.not_after_unix > 0) cr.not_after_unix = pci.not_after_unix;
    if (cr.not_after_unix > cr.not_before_unix && cr.not_before_unix > 0) {
        cr.validity_hours = static_cast<uint32_t>((cr.not_after_unix - cr.not_before_unix) / 3600);
    }
    cr.is_ca = pci.is_ca ? 1 : 0;
    if (pci.has_path_len) {
        cr.has_path_len = true;
        cr.path_len_constraint = static_cast<int16_t>(pci.path_len);
    }
    if (pci.key_usage != 0) {
        cr.key_usage = pci.key_usage;
        cr.key_usage_names = decode_key_usage_names(pci.key_usage);
    }
    if (!pci.ext_key_usage.empty()) cr.ext_key_usage = pci.ext_key_usage;
    if (!pci.dns_sans.empty()) cr.san_dns_count = static_cast<uint16_t>(pci.dns_sans.size());
    if (cr.san_other_names.empty() && !pci.other_sans.empty()) {
        std::string joined;
        for (size_t i = 0; i < pci.other_sans.size(); ++i) {
            if (i > 0) joined.push_back('|');
            joined.append(pci.other_sans[i]);
        }
        cr.san_other_names = std::move(joined);
    }
    if (cr.validation_level.empty()) {
        cr.validation_level = !cr.subject_org.empty() ? "OV" : "DV";
    }
}

bool match_hex_prefix_bytes(std::string_view raw_bytes, std::string_view clean_lower_hex,
                            const std::vector<uint8_t>& pfx_bytes, bool full_exact) {
    if (raw_bytes.empty()) return false;
    const auto* b = reinterpret_cast<const uint8_t*>(raw_bytes.data());
    if (full_exact) {
        return raw_bytes.size() == pfx_bytes.size() &&
               (pfx_bytes.empty() || std::memcmp(b, pfx_bytes.data(), pfx_bytes.size()) == 0);
    }
    if (raw_bytes.size() < pfx_bytes.size()) return false;
    if (!pfx_bytes.empty() && std::memcmp(b, pfx_bytes.data(), pfx_bytes.size()) != 0) return false;
    if (clean_lower_hex.size() % 2 == 1) {
        if (raw_bytes.size() <= pfx_bytes.size()) return false;
        uint8_t hi_nib = b[pfx_bytes.size()] >> 4;
        char wc = clean_lower_hex.back();
        uint8_t wnib = static_cast<uint8_t>((wc >= '0' && wc <= '9') ? (wc - '0') : (wc - 'a' + 10));
        return hi_nib == wnib;
    }
    return true;
}

std::string col_str(const FileMetaData& md, const std::map<int, ColumnValues>& cols, const char* name, size_t row) {
    auto it = md.leaf_by_path.find(name);
    if (it == md.leaf_by_path.end()) return "";
    auto cit = cols.find(it->second);
    if (cit == cols.end()) return "";
    return std::string(cit->second.str_at(row));
}

int64_t col_i64(const FileMetaData& md, const std::map<int, ColumnValues>& cols, const char* name, size_t row) {
    auto it = md.leaf_by_path.find(name);
    if (it == md.leaf_by_path.end()) return 0;
    auto cit = cols.find(it->second);
    if (cit == cols.end() || cit->second.is_null(row) || row >= cit->second.i64.size()) return 0;
    return cit->second.i64[row];
}

bool col_i32(const FileMetaData& md, const std::map<int, ColumnValues>& cols, const char* name, size_t row, int32_t& out) {
    auto it = md.leaf_by_path.find(name);
    if (it == md.leaf_by_path.end()) return false;
    auto cit = cols.find(it->second);
    if (cit == cols.end() || cit->second.is_null(row) || row >= cit->second.i32.size()) return false;
    out = cit->second.i32[row];
    return true;
}

bool col_bool(const FileMetaData& md, const std::map<int, ColumnValues>& cols, const char* name, size_t row) {
    auto it = md.leaf_by_path.find(name);
    if (it == md.leaf_by_path.end()) return false;
    auto cit = cols.find(it->second);
    if (cit == cols.end() || cit->second.is_null(row) || row >= cit->second.bools.size()) return false;
    return cit->second.bools[row];
}

std::vector<CTSighting> extract_sightings(const FileMetaData& md, const std::map<int, ColumnValues>& cols, size_t row, int64_t base_ts_ms) {
    auto i1 = md.leaf_by_path.find("ct_sightings.list.element.log_id");
    auto i2 = md.leaf_by_path.find("ct_sightings.list.element.entry_type");
    auto i3 = md.leaf_by_path.find("ct_sightings.list.element.leaf_index");
    auto i4 = md.leaf_by_path.find("ct_sightings.list.element.delta_ms");
    if (i1 == md.leaf_by_path.end() || i2 == md.leaf_by_path.end() || i3 == md.leaf_by_path.end() || i4 == md.leaf_by_path.end()) return {};

    auto c1 = cols.find(i1->second), c2 = cols.find(i2->second), c3 = cols.find(i3->second), c4 = cols.find(i4->second);
    if (c1 == cols.end() || c2 == cols.end() || c3 == cols.end() || c4 == cols.end()) return {};
    if (row >= c1->second.list_i32.size()) return {};

    const auto& logs = c1->second.list_i32[row];
    std::vector<CTSighting> out(logs.size());
    for (size_t i = 0; i < logs.size(); ++i) {
        CTSighting s;
        s.log_id = static_cast<uint16_t>(logs[i]);
        if (const auto* le = lookup_log_by_id16(s.log_id)) {
            s.log_operator = le->op;
            s.log_name = le->name;
            s.log_protocol = le->protocol;
            s.log_base_url = le->base_url;
        }
        if (row < c2->second.list_i32.size() && i < c2->second.list_i32[row].size())
            s.entry_type = static_cast<uint8_t>(c2->second.list_i32[row][i]);
        if (row < c3->second.list_i64.size() && i < c3->second.list_i64[row].size())
            s.leaf_index = c3->second.list_i64[row][i];
        if (row < c4->second.list_i64.size() && i < c4->second.list_i64[row].size())
            s.delta_ms = c4->second.list_i64[row][i];
        if (base_ts_ms > 0) s.timestamp_iso = format_utc_iso_ms(base_ts_ms + s.delta_ms);
        out[i] = std::move(s);
    }
    return out;
}

CertRecord extract_cert_record(const FileMetaData& md, const std::map<int, ColumnValues>& cols, size_t row) {
    CertRecord r;
    r.domain = col_str(md, cols, "domain", row);
    r.rev_domain = col_str(md, cols, "rev_domain", row);
    if (r.domain.empty() && !r.rev_domain.empty()) r.domain = reverse_utf8_codepoints(r.rev_domain);

    auto hex_col = [&](const char* name, bool upper = true) -> std::string {
        std::string raw = col_str(md, cols, name, row);
        if (raw.empty()) return "";
        const auto* p = reinterpret_cast<const uint8_t*>(raw.data());
        return upper ? to_hex_upper(p, raw.size()) : to_hex_lower(p, raw.size());
    };

    r.cert_sha256 = hex_col("cert_sha256");
    r.cert_serial = hex_col("cert_serial");
    r.spki_sha256 = hex_col("spki_sha256");
    r.issuer_sha256 = hex_col("issuer_sha256");
    if (!r.issuer_sha256.empty()) r.issuer_known_ca = lookup_ca_name_by_digest_prefix(r.issuer_sha256);
    r.ski = hex_col("ski");
    r.aki = hex_col("aki");

    int32_t v32 = 0;
    if (col_i32(md, cols, "cert_version", row, v32)) r.cert_version = static_cast<uint8_t>(v32);
    r.issuer_cn = col_str(md, cols, "issuer_cn", row);
    r.issuer_org = col_str(md, cols, "issuer_org", row);
    r.issuer_ou = col_str(md, cols, "issuer_ou", row);
    r.issuer_country = col_str(md, cols, "issuer_country", row);
    r.subject_cn = col_str(md, cols, "subject_cn", row);
    r.subject_org = col_str(md, cols, "subject_org", row);
    r.subject_ou = col_str(md, cols, "subject_ou", row);
    r.subject_country = col_str(md, cols, "subject_country", row);
    r.subject_state = col_str(md, cols, "subject_state", row);
    r.subject_locality = col_str(md, cols, "subject_locality", row);
    r.subject_street_or_postal = col_str(md, cols, "subject_street_or_postal", row);
    r.subject_serial_number = col_str(md, cols, "subject_serial_number", row);
    r.business_category = col_str(md, cols, "business_category", row);
    r.jurisdiction_info = col_str(md, cols, "jurisdiction_info", row);
    r.not_before_unix = col_i64(md, cols, "not_before_unix", row);
    r.not_after_unix = col_i64(md, cols, "not_after_unix", row);
    if (col_i32(md, cols, "validity_hours", row, v32)) r.validity_hours = static_cast<uint32_t>(v32);
    r.sig_alg = col_str(md, cols, "sig_alg", row);
    r.pubkey_alg = col_str(md, cols, "pubkey_alg", row);
    if (col_i32(md, cols, "pubkey_bits", row, v32)) r.pubkey_bits = static_cast<uint16_t>(v32);
    if (col_i32(md, cols, "pubkey_exponent", row, v32)) { r.pubkey_exponent = static_cast<uint32_t>(v32); r.has_pubkey_exponent = true; }
    if (col_i32(md, cols, "key_usage", row, v32)) {
        r.key_usage = static_cast<uint16_t>(v32);
        r.key_usage_names = decode_key_usage_names(r.key_usage);
    }
    r.ext_key_usage = col_str(md, cols, "ext_key_usage", row);
    if (col_i32(md, cols, "is_ca", row, v32)) r.is_ca = static_cast<uint8_t>(v32);
    if (col_i32(md, cols, "path_len_constraint", row, v32)) { r.path_len_constraint = static_cast<int16_t>(v32); r.has_path_len = true; }
    r.validation_level = col_str(md, cols, "validation_level", row);
    r.policy_oids = col_str(md, cols, "policy_oids", row);
    r.must_staple = col_bool(md, cols, "must_staple", row);
    r.ct_poison = col_bool(md, cols, "ct_poison", row);
    r.critical_ext_oids = col_str(md, cols, "critical_ext_oids", row);
    r.aia_ocsp_urls = col_str(md, cols, "aia_ocsp_urls", row);
    r.aia_ca_issuers = col_str(md, cols, "aia_ca_issuers", row);
    r.crl_dp_urls = col_str(md, cols, "crl_dp_urls", row);
    if (col_i32(md, cols, "san_dns_count", row, v32)) r.san_dns_count = static_cast<uint16_t>(v32);
    r.san_other_names = col_str(md, cols, "san_other_names", row);
    if (col_i32(md, cols, "embedded_sct_count", row, v32)) r.embedded_sct_count = static_cast<uint16_t>(v32);

    auto sit = md.leaf_by_path.find("embedded_sct_logs.list.element");
    if (sit != md.leaf_by_path.end()) {
        auto sc = cols.find(sit->second);
        if (sc != cols.end() && row < sc->second.list_i32.size()) {
            for (int32_t lid : sc->second.list_i32[row]) r.embedded_sct_logs.push_back(static_cast<uint16_t>(lid));
        }
    }
    r.first_log_id_prefix = hex_col("first_log_id_prefix", false);
    if (!r.first_log_id_prefix.empty()) {
        if (const auto* le = lookup_log_by_prefix(r.first_log_id_prefix)) {
            r.first_log_name = std::string(le->op) + " " + le->name;
        }
    }
    r.first_ct_timestamp_ms = col_i64(md, cols, "first_ct_timestamp_ms", row);
    r.ct_sightings = extract_sightings(md, cols, row, r.first_ct_timestamp_ms);
    return r;
}

bool matches_cert_filters(const CertRecord& r, const SearchOptions& opts, int64_t now_unix) {
    if (opts.valid_only && (r.not_after_unix == 0 || r.not_after_unix < now_unix)) return false;
    if (opts.expired_only && (r.not_after_unix == 0 || r.not_after_unix >= now_unix)) return false;
    if (opts.precert_only && !r.ct_poison) return false;
    if (opts.final_only && r.ct_poison) return false;
    if (opts.ca_only && r.is_ca == 0) return false;
    if (opts.leaf_only && r.is_ca != 0) return false;
    if (!opts.validation_level.empty() && !iequals(r.validation_level, opts.validation_level)) return false;
    if (!opts.pubkey_alg.empty() && !istarts_with(r.pubkey_alg, opts.pubkey_alg) && !icontains(r.pubkey_alg, opts.pubkey_alg)) return false;
    if (!opts.country.empty() && !iequals(r.subject_country, opts.country)) return false;
    if (!opts.issuer_contains.empty()) {
        if (!icontains(r.issuer_cn, opts.issuer_contains) &&
            !icontains(r.issuer_org, opts.issuer_contains) &&
            !icontains(r.issuer_known_ca, opts.issuer_contains)) {
            return false;
        }
    }
    if (!opts.spki_hex.empty()) {
        std::string ch; std::vector<uint8_t> pb;
        if (decode_hex_clean(opts.spki_hex, ch, pb) && !istarts_with(r.spki_sha256, ch)) return false;
    }
    if (!opts.aki_hex.empty()) {
        std::string ch; std::vector<uint8_t> pb;
        if (decode_hex_clean(opts.aki_hex, ch, pb) && !istarts_with(r.aki, ch)) return false;
    }
    if (opts.since_ms > 0 && r.first_ct_timestamp_ms > 0 && r.first_ct_timestamp_ms < opts.since_ms) return false;
    if (opts.until_ms > 0 && r.first_ct_timestamp_ms > 0 && r.first_ct_timestamp_ms > opts.until_ms) return false;
    if (!opts.grep.empty() && !cert_matches_grep(r, opts.grep)) return false;
    return true;
}

struct TelGuard {
    int64_t req0;
    int64_t bytes0;
    int64_t t0;
    TelGuard()
        : req0(HttpPool::instance().total_requests()),
          bytes0(HttpPool::instance().total_bytes()),
          t0(now_mono_us()) {}
    int64_t cur_reqs() const { return HttpPool::instance().total_requests() - req0; }
    int64_t cur_bytes() const { return HttpPool::instance().total_bytes() - bytes0; }
    double cur_ms() const { return static_cast<double>(now_mono_us() - t0) / 1000.0; }
    void finish(QueryMeta& qm, int matched) const {
        qm.matched_rows = matched;
        qm.range_requests = cur_reqs();
        qm.range_bytes = cur_bytes();
        qm.protocol = HttpPool::instance().last_protocol();
        qm.elapsed_ms = cur_ms();
    }
};

struct PtrItem {
    std::string primary_domain;
    std::string cert_tag8;
    std::string label;
};

} // namespace

Engine::Engine() : main_store_(resolve_hf_main_base_url()) {}

Engine& Engine::instance() {
    static Engine inst;
    return inst;
}

void Engine::set_progress_callback(ProgressCallback cb) {
    std::lock_guard<std::mutex> lk(prog_mu_);
    prog_cb_ = std::move(cb);
    last_prog_us_ = 0;
}

void Engine::report_progress(const LookupProgress& p) {
    ProgressCallback cb;
    {
        std::lock_guard<std::mutex> lk(prog_mu_);
        if (!prog_cb_) return;
        int64_t now = now_mono_us();
        if (p.phase != "done" && p.phase != "routing" && p.phase != "footer" && (now - last_prog_us_) < 55000) {
            return;
        }
        last_prog_us_ = now;
        cb = prog_cb_;
    }
    if (cb) cb(p);
}

void Engine::clear_caches() {
    main_store_.clear_mem_cache();
    HttpPool::instance().clear_redirect_cache();
    clear_local_footer_cache();
}

bool Engine::query_domain(std::string_view raw_domain, const std::vector<std::vector<uint8_t>>& tag8_filters,
                          SearchOptions opts, std::vector<CertRecord>& out, QueryMeta& qm, std::string& err,
                          bool emit_progress) {
    TelGuard tg;
    bool had_wild = false;
    clean_domain(raw_domain, &had_wild);
    if (had_wild && !opts.exact_only) opts.include_subdomains = true;

    RouteInfo ri = route_domain(raw_domain);
    if (opts.limit <= 0) opts.limit = 100;

    if (emit_progress) {
        LookupProgress lp;
        lp.phase = "footer";
        lp.target_path = ri.shard_path;
        lp.detail = "Loading Parquet footer";
        lp.elapsed_ms = tg.cur_ms();
        report_progress(lp);
    }

    std::shared_ptr<FileMetaData> meta;
    int64_t fsz = 0;
    bool mem_hit = false, disk_hit = false;
    if (!main_store_.get_footer(ri.shard_path, meta, fsz, mem_hit, disk_hit, err)) return false;

    qm.target_path = ri.shard_path;
    qm.file_size_bytes = fsz;
    qm.total_row_groups = static_cast<int>(meta->row_groups.size());
    qm.footer_cache_hit = mem_hit || disk_hit;
    qm.disk_cache_hit = disk_hit;

    auto rev_it = meta->leaf_by_path.find("rev_domain");
    auto dom_it = meta->leaf_by_path.find("domain");
    if (rev_it == meta->leaf_by_path.end() && dom_it == meta->leaf_by_path.end()) {
        err = "Shard missing rev_domain";
        return false;
    }
    int filter_idx = (rev_it != meta->leaf_by_path.end()) ? rev_it->second : dom_it->second;
    bool has_rev = (rev_it != meta->leaf_by_path.end());

    auto na_it = meta->leaf_by_path.find("not_after_unix");
    auto ts_it = meta->leaf_by_path.find("first_ct_timestamp_ms");
    bool exact = !opts.include_subdomains || opts.exact_only;
    int64_t now_unix = now_unix_sec();

    std::string spki_clean, aki_clean;
    std::vector<uint8_t> spki_pfx, aki_pfx;
    if (!opts.spki_hex.empty()) decode_hex_clean(opts.spki_hex, spki_clean, spki_pfx);
    if (!opts.aki_hex.empty()) decode_hex_clean(opts.aki_hex, aki_clean, aki_pfx);

    static const char* kSlimCols[] = {
        "domain", "rev_domain", "cert_sha256", "cert_serial", "spki_sha256", "issuer_sha256",
        "ski", "aki", "issuer_cn", "issuer_org", "subject_cn", "subject_org", "subject_country",
        "validation_level", "not_before_unix", "not_after_unix", "validity_hours",
        "pubkey_alg", "pubkey_bits", "is_ca", "ct_poison", "san_dns_count", "san_other_names",
        "embedded_sct_count", "first_log_id_prefix", "first_ct_timestamp_ms"
    };

    std::unordered_set<std::string> seen_certs;
    std::string raw_rev_exact = reverse_utf8_codepoints(to_lower_ascii(trim_sv(raw_domain)));

    for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
        const auto& rg = meta->row_groups[rgi];
        if (has_rev && !zone_map_overlaps_range(rg.columns[static_cast<size_t>(filter_idx)].stats,
                                                ri.rev_domain, ri.rev_prefix_hi, exact)) {
            qm.pruned_row_groups++;
            continue;
        }
        if (opts.valid_only && na_it != meta->leaf_by_path.end() &&
            !zone_map_overlaps_i64(rg.columns[static_cast<size_t>(na_it->second)].stats, now_unix, true, 0, false)) {
            qm.pruned_row_groups++;
            continue;
        }
        if (opts.expired_only && na_it != meta->leaf_by_path.end() &&
            !zone_map_overlaps_i64(rg.columns[static_cast<size_t>(na_it->second)].stats, 0, false, now_unix - 1, true)) {
            qm.pruned_row_groups++;
            continue;
        }
        if ((opts.since_ms > 0 || opts.until_ms > 0) && ts_it != meta->leaf_by_path.end() &&
            !zone_map_overlaps_i64(rg.columns[static_cast<size_t>(ts_it->second)].stats,
                                   opts.since_ms, opts.since_ms > 0, opts.until_ms, opts.until_ms > 0)) {
            qm.pruned_row_groups++;
            continue;
        }

        qm.scanned_row_groups++;
        if (emit_progress) {
            LookupProgress lp;
            lp.phase = "scanning";
            lp.target_path = ri.shard_path;
            lp.scanned_rgs = qm.scanned_row_groups;
            lp.total_rgs = qm.total_row_groups;
            lp.pruned_rgs = qm.pruned_row_groups;
            lp.candidate_rows = qm.candidate_rows;
            lp.matched_rows = static_cast<int>(out.size());
            lp.range_requests = tg.cur_reqs();
            lp.range_bytes = tg.cur_bytes();
            lp.elapsed_ms = tg.cur_ms();
            report_progress(lp);
        }

        std::map<int, ColumnValues> col_map;
        if (!main_store_.fetch_columns_in_row_group(ri.shard_path, *meta, static_cast<int>(rgi), {filter_idx}, col_map, err)) {
            return false;
        }
        const auto& fcv = col_map[filter_idx];
        std::vector<size_t> matched;
        for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
            std::string_view sv = fcv.str_at(row);
            if (has_rev) {
                if (exact) {
                    if (sv == ri.rev_domain || sv == raw_rev_exact) matched.push_back(row);
                } else if (sv == ri.rev_domain || (sv >= ri.rev_prefix_lo && sv < ri.rev_prefix_hi)) {
                    matched.push_back(row);
                }
            } else {
                if (exact) {
                    if (sv == ri.clean_domain) matched.push_back(row);
                } else if (sv == ri.clean_domain ||
                           (sv.size() > ri.clean_domain.size() + 1 &&
                            sv.substr(sv.size() - ri.clean_domain.size() - 1) == ("." + ri.clean_domain))) {
                    matched.push_back(row);
                }
            }
        }
        if (matched.empty()) continue;
        qm.candidate_rows += static_cast<int>(matched.size());

        auto pre_filter_hex = [&](const char* cname, const std::string& want_hex, const std::vector<uint8_t>& want_pfx,
                                  const std::vector<std::vector<uint8_t>>& tags) -> bool {
            auto cit = meta->leaf_by_path.find(cname);
            if (cit == meta->leaf_by_path.end()) return true;
            if (col_map.find(cit->second) == col_map.end()) {
                if (!main_store_.fetch_columns_in_row_group(ri.shard_path, *meta, static_cast<int>(rgi), {cit->second}, col_map, err)) {
                    return false;
                }
            }
            const auto& hcv = col_map[cit->second];
            std::vector<size_t> keep;
            for (size_t row : matched) {
                std::string_view b = hcv.str_at(row);
                if (!tags.empty()) {
                    for (const auto& t : tags) {
                        if (!t.empty() && b.size() >= t.size() && std::memcmp(b.data(), t.data(), t.size()) == 0) {
                            keep.push_back(row);
                            break;
                        }
                    }
                } else if (match_hex_prefix_bytes(b, want_hex, want_pfx, false)) {
                    keep.push_back(row);
                }
            }
            matched = std::move(keep);
            return true;
        };

        if (!tag8_filters.empty()) {
            if (!pre_filter_hex("cert_sha256", "", {}, tag8_filters)) return false;
            if (matched.empty()) continue;
        }
        if (!spki_clean.empty()) {
            if (!pre_filter_hex("spki_sha256", spki_clean, spki_pfx, {})) return false;
            if (matched.empty()) continue;
        }
        if (!aki_clean.empty()) {
            if (!pre_filter_hex("aki", aki_clean, aki_pfx, {})) return false;
            if (matched.empty()) continue;
        }

        std::vector<int> want_cols;
        if (opts.full_columns) {
            for (size_t i = 0; i < meta->leaves.size(); ++i) {
                if (col_map.find(static_cast<int>(i)) == col_map.end()) want_cols.push_back(static_cast<int>(i));
            }
        } else {
            for (const char* cn : kSlimCols) {
                auto it = meta->leaf_by_path.find(cn);
                if (it != meta->leaf_by_path.end() && col_map.find(it->second) == col_map.end()) {
                    want_cols.push_back(it->second);
                }
            }
        }
        if (!main_store_.fetch_columns_in_row_group(ri.shard_path, *meta, static_cast<int>(rgi), want_cols, col_map, err)) {
            return false;
        }

        for (size_t row : matched) {
            CertRecord rec = extract_cert_record(*meta, col_map, row);
            if (!matches_cert_filters(rec, opts, now_unix)) continue;
            if (opts.deduplicate && !rec.cert_sha256.empty()) {
                if (!seen_certs.insert(rec.cert_sha256).second) continue;
            }
            out.push_back(std::move(rec));
            if (static_cast<int>(out.size()) >= opts.limit) break;
        }
        if (static_cast<int>(out.size()) >= opts.limit) break;
    }

    qm.resolved_shards = 1;
    tg.finish(qm, static_cast<int>(out.size()));
    return true;
}

bool Engine::enumerate_subdomains(std::string_view apex, SearchOptions opts,
                                  std::vector<SubdomainEntry>& out, QueryMeta& qm, std::string& err) {
    TelGuard tg;
    RouteInfo ri = route_domain(apex);
    std::string target = ri.shard_path;

    LookupProgress lp;
    lp.phase = "footer";
    lp.target_path = target;
    report_progress(lp);

    std::shared_ptr<FileMetaData> meta;
    int64_t fsz = 0;
    bool mem_hit = false, disk_hit = false;
    if (!main_store_.get_footer(target, meta, fsz, mem_hit, disk_hit, err)) return false;

    qm.target_path = target;
    qm.file_size_bytes = fsz;
    qm.total_row_groups = static_cast<int>(meta->row_groups.size());
    qm.footer_cache_hit = mem_hit || disk_hit;
    qm.disk_cache_hit = disk_hit;

    auto rev_it = meta->leaf_by_path.find("rev_domain");
    if (rev_it == meta->leaf_by_path.end()) { err = "Shard missing rev_domain"; return false; }
    int rev_col = rev_it->second;
    auto na_it = meta->leaf_by_path.find("not_after_unix");
    auto cert_it = meta->leaf_by_path.find("cert_sha256");
    auto ts_it = meta->leaf_by_path.find("first_ct_timestamp_ms");

    int64_t now_unix = now_unix_sec();
    bool need_extra = opts.with_stats || opts.valid_only || opts.expired_only;

    struct Agg {
        int rows = 0;
        std::unordered_set<std::string> certs;
        int64_t min_ts = 0;
        int64_t max_ts = 0;
        int64_t max_na = 0;
    };
    std::unordered_map<std::string, Agg> by_dom;

    for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
        const auto& rg = meta->row_groups[rgi];
        if (!zone_map_overlaps_range(rg.columns[static_cast<size_t>(rev_col)].stats, ri.rev_domain, ri.rev_prefix_hi, false)) {
            qm.pruned_row_groups++;
            continue;
        }
        if (opts.valid_only && na_it != meta->leaf_by_path.end() &&
            !zone_map_overlaps_i64(rg.columns[static_cast<size_t>(na_it->second)].stats, now_unix, true, 0, false)) {
            qm.pruned_row_groups++;
            continue;
        }

        qm.scanned_row_groups++;
        lp.phase = "scanning";
        lp.scanned_rgs = qm.scanned_row_groups;
        lp.total_rgs = qm.total_row_groups;
        lp.pruned_rgs = qm.pruned_row_groups;
        lp.matched_rows = static_cast<int>(by_dom.size());
        lp.range_requests = tg.cur_reqs();
        lp.range_bytes = tg.cur_bytes();
        lp.elapsed_ms = tg.cur_ms();
        report_progress(lp);

        std::map<int, ColumnValues> cols;
        if (!main_store_.fetch_columns_in_row_group(target, *meta, static_cast<int>(rgi), {rev_col}, cols, err)) return false;
        const auto& fcv = cols[rev_col];
        std::vector<size_t> matched;
        for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
            std::string_view rv = fcv.str_at(row);
            if (rv == ri.rev_domain || (rv >= ri.rev_prefix_lo && rv < ri.rev_prefix_hi)) matched.push_back(row);
        }
        if (matched.empty()) continue;
        qm.candidate_rows += static_cast<int>(matched.size());

        if (need_extra || na_it != meta->leaf_by_path.end()) {
            std::vector<int> extra;
            if (na_it != meta->leaf_by_path.end()) extra.push_back(na_it->second);
            if (opts.with_stats) {
                if (cert_it != meta->leaf_by_path.end()) extra.push_back(cert_it->second);
                if (ts_it != meta->leaf_by_path.end()) extra.push_back(ts_it->second);
            }
            if (!extra.empty() && !main_store_.fetch_columns_in_row_group(target, *meta, static_cast<int>(rgi), extra, cols, err)) return false;
        }

        for (size_t row : matched) {
            int64_t na = col_i64(*meta, cols, "not_after_unix", row);
            if (opts.valid_only && na > 0 && na < now_unix) continue;
            if (opts.expired_only && (na == 0 || na >= now_unix)) continue;

            std::string dom = reverse_utf8_codepoints(fcv.str_at(row));
            if (!opts.keep_wildcards && dom.rfind("*.", 0) == 0) dom.erase(0, 2);
            if (dom.empty()) continue;
            if (!opts.grep.empty() && !grep_matches(opts.grep, dom)) continue;

            auto& a = by_dom[dom];
            a.rows++;
            if (na > a.max_na) a.max_na = na;
            if (opts.with_stats) {
                if (cert_it != meta->leaf_by_path.end()) a.certs.insert(col_str(*meta, cols, "cert_sha256", row));
                int64_t ts = col_i64(*meta, cols, "first_ct_timestamp_ms", row);
                if (ts > 0) {
                    if (a.min_ts == 0 || ts < a.min_ts) a.min_ts = ts;
                    if (ts > a.max_ts) a.max_ts = ts;
                }
            }
        }
    }

    out.reserve(by_dom.size());
    for (auto& kv : by_dom) {
        SubdomainEntry e;
        e.domain = kv.first;
        e.cert_rows = kv.second.rows;
        e.distinct_certs = static_cast<int>(kv.second.certs.size());
        e.first_seen_ms = kv.second.min_ts;
        e.first_seen_iso = format_utc_iso_ms(kv.second.min_ts);
        e.last_seen_ms = kv.second.max_ts;
        e.max_not_after_unix = kv.second.max_na;
        out.push_back(std::move(e));
    }
    std::sort(out.begin(), out.end(), [&](const SubdomainEntry& a, const SubdomainEntry& b) {
        if (a.domain == ri.clean_domain) return true;
        if (b.domain == ri.clean_domain) return false;
        return a.domain < b.domain;
    });
    if (opts.limit > 0 && static_cast<int>(out.size()) > opts.limit) out.resize(static_cast<size_t>(opts.limit));
    qm.resolved_shards = 1;
    tg.finish(qm, static_cast<int>(out.size()));
    return true;
}

namespace {

struct ByCertHit {
    std::string cert_sha256;
    std::string primary_domain;
    std::vector<std::string> all_domains;
    uint16_t san_dns_count = 0;
    int64_t first_ct_timestamp_ms = 0;
    std::vector<CTSighting> sightings;
};

bool lookup_by_cert_raw(ParquetStore& st, std::string_view hex_q, int limit,
                        std::vector<ByCertHit>& out, QueryMeta& qm, std::string& err) {
    std::string clean_hex, rel_path;
    std::vector<uint8_t> pfx;
    bool even = false;
    int nib = 0;
    if (!route_hex_nibble(hex_q, "by_cert", clean_hex, pfx, even, nib, rel_path)) {
        err = "Invalid certificate SHA-256 hex";
        return false;
    }
    std::shared_ptr<FileMetaData> meta;
    int64_t fsz = 0;
    bool mh = false, dh = false;
    if (!st.get_footer(rel_path, meta, fsz, mh, dh, err)) return false;
    qm.target_path = rel_path;
    qm.file_size_bytes = fsz;
    qm.total_row_groups = static_cast<int>(meta->row_groups.size());
    qm.footer_cache_hit = mh || dh;
    qm.disk_cache_hit = dh;

    auto kit = meta->leaf_by_path.find("cert_sha256");
    if (kit == meta->leaf_by_path.end()) { err = "by_cert missing cert_sha256"; return false; }
    int kcol = kit->second;
    bool is_exact = (clean_hex.size() == 64 && even);
    auto hi_b = next_prefix_bytes(pfx);
    std::string_view lo_sv(reinterpret_cast<const char*>(pfx.data()), pfx.size());
    std::string_view hi_sv(reinterpret_cast<const char*>(hi_b.data()), hi_b.size());

    for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
        const auto& rg = meta->row_groups[rgi];
        if (!pfx.empty() && !zone_map_overlaps_range(rg.columns[static_cast<size_t>(kcol)].stats, lo_sv, hi_sv, is_exact)) {
            qm.pruned_row_groups++;
            continue;
        }
        qm.scanned_row_groups++;
        std::map<int, ColumnValues> cols;
        if (!st.fetch_columns_in_row_group(rel_path, *meta, static_cast<int>(rgi), {kcol}, cols, err)) return false;
        const auto& kcv = cols[kcol];
        std::vector<size_t> matched;
        for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
            if (match_hex_prefix_bytes(kcv.str_at(row), clean_hex, pfx, is_exact)) matched.push_back(row);
        }
        if (matched.empty()) continue;
        qm.candidate_rows += static_cast<int>(matched.size());

        std::vector<int> rest;
        for (size_t i = 0; i < meta->leaves.size(); ++i) if (static_cast<int>(i) != kcol) rest.push_back(static_cast<int>(i));
        if (!st.fetch_columns_in_row_group(rel_path, *meta, static_cast<int>(rgi), rest, cols, err)) return false;

        auto eit = meta->leaf_by_path.find("extra_domains");
        for (size_t row : matched) {
            ByCertHit h;
            std::string_view kb = cols[kcol].str_at(row);
            h.cert_sha256 = to_hex_upper(reinterpret_cast<const uint8_t*>(kb.data()), kb.size());
            h.primary_domain = col_str(*meta, cols, "primary_domain", row);
            if (!h.primary_domain.empty()) h.all_domains.push_back(h.primary_domain);
            if (eit != meta->leaf_by_path.end() && row < cols[eit->second].list_bytes.size()) {
                for (const auto& ed : cols[eit->second].list_bytes[row]) h.all_domains.push_back(ed);
            }
            int32_t v32 = 0;
            if (col_i32(*meta, cols, "san_dns_count", row, v32)) h.san_dns_count = static_cast<uint16_t>(v32);
            h.first_ct_timestamp_ms = col_i64(*meta, cols, "first_ct_timestamp_ms", row);
            h.sightings = extract_sightings(*meta, cols, row, h.first_ct_timestamp_ms);
            out.push_back(std::move(h));
            if (static_cast<int>(out.size()) >= limit) break;
        }
        if (static_cast<int>(out.size()) >= limit) break;
    }
    return true;
}

/* Batch resolve multiple 8-byte cert_tag8 prefixes sharing the same first hex nibble in a single by_cert part scan */
bool lookup_by_cert_nibble_tags(ParquetStore& st, int nib, const std::vector<std::vector<uint8_t>>& tags,
                                std::vector<ByCertHit>& out) {
    if (tags.empty() || nib < 0 || nib > 15) return true;
    char rbuf[64];
    std::snprintf(rbuf, sizeof(rbuf), "base/v1/index/by_cert/part-%02d.parquet", nib);
    std::string rel_path = rbuf;

    std::shared_ptr<FileMetaData> meta;
    int64_t fsz = 0; bool mh = false, dh = false; std::string err;
    if (!st.get_footer(rel_path, meta, fsz, mh, dh, err)) return false;
    auto kit = meta->leaf_by_path.find("cert_sha256");
    if (kit == meta->leaf_by_path.end()) return false;
    int kcol = kit->second;

    std::vector<std::vector<uint8_t>> sorted_tags = tags;
    std::sort(sorted_tags.begin(), sorted_tags.end());
    auto min_lo = sorted_tags.front();
    auto max_hi = next_prefix_bytes(sorted_tags.back());

    for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
        const auto& rg = meta->row_groups[rgi];
        const auto& st_col = rg.columns[static_cast<size_t>(kcol)].stats;
        if (!zone_map_overlaps_range(st_col,
                std::string_view(reinterpret_cast<const char*>(min_lo.data()), min_lo.size()),
                std::string_view(reinterpret_cast<const char*>(max_hi.data()), max_hi.size()), false)) {
            continue;
        }
        /* Refine check: ensure at least one tag overlaps this RG's [min, max] */
        bool any_tag = false;
        for (const auto& t : sorted_tags) {
            auto thi = next_prefix_bytes(t);
            if (zone_map_overlaps_range(st_col,
                    std::string_view(reinterpret_cast<const char*>(t.data()), t.size()),
                    std::string_view(reinterpret_cast<const char*>(thi.data()), thi.size()), false)) {
                any_tag = true;
                break;
            }
        }
        if (!any_tag) continue;

        std::map<int, ColumnValues> cols;
        if (!st.fetch_columns_in_row_group(rel_path, *meta, static_cast<int>(rgi), {kcol}, cols, err)) continue;
        const auto& kcv = cols[kcol];
        std::vector<size_t> matched;
        for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
            std::string_view b = kcv.str_at(row);
            for (const auto& t : sorted_tags) {
                if (!t.empty() && b.size() >= t.size() && std::memcmp(b.data(), t.data(), t.size()) == 0) {
                    matched.push_back(row);
                    break;
                }
            }
        }
        if (matched.empty()) continue;

        std::vector<int> rest;
        for (size_t i = 0; i < meta->leaves.size(); ++i) if (static_cast<int>(i) != kcol) rest.push_back(static_cast<int>(i));
        if (!st.fetch_columns_in_row_group(rel_path, *meta, static_cast<int>(rgi), rest, cols, err)) continue;

        auto eit = meta->leaf_by_path.find("extra_domains");
        for (size_t row : matched) {
            ByCertHit h;
            std::string_view kb = cols[kcol].str_at(row);
            h.cert_sha256 = to_hex_upper(reinterpret_cast<const uint8_t*>(kb.data()), kb.size());
            h.primary_domain = col_str(*meta, cols, "primary_domain", row);
            if (!h.primary_domain.empty()) h.all_domains.push_back(h.primary_domain);
            if (eit != meta->leaf_by_path.end() && row < cols[eit->second].list_bytes.size()) {
                for (const auto& ed : cols[eit->second].list_bytes[row]) h.all_domains.push_back(ed);
            }
            int32_t v32 = 0;
            if (col_i32(*meta, cols, "san_dns_count", row, v32)) h.san_dns_count = static_cast<uint16_t>(v32);
            h.first_ct_timestamp_ms = col_i64(*meta, cols, "first_ct_timestamp_ms", row);
            h.sightings = extract_sightings(*meta, cols, row, h.first_ct_timestamp_ms);
            out.push_back(std::move(h));
        }
    }
    return true;
}

std::string format_static_tile_path(int64_t tile_idx, int partial_width) {
    char parts[8][8];
    int n = 0;
    int64_t rem = tile_idx;
    do {
        std::snprintf(parts[n++], 8, "%03lld", static_cast<long long>(rem % 1000));
        rem /= 1000;
    } while (rem > 0 && n < 8);

    std::string s = "tile/data/";
    for (int i = n - 1; i >= 0; --i) {
        if (i > 0) s.push_back('x');
        s.append(parts[i]);
        if (i > 0) s.push_back('/');
    }
    if (partial_width > 0 && partial_width < 256) {
        s.append(".p/").append(std::to_string(partial_width));
    }
    return s;
}

bool http_get_ct_origin_maybe_gzip(std::string_view url, std::vector<uint8_t>& out, int& status_out, std::string& err) {
    HttpResp r = HttpPool::instance().fetch_single(url, {}, 10000, true);
    if (r.status == 0 && icontains(r.error, "TLS")) {
        /* Legacy/retired CT log endpoints may present expired server certs; payload is SHA-256 verified against expected cert hash */
        r = HttpPool::instance().fetch_single(url, {}, 10000, false);
    }
    status_out = r.status;
    if (r.status != 200) {
        err = !r.error.empty() ? r.error : ("HTTP " + std::to_string(r.status));
        return false;
    }
    if (r.body.size() >= 2 && r.body[0] == 0x1f && r.body[1] == 0x8b) {
        if (gunzip_decompress(r.body.data(), r.body.size(), out)) return true;
    }
    out = std::move(r.body);
    return true;
}

bool fetch_rfc6962_entry(const CTSighting& s, std::vector<uint8_t>& cert_der,
                         std::vector<std::vector<uint8_t>>& chain_ders,
                         int64_t& ts_ms, uint8_t& et_out, std::string& orig_url, std::string& err) {
    std::string base = s.log_base_url;
    while (!base.empty() && base.back() == '/') base.pop_back();
    orig_url = base + "/ct/v1/get-entries?start=" + std::to_string(s.leaf_index) + "&end=" + std::to_string(s.leaf_index);

    std::vector<uint8_t> raw;
    int code = 0;
    if (!http_get_ct_origin_maybe_gzip(orig_url, raw, code, err)) return false;

    JsonVal jv;
    if (!parse_json(std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()), jv)) {
        err = "Invalid get-entries JSON";
        return false;
    }
    const auto* entries = jv.get("entries");
    if (!entries || entries->type != JsonVal::ARR || entries->arr.empty()) {
        err = "Empty entries array";
        return false;
    }
    std::vector<uint8_t> leaf, extra;
    if (!base64_decode(entries->arr[0].get_str("leaf_input"), leaf) || leaf.size() < 15) {
        err = "Invalid leaf_input";
        return false;
    }
    base64_decode(entries->arr[0].get_str("extra_data"), extra);

    uint64_t ts_be = 0;
    for (int i = 0; i < 8; ++i) ts_be = (ts_be << 8) | leaf[2 + i];
    ts_ms = static_cast<int64_t>(ts_be);
    uint16_t et = static_cast<uint16_t>((leaf[10] << 8) | leaf[11]);
    et_out = static_cast<uint8_t>(et);

    auto parse_chain = [](const uint8_t* vec, size_t vlen, std::vector<std::vector<uint8_t>>& dst) {
        if (vlen < 3) return;
        size_t tot = (static_cast<size_t>(vec[0]) << 16) | (static_cast<size_t>(vec[1]) << 8) | vec[2];
        size_t p = 3, end = std::min(vlen, 3 + tot);
        while (p + 3 <= end) {
            size_t cl = (static_cast<size_t>(vec[p]) << 16) | (static_cast<size_t>(vec[p + 1]) << 8) | vec[p + 2];
            p += 3;
            if (cl == 0 || p + cl > end) break;
            dst.emplace_back(vec + p, vec + p + cl);
            p += cl;
        }
    };

    if (et == 0) {
        size_t cl = (static_cast<size_t>(leaf[12]) << 16) | (static_cast<size_t>(leaf[13]) << 8) | leaf[14];
        if (cl == 0 || 15 + cl > leaf.size()) { err = "Truncated X509LogEntry"; return false; }
        cert_der.assign(leaf.begin() + 15, leaf.begin() + 15 + cl);
        parse_chain(extra.data(), extra.size(), chain_ders);
        return true;
    } else if (et == 1) {
        if (extra.size() < 3) { err = "Missing extra_data"; return false; }
        size_t cl = (static_cast<size_t>(extra[0]) << 16) | (static_cast<size_t>(extra[1]) << 8) | extra[2];
        if (cl == 0 || 3 + cl > extra.size()) { err = "Truncated PrecertLogEntry"; return false; }
        cert_der.assign(extra.begin() + 3, extra.begin() + 3 + cl);
        parse_chain(extra.data() + 3 + cl, extra.size() - (3 + cl), chain_ders);
        return true;
    }
    err = "Unsupported RFC 6962 entry_type";
    return false;
}

bool fetch_static_ct_entry(const CTSighting& s, std::vector<uint8_t>& cert_der,
                           std::vector<std::vector<uint8_t>>& chain_ders,
                           int64_t& ts_ms, uint8_t& et_out, std::string& orig_url, std::string& err,
                           bool fetch_issuers = true) {
    std::string base = s.log_base_url;
    while (!base.empty() && base.back() == '/') base.pop_back();
    int64_t tile_idx = s.leaf_index / 256;
    int target_in_tile = static_cast<int>(s.leaf_index % 256);

    orig_url = base + "/" + format_static_tile_path(tile_idx, 0);
    std::vector<uint8_t> data;
    int code = 0;
    if (!http_get_ct_origin_maybe_gzip(orig_url, data, code, err)) {
        std::vector<uint8_t> cp;
        int cp_code = 0;
        std::string cp_err;
        if (http_get_ct_origin_maybe_gzip(base + "/checkpoint", cp, cp_code, cp_err)) {
            std::string_view sv(reinterpret_cast<const char*>(cp.data()), cp.size());
            size_t nl1 = sv.find('\n');
            if (nl1 != std::string_view::npos) {
                size_t nl2 = sv.find('\n', nl1 + 1);
                std::string sz_s = trim_sv(sv.substr(nl1 + 1, nl2 == std::string_view::npos ? std::string_view::npos : (nl2 - nl1 - 1)));
                int64_t tree_sz = std::atoll(sz_s.c_str());
                if (tree_sz / 256 == tile_idx && (tree_sz % 256) > target_in_tile) {
                    orig_url = base + "/" + format_static_tile_path(tile_idx, static_cast<int>(tree_sz % 256));
                    if (!http_get_ct_origin_maybe_gzip(orig_url, data, code, err)) return false;
                } else {
                    return false;
                }
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    size_t off = 0, n = data.size();
    for (int idx = 0; idx <= target_in_tile; ++idx) {
        if (off + 10 > n) { err = "Truncated Static-CT tile"; return false; }
        uint64_t cts = 0;
        for (int b = 0; b < 8; ++b) cts = (cts << 8) | data[off + b];
        uint16_t et = static_cast<uint16_t>((data[off + 8] << 8) | data[off + 9]);
        off += 10;

        const uint8_t* cur_cert = nullptr;
        size_t cur_cert_len = 0;
        const uint8_t* chain_fp = nullptr;
        size_t chain_fp_len = 0;

        if (et == 0) {
            if (off + 3 > n) return false;
            size_t cl = (static_cast<size_t>(data[off]) << 16) | (static_cast<size_t>(data[off + 1]) << 8) | data[off + 2];
            off += 3;
            if (off + cl + 2 > n) return false;
            cur_cert = data.data() + off;
            cur_cert_len = cl;
            off += cl;
            size_t ext_len = (static_cast<size_t>(data[off]) << 8) | data[off + 1];
            off += 2 + ext_len;
            if (off + 2 > n) return false;
            size_t chl = (static_cast<size_t>(data[off]) << 8) | data[off + 1];
            off += 2;
            if (off + chl > n) return false;
            chain_fp = data.data() + off;
            chain_fp_len = chl;
            off += chl;
        } else if (et == 1) {
            if (off + 35 > n) return false;
            off += 32;
            size_t tbs = (static_cast<size_t>(data[off]) << 16) | (static_cast<size_t>(data[off + 1]) << 8) | data[off + 2];
            off += 3 + tbs;
            if (off + 2 > n) return false;
            size_t ext_len = (static_cast<size_t>(data[off]) << 8) | data[off + 1];
            off += 2 + ext_len;
            if (off + 3 > n) return false;
            size_t pl = (static_cast<size_t>(data[off]) << 16) | (static_cast<size_t>(data[off + 1]) << 8) | data[off + 2];
            off += 3;
            if (off + pl + 2 > n) return false;
            cur_cert = data.data() + off;
            cur_cert_len = pl;
            off += pl;
            size_t chl = (static_cast<size_t>(data[off]) << 8) | data[off + 1];
            off += 2;
            if (off + chl > n) return false;
            chain_fp = data.data() + off;
            chain_fp_len = chl;
            off += chl;
        } else {
            err = "Unknown Static-CT entry_type";
            return false;
        }

        if (idx == target_in_tile) {
            cert_der.assign(cur_cert, cur_cert + cur_cert_len);
            ts_ms = static_cast<int64_t>(cts);
            et_out = static_cast<uint8_t>(et);
            if (fetch_issuers) {
                for (size_t fp = 0; fp + 32 <= chain_fp_len && chain_ders.size() < 4; fp += 32) {
                    std::string fp_hex = to_hex_lower(chain_fp + fp, 32);
                    std::vector<uint8_t> iss_raw;
                    int ic = 0; std::string ierr;
                    if (http_get_ct_origin_maybe_gzip(base + "/issuer/" + fp_hex, iss_raw, ic, ierr) && !iss_raw.empty()) {
                        std::vector<uint8_t> ider;
                        if (pem_or_der_to_der(iss_raw.data(), iss_raw.size(), ider)) chain_ders.push_back(std::move(ider));
                    }
                }
            }
            return true;
        }
    }
    return false;
}

/* Lightweight leaf-only DER fetch from CT sightings (used to hydrate DNS-less pure-IP & CA certificates) */
bool fetch_leaf_der_from_sightings(const std::vector<CTSighting>& sights, std::string_view expected_sha256,
                                   std::vector<uint8_t>& out_der, std::vector<std::vector<uint8_t>>* out_chain,
                                   uint8_t& out_entry_type) {
    if (sights.empty()) return false;
    std::vector<const CTSighting*> order;
    for (const auto& s : sights) {
        if (!s.log_base_url.empty() && s.log_protocol == "static_ct") order.push_back(&s);
    }
    for (const auto& s : sights) {
        if (!s.log_base_url.empty() && s.log_protocol != "static_ct") order.push_back(&s);
    }
    std::string want = to_upper_ascii(trim_sv(expected_sha256));
    for (const auto* sp : order) {
        std::vector<uint8_t> der;
        std::vector<std::vector<uint8_t>> chain;
        int64_t ts_ms = 0;
        uint8_t et = 0;
        std::string u, e;
        bool ok = (sp->log_protocol == "rfc6962")
                      ? fetch_rfc6962_entry(*sp, der, chain, ts_ms, et, u, e)
                      : fetch_static_ct_entry(*sp, der, chain, ts_ms, et, u, e, out_chain != nullptr);
        if (!ok || der.empty()) continue;
        uint8_t csha[32];
        sha256_sum(der.data(), der.size(), csha);
        std::string got = to_hex_upper(csha, 32);
        if (!want.empty() && !istarts_with(got, want)) continue;
        out_der = std::move(der);
        if (out_chain) *out_chain = std::move(chain);
        out_entry_type = et;
        return true;
    }
    return false;
}

void resolve_pointers_parallel(Engine& eng, const std::vector<PtrItem>& ptrs,
                               const SearchOptions& filter_opts, std::vector<CertRecord>& out,
                               QueryMeta& qm, const TelGuard& tg,
                               std::vector<std::vector<uint8_t>>* captured_issuer_chains = nullptr) {
    if (ptrs.empty()) return;

    struct DomGroup {
        std::string domain;
        std::vector<std::vector<uint8_t>> tags;
        std::unordered_map<std::string, std::string> tag_to_label;
    };
    std::unordered_map<std::string, DomGroup> groups;
    struct UnresolvedTag {
        std::string tag16;
        std::vector<uint8_t> tag_bytes;
        std::string label;
    };
    std::unordered_map<std::string, UnresolvedTag> fallback_map;

    for (const auto& p : ptrs) {
        if (p.cert_tag8.size() < 2) continue;
        std::string ch; std::vector<uint8_t> tb;
        if (!decode_hex_clean(p.cert_tag8, ch, tb) || tb.empty()) continue;
        std::string up16 = to_upper_ascii(ch);
        fallback_map[up16] = UnresolvedTag{up16, tb, p.label};

        if (!p.primary_domain.empty()) {
            std::string key = clean_domain(p.primary_domain);
            auto& g = groups[key];
            if (g.domain.empty()) g.domain = p.primary_domain;
            g.tags.push_back(tb);
            g.tag_to_label[up16] = p.label;
        }
    }

    std::unordered_set<std::string> resolved_tag16;
    std::unordered_set<std::string> seen_sha256;
    for (const auto& existing : out) {
        if (!existing.cert_sha256.empty()) seen_sha256.insert(existing.cert_sha256);
    }

    std::atomic<int> done_groups{0};
    int total_groups = static_cast<int>(groups.size());

    /* Phase A: Parallel main-shard lookup for pointers with a DNS primary_domain */
    if (!groups.empty()) {
        std::vector<DomGroup> gvec;
        gvec.reserve(groups.size());
        for (auto& kv : groups) gvec.push_back(std::move(kv.second));

        std::mutex mu;
        size_t next_idx = 0;
        size_t n_threads = std::min<size_t>(6, gvec.size());
        std::vector<std::thread> pool;
        pool.reserve(n_threads);

        for (size_t t = 0; t < n_threads; ++t) {
            pool.emplace_back([&]() {
                while (true) {
                    size_t idx = 0;
                    {
                        std::lock_guard<std::mutex> lk(mu);
                        if (next_idx >= gvec.size()) return;
                        idx = next_idx++;
                    }
                    const auto& g = gvec[idx];
                    SearchOptions qopts;
                    qopts.exact_only = true;
                    qopts.include_subdomains = false;
                    qopts.deduplicate = false;
                    qopts.full_columns = filter_opts.full_columns;
                    qopts.limit = static_cast<int>(g.tags.size() * 2 + 4);

                    std::vector<CertRecord> recs;
                    QueryMeta qm_sub;
                    std::string err_unused;
                    if (eng.query_domain(g.domain, g.tags, qopts, recs, qm_sub, err_unused, false)) {
                        int64_t now_u = now_unix_sec();
                        std::lock_guard<std::mutex> lk(mu);
                        for (auto& r : recs) {
                            if (r.cert_sha256.size() >= 16) {
                                std::string t16 = r.cert_sha256.substr(0, 16);
                                resolved_tag16.insert(t16);
                                auto lit = g.tag_to_label.find(t16);
                                if (lit != g.tag_to_label.end()) r.matched_via = lit->second;
                            }
                            if (!matches_cert_filters(r, filter_opts, now_u)) continue;
                            if (filter_opts.deduplicate && !r.cert_sha256.empty()) {
                                if (!seen_sha256.insert(r.cert_sha256).second) continue;
                            }
                            out.push_back(std::move(r));
                        }
                    }
                    int d = ++done_groups;
                    LookupProgress lp;
                    lp.phase = "hydrating";
                    lp.target_path = g.domain;
                    lp.hydrated_done = d;
                    lp.hydrated_total = total_groups;
                    lp.matched_rows = static_cast<int>(out.size());
                    lp.range_requests = tg.cur_reqs();
                    lp.range_bytes = tg.cur_bytes();
                    lp.elapsed_ms = tg.cur_ms();
                    eng.report_progress(lp);
                }
            });
        }
        for (auto& th : pool) th.join();
        qm.resolved_shards += static_cast<int>(gvec.size());
    }

    if (filter_opts.limit > 0 && static_cast<int>(out.size()) >= filter_opts.limit) {
        out.resize(static_cast<size_t>(filter_opts.limit));
        return;
    }

    /* Phase B: Resolve DNS-less certificates (pure-IP certificates & CA certificates where primary_domain == "")
     * via by_cert/part-XX.parquet + parallel CT origin X.509 hydration */
    std::map<int, std::vector<std::vector<uint8_t>>> by_nib;
    std::unordered_map<std::string, std::string> unres_labels;
    for (const auto& kv : fallback_map) {
        if (resolved_tag16.count(kv.first)) continue;
        if (kv.second.tag_bytes.empty()) continue;
        int nib = (kv.second.tag_bytes[0] >> 4) & 0x0F;
        by_nib[nib].push_back(kv.second.tag_bytes);
        unres_labels[kv.first] = kv.second.label;
    }

    if (!by_nib.empty()) {
        std::vector<std::pair<int, std::vector<std::vector<uint8_t>>>> nib_vec(by_nib.begin(), by_nib.end());
        std::vector<ByCertHit> bc_hits;
        std::mutex bmu;
        size_t next_n = 0;
        size_t nth = std::min<size_t>(6, nib_vec.size());
        std::vector<std::thread> npool;
        for (size_t t = 0; t < nth; ++t) {
            npool.emplace_back([&]() {
                while (true) {
                    size_t idx = 0;
                    {
                        std::lock_guard<std::mutex> lk(bmu);
                        if (next_n >= nib_vec.size()) return;
                        idx = next_n++;
                    }
                    std::vector<ByCertHit> local;
                    if (lookup_by_cert_nibble_tags(eng.main_store(), nib_vec[idx].first, nib_vec[idx].second, local)) {
                        std::lock_guard<std::mutex> lk(bmu);
                        for (auto& h : local) bc_hits.push_back(std::move(h));
                    }
                }
            });
        }
        for (auto& th : npool) th.join();
        qm.resolved_shards += static_cast<int>(nib_vec.size());

        if (!bc_hits.empty()) {
            size_t max_hydrate = filter_opts.ca_only ? 40 : 18;
            size_t hydrate_cnt = std::min(bc_hits.size(), max_hydrate);
            std::vector<CertRecord> hydrated(bc_hits.size());
            std::vector<bool> hydrated_ok(bc_hits.size(), false);

            std::atomic<size_t> h_idx{0};
            std::mutex cmu;
            size_t h_threads = std::min<size_t>(6, std::max<size_t>(1, hydrate_cnt));
            std::vector<std::thread> hpool;
            for (size_t t = 0; t < h_threads; ++t) {
                hpool.emplace_back([&]() {
                    while (true) {
                        size_t i = h_idx.fetch_add(1);
                        if (i >= bc_hits.size()) return;
                        const auto& h = bc_hits[i];
                        std::string t16 = h.cert_sha256.size() >= 16 ? h.cert_sha256.substr(0, 16) : h.cert_sha256;
                        std::string lbl;
                        auto lit = unres_labels.find(t16);
                        if (lit != unres_labels.end()) lbl = lit->second;

                        CertRecord cr;
                        cr.cert_sha256 = h.cert_sha256;
                        cr.san_dns_count = h.san_dns_count;
                        cr.first_ct_timestamp_ms = h.first_ct_timestamp_ms;
                        cr.ct_sightings = h.sightings;
                        cr.ct_poison = (!h.sightings.empty() && h.sightings[0].entry_type == 1);
                        if (!h.sightings.empty()) {
                            cr.first_log_name = h.sightings[0].log_operator + " " + h.sightings[0].log_name;
                        }
                        cr.matched_via = lbl;
                        if (istarts_with(lbl, "ip:")) {
                            cr.domain = lbl.substr(3);
                            cr.san_other_names = lbl;
                        } else if (!h.primary_domain.empty()) {
                            cr.domain = h.primary_domain;
                        } else {
                            cr.domain = lbl.empty() ? h.cert_sha256.substr(0, 16) : lbl;
                        }

                        if (i < hydrate_cnt) {
                            std::vector<uint8_t> der;
                            std::vector<std::vector<uint8_t>> chain;
                            uint8_t et = 0;
                            bool want_chain = (captured_issuer_chains != nullptr && i < 6);
                            if (fetch_leaf_der_from_sightings(h.sightings, h.cert_sha256, der, want_chain ? &chain : nullptr, et)) {
                                ParsedCertInfo pci;
                                if (parse_x509_der_info(der.data(), der.size(), pci)) {
                                    cr.domain.clear();
                                    hydrate_record_from_parsed_x509(cr, pci, istarts_with(lbl, "ip:") ? lbl.substr(3) : lbl);
                                    cr.ct_poison = (et == 1);
                                    hydrated_ok[i] = true;
                                }
                                if (want_chain && !chain.empty()) {
                                    std::lock_guard<std::mutex> lk(cmu);
                                    for (auto& cd : chain) captured_issuer_chains->push_back(std::move(cd));
                                }
                            }
                        }
                        hydrated[i] = std::move(cr);
                    }
                });
            }
            for (auto& th : hpool) th.join();

            int64_t now_u = now_unix_sec();
            bool need_strict_der = filter_opts.ca_only || filter_opts.valid_only || filter_opts.expired_only ||
                                   !filter_opts.pubkey_alg.empty() || !filter_opts.issuer_contains.empty();
            for (size_t i = 0; i < hydrated.size(); ++i) {
                if (need_strict_der && !hydrated_ok[i]) continue;
                if (!matches_cert_filters(hydrated[i], filter_opts, now_u)) continue;
                if (filter_opts.deduplicate && !hydrated[i].cert_sha256.empty()) {
                    if (!seen_sha256.insert(hydrated[i].cert_sha256).second) continue;
                }
                out.push_back(std::move(hydrated[i]));
                if (filter_opts.limit > 0 && static_cast<int>(out.size()) >= filter_opts.limit) break;
            }
        }
    }

    if (filter_opts.limit > 0 && static_cast<int>(out.size()) > filter_opts.limit) {
        out.resize(static_cast<size_t>(filter_opts.limit));
    }
}

} // namespace

bool Engine::inspect_certificate(std::string_view primary_domain_sv, std::string_view sha256_or_tag8,
                                 CertificateDetail& out, QueryMeta& qm, std::string& err) {
    TelGuard tg;
    out = CertificateDetail{};
    std::string clean_hex;
    std::vector<uint8_t> pfx_bytes;
    if (!decode_hex_clean(sha256_or_tag8, clean_hex, pfx_bytes) || clean_hex.size() < 4) {
        err = "Certificate hash must be at least 4 hex characters";
        return false;
    }
    std::string upper_hex = to_upper_ascii(clean_hex);
    std::string primary_dom = trim_sv(primary_domain_sv);
    if (is_ip_literal(primary_dom) || istarts_with(primary_dom, "ip:") || istarts_with(primary_dom, "nc_ip:")) {
        /* IP literals are not DNS rev_domain shard keys unless stored directly */
    }

    std::vector<ByCertHit> bc_hits;
    QueryMeta bc_qm;
    std::string bc_err;

    if (primary_dom.empty() || is_ip_literal(primary_dom)) {
        if (lookup_by_cert_raw(main_store_, clean_hex, 3, bc_hits, bc_qm, bc_err) && !bc_hits.empty()) {
            if (!bc_hits[0].primary_domain.empty()) primary_dom = bc_hits[0].primary_domain;
            upper_hex = bc_hits[0].cert_sha256;
            qm = bc_qm;
        } else if (primary_dom.empty()) {
            err = !bc_err.empty() ? bc_err : ("Certificate " + upper_hex + " not found");
            return false;
        }
    }

    std::vector<CertRecord> dom_recs;
    QueryMeta main_qm;
    std::string main_err;
    const CertRecord* found_rec = nullptr;
    CertRecord tag_fallback;

    if (!primary_dom.empty()) {
        SearchOptions dopts;
        dopts.exact_only = true;
        dopts.deduplicate = false;
        dopts.full_columns = true;
        dopts.limit = 200;
        if (query_domain(primary_dom, {}, dopts, dom_recs, main_qm, main_err, false)) {
            qm = main_qm;
        }
        for (const auto& r : dom_recs) {
            if (istarts_with(r.cert_sha256, upper_hex)) {
                found_rec = &r;
                break;
            }
        }
        if (!found_rec && !pfx_bytes.empty()) {
            std::vector<uint8_t> t8(pfx_bytes.begin(), pfx_bytes.begin() + std::min<size_t>(8, pfx_bytes.size()));
            std::vector<CertRecord> tagged;
            if (query_domain(primary_dom, {t8}, dopts, tagged, main_qm, main_err, false) && !tagged.empty()) {
                tag_fallback = std::move(tagged[0]);
                found_rec = &tag_fallback;
            }
        }
    }

    if (bc_hits.empty()) {
        std::string lookup_h = (found_rec && found_rec->cert_sha256.size() == 64) ? found_rec->cert_sha256 : clean_hex;
        lookup_by_cert_raw(main_store_, lookup_h, 2, bc_hits, bc_qm, bc_err);
    }

    bool hydrated_from_by_cert_only = false;
    if (!found_rec && !bc_hits.empty()) {
        tag_fallback.domain = !bc_hits[0].primary_domain.empty() ? bc_hits[0].primary_domain : std::string(trim_sv(primary_domain_sv));
        tag_fallback.cert_sha256 = bc_hits[0].cert_sha256;
        tag_fallback.san_dns_count = bc_hits[0].san_dns_count;
        tag_fallback.first_ct_timestamp_ms = bc_hits[0].first_ct_timestamp_ms;
        tag_fallback.ct_sightings = bc_hits[0].sightings;
        tag_fallback.ct_poison = (!bc_hits[0].sightings.empty() && bc_hits[0].sightings[0].entry_type == 1);
        found_rec = &tag_fallback;
        hydrated_from_by_cert_only = true;
    }

    if (!found_rec) {
        err = !main_err.empty() ? main_err : ("Certificate " + upper_hex + " not found");
        return false;
    }

    out.cert = *found_rec;
    out.primary_domain = primary_dom;
    if (!bc_hits.empty()) {
        if (!bc_hits[0].all_domains.empty()) out.all_domains = bc_hits[0].all_domains;
        if (!bc_hits[0].primary_domain.empty()) out.primary_domain = bc_hits[0].primary_domain;
        if (out.cert.ct_sightings.empty() && !bc_hits[0].sightings.empty()) {
            out.cert.ct_sightings = bc_hits[0].sightings;
        }
    }

    /* Automatically hydrate full X.509 fields for DNS-less pure-IP and CA certificates via CT origin */
    if (hydrated_from_by_cert_only && !out.cert.ct_sightings.empty()) {
        std::vector<uint8_t> der;
        uint8_t et = 0;
        if (fetch_leaf_der_from_sightings(out.cert.ct_sightings, out.cert.cert_sha256, der, nullptr, et)) {
            ParsedCertInfo pci;
            if (parse_x509_der_info(der.data(), der.size(), pci)) {
                std::string fb = out.cert.domain;
                out.cert.domain.clear();
                hydrate_record_from_parsed_x509(out.cert, pci, fb);
                out.cert.ct_poison = (et == 1);
                if (out.primary_domain.empty()) out.primary_domain = out.cert.domain;
                for (const auto& ip : pci.ip_sans) out.all_domains.push_back(ip);
                for (const auto& nc : pci.ip_name_constraints) out.all_domains.push_back(nc);
            }
        }
    }

    if (out.all_domains.empty() && !out.cert.domain.empty()) {
        out.all_domains.push_back(out.cert.domain);
    }

    if (!out.cert.cert_serial.empty()) {
        for (const auto& cand : dom_recs) {
            if (cand.cert_serial == out.cert.cert_serial && cand.cert_sha256 != out.cert.cert_sha256) {
                if (!cand.ct_poison && out.paired_final_sha256.empty()) {
                    out.paired_final_sha256 = cand.cert_sha256;
                    out.paired_domain = cand.domain;
                } else if (cand.ct_poison && out.paired_precert_sha256.empty()) {
                    out.paired_precert_sha256 = cand.cert_sha256;
                    if (out.paired_domain.empty()) out.paired_domain = cand.domain;
                }
            }
        }
    }

    for (const auto& s : out.cert.ct_sightings) {
        if (!s.log_base_url.empty()) { out.can_fetch_from_ct_origin = true; break; }
    }

    tg.finish(qm, 1);
    return true;
}

bool Engine::fetch_origin_certificate(const CertificateDetail& detail, int preferred_sighting_idx,
                                      OriginFetchResult& out, std::string& err) {
    out = OriginFetchResult{};
    if (detail.cert.ct_sightings.empty()) {
        err = "No CT sightings available on this record";
        return false;
    }
    int64_t t0 = now_mono_us();

    std::vector<CTSighting> order;
    std::set<int> seen;
    const auto& sights = detail.cert.ct_sightings;
    if (preferred_sighting_idx >= 0 && static_cast<size_t>(preferred_sighting_idx) < sights.size()) {
        if (!sights[static_cast<size_t>(preferred_sighting_idx)].log_base_url.empty()) {
            order.push_back(sights[static_cast<size_t>(preferred_sighting_idx)]);
            seen.insert(preferred_sighting_idx);
        }
    }
    for (size_t i = 0; i < sights.size(); ++i) {
        if (!seen.count(static_cast<int>(i)) && !sights[i].log_base_url.empty() &&
            (sights[i].log_protocol == "static_ct" || sights[i].log_operator == "Google" || sights[i].log_operator == "DigiCert")) {
            order.push_back(sights[i]);
            seen.insert(static_cast<int>(i));
        }
    }
    for (size_t i = 0; i < sights.size(); ++i) {
        if (!seen.count(static_cast<int>(i)) && !sights[i].log_base_url.empty()) order.push_back(sights[i]);
    }
    if (order.empty()) {
        err = "No active CT log URLs mapped";
        return false;
    }

    std::string want_sha = to_upper_ascii(trim_sv(detail.cert.cert_sha256));
    std::string last_err;

    for (const auto& s : order) {
        LookupProgress lp;
        lp.phase = "origin";
        lp.target_path = s.log_operator + " " + s.log_name;
        lp.elapsed_ms = static_cast<double>(now_mono_us() - t0) / 1000.0;
        report_progress(lp);

        std::vector<uint8_t> der;
        std::vector<std::vector<uint8_t>> chain;
        int64_t ts_ms = 0;
        uint8_t et = 0;
        std::string orig_url, e1;
        bool ok = (s.log_protocol == "rfc6962")
                      ? fetch_rfc6962_entry(s, der, chain, ts_ms, et, orig_url, e1)
                      : fetch_static_ct_entry(s, der, chain, ts_ms, et, orig_url, e1, true);
        if (!ok) {
            last_err = s.log_operator + " " + s.log_name + ": " + e1;
            continue;
        }
        ParsedCertInfo pci;
        parse_x509_der_info(der.data(), der.size(), pci);

        out.log_operator = s.log_operator;
        out.log_name = s.log_name;
        out.log_protocol = s.log_protocol;
        out.origin_url = orig_url;
        out.leaf_index = s.leaf_index;
        out.entry_type = et;
        out.leaf_timestamp_ms = ts_ms;
        out.leaf_timestamp_iso = format_utc_iso_ms(ts_ms);
        out.cert_sha256 = pci.cert_sha256;
        out.sha256_verified = (want_sha.empty() || istarts_with(pci.cert_sha256, want_sha));
        out.der_size_bytes = static_cast<int>(der.size());
        out.cert_pem = pci.pem;
        out.openssl_text = pci.text_dump;
        for (const auto& cd : chain) {
            ParsedCertInfo cp;
            parse_x509_der_info(cd.data(), cd.size(), cp);
            out.chain_pem.push_back(cp.pem);
            if (!cp.subject_dn.empty()) out.chain_subjects.push_back(cp.subject_dn);
        }
        out.elapsed_ms = static_cast<double>(now_mono_us() - t0) / 1000.0;
        return true;
    }
    err = "Origin fetch failed: " + last_err;
    return false;
}

AutoSearchResult Engine::auto_search(std::string_view raw_query, SearchOptions opts) {
    AutoSearchResult res;
    res.query = trim_sv(raw_query);
    if (res.query.empty()) {
        res.error = "Empty query";
        return res;
    }
    TelGuard tg;
    if (opts.limit <= 0) opts.limit = 100;

    std::string q = res.query;

    if (istarts_with(q, "exact:")) {
        q = trim_sv(q.substr(6));
        opts.exact_only = true;
        opts.include_subdomains = false;
    }

    if (q.find(' ') != std::string::npos && (icontains(q, "spki:") || icontains(q, "aki:") || icontains(q, "domain:"))) {
        std::vector<std::string> rem_tokens;
        size_t pos = 0;
        while (pos < q.size()) {
            while (pos < q.size() && std::isspace(static_cast<unsigned char>(q[pos]))) ++pos;
            size_t nxt = q.find(' ', pos);
            std::string tok = (nxt == std::string_view::npos) ? q.substr(pos) : q.substr(pos, nxt - pos);
            if (istarts_with(tok, "spki:")) opts.spki_hex = tok.substr(5);
            else if (istarts_with(tok, "aki:")) opts.aki_hex = tok.substr(4);
            else if (istarts_with(tok, "domain:")) rem_tokens.push_back(tok.substr(7));
            else if (!tok.empty()) rem_tokens.push_back(tok);
            if (nxt == std::string_view::npos) break;
            pos = nxt + 1;
        }
        q.clear();
        for (size_t i = 0; i < rem_tokens.size(); ++i) {
            if (i > 0) q.push_back(' ');
            q.append(rem_tokens[i]);
        }
    }

    /* 1. Live TLS Probe: tls://host[:port] */
    if (istarts_with(q, "tls://")) {
        res.detected_type = "tls_live_probe";
        LookupProgress lp;
        lp.phase = "routing";
        lp.target_path = q;
        report_progress(lp);

        res.live_tls = probe_live_tls(q);
        res.has_live_tls = true;
        if (!res.live_tls.ok) {
            res.error = res.live_tls.error;
            return res;
        }
        std::vector<ByCertHit> hits;
        std::string err;
        if (lookup_by_cert_raw(main_store_, res.live_tls.leaf.cert_sha256, 5, hits, res.meta, err) && !hits.empty()) {
            std::vector<PtrItem> ptrs;
            for (const auto& h : hits) ptrs.push_back({h.primary_domain, h.cert_sha256.substr(0, 16), "tls://" + res.live_tls.host});
            resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
        }
        if (res.certs.empty()) {
            CertRecord cr;
            hydrate_record_from_parsed_x509(cr, res.live_tls.leaf, res.live_tls.host);
            cr.matched_via = "live_tls";
            res.certs.push_back(std::move(cr));
        }
        res.ok = true;
        tg.finish(res.meta, static_cast<int>(res.certs.size()));
        res.meta.detected_type = res.detected_type;
        return res;
    }

    /* 2. Local PEM / DER X.509 Certificate File or inline PEM */
    auto is_cert_file_ext = [](std::string_view s) {
        return (s.size() > 4 && (iequals(s.substr(s.size() - 4), ".pem") ||
                                 iequals(s.substr(s.size() - 4), ".crt") ||
                                 iequals(s.substr(s.size() - 4), ".cer") ||
                                 iequals(s.substr(s.size() - 4), ".der")));
    };
    if (q.find("-----BEGIN CERTIFICATE-----") != std::string::npos || is_cert_file_ext(q)) {
        std::vector<uint8_t> raw_bytes;
        if (q.find("-----BEGIN CERTIFICATE-----") != std::string::npos) {
            raw_bytes.assign(q.begin(), q.end());
        } else {
            std::string fstr;
            if (read_file_bounded(q, 4 * 1024 * 1024, fstr)) {
                raw_bytes.assign(fstr.begin(), fstr.end());
            }
        }
        std::vector<uint8_t> der;
        if (!raw_bytes.empty() && pem_or_der_to_der(raw_bytes.data(), raw_bytes.size(), der)) {
            res.detected_type = "local_x509_cert";
            ParsedCertInfo pci;
            parse_x509_der_info(der.data(), der.size(), pci);
            std::vector<ByCertHit> hits;
            std::string err;
            if (lookup_by_cert_raw(main_store_, pci.cert_sha256, 5, hits, res.meta, err) && !hits.empty()) {
                std::vector<PtrItem> ptrs;
                for (const auto& h : hits) ptrs.push_back({h.primary_domain, h.cert_sha256.substr(0, 16), "local_cert"});
                resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
            }
            if (res.certs.empty()) {
                CertRecord cr;
                hydrate_record_from_parsed_x509(cr, pci, q);
                cr.matched_via = "local_x509";
                res.certs.push_back(std::move(cr));
            }
            res.ok = true;
            tg.finish(res.meta, static_cast<int>(res.certs.size()));
            res.meta.detected_type = res.detected_type;
            return res;
        }
    }

    /* 3. Web URLs: https://host:port/path or http://host/... */
    if (istarts_with(q, "https://") || istarts_with(q, "http://")) {
        size_t sp = q.find("://") + 3;
        std::string auth = q.substr(sp);
        size_t sl = auth.find_first_of("/?#");
        if (sl != std::string::npos) auth.resize(sl);
        if (!auth.empty() && auth.front() == '[') {
            size_t rb = auth.find(']');
            if (rb != std::string::npos) auth = auth.substr(1, rb - 1);
        } else {
            size_t col = auth.rfind(':');
            if (col != std::string::npos) auth.resize(col);
        }
        q = auth;
    }

    /* 4. Standalone aki:<hex> / spki:<hex> */
    if (istarts_with(q, "aki:")) {
        std::string hval = q.substr(4);
        opts.aki_hex.clear();
        q = "ski:" + hval;
        res.detected_type = "aki_ca_lookup";
    }
    if (istarts_with(q, "spki:")) {
        opts.spki_hex = q.substr(5);
        res.error = "spki:<hex> requires a target domain";
        return res;
    }

    auto lookup_by_ski_fn = [&](std::string_view hq, const SearchOptions& ski_opts, std::vector<CertRecord>& dst) -> bool {
        std::string clean_hex, rel;
        std::vector<uint8_t> pfx;
        bool even = false; int nib = 0;
        if (!route_hex_nibble(hq, "by_ski", clean_hex, pfx, even, nib, rel)) { res.error = "Invalid SKI hex"; return false; }
        std::shared_ptr<FileMetaData> meta;
        int64_t fsz = 0; bool mh = false, dh = false;
        if (!main_store_.get_footer(rel, meta, fsz, mh, dh, res.error)) return false;
        if (res.meta.target_path.empty()) {
            res.meta.target_path = rel;
            res.meta.file_size_bytes = fsz;
            res.meta.total_row_groups = static_cast<int>(meta->row_groups.size());
            res.meta.footer_cache_hit = mh || dh;
            res.meta.disk_cache_hit = dh;
        }

        auto kit = meta->leaf_by_path.find("ski");
        if (kit == meta->leaf_by_path.end()) { res.error = "by_ski missing ski"; return false; }
        int kcol = kit->second;
        auto hi_b = next_prefix_bytes(pfx);
        std::string_view lo_sv(reinterpret_cast<const char*>(pfx.data()), pfx.size());
        std::string_view hi_sv(reinterpret_cast<const char*>(hi_b.data()), hi_b.size());

        int ptr_cap = has_post_hydration_filters(ski_opts) ? std::max(ski_opts.limit * 4, 200) : ski_opts.limit;
        std::vector<PtrItem> ptrs;
        for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
            const auto& rg = meta->row_groups[rgi];
            if (!pfx.empty() && !zone_map_overlaps_range(rg.columns[static_cast<size_t>(kcol)].stats, lo_sv, hi_sv, false)) {
                res.meta.pruned_row_groups++;
                continue;
            }
            res.meta.scanned_row_groups++;
            std::map<int, ColumnValues> cols;
            if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), {kcol}, cols, res.error)) return false;
            const auto& kcv = cols[kcol];
            std::vector<size_t> matched;
            for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
                if (match_hex_prefix_bytes(kcv.str_at(row), clean_hex, pfx, false)) matched.push_back(row);
            }
            if (matched.empty()) continue;
            res.meta.candidate_rows += static_cast<int>(matched.size());
            std::vector<int> rest;
            for (size_t i = 0; i < meta->leaves.size(); ++i) if (static_cast<int>(i) != kcol) rest.push_back(static_cast<int>(i));
            if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), rest, cols, res.error)) return false;
            for (size_t row : matched) {
                std::string tb = col_str(*meta, cols, "cert_tag8", row);
                ptrs.push_back({col_str(*meta, cols, "primary_domain", row),
                                to_hex_upper(reinterpret_cast<const uint8_t*>(tb.data()), tb.size()),
                                "ski:" + clean_hex});
                if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
            }
            if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
        }
        resolve_pointers_parallel(*this, ptrs, ski_opts, dst, res.meta, tg);
        return true;
    };

    /* Shared helper: for IP / CIDR queries when CA certificates are requested (--ca / Role:CA),
     * resolve both direct IP-SAN/NameConstraint CA certs AND the Issuing Intermediate CA certificates
     * (via AKI -> by_ski & CT origin issuer chain) that issue certificates for the queried IP/subnet! */
    auto enrich_ip_ca_certificates = [&](const std::vector<PtrItem>& ip_ptrs, std::string_view ip_label) {
        if (!opts.ca_only || static_cast<int>(res.certs.size()) >= opts.limit || ip_ptrs.empty()) return;

        /* Sample up to 24 IP pointers with full_columns=true so ct_sightings & aia_ca_issuers are available */
        SearchOptions sample_opts;
        sample_opts.deduplicate = true;
        sample_opts.full_columns = true;
        sample_opts.limit = 24;
        std::vector<PtrItem> sample_ptrs(ip_ptrs.begin(), ip_ptrs.begin() + std::min<size_t>(24, ip_ptrs.size()));
        std::vector<CertRecord> sample_leaves;
        std::vector<std::vector<uint8_t>> chain_ders;
        QueryMeta aux_qm;
        resolve_pointers_parallel(*this, sample_ptrs, sample_opts, sample_leaves, aux_qm, tg, &chain_ders);
        res.meta.resolved_shards += aux_qm.resolved_shards;

        std::unordered_set<std::string> seen_sha;
        for (const auto& c : res.certs) if (!c.cert_sha256.empty()) seen_sha.insert(c.cert_sha256);
        int64_t now_u = now_unix_sec();

        /* Select up to 6 leaf certificates with distinct issuer_sha256 / aki to fetch their CA chains in parallel */
        std::vector<const CertRecord*> distinct_iss_leaves;
        std::unordered_set<std::string> seen_iss_key;
        for (const auto& lf : sample_leaves) {
            if (lf.is_ca != 0) {
                if (matches_cert_filters(lf, opts, now_u) && seen_sha.insert(lf.cert_sha256).second) {
                    res.certs.push_back(lf);
                    if (static_cast<int>(res.certs.size()) >= opts.limit) return;
                }
                continue;
            }
            std::string ikey = !lf.issuer_sha256.empty() ? lf.issuer_sha256 : lf.aki;
            if (!ikey.empty() && seen_iss_key.insert(ikey).second) {
                distinct_iss_leaves.push_back(&lf);
                if (distinct_iss_leaves.size() >= 6) break;
            }
        }

        if (!distinct_iss_leaves.empty()) {
            std::mutex cmu;
            std::vector<std::thread> cpool;
            for (const CertRecord* lfp : distinct_iss_leaves) {
                cpool.emplace_back([&, lfp]() {
                    std::vector<uint8_t> leaf_der;
                    std::vector<std::vector<uint8_t>> local_chain;
                    uint8_t et = 0;
                    if (!lfp->ct_sightings.empty()) {
                        fetch_leaf_der_from_sightings(lfp->ct_sightings, lfp->cert_sha256, leaf_der, &local_chain, et);
                    }
                    if (local_chain.empty() && !lfp->aia_ca_issuers.empty()) {
                        std::string aia = lfp->aia_ca_issuers;
                        size_t sep = aia.find_first_of("|, ");
                        if (sep != std::string::npos) aia.resize(sep);
                        if (istarts_with(aia, "http://") || istarts_with(aia, "https://")) {
                            std::vector<uint8_t> raw_ca;
                            int st_code = 0; std::string cerr;
                            if (http_get_ct_origin_maybe_gzip(aia, raw_ca, st_code, cerr) && !raw_ca.empty()) {
                                std::vector<uint8_t> ider;
                                if (pem_or_der_to_der(raw_ca.data(), raw_ca.size(), ider)) {
                                    local_chain.push_back(std::move(ider));
                                }
                            }
                        }
                    }
                    if (!local_chain.empty()) {
                        std::lock_guard<std::mutex> lk(cmu);
                        for (auto& cd : local_chain) chain_ders.push_back(std::move(cd));
                    }
                });
            }
            for (auto& th : cpool) th.join();
        }

        for (const auto& cder : chain_ders) {
            ParsedCertInfo pci;
            if (!parse_x509_der_info(cder.data(), cder.size(), pci) || !pci.is_ca) continue;
            CertRecord cr;
            hydrate_record_from_parsed_x509(cr, pci, ip_label);
            cr.matched_via = "ip_ca:" + std::string(ip_label);
            if (!matches_cert_filters(cr, opts, now_u)) continue;
            if (seen_sha.insert(cr.cert_sha256).second) {
                res.certs.push_back(std::move(cr));
                if (static_cast<int>(res.certs.size()) >= opts.limit) return;
            }
        }
    };

    /* 5. CIDR Subnet Search: 1.1.1.0/24 or 2606:4700::/32 */
    CidrNet cidr;
    if (parse_cidr(q, cidr)) {
        res.detected_type = "cidr_subnet";
        std::string rel = "base/v1/index/by_other_san.parquet";
        LookupProgress lp;
        lp.phase = "footer";
        lp.target_path = rel;
        report_progress(lp);

        std::shared_ptr<FileMetaData> meta;
        int64_t fsz = 0; bool mh = false, dh = false;
        if (!main_store_.get_footer(rel, meta, fsz, mh, dh, res.error)) return res;
        res.meta.target_path = rel;
        res.meta.file_size_bytes = fsz;
        res.meta.total_row_groups = static_cast<int>(meta->row_groups.size());
        res.meta.footer_cache_hit = mh || dh;
        res.meta.disk_cache_hit = dh;

        auto sit = meta->leaf_by_path.find("san_item");
        if (sit == meta->leaf_by_path.end()) { res.error = "by_other_san missing san_item"; return res; }
        int scol = sit->second;

        std::vector<uint8_t> lo_v(cidr.scan_prefix.begin(), cidr.scan_prefix.end());
        auto hi_v = next_prefix_bytes(lo_v);
        std::string_view lo_sv(cidr.scan_prefix);
        std::string_view hi_sv(reinterpret_cast<const char*>(hi_v.data()), hi_v.size());

        int ptr_cap = has_post_hydration_filters(opts) ? std::max(opts.limit * 6, 300) : opts.limit;
        std::vector<PtrItem> ptrs;
        for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
            const auto& rg = meta->row_groups[rgi];
            if (!zone_map_overlaps_range(rg.columns[static_cast<size_t>(scol)].stats, lo_sv, hi_sv, false)) {
                res.meta.pruned_row_groups++;
                continue;
            }
            res.meta.scanned_row_groups++;
            lp.phase = "scanning";
            lp.scanned_rgs = res.meta.scanned_row_groups;
            lp.total_rgs = res.meta.total_row_groups;
            lp.pruned_rgs = res.meta.pruned_row_groups;
            lp.candidate_rows = static_cast<int>(ptrs.size());
            lp.range_requests = tg.cur_reqs();
            lp.range_bytes = tg.cur_bytes();
            lp.elapsed_ms = tg.cur_ms();
            report_progress(lp);

            std::map<int, ColumnValues> cols;
            if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), {scol}, cols, res.error)) return res;
            const auto& scv = cols[scol];
            std::vector<size_t> matched;
            for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
                std::string_view sv = scv.str_at(row);
                if (istarts_with(sv, "ip:") && match_ip_in_cidr(sv, cidr)) matched.push_back(row);
            }
            if (matched.empty()) continue;
            res.meta.candidate_rows += static_cast<int>(matched.size());

            std::vector<int> rest;
            for (size_t i = 0; i < meta->leaves.size(); ++i) if (static_cast<int>(i) != scol) rest.push_back(static_cast<int>(i));
            if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), rest, cols, res.error)) return res;

            for (size_t row : matched) {
                std::string tb = col_str(*meta, cols, "cert_tag8", row);
                ptrs.push_back({col_str(*meta, cols, "primary_domain", row),
                                to_hex_upper(reinterpret_cast<const uint8_t*>(tb.data()), tb.size()),
                                std::string(scv.str_at(row))});
                if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
            }
            if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
        }
        resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
        enrich_ip_ca_certificates(ptrs, q);
        res.ok = true;
        tg.finish(res.meta, static_cast<int>(res.certs.size()));
        res.meta.detected_type = res.detected_type;
        return res;
    }

    auto lookup_by_serial_fn = [&](std::string_view iss_in, std::string_view ser_in) -> bool {
        res.detected_type = "issuer_serial";
        std::string resolved_iss = resolve_issuer_input(iss_in);
        std::string clean_iss, rel;
        std::vector<uint8_t> iss_pfx;
        bool iss_even = false; int nib = 0;
        if (!route_hex_nibble(resolved_iss, "by_serial", clean_iss, iss_pfx, iss_even, nib, rel)) {
            res.error = "Invalid CA alias or issuer SHA-256 hex";
            return false;
        }
        std::string clean_ser; std::vector<uint8_t> ser_pfx;
        if (!trim_sv(ser_in).empty()) {
            if (!decode_hex_clean(ser_in, clean_ser, ser_pfx)) { res.error = "Invalid certificate serial hex"; return false; }
        }

        std::shared_ptr<FileMetaData> meta;
        int64_t fsz = 0; bool mh = false, dh = false;
        if (!main_store_.get_footer(rel, meta, fsz, mh, dh, res.error)) return false;
        res.meta.target_path = rel; res.meta.file_size_bytes = fsz;
        res.meta.total_row_groups = static_cast<int>(meta->row_groups.size());
        res.meta.footer_cache_hit = mh || dh; res.meta.disk_cache_hit = dh;

        auto iit = meta->leaf_by_path.find("issuer_sha256");
        auto sit = meta->leaf_by_path.find("cert_serial");
        if (iit == meta->leaf_by_path.end() || sit == meta->leaf_by_path.end()) { res.error = "by_serial schema mismatch"; return false; }
        int icol = iit->second, scol = sit->second;
        bool iss_exact = (clean_iss.size() == 64 && iss_even);
        auto iss_hi = next_prefix_bytes(iss_pfx);
        auto ser_hi = next_prefix_bytes(ser_pfx);

        int ptr_cap = has_post_hydration_filters(opts) ? std::max(opts.limit * 4, 200) : opts.limit;
        std::vector<PtrItem> ptrs;
        for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
            const auto& rg = meta->row_groups[rgi];
            if (!iss_pfx.empty() && !zone_map_overlaps_range(rg.columns[static_cast<size_t>(icol)].stats,
                    std::string_view(reinterpret_cast<const char*>(iss_pfx.data()), iss_pfx.size()),
                    std::string_view(reinterpret_cast<const char*>(iss_hi.data()), iss_hi.size()), iss_exact)) {
                res.meta.pruned_row_groups++;
                continue;
            }
            if (!ser_pfx.empty() && !zone_map_overlaps_range(rg.columns[static_cast<size_t>(scol)].stats,
                    std::string_view(reinterpret_cast<const char*>(ser_pfx.data()), ser_pfx.size()),
                    std::string_view(reinterpret_cast<const char*>(ser_hi.data()), ser_hi.size()), false)) {
                res.meta.pruned_row_groups++;
                continue;
            }

            res.meta.scanned_row_groups++;
            std::vector<int> fcols = {icol};
            if (!clean_ser.empty()) fcols.push_back(scol);
            std::map<int, ColumnValues> cols;
            if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), fcols, cols, res.error)) return false;

            std::vector<size_t> matched;
            for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
                if (!match_hex_prefix_bytes(cols[icol].str_at(row), clean_iss, iss_pfx, iss_exact)) continue;
                if (!clean_ser.empty() && !match_hex_prefix_bytes(cols[scol].str_at(row), clean_ser, ser_pfx, false)) continue;
                matched.push_back(row);
            }
            if (matched.empty()) continue;
            res.meta.candidate_rows += static_cast<int>(matched.size());

            std::vector<int> rest;
            for (size_t i = 0; i < meta->leaves.size(); ++i) {
                if (static_cast<int>(i) != icol && (clean_ser.empty() || static_cast<int>(i) != scol)) rest.push_back(static_cast<int>(i));
            }
            if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), rest, cols, res.error)) return false;

            for (size_t row : matched) {
                std::string tb = col_str(*meta, cols, "cert_tag8", row);
                ptrs.push_back({col_str(*meta, cols, "primary_domain", row),
                                to_hex_upper(reinterpret_cast<const uint8_t*>(tb.data()), tb.size()),
                                "by_serial"});
                if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
            }
            if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
        }
        resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
        return true;
    };

    auto lookup_other_san_fn = [&](std::string_view san_q) -> bool {
        std::string rel = "base/v1/index/by_other_san.parquet";
        LookupProgress lp;
        lp.phase = "footer";
        lp.target_path = rel;
        report_progress(lp);

        std::shared_ptr<FileMetaData> meta;
        int64_t fsz = 0; bool mh = false, dh = false;
        if (!main_store_.get_footer(rel, meta, fsz, mh, dh, res.error)) return false;
        res.meta.target_path = rel; res.meta.file_size_bytes = fsz;
        res.meta.total_row_groups = static_cast<int>(meta->row_groups.size());
        res.meta.footer_cache_hit = mh || dh; res.meta.disk_cache_hit = dh;

        auto sit = meta->leaf_by_path.find("san_item");
        if (sit == meta->leaf_by_path.end()) { res.error = "by_other_san missing san_item"; return false; }
        int scol = sit->second;

        std::string sq = trim_sv(san_q);
        std::string raw_ip = sq;
        if (istarts_with(raw_ip, "ip:")) raw_ip = trim_sv(raw_ip.substr(3));

        std::string canon_ip;
        bool is_v6_ip = false;
        bool is_ip_q = canonicalize_ip(raw_ip, canon_ip, is_v6_ip);

        if (is_ip_q) {
            res.detected_type = is_v6_ip ? "ipv6_address" : "ipv4_address";
            /* Build a /32 or /128 CidrNet for exact IP + enclosing IP CA subnet matching */
            CidrNet exact_net;
            parse_cidr(canon_ip + (is_v6_ip ? "/128" : "/32"), exact_net);

            /* 1. Check main shard in case certificates with Subject CN = IP are stored under domain = canon_ip */
            QueryMeta dom_qm;
            std::string dom_err;
            SearchOptions ip_dom_opts = opts;
            ip_dom_opts.exact_only = true;
            ip_dom_opts.include_subdomains = false;
            query_domain(canon_ip, {}, ip_dom_opts, res.certs, dom_qm, dom_err, false);

            /* 2. Scan by_other_san.parquet with tight prefix (e.g. "ip:1.1.1.1" for IPv4, "ip:<seg0>:" for IPv6) */
            std::string scan_pfx = is_v6_ip ? exact_net.scan_prefix : ("ip:" + canon_ip);
            std::vector<uint8_t> lob(scan_pfx.begin(), scan_pfx.end());
            auto hib = next_prefix_bytes(lob);

            int ptr_cap = has_post_hydration_filters(opts) ? std::max(opts.limit * 8, 400) : std::max(opts.limit * 2, 100);
            std::vector<PtrItem> ptrs;
            for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
                const auto& rg = meta->row_groups[rgi];
                if (!zone_map_overlaps_range(rg.columns[static_cast<size_t>(scol)].stats, scan_pfx,
                        std::string_view(reinterpret_cast<const char*>(hib.data()), hib.size()), false)) {
                    res.meta.pruned_row_groups++;
                    continue;
                }
                res.meta.scanned_row_groups++;
                lp.phase = "scanning";
                lp.scanned_rgs = res.meta.scanned_row_groups;
                lp.total_rgs = res.meta.total_row_groups;
                lp.pruned_rgs = res.meta.pruned_row_groups;
                lp.candidate_rows = static_cast<int>(ptrs.size());
                lp.range_requests = tg.cur_reqs();
                lp.range_bytes = tg.cur_bytes();
                lp.elapsed_ms = tg.cur_ms();
                report_progress(lp);

                std::map<int, ColumnValues> cols;
                if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), {scol}, cols, res.error)) return false;
                std::vector<size_t> matched;
                std::string exact_cand = "ip:" + canon_ip;
                for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
                    std::string_view sv = cols[scol].str_at(row);
                    if (!is_v6_ip) {
                        /* Exact IPv4 match (ip:1.1.1.1) or CIDR subnet match (ip:1.1.1.0/24) — NEVER ip:1.1.1.10 */
                        if (sv == exact_cand || (sv.find('/') != std::string_view::npos && match_ip_in_cidr(sv, exact_net))) {
                            matched.push_back(row);
                        }
                    } else {
                        if (istarts_with(sv, "ip:") && match_ip_in_cidr(sv, exact_net)) {
                            matched.push_back(row);
                        }
                    }
                }
                if (matched.empty()) continue;
                res.meta.candidate_rows += static_cast<int>(matched.size());

                std::vector<int> rest;
                for (size_t i = 0; i < meta->leaves.size(); ++i) if (static_cast<int>(i) != scol) rest.push_back(static_cast<int>(i));
                if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), rest, cols, res.error)) return false;
                for (size_t row : matched) {
                    std::string tb = col_str(*meta, cols, "cert_tag8", row);
                    ptrs.push_back({col_str(*meta, cols, "primary_domain", row),
                                    to_hex_upper(reinterpret_cast<const uint8_t*>(tb.data()), tb.size()),
                                    std::string(cols[scol].str_at(row))});
                    if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
                }
                if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
            }
            resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
            enrich_ip_ca_certificates(ptrs, canon_ip);
            return true;
        }

        /* Non-IP OtherSAN (URI / Email / RFC822) */
        res.detected_type = "other_san";
        std::vector<std::string> cands;
        if (istarts_with(sq, "uri:") || istarts_with(sq, "email:") || istarts_with(sq, "rfc822:")) {
            size_t c = sq.find(':');
            cands.push_back(to_lower_ascii(sq.substr(0, c)) + ":" + sq.substr(c + 1));
            cands.push_back(sq);
        } else if (sq.find('@') != std::string::npos) {
            cands.push_back("email:" + to_lower_ascii(sq));
            cands.push_back("rfc822:" + to_lower_ascii(sq));
        } else {
            cands.push_back("uri:" + sq);
            cands.push_back(sq);
        }

        int ptr_cap = has_post_hydration_filters(opts) ? std::max(opts.limit * 4, 200) : opts.limit;
        std::vector<PtrItem> ptrs;
        for (const auto& cand : cands) {
            std::vector<uint8_t> lob(cand.begin(), cand.end());
            auto hib = next_prefix_bytes(lob);
            for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
                const auto& rg = meta->row_groups[rgi];
                if (!zone_map_overlaps_range(rg.columns[static_cast<size_t>(scol)].stats, cand,
                        std::string_view(reinterpret_cast<const char*>(hib.data()), hib.size()), false)) {
                    res.meta.pruned_row_groups++;
                    continue;
                }
                res.meta.scanned_row_groups++;
                std::map<int, ColumnValues> cols;
                if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), {scol}, cols, res.error)) return false;
                std::vector<size_t> matched;
                for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
                    if (cols[scol].str_at(row).rfind(cand, 0) == 0) matched.push_back(row);
                }
                if (matched.empty()) continue;
                res.meta.candidate_rows += static_cast<int>(matched.size());
                std::vector<int> rest;
                for (size_t i = 0; i < meta->leaves.size(); ++i) if (static_cast<int>(i) != scol) rest.push_back(static_cast<int>(i));
                if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), rest, cols, res.error)) return false;
                for (size_t row : matched) {
                    std::string tb = col_str(*meta, cols, "cert_tag8", row);
                    ptrs.push_back({col_str(*meta, cols, "primary_domain", row),
                                    to_hex_upper(reinterpret_cast<const uint8_t*>(tb.data()), tb.size()),
                                    std::string(cols[scol].str_at(row))});
                    if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
                }
                if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
            }
            if (!ptrs.empty()) break;
        }
        resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
        return true;
    };

    auto lookup_org_fn = [&](std::string_view org_q) -> bool {
        res.detected_type = "organization";
        std::string rel = "base/v1/index/by_subject.parquet";
        std::shared_ptr<FileMetaData> meta;
        int64_t fsz = 0; bool mh = false, dh = false;
        if (!main_store_.get_footer(rel, meta, fsz, mh, dh, res.error)) return false;
        res.meta.target_path = rel; res.meta.file_size_bytes = fsz;
        res.meta.total_row_groups = static_cast<int>(meta->row_groups.size());
        res.meta.footer_cache_hit = mh || dh; res.meta.disk_cache_hit = dh;

        auto oit = meta->leaf_by_path.find("subject_org");
        if (oit == meta->leaf_by_path.end()) { res.error = "by_subject missing subject_org"; return false; }
        int ocol = oit->second;

        std::string qt = trim_sv(org_q);
        std::string ql = to_lower_ascii(qt);
        std::string title = ql;
        bool cap = true;
        for (char& c : title) {
            if (std::isspace(static_cast<unsigned char>(c)) || c == '-' || c == '.' || c == ',') cap = true;
            else if (cap) { c = static_cast<char>(std::toupper(static_cast<unsigned char>(c))); cap = false; }
        }
        std::vector<std::string> variants = {qt, title, to_upper_ascii(qt), ql};

        int ptr_cap = has_post_hydration_filters(opts) ? std::max(opts.limit * 4, 200) : opts.limit;
        std::set<size_t> scanned;
        std::vector<PtrItem> ptrs;
        for (const auto& v : variants) {
            if (v.empty()) continue;
            std::vector<uint8_t> lob(v.begin(), v.end());
            auto hib = next_prefix_bytes(lob);
            for (size_t rgi = 0; rgi < meta->row_groups.size(); ++rgi) {
                if (scanned.count(rgi)) continue;
                const auto& rg = meta->row_groups[rgi];
                if (!zone_map_overlaps_range(rg.columns[static_cast<size_t>(ocol)].stats, v,
                        std::string_view(reinterpret_cast<const char*>(hib.data()), hib.size()), false)) continue;
                scanned.insert(rgi);
                res.meta.scanned_row_groups++;
                std::map<int, ColumnValues> cols;
                if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), {ocol}, cols, res.error)) return false;
                std::vector<size_t> matched;
                for (size_t row = 0; row < static_cast<size_t>(rg.num_rows); ++row) {
                    if (!cols[ocol].is_null(row) && istarts_with(cols[ocol].str_at(row), ql)) matched.push_back(row);
                }
                if (matched.empty()) continue;
                res.meta.candidate_rows += static_cast<int>(matched.size());
                std::vector<int> rest;
                for (size_t i = 0; i < meta->leaves.size(); ++i) if (static_cast<int>(i) != ocol) rest.push_back(static_cast<int>(i));
                if (!main_store_.fetch_columns_in_row_group(rel, *meta, static_cast<int>(rgi), rest, cols, res.error)) return false;
                for (size_t row : matched) {
                    if (!opts.country.empty() && !iequals(col_str(*meta, cols, "subject_country", row), opts.country)) continue;
                    std::string tb = col_str(*meta, cols, "cert_tag8", row);
                    ptrs.push_back({col_str(*meta, cols, "primary_domain", row),
                                    to_hex_upper(reinterpret_cast<const uint8_t*>(tb.data()), tb.size()),
                                    std::string(cols[ocol].str_at(row))});
                    if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
                }
                if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
            }
            if (static_cast<int>(ptrs.size()) >= ptr_cap) break;
        }
        res.meta.pruned_row_groups = std::max(0, res.meta.total_row_groups - res.meta.scanned_row_groups);
        resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
        return true;
    };

    if (istarts_with(q, "ski:")) {
        if (res.detected_type.empty()) res.detected_type = "ski";
        res.ok = lookup_by_ski_fn(q.substr(4), opts, res.certs);
        tg.finish(res.meta, static_cast<int>(res.certs.size()));
        res.meta.detected_type = res.detected_type;
        return res;
    }
    if (istarts_with(q, "sha256:") || istarts_with(q, "cert:")) {
        res.detected_type = "cert_sha256";
        size_t c = q.find(':');
        std::vector<ByCertHit> hits;
        res.ok = lookup_by_cert_raw(main_store_, q.substr(c + 1), opts.limit, hits, res.meta, res.error);
        if (res.ok && !hits.empty()) {
            std::vector<PtrItem> ptrs;
            for (const auto& h : hits) ptrs.push_back({h.primary_domain, h.cert_sha256.substr(0, 16), "by_cert"});
            resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
        }
        tg.finish(res.meta, static_cast<int>(res.certs.size()));
        res.meta.detected_type = res.detected_type;
        return res;
    }
    if (istarts_with(q, "org:")) {
        res.ok = lookup_org_fn(q.substr(4));
        tg.finish(res.meta, static_cast<int>(res.certs.size()));
        res.meta.detected_type = res.detected_type;
        return res;
    }
    if (istarts_with(q, "ip:") || istarts_with(q, "uri:") || istarts_with(q, "email:") || is_ip_literal(q) || q.find('@') != std::string::npos) {
        res.ok = lookup_other_san_fn(q);
        tg.finish(res.meta, static_cast<int>(res.certs.size()));
        res.meta.detected_type = res.detected_type;
        return res;
    }

    /* 7. CA:serial */
    size_t colon = q.find(':');
    if (colon != std::string::npos && q.find("://") == std::string::npos) {
        std::string lhs = q.substr(0, colon);
        std::string rhs = q.substr(colon + 1);
        std::string res_iss = resolve_issuer_input(lhs);
        std::string ch1, ch2; std::vector<uint8_t> b1, b2;
        if (decode_hex_clean(res_iss, ch1, b1) && ch1.size() >= 8 && (rhs.empty() || decode_hex_clean(rhs, ch2, b2))) {
            res.ok = lookup_by_serial_fn(lhs, rhs);
            tg.finish(res.meta, static_cast<int>(res.certs.size()));
            res.meta.detected_type = res.detected_type;
            return res;
        }
    }

    /* 8. Pure Hex Fingerprints */
    {
        std::string ch; std::vector<uint8_t> pb;
        if (q.find('.') == std::string::npos && q.find(' ') == std::string::npos && decode_hex_clean(q, ch, pb) && ch.size() >= 8) {
            if (ch.size() == 64) {
                res.detected_type = "cert_sha256";
                std::vector<ByCertHit> hits;
                res.ok = lookup_by_cert_raw(main_store_, ch, opts.limit, hits, res.meta, res.error);
                if (res.ok && !hits.empty()) {
                    std::vector<PtrItem> ptrs;
                    for (const auto& h : hits) ptrs.push_back({h.primary_domain, h.cert_sha256.substr(0, 16), "by_cert"});
                    resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
                }
            } else if (ch.size() == 40) {
                res.detected_type = "ski";
                res.ok = lookup_by_ski_fn(ch, opts, res.certs);
            } else {
                res.detected_type = "hex_prefix";
                std::vector<ByCertHit> hits;
                std::string e1;
                lookup_by_cert_raw(main_store_, ch, opts.limit, hits, res.meta, e1);
                std::vector<PtrItem> ptrs;
                for (const auto& h : hits) ptrs.push_back({h.primary_domain, h.cert_sha256.substr(0, 16), "cert_prefix"});
                resolve_pointers_parallel(*this, ptrs, opts, res.certs, res.meta, tg);
                lookup_by_ski_fn(ch, opts, res.certs);
                res.ok = true;
            }
            tg.finish(res.meta, static_cast<int>(res.certs.size()));
            res.meta.detected_type = res.detected_type;
            return res;
        }
    }

    /* 9. Organization vs CA Alias heuristic */
    if (q.find(' ') != std::string::npos || q.find(',') != std::string::npos || q.find('.') == std::string::npos) {
        if (resolve_issuer_input(q) != q) {
            res.ok = lookup_by_serial_fn(q, "");
        } else {
            res.ok = lookup_org_fn(q);
        }
        tg.finish(res.meta, static_cast<int>(res.certs.size()));
        res.meta.detected_type = res.detected_type;
        return res;
    }

    /* 10. Domain or *.domain / %.domain wildcard */
    bool had_w = false;
    clean_domain(q, &had_w);
    res.detected_type = (had_w || opts.include_subdomains) ? "domain_wildcard" : "domain";
    res.ok = query_domain(q, {}, opts, res.certs, res.meta, res.error, true);
    res.meta.detected_type = res.detected_type;
    return res;
}

void write_query_meta_json(JsonWriter& jw, const QueryMeta& qm) {
    jw.begin_obj();
    jw.kv_str_opt("detected_type", qm.detected_type);
    jw.kv_str("target_path", qm.target_path);
    jw.kv_str("protocol", qm.protocol.empty() ? "h2" : qm.protocol);
    jw.kv_i64("file_size_bytes", qm.file_size_bytes);
    jw.kv_i64("total_row_groups", qm.total_row_groups);
    jw.kv_i64("scanned_row_groups", qm.scanned_row_groups);
    jw.kv_i64("pruned_row_groups", qm.pruned_row_groups);
    jw.kv_i64("candidate_rows", qm.candidate_rows);
    jw.kv_i64("matched_rows", qm.matched_rows);
    jw.kv_i64("resolved_shards", qm.resolved_shards);
    jw.kv_bool("footer_cache_hit", qm.footer_cache_hit);
    jw.kv_bool("disk_cache_hit", qm.disk_cache_hit);
    jw.kv_i64("range_requests", qm.range_requests);
    jw.kv_i64("range_bytes", qm.range_bytes);
    jw.kv_f64("elapsed_ms", qm.elapsed_ms);
    jw.end_obj();
}

static void write_sightings_json(JsonWriter& jw, const std::vector<CTSighting>& list) {
    jw.begin_arr();
    for (const auto& s : list) {
        jw.begin_obj();
        jw.kv_i64("log_id", s.log_id);
        jw.kv_str_opt("log_operator", s.log_operator);
        jw.kv_str_opt("log_name", s.log_name);
        jw.kv_str_opt("log_protocol", s.log_protocol);
        jw.kv_str_opt("log_base_url", s.log_base_url);
        jw.kv_i64("entry_type", s.entry_type);
        jw.kv_i64("leaf_index", s.leaf_index);
        jw.kv_i64("delta_ms", s.delta_ms);
        jw.kv_str_opt("timestamp_iso", s.timestamp_iso);
        jw.end_obj();
    }
    jw.end_arr();
}

void write_cert_record_json(JsonWriter& jw, const CertRecord& c) {
    jw.begin_obj();
    jw.kv_str("domain", c.domain);
    jw.kv_str_opt("rev_domain", c.rev_domain);
    jw.kv_str("cert_sha256", c.cert_sha256);
    jw.kv_str_opt("cert_serial", c.cert_serial);
    jw.kv_str_opt("spki_sha256", c.spki_sha256);
    jw.kv_str_opt("issuer_sha256", c.issuer_sha256);
    jw.kv_str_opt("issuer_known_ca", c.issuer_known_ca);
    jw.kv_str_opt("ski", c.ski);
    jw.kv_str_opt("aki", c.aki);
    if (c.cert_version) jw.kv_i64("cert_version", c.cert_version);
    jw.kv_str_opt("issuer_cn", c.issuer_cn);
    jw.kv_str_opt("issuer_org", c.issuer_org);
    jw.kv_str_opt("issuer_ou", c.issuer_ou);
    jw.kv_str_opt("issuer_country", c.issuer_country);
    jw.kv_str_opt("subject_cn", c.subject_cn);
    jw.kv_str_opt("subject_org", c.subject_org);
    jw.kv_str_opt("subject_ou", c.subject_ou);
    jw.kv_str_opt("subject_country", c.subject_country);
    jw.kv_str_opt("subject_state", c.subject_state);
    jw.kv_str_opt("subject_locality", c.subject_locality);
    jw.kv_str_opt("subject_street_or_postal", c.subject_street_or_postal);
    jw.kv_str_opt("subject_serial_number", c.subject_serial_number);
    jw.kv_str_opt("business_category", c.business_category);
    jw.kv_str_opt("jurisdiction_info", c.jurisdiction_info);
    jw.kv_i64("not_before_unix", c.not_before_unix);
    jw.kv_i64("not_after_unix", c.not_after_unix);
    if (c.validity_hours) jw.kv_i64("validity_hours", c.validity_hours);
    jw.kv_str_opt("sig_alg", c.sig_alg);
    jw.kv_str_opt("pubkey_alg", c.pubkey_alg);
    if (c.pubkey_bits) jw.kv_i64("pubkey_bits", c.pubkey_bits);
    if (c.has_pubkey_exponent) jw.kv_i64("pubkey_exponent", c.pubkey_exponent);
    if (c.key_usage) {
        jw.kv_i64("key_usage", c.key_usage);
        jw.key("key_usage_names");
        jw.begin_arr();
        for (const auto& n : c.key_usage_names) jw.val_str(n);
        jw.end_arr();
    }
    jw.kv_str_opt("ext_key_usage", c.ext_key_usage);
    jw.kv_i64("is_ca", c.is_ca);
    if (c.has_path_len) jw.kv_i64("path_len_constraint", c.path_len_constraint);
    jw.kv_str_opt("validation_level", c.validation_level);
    jw.kv_str_opt("policy_oids", c.policy_oids);
    if (c.must_staple) jw.kv_bool("must_staple", c.must_staple);
    jw.kv_bool("ct_poison", c.ct_poison);
    jw.kv_str_opt("critical_ext_oids", c.critical_ext_oids);
    jw.kv_str_opt("aia_ocsp_urls", c.aia_ocsp_urls);
    jw.kv_str_opt("aia_ca_issuers", c.aia_ca_issuers);
    jw.kv_str_opt("crl_dp_urls", c.crl_dp_urls);
    jw.kv_i64("san_dns_count", c.san_dns_count);
    jw.kv_str_opt("san_other_names", c.san_other_names);
    jw.kv_i64("embedded_sct_count", c.embedded_sct_count);
    if (!c.embedded_sct_logs.empty()) {
        jw.key("embedded_sct_logs");
        jw.begin_arr();
        for (uint16_t lid : c.embedded_sct_logs) jw.val_i64(lid);
        jw.end_arr();
    }
    jw.kv_str_opt("first_log_id_prefix", c.first_log_id_prefix);
    jw.kv_str_opt("first_log_name", c.first_log_name);
    jw.kv_i64("first_ct_timestamp_ms", c.first_ct_timestamp_ms);
    jw.kv_str_opt("matched_via", c.matched_via);
    if (!c.ct_sightings.empty()) {
        jw.key("ct_sightings");
        write_sightings_json(jw, c.ct_sightings);
    }
    jw.end_obj();
}

void write_cert_detail_json(JsonWriter& jw, const CertificateDetail& d) {
    jw.begin_obj();
    jw.key("cert");
    write_cert_record_json(jw, d.cert);
    jw.kv_str("primary_domain", d.primary_domain);
    jw.key("all_domains");
    jw.begin_arr();
    for (const auto& s : d.all_domains) jw.val_str(s);
    jw.end_arr();
    jw.kv_str_opt("paired_final_sha256", d.paired_final_sha256);
    jw.kv_str_opt("paired_precert_sha256", d.paired_precert_sha256);
    jw.kv_str_opt("paired_domain", d.paired_domain);
    jw.kv_bool("can_fetch_from_ct_origin", d.can_fetch_from_ct_origin);
    jw.end_obj();
}

void write_origin_result_json(JsonWriter& jw, const OriginFetchResult& o) {
    jw.begin_obj();
    jw.kv_str("log_operator", o.log_operator);
    jw.kv_str("log_name", o.log_name);
    jw.kv_str("log_protocol", o.log_protocol);
    jw.kv_str("origin_url", o.origin_url);
    jw.kv_i64("leaf_index", o.leaf_index);
    jw.kv_i64("entry_type", o.entry_type);
    jw.kv_i64("leaf_timestamp_ms", o.leaf_timestamp_ms);
    jw.kv_str("leaf_timestamp_iso", o.leaf_timestamp_iso);
    jw.kv_str("cert_sha256", o.cert_sha256);
    jw.kv_bool("sha256_verified", o.sha256_verified);
    jw.kv_i64("der_size_bytes", o.der_size_bytes);
    jw.kv_str("cert_pem", o.cert_pem);
    jw.key("chain_pem");
    jw.begin_arr();
    for (const auto& p : o.chain_pem) jw.val_str(p);
    jw.end_arr();
    jw.key("chain_subjects");
    jw.begin_arr();
    for (const auto& s : o.chain_subjects) jw.val_str(s);
    jw.end_arr();
    jw.kv_str("openssl_text", o.openssl_text);
    jw.kv_f64("elapsed_ms", o.elapsed_ms);
    jw.end_obj();
}

} // namespace ctq

extern "C" {

CTQ_API const char* ctq_version(void) {
    return CTQ_VERSION_STR;
}

CTQ_API void ctq_set_hf_token(const char* token) {
    ctq::set_hf_token_override(token ? token : "");
}

CTQ_API int ctq_save_hf_token(const char* token) {
    return ctq::save_hf_token_config(token ? token : "");
}

CTQ_API char* ctq_get_hf_token_status_json(void) {
    auto info = ctq::resolve_hf_token();
    int cfiles = 0;
    int64_t cbytes = 0;
    ctq::get_ctq_cache_stats(cfiles, cbytes);
    ctq::JsonWriter jw;
    jw.begin_obj();
    jw.kv_bool("configured", !info.token.empty());
    jw.kv_str("source", info.source);
    jw.kv_str("masked", info.masked);
    jw.kv_str("home_dir", ctq::get_ctq_home_dir());
    jw.kv_str("config_path", ctq::get_ctq_config_path());
    jw.kv_str("cache_dir", ctq::get_ctq_cache_dir());
    jw.kv_i64("cache_files", cfiles);
    jw.kv_i64("cache_bytes", cbytes);
    jw.end_obj();
    return ctq::dup_cstr(jw.buf);
}

CTQ_API int ctq_clear_cache(void) {
    int removed = ctq::clear_local_footer_cache();
    ctq::Engine::instance().main_store().clear_mem_cache();
    ctq::HttpPool::instance().clear_redirect_cache();
    return removed;
}

CTQ_API char* ctq_route_json(const char* domain) {
    auto ri = ctq::route_domain(domain ? domain : "");
    ctq::JsonWriter jw;
    jw.begin_obj();
    jw.kv_str("input_domain", ri.input_domain);
    jw.kv_str("clean_domain", ri.clean_domain);
    jw.kv_str("rev_domain", ri.rev_domain);
    jw.kv_str("root_key", ri.root_key);
    jw.kv_str("md5_hex", ri.md5_hex);
    jw.kv_i64("shard_id", ri.shard_id);
    jw.kv_str("shard_path", ri.shard_path);
    jw.end_obj();
    return ctq::dup_cstr(jw.buf);
}

CTQ_API char* ctq_search_json(const char* query, const char* options_json) {
    auto opts = ctq::SearchOptions::from_json(options_json ? options_json : "{}");
    auto res = ctq::Engine::instance().auto_search(query ? query : "", opts);
    ctq::JsonWriter jw;
    jw.begin_obj();
    jw.kv_bool("ok", res.ok);
    jw.kv_str_opt("error", res.error);
    jw.kv_str("query", res.query);
    jw.kv_str("detected_type", res.detected_type);
    jw.key("meta");
    ctq::write_query_meta_json(jw, res.meta);
    if (res.has_live_tls) {
        jw.key("live_tls");
        jw.begin_obj();
        jw.kv_str("host", res.live_tls.host);
        jw.kv_i64("port", res.live_tls.port);
        jw.kv_str("tls_version", res.live_tls.tls_version);
        jw.kv_str("ciphersuite", res.live_tls.ciphersuite);
        jw.kv_str("alpn", res.live_tls.alpn);
        jw.kv_bool("verify_ok", res.live_tls.verify_ok);
        jw.kv_f64("elapsed_ms", res.live_tls.elapsed_ms);
        jw.kv_str("cert_sha256", res.live_tls.leaf.cert_sha256);
        jw.end_obj();
    }
    jw.key("results");
    jw.begin_arr();
    for (const auto& c : res.certs) ctq::write_cert_record_json(jw, c);
    jw.end_arr();
    jw.end_obj();
    return ctq::dup_cstr(jw.buf);
}

CTQ_API char* ctq_subs_json(const char* domain, const char* options_json) {
    auto opts = ctq::SearchOptions::from_json(options_json ? options_json : "{}");
    std::vector<ctq::SubdomainEntry> subs;
    ctq::QueryMeta qm;
    std::string err;
    bool ok = ctq::Engine::instance().enumerate_subdomains(domain ? domain : "", opts, subs, qm, err);
    ctq::JsonWriter jw;
    jw.begin_obj();
    jw.kv_bool("ok", ok);
    jw.kv_str_opt("error", err);
    jw.key("meta");
    ctq::write_query_meta_json(jw, qm);
    jw.key("subdomains");
    jw.begin_arr();
    for (const auto& s : subs) {
        jw.begin_obj();
        jw.kv_str("sub", s.domain);
        jw.kv_i64("cert_rows", s.cert_rows);
        if (s.distinct_certs > 0) jw.kv_i64("distinct_certs", s.distinct_certs);
        jw.kv_str_opt("first_seen", s.first_seen_iso);
        if (s.max_not_after_unix > 0) jw.kv_i64("max_not_after_unix", s.max_not_after_unix);
        jw.end_obj();
    }
    jw.end_arr();
    jw.end_obj();
    return ctq::dup_cstr(jw.buf);
}

CTQ_API char* ctq_inspect_json(const char* primary_domain, const char* sha256_or_tag8) {
    ctq::CertificateDetail det;
    ctq::QueryMeta qm;
    std::string err;
    bool ok = ctq::Engine::instance().inspect_certificate(
        primary_domain ? primary_domain : "", sha256_or_tag8 ? sha256_or_tag8 : "", det, qm, err);
    ctq::JsonWriter jw;
    jw.begin_obj();
    jw.kv_bool("ok", ok);
    jw.kv_str_opt("error", err);
    jw.key("meta");
    ctq::write_query_meta_json(jw, qm);
    if (ok) {
        jw.key("detail");
        ctq::write_cert_detail_json(jw, det);
    }
    jw.end_obj();
    return ctq::dup_cstr(jw.buf);
}

CTQ_API char* ctq_origin_json(const char* primary_domain, const char* sha256_or_tag8, int preferred_sighting_idx) {
    ctq::CertificateDetail det;
    ctq::QueryMeta qm;
    std::string err;
    if (!ctq::Engine::instance().inspect_certificate(
            primary_domain ? primary_domain : "", sha256_or_tag8 ? sha256_or_tag8 : "", det, qm, err)) {
        ctq::JsonWriter jw;
        jw.begin_obj();
        jw.kv_bool("ok", false);
        jw.kv_str("error", err);
        jw.end_obj();
        return ctq::dup_cstr(jw.buf);
    }
    ctq::OriginFetchResult orig;
    bool ok = ctq::Engine::instance().fetch_origin_certificate(det, preferred_sighting_idx, orig, err);
    ctq::JsonWriter jw;
    jw.begin_obj();
    jw.kv_bool("ok", ok);
    jw.kv_str_opt("error", err);
    if (ok) {
        jw.key("origin");
        ctq::write_origin_result_json(jw, orig);
    }
    jw.end_obj();
    return ctq::dup_cstr(jw.buf);
}

CTQ_API char* ctq_probe_tls_json(const char* host_port) {
    std::string q = std::string("tls://") + (host_port ? host_port : "");
    return ctq_search_json(q.c_str(), "{}");
}

CTQ_API char* ctq_registry_json(const char* filter, int include_excluded) {
    std::string f = filter ? ctq::trim_sv(filter) : "";
    ctq::JsonWriter jw;
    jw.begin_obj();
    jw.kv_str("version", CTQ_VERSION_STR);
    jw.key("logs");
    jw.begin_arr();
    for (const auto& l : ctq::all_ct_logs()) {
        if (!include_excluded && l.excluded) continue;
        if (!f.empty() && !ctq::icontains(l.op, f) && !ctq::icontains(l.name, f) &&
            !ctq::icontains(l.protocol, f) && !ctq::icontains(l.base_url, f)) continue;
        jw.begin_obj();
        jw.kv_str("operator", l.op);
        jw.kv_str("name", l.name);
        jw.kv_str("protocol", l.protocol);
        jw.kv_i64("tree_size", l.tree_size);
        jw.kv_str("hex_prefix_8", l.hex_prefix_8);
        jw.kv_i64("log_id_16", l.log_id_16);
        jw.kv_str("base_url", l.base_url);
        jw.kv_bool("excluded", l.excluded);
        jw.end_obj();
    }
    jw.end_arr();
    jw.key("known_cas");
    jw.begin_arr();
    for (const auto& ca : ctq::all_known_cas()) {
        if (!f.empty() && !ctq::icontains(ca.alias, f) && !ctq::icontains(ca.display_name, f)) continue;
        jw.begin_obj();
        jw.kv_str("alias", ca.alias);
        jw.kv_str("display_name", ca.display_name);
        jw.kv_str("issuer_sha256", ca.issuer_sha256);
        jw.end_obj();
    }
    jw.end_arr();
    jw.end_obj();
    return ctq::dup_cstr(jw.buf);
}

CTQ_API void ctq_free(char* ptr) {
    if (ptr) std::free(ptr);
}

} /* extern "C" */
