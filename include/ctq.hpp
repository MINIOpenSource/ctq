#ifndef CTQ_HPP
#define CTQ_HPP

#include "ctq.h"
#include <string>
#include <string_view>

namespace ctq {

inline std::string_view version() noexcept {
    return ctq_version();
}

namespace detail {
inline std::string take_cstr(char* p) {
    if (!p) return "{}";
    std::string s(p);
    ctq_free(p);
    return s;
}
} // namespace detail

inline void set_hf_token(const std::string& token) noexcept {
    ctq_set_hf_token(token.c_str());
}

inline bool save_hf_token(const std::string& token) noexcept {
    return ctq_save_hf_token(token.c_str()) == 0;
}

inline std::string hf_token_status_json() {
    return detail::take_cstr(ctq_get_hf_token_status_json());
}

inline int clear_cache() noexcept {
    return ctq_clear_cache();
}

inline std::string route_json(const std::string& domain) {
    return detail::take_cstr(ctq_route_json(domain.c_str()));
}

inline std::string search_json(const std::string& query, const std::string& options_json = "{}") {
    return detail::take_cstr(ctq_search_json(query.c_str(), options_json.c_str()));
}

inline std::string subs_json(const std::string& domain, const std::string& options_json = "{}") {
    return detail::take_cstr(ctq_subs_json(domain.c_str(), options_json.c_str()));
}

inline std::string inspect_json(const std::string& primary_domain, const std::string& sha256_or_tag8) {
    return detail::take_cstr(ctq_inspect_json(primary_domain.c_str(), sha256_or_tag8.c_str()));
}

inline std::string origin_json(const std::string& primary_domain, const std::string& sha256_or_tag8, int preferred_sighting_idx = -1) {
    return detail::take_cstr(ctq_origin_json(primary_domain.c_str(), sha256_or_tag8.c_str(), preferred_sighting_idx));
}

inline std::string probe_tls_json(const std::string& host_port) {
    return detail::take_cstr(ctq_probe_tls_json(host_port.c_str()));
}

inline std::string registry_json(const std::string& filter = "", bool include_excluded = true) {
    return detail::take_cstr(ctq_registry_json(filter.c_str(), include_excluded ? 1 : 0));
}

} // namespace ctq

#endif
