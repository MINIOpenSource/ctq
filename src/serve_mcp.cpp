#include "serve_mcp.hpp"
#include "webui_zst.h"
#include "zstd.h"
#include "../include/ctq.h"
#include "common.hpp"
#include "engine.hpp"
#include "mcp_manage.hpp"
#include "net_h2.hpp"
#include "parquet.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  using srv_sock_t = SOCKET;
  static constexpr srv_sock_t kSrvBadSock = INVALID_SOCKET;
  static void srv_close(srv_sock_t s) { if (s != INVALID_SOCKET) closesocket(s); }
#else
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <sys/socket.h>
  #include <unistd.h>
  using srv_sock_t = int;
  static constexpr srv_sock_t kSrvBadSock = -1;
  static void srv_close(srv_sock_t s) { if (s >= 0) close(s); }
#endif

namespace ctq {

namespace {

std::string take_json(char* p) {
    if (!p) return "{}";
    std::string s(p);
    ctq_free(p);
    return s;
}

bool parse_strict_content_length(std::string_view sv, size_t max_allowed, size_t& out) {
    std::string s = trim_sv(sv);
    if (s.empty() || s.size() > 10) return false;
    uint64_t val = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        val = val * 10 + static_cast<uint64_t>(c - '0');
        if (val > max_allowed) return false;
    }
    out = static_cast<size_t>(val);
    return true;
}

bool is_local_origin_safe(std::string_view origin_hdr) {
    if (origin_hdr.empty()) return true;
    std::string o = to_lower_ascii(trim_sv(origin_hdr));
    return o.rfind("http://127.0.0.1:", 0) == 0 ||
           o == "http://127.0.0.1" ||
           o.rfind("http://localhost:", 0) == 0 ||
           o == "http://localhost" ||
           o.rfind("http://[::1]:", 0) == 0 ||
           o == "http://[::1]";
}

std::string url_decode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') out.push_back(' ');
        else if (s[i] == '%' && i + 2 < s.size()) {
            int a = hv(s[i + 1]), b = hv(s[i + 2]);
            if (a >= 0 && b >= 0) {
                out.push_back(static_cast<char>((a << 4) | b));
                i += 2;
            } else out.push_back(s[i]);
        } else out.push_back(s[i]);
    }
    return out;
}

std::map<std::string, std::string> parse_query_params(std::string_view qs) {
    std::map<std::string, std::string> m;
    size_t pos = 0;
    while (pos < qs.size()) {
        size_t amp = qs.find('&', pos);
        std::string_view pair = (amp == std::string_view::npos) ? qs.substr(pos) : qs.substr(pos, amp - pos);
        size_t eq = pair.find('=');
        if (eq != std::string_view::npos) {
            m[url_decode(pair.substr(0, eq))] = url_decode(pair.substr(eq + 1));
        } else if (!pair.empty()) {
            m[url_decode(pair)] = "1";
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    return m;
}

/* Plain dark-only 100% sans-serif Embedded Web UI for CTQuery (`ctq serve`) */
const std::string& get_embedded_webui() {
    static std::string cached = []() {
        std::string out(CTQ_WEBUI_UNCOMP_LEN, '\0');
        size_t n = ZSTD_decompress(out.data(), out.size(), CTQ_WEBUI_ZST, sizeof(CTQ_WEBUI_ZST));
        if (ZSTD_isError(n)) return std::string("CTQuery WebUI decompression error");
        out.resize(n);
        const std::string needle = "__CTQ_VER__";
        const std::string rep = CTQ_VERSION_STR;
        size_t pos = 0;
        while ((pos = out.find(needle, pos)) != std::string::npos) {
            out.replace(pos, needle.size(), rep);
            pos += rep.size();
        }
        return out;
    }();
    return cached;
}

void handle_http_client(srv_sock_t cs) {
    static constexpr size_t kMaxHeaderBytes = 65536;
    static constexpr size_t kMaxBodyBytes = 2 * 1024 * 1024;

    std::vector<char> buf(32768);
    std::string raw;
    size_t hdr_end = std::string::npos;
    while (hdr_end == std::string::npos && raw.size() < kMaxHeaderBytes) {
#if defined(_WIN32)
        int n = recv(cs, buf.data(), static_cast<int>(buf.size()), 0);
#else
        ssize_t n = recv(cs, buf.data(), buf.size(), 0);
#endif
        if (n <= 0) { srv_close(cs); return; }
        raw.append(buf.data(), static_cast<size_t>(n));
        hdr_end = raw.find("\r\n\r\n");
    }
    if (hdr_end == std::string::npos) { srv_close(cs); return; }

    std::string_view hdr_sv(raw.data(), hdr_end);
    size_t fl = hdr_sv.find("\r\n");
    std::string_view req_line = hdr_sv.substr(0, fl);
    size_t s1 = req_line.find(' ');
    size_t s2 = (s1 == std::string_view::npos) ? std::string_view::npos : req_line.find(' ', s1 + 1);
    if (s1 == std::string_view::npos || s2 == std::string_view::npos) { srv_close(cs); return; }

    std::string method(req_line.substr(0, s1));
    std::string full_target(req_line.substr(s1 + 1, s2 - s1 - 1));

    size_t content_len = 0;
    bool bad_content_len = false;
    std::string origin_hdr;
    size_t pos = (fl == std::string_view::npos) ? hdr_sv.size() : (fl + 2);
    while (pos < hdr_sv.size()) {
        size_t nl = hdr_sv.find("\r\n", pos);
        std::string_view ln = (nl == std::string_view::npos) ? hdr_sv.substr(pos) : hdr_sv.substr(pos, nl - pos);
        size_t c = ln.find(':');
        if (c != std::string_view::npos) {
            std::string_view hname = ln.substr(0, c);
            std::string_view hval = ln.substr(c + 1);
            if (iequals(hname, "content-length")) {
                if (!parse_strict_content_length(hval, kMaxBodyBytes, content_len)) {
                    bad_content_len = true;
                }
            } else if (iequals(hname, "origin")) {
                origin_hdr = trim_sv(hval);
            }
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 2;
    }

    auto send_and_close = [&](int code, const std::string& ctype, const std::string& body_out, bool allow_cors) {
        const char* reason = (code == 200) ? " OK" :
                             (code == 202) ? " Accepted" :
                             (code == 204) ? " No Content" :
                             (code == 400) ? " Bad Request" :
                             (code == 403) ? " Forbidden" :
                             (code == 404) ? " Not Found" :
                             (code == 413) ? " Payload Too Large" : " Response";
        std::string hdr = "HTTP/1.1 " + std::to_string(code) + reason + "\r\n";
        hdr += "Content-Type: " + ctype + "\r\n";
        if (allow_cors) {
            hdr += "Access-Control-Allow-Origin: *\r\n";
            hdr += "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n";
            hdr += "Access-Control-Allow-Headers: Content-Type, Authorization\r\n";
        }
        hdr += "Content-Length: " + std::to_string(body_out.size()) + "\r\n";
        hdr += "Connection: close\r\n\r\n";

        std::string pkt = hdr + body_out;
        size_t sent = 0;
        while (sent < pkt.size()) {
#if defined(_WIN32)
            int n = send(cs, pkt.data() + sent, static_cast<int>(pkt.size() - sent), 0);
#else
            ssize_t n = send(cs, pkt.data() + sent, pkt.size() - sent, 0);
#endif
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
        srv_close(cs);
    };

    if (bad_content_len) {
        send_and_close(400, "application/json; charset=utf-8", "{\"ok\":false,\"error\":\"Invalid or oversized Content-Length\"}", false);
        return;
    }

    size_t body_off = hdr_end + 4;
    while (raw.size() < body_off + content_len) {
#if defined(_WIN32)
        int n = recv(cs, buf.data(), static_cast<int>(buf.size()), 0);
#else
        ssize_t n = recv(cs, buf.data(), buf.size(), 0);
#endif
        if (n <= 0) break;
        raw.append(buf.data(), static_cast<size_t>(n));
    }
    if (raw.size() < body_off + content_len) {
        send_and_close(400, "application/json; charset=utf-8", "{\"ok\":false,\"error\":\"Truncated request body\"}", false);
        return;
    }
    std::string_view body(raw.data() + body_off, content_len);

    std::string path = full_target, qs;
    size_t qm = full_target.find('?');
    if (qm != std::string::npos) {
        path = full_target.substr(0, qm);
        qs = full_target.substr(qm + 1);
    }
    auto params = parse_query_params(qs);

    int code = 200;
    std::string ctype = "application/json; charset=utf-8";
    std::string resp_body;
    bool allow_cors = true;

    auto build_opts_from_params = [&]() -> std::string {
        JsonWriter ow;
        ow.begin_obj();
        if (params.count("limit")) ow.kv_i64("limit", std::clamp<int64_t>(std::atoll(params["limit"].c_str()), 1, 2000));
        if (params.count("valid")) ow.kv_bool("valid_only", params["valid"] == "1" || params["valid"] == "true");
        if (params.count("expired")) ow.kv_bool("expired_only", params["expired"] == "1" || params["expired"] == "true");
        if (params.count("final")) ow.kv_bool("final_only", params["final"] == "1" || params["final"] == "true");
        if (params.count("precert")) ow.kv_bool("precert_only", params["precert"] == "1" || params["precert"] == "true");
        if (params.count("ca")) ow.kv_bool("ca_only", params["ca"] == "1" || params["ca"] == "true");
        if (params.count("leaf")) ow.kv_bool("leaf_only", params["leaf"] == "1" || params["leaf"] == "true");
        if (params.count("exact")) ow.kv_bool("exact_only", params["exact"] == "1" || params["exact"] == "true");
        if (params.count("dedup")) ow.kv_bool("deduplicate", !(params["dedup"] == "0" || params["dedup"] == "false"));
        if (params.count("subs")) ow.kv_bool("include_subdomains", params["subs"] == "1" || params["subs"] == "true");
        if (params.count("stats")) ow.kv_bool("with_stats", params["stats"] == "1" || params["stats"] == "true");
        if (params.count("grep")) ow.kv_str("grep", params["grep"]);
        if (params.count("spki")) ow.kv_str("spki", params["spki"]);
        if (params.count("aki")) ow.kv_str("aki", params["aki"]);
        if (params.count("alg")) ow.kv_str("pubkey_alg", params["alg"]);
        if (params.count("val")) ow.kv_str("validation_level", params["val"]);
        if (params.count("issuer")) ow.kv_str("issuer_contains", params["issuer"]);
        if (params.count("country")) ow.kv_str("country", params["country"]);
        if (params.count("since")) ow.kv_str("since", params["since"]);
        if (params.count("until")) ow.kv_str("until", params["until"]);
        ow.end_obj();
        return ow.buf;
    };

    if (method == "OPTIONS") {
        code = 204;
    } else if (path == "/" || path == "/index.html") {
        ctype = "text/html; charset=utf-8";
        resp_body = get_embedded_webui();
        allow_cors = false;
    } else if (path == "/api/v1/search") {
        resp_body = take_json(ctq_search_json(params["q"].c_str(), build_opts_from_params().c_str()));
    } else if (path == "/api/v1/subs") {
        std::string d = params.count("domain") ? params["domain"] : params["q"];
        params["stats"] = "1";
        resp_body = take_json(ctq_subs_json(d.c_str(), build_opts_from_params().c_str()));
    } else if (path == "/api/v1/inspect") {
        resp_body = take_json(ctq_inspect_json(params["domain"].c_str(), params["sha256"].c_str()));
    } else if (path == "/api/v1/origin") {
        int idx = params.count("idx") ? std::atoi(params["idx"].c_str()) : -1;
        resp_body = take_json(ctq_origin_json(params["domain"].c_str(), params["sha256"].c_str(), idx));
    } else if (path == "/api/v1/tls") {
        std::string hp = params.count("host") ? params["host"] : params["q"];
        resp_body = take_json(ctq_probe_tls_json(hp.c_str()));
    } else if (path == "/api/v1/route") {
        resp_body = take_json(ctq_route_json(params["domain"].c_str()));
    } else if (path == "/api/v1/registry" || path == "/api/v1/logs" || path == "/api/v1/cas") {
        resp_body = take_json(ctq_registry_json(params["q"].c_str(), 1));
    } else if (path == "/api/v1/status") {
        allow_cors = false;
        int cfiles = 0;
        int64_t cbytes = 0;
        get_ctq_cache_stats(cfiles, cbytes);
        auto ti = resolve_hf_token();
        JsonWriter jw;
        jw.begin_obj();
        jw.kv_bool("ok", true);
        jw.kv_str("display_name", CTQ_DISPLAY_NAME);
        jw.kv_str("version", CTQ_VERSION_STR);
        jw.kv_str("ctq_home", get_ctq_home_dir());
        jw.kv_str("config_path", get_ctq_config_path());
        jw.kv_str("cache_dir", get_ctq_cache_dir());
        jw.kv_i64("cache_files", cfiles);
        jw.kv_i64("cache_bytes", cbytes);
        jw.kv_str("hf_token_masked", ti.masked);
        jw.kv_str("hf_token_source", ti.source);
        jw.kv_i64("h2_requests", HttpPool::instance().total_requests());
        jw.kv_i64("h2_bytes", HttpPool::instance().total_bytes());
        jw.kv_i64("cache_hits", Engine::instance().main_store().total_cache_hits());
        jw.end_obj();
        resp_body = jw.buf;
    } else if (path == "/api/v1/auth") {
        allow_cors = false;
        if (method == "POST") {
            if (!is_local_origin_safe(origin_hdr)) {
                send_and_close(403, ctype, "{\"ok\":false,\"error\":\"Cross-origin mutation denied\"}", false);
                return;
            }
            JsonVal jv;
            if (!parse_json(body, jv) || jv.type != JsonVal::OBJ) {
                send_and_close(400, ctype, "{\"ok\":false,\"error\":\"Invalid JSON payload\"}", false);
                return;
            }
            ctq_save_hf_token(jv.get_str("hf_token").c_str());
        }
        resp_body = take_json(ctq_get_hf_token_status_json());
    } else if (path == "/api/v1/cache/clear" && method == "POST") {
        allow_cors = false;
        if (!is_local_origin_safe(origin_hdr)) {
            send_and_close(403, ctype, "{\"ok\":false,\"error\":\"Cross-origin mutation denied\"}", false);
            return;
        }
        ctq_clear_cache();
        resp_body = "{\"ok\":true}";
    } else if (path == "/api/v1/mcp/agents") {
        allow_cors = false;
        if (method == "POST") {
            if (!is_local_origin_safe(origin_hdr)) {
                send_and_close(403, ctype, "{\"ok\":false,\"error\":\"Cross-origin mutation denied\"}", false);
                return;
            }
            JsonVal jv;
            if (!parse_json(body, jv) || jv.type != JsonVal::OBJ) {
                send_and_close(400, ctype, "{\"ok\":false,\"error\":\"Invalid JSON payload\"}", false);
                return;
            }
            std::string act = to_lower_ascii(jv.get_str("action"));
            std::string tgt = jv.get_str("target", "detected");
            if (act == "install") install_mcp_agents(tgt, "");
            else if (act == "uninstall" || act == "remove") uninstall_mcp_agents(tgt);
        }
        resp_body = mcp_agents_status_json();
    } else if (path == "/api/v1/openapi.json") {
        resp_body = "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"CTQuery API\",\"version\":\"" CTQ_VERSION_STR "\"},"
                    "\"paths\":{\"/api/v1/search\":{},\"/api/v1/subs\":{},\"/api/v1/inspect\":{},\"/api/v1/origin\":{},\"/api/v1/tls\":{},\"/api/v1/route\":{},\"/api/v1/registry\":{},\"/mcp\":{}}}";
    } else if (path == "/mcp" && method == "POST") {
        resp_body = handle_mcp_jsonrpc_request(body);
        if (resp_body.empty()) code = 202;
    } else {
        code = 404;
        resp_body = "{\"ok\":false,\"error\":\"Not found\"}";
    }

    send_and_close(code, ctype, resp_body, allow_cors);
}

} // namespace

std::string handle_mcp_jsonrpc_request(std::string_view req_body) {
    JsonVal req;
    if (!parse_json(req_body, req) || req.type != JsonVal::OBJ) {
        return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}";
    }
    std::string method = req.get_str("method");
    const JsonVal* id_val = req.get("id");

    if (!id_val) return "";

    auto write_id = [&](JsonWriter& jw) {
        jw.key("id");
        if (id_val->type == JsonVal::STR) jw.val_str(id_val->str);
        else if (id_val->type == JsonVal::NUM && id_val->is_int) jw.val_i64(id_val->i64);
        else if (id_val->type == JsonVal::NUM) jw.val_f64(id_val->num);
        else jw.val_null();
    };

    JsonWriter jw;
    jw.begin_obj();
    jw.kv_str("jsonrpc", "2.0");
    write_id(jw);

    if (method == "initialize") {
        jw.key("result");
        jw.begin_obj();
        jw.kv_str("protocolVersion", "2024-11-05");
        jw.key("capabilities");
        jw.begin_obj();
        jw.key("tools"); jw.begin_obj(); jw.end_obj();
        jw.end_obj();
        jw.key("serverInfo");
        jw.begin_obj();
        jw.kv_str("name", "ctq");
        jw.kv_str("title", CTQ_DISPLAY_NAME);
        jw.kv_str("version", CTQ_VERSION_STR);
        jw.end_obj();
        jw.end_obj();
        jw.end_obj();
        return jw.buf;
    }

    if (method == "ping") {
        jw.key("result"); jw.begin_obj(); jw.end_obj();
        jw.end_obj();
        return jw.buf;
    }

    if (method == "tools/list") {
        static const char* kToolsJson = R"JSON({"tools":[
{"name":"ctq_search","description":"Unified Certificate Transparency query by domain, wildcard, SHA-256, SKI, CA:serial, spki:/aki:, IPv4/IPv6/CIDR, organization, URL, or tls:// live handshake","inputSchema":{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"},"valid_only":{"type":"boolean"},"expired_only":{"type":"boolean"},"final_only":{"type":"boolean"},"precert_only":{"type":"boolean"},"ca_only":{"type":"boolean"},"leaf_only":{"type":"boolean"},"exact_only":{"type":"boolean"},"deduplicate":{"type":"boolean"},"validation_level":{"type":"string"},"pubkey_alg":{"type":"string"},"issuer_contains":{"type":"string"},"country":{"type":"string"},"spki":{"type":"string"},"aki":{"type":"string"},"since":{"type":"string"},"until":{"type":"string"},"grep":{"type":"string"}},"required":["query"]}},
{"name":"ctq_subdomains","description":"Enumerate subdomains under a base domain from miniopendata/tls-ct","inputSchema":{"type":"object","properties":{"domain":{"type":"string"},"valid_only":{"type":"boolean"},"limit":{"type":"integer"},"grep":{"type":"string"}},"required":["domain"]}},
{"name":"ctq_inspect","description":"Read all 49 columns, full SAN list, and paired precert/final certificate for a single certificate","inputSchema":{"type":"object","properties":{"primary_domain":{"type":"string"},"sha256":{"type":"string"}},"required":["sha256"]}},
{"name":"ctq_origin_fetch","description":"Fetch raw PEM/DER certificate and issuer chain from upstream RFC 6962 or Static-CT log origin and verify SHA-256","inputSchema":{"type":"object","properties":{"primary_domain":{"type":"string"},"sha256":{"type":"string"}},"required":["sha256"]}},
{"name":"ctq_probe_tls","description":"Perform a live TLS 1.2/1.3 handshake against host:port and cross-check against CT records","inputSchema":{"type":"object","properties":{"host_port":{"type":"string"}},"required":["host_port"]}},
{"name":"ctq_route","description":"Compute deterministic shard routing path across the 256 main Parquet shards","inputSchema":{"type":"object","properties":{"domain":{"type":"string"}},"required":["domain"]}},
{"name":"ctq_registry","description":"List built-in 66 CT log origins and 21 known intermediate CAs","inputSchema":{"type":"object","properties":{"filter":{"type":"string"}}}}
]})JSON";
        jw.key("result");
        jw.val_raw_json(kToolsJson);
        jw.end_obj();
        return jw.buf;
    }

    if (method == "tools/call") {
        const JsonVal* params = req.get("params");
        if (!params || params->type != JsonVal::OBJ) {
            jw.key("error");
            jw.begin_obj();
            jw.kv_i64("code", -32602);
            jw.kv_str("message", "Invalid params");
            jw.end_obj();
            jw.end_obj();
            return jw.buf;
        }
        std::string tname = params->get_str("name");
        const JsonVal* args = params->get("arguments");

        std::string out_txt;
        bool is_err = false;

        auto args_to_opts = [&]() -> std::string {
            if (!args || args->type != JsonVal::OBJ) return "{}";
            JsonWriter ow;
            ow.begin_obj();
            ow.kv_i64("limit", std::clamp<int64_t>(args->get_i64("limit", 100), 1, 2000));
            ow.kv_bool("valid_only", args->get_bool("valid_only", false));
            ow.kv_bool("expired_only", args->get_bool("expired_only", false));
            ow.kv_bool("final_only", args->get_bool("final_only", false));
            ow.kv_bool("precert_only", args->get_bool("precert_only", false));
            ow.kv_bool("ca_only", args->get_bool("ca_only", false));
            ow.kv_bool("leaf_only", args->get_bool("leaf_only", false));
            ow.kv_bool("exact_only", args->get_bool("exact_only", false));
            ow.kv_bool("deduplicate", args->get_bool("deduplicate", true));
            ow.kv_bool("with_stats", true);
            ow.kv_str_opt("validation_level", args->get_str("validation_level"));
            ow.kv_str_opt("pubkey_alg", args->get_str("pubkey_alg"));
            ow.kv_str_opt("issuer_contains", args->get_str("issuer_contains"));
            ow.kv_str_opt("country", args->get_str("country"));
            ow.kv_str_opt("spki", args->get_str("spki"));
            ow.kv_str_opt("aki", args->get_str("aki"));
            ow.kv_str_opt("since", args->get_str("since"));
            ow.kv_str_opt("until", args->get_str("until"));
            ow.kv_str_opt("grep", args->get_str("grep"));
            ow.end_obj();
            return ow.buf;
        };

        if (tname == "ctq_search") {
            out_txt = take_json(ctq_search_json(args ? args->get_str("query").c_str() : "", args_to_opts().c_str()));
        } else if (tname == "ctq_subdomains") {
            out_txt = take_json(ctq_subs_json(args ? args->get_str("domain").c_str() : "", args_to_opts().c_str()));
        } else if (tname == "ctq_inspect") {
            out_txt = take_json(ctq_inspect_json(args ? args->get_str("primary_domain").c_str() : "",
                                                 args ? args->get_str("sha256").c_str() : ""));
        } else if (tname == "ctq_origin_fetch") {
            out_txt = take_json(ctq_origin_json(args ? args->get_str("primary_domain").c_str() : "",
                                                args ? args->get_str("sha256").c_str() : "", -1));
        } else if (tname == "ctq_probe_tls") {
            out_txt = take_json(ctq_probe_tls_json(args ? args->get_str("host_port").c_str() : ""));
        } else if (tname == "ctq_route") {
            out_txt = take_json(ctq_route_json(args ? args->get_str("domain").c_str() : ""));
        } else if (tname == "ctq_registry") {
            out_txt = take_json(ctq_registry_json(args ? args->get_str("filter").c_str() : "", 1));
        } else {
            is_err = true;
            out_txt = "{\"error\":\"Unknown tool: " + json_escape(tname) + "\"}";
        }

        jw.key("result");
        jw.begin_obj();
        jw.kv_bool("isError", is_err);
        jw.key("content");
        jw.begin_arr();
        jw.begin_obj();
        jw.kv_str("type", "text");
        jw.kv_str("text", out_txt);
        jw.end_obj();
        jw.end_arr();
        jw.end_obj();
        jw.end_obj();
        return jw.buf;
    }

    jw.key("error");
    jw.begin_obj();
    jw.kv_i64("code", -32601);
    jw.kv_str("message", "Method not found");
    jw.end_obj();
    jw.end_obj();
    return jw.buf;
}

static bool read_binary_line(FILE* f, std::string& out, size_t max_len, bool& overflow) {
    out.clear();
    overflow = false;
    int ch = 0;
    while ((ch = std::fgetc(f)) != EOF) {
        if (!overflow) {
            if (out.size() < max_len) out.push_back(static_cast<char>(ch));
            else overflow = true;
        }
        if (ch == '\n') return true;
    }
    return !out.empty() || overflow;
}

int run_mcp_stdio() {
    sync_mcp_binary_if_needed();
    static constexpr size_t kMaxStdioMsg = 8 * 1024 * 1024;
    std::string line;
    bool overflow = false;
    while (read_binary_line(stdin, line, kMaxStdioMsg, overflow)) {
        if (overflow) {
            const char* err_resp = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Message exceeds maximum size\"}}\n";
            std::fputs(err_resp, stdout);
            std::fflush(stdout);
            continue;
        }
        std::string trimmed = trim_sv(line);
        if (trimmed.empty()) continue;

        if (istarts_with(trimmed, "content-length:")) {
            size_t clen = 0;
            if (!parse_strict_content_length(std::string_view(trimmed).substr(15), kMaxStdioMsg, clen)) {
                const char* err_resp = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Invalid Content-Length\"}}\n";
                std::fputs(err_resp, stdout);
                std::fflush(stdout);
                continue;
            }
            std::string hdr_line;
            bool hdr_ovf = false;
            while (read_binary_line(stdin, hdr_line, 65536, hdr_ovf)) {
                if (trim_sv(hdr_line).empty()) break;
            }
            std::string payload(clen, '\0');
            size_t got = std::fread(payload.data(), 1, clen, stdin);
            if (got < clen) break;
            std::string out = handle_mcp_jsonrpc_request(payload);
            if (!out.empty()) {
                std::fprintf(stdout, "Content-Length: %zu\r\n\r\n", out.size());
                std::fwrite(out.data(), 1, out.size(), stdout);
                std::fflush(stdout);
            }
            continue;
        }

        std::string out = handle_mcp_jsonrpc_request(trimmed);
        if (!out.empty()) {
            std::fwrite(out.data(), 1, out.size(), stdout);
            std::fputc('\n', stdout);
            std::fflush(stdout);
        }
    }
    return 0;
}

int run_http_server(std::string_view listen_addr) {
    sync_mcp_binary_if_needed();
#if defined(_WIN32)
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    std::string host = "127.0.0.1";
    int port = 8080;
    std::string la = trim_sv(listen_addr);
    if (!la.empty()) {
        size_t col = la.rfind(':');
        if (col != std::string::npos) {
            if (col > 0) host = la.substr(0, col);
            port = std::atoi(la.substr(col + 1).c_str());
        } else {
            port = std::atoi(la.c_str());
        }
    }

    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    char ps[16];
    std::snprintf(ps, sizeof(ps), "%d", port);
    if (getaddrinfo(host == "0.0.0.0" ? nullptr : host.c_str(), ps, &hints, &res) != 0 || !res) {
        std::fprintf(stderr, "Failed to resolve listen address %s:%d\n", host.c_str(), port);
        return 1;
    }

    srv_sock_t ls = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (ls == kSrvBadSock) { freeaddrinfo(res); return 1; }
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
    if (bind(ls, res->ai_addr, static_cast<int>(res->ai_addrlen)) != 0 || listen(ls, 64) != 0) {
        std::fprintf(stderr, "Failed to bind %s:%d\n", host.c_str(), port);
        freeaddrinfo(res);
        srv_close(ls);
        return 1;
    }
    freeaddrinfo(res);

    std::printf("%s v%s server listening on http://%s:%d  (MCP: http://%s:%d/mcp)\n",
                CTQ_DISPLAY_NAME, CTQ_VERSION_STR, host.c_str(), port, host.c_str(), port);
    std::fflush(stdout);

    while (true) {
        srv_sock_t cs = accept(ls, nullptr, nullptr);
        if (cs == kSrvBadSock) continue;
        std::thread(handle_http_client, cs).detach();
    }
    return 0;
}

} // namespace ctq
