#include "../include/ctq.h"
#include "cache_db.hpp"
#include "common.hpp"
#include "engine.hpp"
#include "mcp_manage.hpp"
#include "serve_mcp.hpp"
#include "tui.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#if defined(_WIN32)
  #include <io.h>
#else
  #include <unistd.h>
#endif

namespace {

bool is_stderr_tty() {
#if defined(_WIN32)
    return _isatty(_fileno(stderr)) != 0;
#else
    const char* term = std::getenv("TERM");
    if (!term || !*term || std::strcmp(term, "dumb") == 0) return false;
    return isatty(STDERR_FILENO) != 0;
#endif
}

void print_help() {
    std::puts(
        CTQ_DISPLAY_NAME " v" CTQ_VERSION_STR "\n\n"
        "Usage:\n"
        "  ctq                                       Interactive TUI\n"
        "  ctq <target> [options]                    Unified CT lookup\n"
        "  ctq subs <domain> [options]               Enumerate subdomains\n"
        "  ctq inspect <hash> [--domain D]           Inspect all 49 certificate fields\n"
        "  ctq origin <hash> [--domain D] [-o FILE]  Fetch raw PEM/DER chain from CT log\n"
        "  ctq tls <host[:port]>                     Live TLS handshake & CT verification\n"
        "  ctq route <domain>                        Show Parquet shard routing\n"
        "  ctq logs [filter] / ctq cas [filter]      List CT logs or intermediate CAs\n"
        "  ctq auth set <token> | status | clear     Manage Hugging Face token (~/.ctq/config.json)\n"
        "  ctq cache [status | clear]                Inspect or clear ~/.ctq/cache\n"
        "  ctq serve [--listen ADDR]                 Start local Web, REST, and HTTP MCP server\n"
        "  ctq mcp                                   Start stdio MCP server\n"
        "  ctq mcp status | install | uninstall      Manage AI Agent MCP configurations\n"
        "  ctq version                               Print version\n\n"
        "Filter & Output Options:\n"
        "  --subs / --exact          Include subdomains or exact hostname only\n"
        "  --valid / --expired       Filter by certificate validity\n"
        "  --final / --precert       Filter by Final X.509 or Precertificate\n"
        "  --ca / --leaf             Filter by BasicConstraints CA or Leaf role\n"
        "  --val <DV|OV|EV>          Filter by validation tier\n"
        "  --alg <RSA|ECDSA|Ed25519> Filter by public key algorithm\n"
        "  --issuer <substring>      Filter by issuer CN, organization, or CA name\n"
        "  --country <CC>            Filter by subject country code\n"
        "  --spki <hex>              Filter by SPKI SHA-256 prefix\n"
        "  --aki <hex>               Filter by Authority Key Identifier prefix\n"
        "  --since <YYYY-MM-DD>      Logged on or after UTC date\n"
        "  --until <YYYY-MM-DD>      Logged on or before UTC date\n"
        "  --grep <pattern>          Filter matched rows\n"
        "  --no-dedup                Disable SHA-256 deduplication\n"
        "  --hf-token <token>        Override Hugging Face token for this command\n"
        "  -i <file> / @file / -     Read newline-delimited targets\n"
        "  -n, --limit <N>           Maximum results (default 100)\n"
        "  -j, --json / --csv        Output JSON or CSV\n"
        "  -q, --quiet               Suppress telemetry summary on stderr"
    );
}

void load_targets_from_stream(FILE* f, std::vector<std::string>& out) {
    char buf[4096];
    while (std::fgets(buf, sizeof(buf), f)) {
        std::string line = ctq::trim_sv(buf);
        if (line.empty() || line[0] == '#') continue;
        out.push_back(std::move(line));
    }
}

void print_csv_escaped(std::string_view s) {
    if (s.find_first_of(",\"\r\n") == std::string_view::npos) {
        std::fwrite(s.data(), 1, s.size(), stdout);
        return;
    }
    std::fputc('"', stdout);
    for (char c : s) {
        if (c == '"') std::fputc('"', stdout);
        std::fputc(c, stdout);
    }
    std::fputc('"', stdout);
}

} // namespace

int main(int argc, char** argv) {
    using namespace ctq;

    std::vector<std::string> piped_targets;
    if (argc == 1) {
        if (is_interactive_tty()) {
            return run_tui();
        }
        if (!is_stdin_tty()) {
            load_targets_from_stream(stdin, piped_targets);
            if (piped_targets.empty()) {
                print_help();
                return 0;
            }
        } else {
            std::fprintf(stderr, "Non-interactive terminal detected. Pass a query argument or run ctq --help.\n");
            return 0;
        }
    }

    std::string cmd = (argc >= 2) ? argv[1] : "search";
    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        print_help();
        return 0;
    }
    if (cmd == "-v" || cmd == "--version" || cmd == "version") {
        std::puts(CTQ_DISPLAY_NAME " v" CTQ_VERSION_STR);
        return 0;
    }
    if (cmd == "mcp") {
        if (argc == 2) {
            return run_mcp_stdio();
        }
        return run_mcp_manage_cli(argc, argv);
    }
    if (cmd == "tui") {
        std::string init_q = (argc >= 3) ? argv[2] : "";
        if (is_interactive_tty()) {
            return run_tui(init_q);
        }
        if (init_q.empty()) {
            std::fprintf(stderr, "Interactive TUI requires an interactive TTY terminal.\n");
            return 1;
        }
        cmd = "search";
        piped_targets.push_back(init_q);
    }
    if (cmd == "serve") {
        std::string addr = "127.0.0.1:8080";
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if ((a == "--listen" || a == "-l") && i + 1 < argc) addr = argv[++i];
            else if (a == "--hf-token" && i + 1 < argc) ctq_set_hf_token(argv[++i]);
        }
        return run_http_server(addr);
    }
    if (cmd == "auth") {
        std::string sub = (argc >= 3) ? argv[2] : "status";
        if (sub == "set" && argc >= 4) {
            if (ctq_save_hf_token(argv[3]) == 0) {
                auto info = resolve_hf_token();
                std::printf("Saved HF Token (%s) -> %s\n", info.masked.c_str(), get_ctq_config_path().c_str());
                return 0;
            }
            std::fprintf(stderr, "Failed to write %s\n", get_ctq_config_path().c_str());
            return 1;
        }
        if (sub == "clear") {
            ctq_save_hf_token("");
            std::printf("Cleared HF Token in %s\n", get_ctq_config_path().c_str());
            return 0;
        }
        auto info = resolve_hf_token();
        std::printf("HF Token : %s\nSource   : %s\nConfig   : %s\n",
                    info.masked.c_str(), info.source.c_str(), get_ctq_config_path().c_str());
        return 0;
    }
    if (cmd == "cache") {
        std::string sub = (argc >= 3) ? to_lower_ascii(argv[2]) : "status";
        if (sub == "clear") {
            Engine::instance().clear_caches();
            std::printf("Cleared HF resource cache and binary metadata index in %s\n", get_ctq_cache_dir().c_str());
            return 0;
        }
        CacheStats cs = CacheStore::instance().get_stats();
        std::printf("Cache Dir : %s\n"
                    "Meta Idx  : %s\n"
                    "Resources : %lld\n"
                    "Chunks    : %lld (footers=%lld, blooms=%lld, columns=%lld, other=%lld)\n"
                    "Size      : %s\n"
                    "Hits      : %lld\n",
                    cs.cache_dir.c_str(),
                    cs.db_path.c_str(),
                    static_cast<long long>(cs.resource_count),
                    static_cast<long long>(cs.chunk_count),
                    static_cast<long long>(cs.footer_count),
                    static_cast<long long>(cs.bloom_count),
                    static_cast<long long>(cs.column_count),
                    static_cast<long long>(cs.other_count),
                    human_bytes(cs.total_bytes).c_str(),
                    static_cast<long long>(cs.total_hits));
        return 0;
    }

    bool explicit_subcmd = (cmd == "search" || cmd == "subs" ||
                            cmd == "inspect" || cmd == "origin" || cmd == "tls" ||
                            cmd == "route" || cmd == "logs" || cmd == "cas");
    int arg_start = (argc == 1 || (argc >= 2 && std::string(argv[1]) == "tui")) ? argc : (explicit_subcmd ? 2 : 1);
    if (!explicit_subcmd) cmd = "search";

    SearchOptions opts;
    bool out_json = false;
    bool out_csv = false;
    bool save_pem = false;
    bool quiet = false;
    std::string opt_domain;
    std::string out_file;
    std::vector<std::string> targets = std::move(piped_targets);

    for (int i = arg_start; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json" || a == "-j") out_json = true;
        else if (a == "--csv") out_csv = true;
        else if (a == "--pem") save_pem = true;
        else if (a == "--quiet" || a == "-q") quiet = true;
        else if (a == "--subs" || a == "-s") opts.include_subdomains = true;
        else if (a == "--exact") opts.exact_only = true;
        else if (a == "--no-dedup") opts.deduplicate = false;
        else if (a == "--valid") opts.valid_only = true;
        else if (a == "--expired") opts.expired_only = true;
        else if (a == "--precert") opts.precert_only = true;
        else if (a == "--final") opts.final_only = true;
        else if (a == "--ca") opts.ca_only = true;
        else if (a == "--leaf") opts.leaf_only = true;
        else if (a == "--stats") opts.with_stats = true;
        else if (a == "--full") opts.full_columns = true;
        else if (a == "--keep-wildcards") opts.keep_wildcards = true;
        else if (a == "--hf-token" && i + 1 < argc) ctq_set_hf_token(argv[++i]);
        else if ((a == "--limit" || a == "-n") && i + 1 < argc) opts.limit = std::atoi(argv[++i]);
        else if (a == "--val" && i + 1 < argc) opts.validation_level = argv[++i];
        else if (a == "--alg" && i + 1 < argc) opts.pubkey_alg = argv[++i];
        else if (a == "--issuer" && i + 1 < argc) opts.issuer_contains = argv[++i];
        else if (a == "--country" && i + 1 < argc) opts.country = argv[++i];
        else if (a == "--spki" && i + 1 < argc) opts.spki_hex = argv[++i];
        else if (a == "--aki" && i + 1 < argc) opts.aki_hex = argv[++i];
        else if (a == "--grep" && i + 1 < argc) opts.grep = argv[++i];
        else if (a == "--since" && i + 1 < argc) {
            int64_t ms = 0;
            if (parse_flexible_date_ms(argv[++i], false, ms)) opts.since_ms = ms;
        } else if (a == "--until" && i + 1 < argc) {
            int64_t ms = 0;
            if (parse_flexible_date_ms(argv[++i], true, ms)) opts.until_ms = ms;
        } else if (a == "--domain" && i + 1 < argc) opt_domain = argv[++i];
        else if ((a == "-o" || a == "--out") && i + 1 < argc) out_file = argv[++i];
        else if (a == "-i" && i + 1 < argc) {
            std::string fn = argv[++i];
            if (fn == "-") load_targets_from_stream(stdin, targets);
            else if (FILE* f = std::fopen(fn.c_str(), "rb")) { load_targets_from_stream(f, targets); std::fclose(f); }
        } else if (!a.empty() && a[0] == '@' && a.size() > 1) {
            if (FILE* f = std::fopen(a.c_str() + 1, "rb")) { load_targets_from_stream(f, targets); std::fclose(f); }
        } else if (a == "-") {
            load_targets_from_stream(stdin, targets);
        } else if (!a.empty() && a[0] == '-') {
            std::fprintf(stderr, "Unknown option: %s\n", a.c_str());
            return 1;
        } else {
            targets.push_back(a);
        }
    }

    if (cmd == "logs" || cmd == "cas") {
        std::string f = targets.empty() ? "" : targets[0];
        char* js = ctq_registry_json(f.c_str(), 1);
        if (out_json) {
            std::puts(js);
            ctq_free(js);
            return 0;
        }
        ctq_free(js);
        if (cmd == "logs") {
            for (const auto& l : all_ct_logs()) {
                if (!f.empty() && !icontains(l.op, f) && !icontains(l.name, f) && !icontains(l.protocol, f)) continue;
                std::printf("%-14s %-20s %-10s id=%-5u %s%s\n",
                            l.op, l.name, l.protocol, l.log_id_16, l.base_url, l.excluded ? " [excluded]" : "");
            }
        } else {
            for (const auto& ca : all_known_cas()) {
                if (!f.empty() && !icontains(ca.alias, f) && !icontains(ca.display_name, f)) continue;
                std::printf("%-18s %-28s %s\n", ca.alias, ca.display_name, ca.issuer_sha256);
            }
        }
        return 0;
    }

    if (targets.empty() && !is_stdin_tty()) {
        load_targets_from_stream(stdin, targets);
    }

    if (targets.empty()) {
        print_help();
        return 1;
    }

    /* Optional single-line live stderr progress when stderr is an interactive TTY */
    bool live_tty_prog = (!quiet && !out_json && !out_csv && is_stderr_tty());
    auto clear_prog_line = [&]() {
        if (live_tty_prog) {
            std::fputs("\r\x1b[K", stderr);
            std::fflush(stderr);
        }
    };
    if (live_tty_prog) {
        Engine::instance().set_progress_callback([](const LookupProgress& p) {
            if (p.total_rgs > 0) {
                std::fprintf(stderr, "\r\x1b[K[%s] %s | RG %d/%d (%d pruned) | %d hits | %s | %.0f ms",
                             p.phase.empty() ? "Scan" : p.phase.c_str(),
                             p.target_path.c_str(),
                             p.scanned_rgs, p.total_rgs, p.pruned_rgs,
                             p.matched_rows,
                             human_bytes(p.range_bytes).c_str(),
                             p.elapsed_ms);
            } else {
                std::fprintf(stderr, "\r\x1b[K[%s] %s %s | %s | %.0f ms",
                             p.phase.empty() ? "Lookup" : p.phase.c_str(),
                             p.target_path.c_str(),
                             p.detail.c_str(),
                             human_bytes(p.range_bytes).c_str(),
                             p.elapsed_ms);
            }
            std::fflush(stderr);
        });
    }

    if (cmd == "route") {
        Engine::instance().set_progress_callback(nullptr);
        char* js = ctq_route_json(targets[0].c_str());
        std::puts(js);
        ctq_free(js);
        return 0;
    }

    if (cmd == "subs") {
        if (opts.limit == 100) opts.limit = 1000;
        std::vector<SubdomainEntry> subs;
        QueryMeta qm; std::string err;
        bool ok = Engine::instance().enumerate_subdomains(targets[0], opts, subs, qm, err);
        Engine::instance().set_progress_callback(nullptr);
        clear_prog_line();
        if (!ok) {
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return 1;
        }
        if (out_json) {
            JsonWriter jw;
            jw.begin_obj();
            jw.kv_bool("ok", true);
            jw.key("meta"); write_query_meta_json(jw, qm);
            jw.key("subdomains"); jw.begin_arr();
            for (const auto& s : subs) {
                jw.begin_obj();
                jw.kv_str("sub", s.domain);
                jw.kv_i64("cert_rows", s.cert_rows);
                if (s.distinct_certs > 0) jw.kv_i64("distinct_certs", s.distinct_certs);
                if (s.first_seen_ms > 0) jw.kv_i64("first_seen_ms", s.first_seen_ms);
                if (s.max_not_after_unix > 0) jw.kv_i64("max_not_after_unix", s.max_not_after_unix);
                jw.end_obj();
            }
            jw.end_arr(); jw.end_obj();
            std::puts(jw.buf.c_str());
        } else {
            for (const auto& s : subs) {
                if (opts.with_stats) {
                    std::printf("%-44s rows=%-5d exp=%s\n",
                                s.domain.c_str(), s.cert_rows, format_utc_date(s.max_not_after_unix).c_str());
                } else {
                    std::puts(s.domain.c_str());
                }
            }
            std::fflush(stdout);
            if (!quiet) {
                std::fprintf(stderr, "# %zu subdomains | %s | RGs %d/%d (%d pruned) | %s | %.0f ms\n",
                             subs.size(), qm.target_path.c_str(),
                             qm.scanned_row_groups, qm.total_row_groups, qm.pruned_row_groups,
                             human_bytes(qm.range_bytes).c_str(), qm.elapsed_ms);
            }
        }
        return 0;
    }

    if (cmd == "inspect") {
        CertificateDetail det;
        QueryMeta qm; std::string err;
        bool ok = Engine::instance().inspect_certificate(opt_domain, targets[0], det, qm, err);
        Engine::instance().set_progress_callback(nullptr);
        clear_prog_line();
        if (!ok) {
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return 1;
        }
        if (out_json) {
            JsonWriter jw;
            jw.begin_obj(); jw.kv_bool("ok", true);
            jw.key("meta"); write_query_meta_json(jw, qm);
            jw.key("detail"); write_cert_detail_json(jw, det);
            jw.end_obj();
            std::puts(jw.buf.c_str());
        } else {
            const auto& c = det.cert;
            std::printf("Domain        : %s\n", (det.primary_domain.empty() ? "(none)" : det.primary_domain.c_str()));
            std::printf("Subject CN/O  : %s%s\n",
                        c.subject_cn.empty() ? "-" : c.subject_cn.c_str(),
                        c.subject_org.empty() ? "" : (" / " + c.subject_org).c_str());
            std::printf("Type          : %s%s\n", c.ct_poison ? "Precertificate" : "Final X.509", c.is_ca ? " (CA)" : "");
            std::printf("SHA-256       : %s\n", c.cert_sha256.c_str());
            std::printf("Serial        : %s\n", c.cert_serial.c_str());
            std::printf("SPKI          : %s\n", c.spki_sha256.c_str());
            std::printf("SKI / AKI     : %s / %s\n", c.ski.c_str(), c.aki.c_str());
            std::printf("Issuer        : %s\n", (!c.issuer_known_ca.empty() ? c.issuer_known_ca : (!c.issuer_cn.empty() ? c.issuer_cn : c.issuer_org)).c_str());
            std::printf("Validity      : %s ~ %s\n", format_utc_iso(c.not_before_unix).c_str(), format_utc_iso(c.not_after_unix).c_str());
            std::printf("Public Key    : %s %u bit\n", c.pubkey_alg.c_str(), c.pubkey_bits);
            if (!c.san_other_names.empty()) std::printf("Other SANs    : %s\n", c.san_other_names.c_str());
            if (!det.paired_final_sha256.empty()) std::printf("Paired Final  : %s\n", det.paired_final_sha256.c_str());
            if (!det.paired_precert_sha256.empty()) std::printf("Paired Precert: %s\n", det.paired_precert_sha256.c_str());
            std::printf("DNS SANs (%zu)  : ", det.all_domains.size());
            for (size_t i = 0; i < std::min<size_t>(det.all_domains.size(), 15); ++i) {
                if (i > 0) std::fputs(", ", stdout);
                std::fputs(det.all_domains[i].c_str(), stdout);
            }
            std::fputc('\n', stdout);
            std::printf("CT Logs (%zu)   :\n", c.ct_sightings.size());
            for (const auto& s : c.ct_sightings) {
                std::printf("  - [%s] %s %s  leaf=#%lld  %s\n",
                            s.log_protocol.c_str(), s.log_operator.c_str(), s.log_name.c_str(),
                            static_cast<long long>(s.leaf_index), s.timestamp_iso.c_str());
            }
        }
        return 0;
    }

    if (cmd == "origin") {
        CertificateDetail det;
        QueryMeta qm; std::string err;
        if (!Engine::instance().inspect_certificate(opt_domain, targets[0], det, qm, err)) {
            Engine::instance().set_progress_callback(nullptr);
            clear_prog_line();
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return 1;
        }
        OriginFetchResult orig;
        bool ok = Engine::instance().fetch_origin_certificate(det, -1, orig, err);
        Engine::instance().set_progress_callback(nullptr);
        clear_prog_line();
        if (!ok) {
            std::fprintf(stderr, "Origin fetch failed: %s\n", err.c_str());
            return 1;
        }
        if (!out_file.empty()) {
            std::string full_pem = orig.cert_pem;
            for (const auto& cp : orig.chain_pem) full_pem += cp;
            write_file_atomic(out_file, full_pem, false);
        }
        if (out_json) {
            JsonWriter jw;
            jw.begin_obj(); jw.kv_bool("ok", true);
            jw.key("origin"); write_origin_result_json(jw, orig);
            jw.end_obj();
            std::puts(jw.buf.c_str());
        } else if (save_pem) {
            std::fputs(orig.cert_pem.c_str(), stdout);
        } else {
            std::printf("# %s %s (%s) | leaf=#%lld | %d B | SHA-256=%s | %.0f ms\n",
                        orig.log_operator.c_str(), orig.log_name.c_str(), orig.log_protocol.c_str(),
                        static_cast<long long>(orig.leaf_index), orig.der_size_bytes,
                        orig.sha256_verified ? "VERIFIED" : "MISMATCH", orig.elapsed_ms);
            std::fputs(orig.cert_pem.c_str(), stdout);
        }
        return 0;
    }

    if (cmd == "tls") {
        targets[0] = "tls://" + targets[0];
        cmd = "search";
    }

    if (out_csv) {
        std::puts("identity,type,is_ca,pubkey_alg,pubkey_bits,not_before,not_after,issuer,cert_sha256,cert_serial");
    }

    int exit_code = 0;
    JsonWriter batch_jw;
    if (out_json && targets.size() > 1) batch_jw.begin_arr();

    for (const auto& tgt : targets) {
        std::string q = tgt;
        if (!opt_domain.empty() && q.find("domain:") == std::string::npos) {
            q = "domain:" + opt_domain + " " + q;
        }
        auto res = Engine::instance().auto_search(q, opts);
        clear_prog_line();
        if (!res.ok) {
            exit_code = 1;
            if (!out_json) std::fprintf(stderr, "[%s] Error: %s\n", tgt.c_str(), res.error.c_str());
        }
        if (out_json) {
            JsonWriter jw;
            jw.begin_obj();
            jw.kv_bool("ok", res.ok);
            jw.kv_str_opt("error", res.error);
            jw.kv_str("query", res.query);
            jw.kv_str("detected_type", res.detected_type);
            jw.key("meta"); write_query_meta_json(jw, res.meta);
            if (res.has_live_tls) {
                jw.key("live_tls");
                jw.begin_obj();
                jw.kv_str("host", res.live_tls.host);
                jw.kv_i64("port", res.live_tls.port);
                jw.kv_str("tls_version", res.live_tls.tls_version);
                jw.kv_str("ciphersuite", res.live_tls.ciphersuite);
                jw.kv_str("alpn", res.live_tls.alpn);
                jw.kv_bool("verify_ok", res.live_tls.verify_ok);
                jw.kv_str("cert_sha256", res.live_tls.leaf.cert_sha256);
                jw.end_obj();
            }
            jw.key("results"); jw.begin_arr();
            for (const auto& c : res.certs) write_cert_record_json(jw, c);
            jw.end_arr(); jw.end_obj();
            if (targets.size() > 1) batch_jw.val_raw_json(jw.buf);
            else std::puts(jw.buf.c_str());
        } else if (out_csv) {
            for (const auto& c : res.certs) {
                std::string idn = !c.domain.empty() ? c.domain : (!c.subject_cn.empty() ? c.subject_cn : c.matched_via);
                std::string iss = !c.issuer_known_ca.empty() ? c.issuer_known_ca : (!c.issuer_cn.empty() ? c.issuer_cn : c.issuer_org);
                print_csv_escaped(idn); std::fputc(',', stdout);
                print_csv_escaped(c.ct_poison ? "precert" : "final"); std::fputc(',', stdout);
                std::fprintf(stdout, "%u,", static_cast<unsigned>(c.is_ca));
                print_csv_escaped(c.pubkey_alg); std::fprintf(stdout, ",%u,", c.pubkey_bits);
                print_csv_escaped(format_utc_date(c.not_before_unix)); std::fputc(',', stdout);
                print_csv_escaped(format_utc_date(c.not_after_unix)); std::fputc(',', stdout);
                print_csv_escaped(iss); std::fputc(',', stdout);
                print_csv_escaped(c.cert_sha256); std::fputc(',', stdout);
                print_csv_escaped(c.cert_serial); std::fputc('\n', stdout);
            }
        } else if (res.ok) {
            if (res.has_live_tls) {
                std::printf("# Live TLS: %s:%d | %s | %s | ALPN=%s | Verify=%s (%.0f ms)\n",
                            res.live_tls.host.c_str(), res.live_tls.port,
                            res.live_tls.tls_version.c_str(), res.live_tls.ciphersuite.c_str(),
                            res.live_tls.alpn.c_str(), res.live_tls.verify_ok ? "OK" : "FAILED",
                            res.live_tls.elapsed_ms);
            }
            for (const auto& c : res.certs) {
                std::string idn = !c.domain.empty() ? c.domain : (!c.subject_cn.empty() ? c.subject_cn : (!c.matched_via.empty() ? c.matched_via : "(no-dns-san)"));
                std::string typ = c.ct_poison ? "Precert" : "Final";
                if (c.is_ca) typ += "/CA";
                std::string iss = !c.issuer_known_ca.empty() ? c.issuer_known_ca : (!c.issuer_cn.empty() ? c.issuer_cn : c.issuer_org);
                std::printf("%-30s %-10s %-12s %-10s %-22s %s\n",
                            idn.c_str(),
                            typ.c_str(),
                            (c.pubkey_alg.empty() ? "-" : c.pubkey_alg.c_str()),
                            format_utc_date(c.not_after_unix).c_str(),
                            iss.c_str(),
                            c.cert_sha256.substr(0, 16).c_str());
            }
            std::fflush(stdout);
            if (!quiet) {
                std::fprintf(stderr, "# [%s] %zu results | %s | %s | RGs %d/%d (%d pruned) | %s | %.0f ms\n",
                             res.query.c_str(), res.certs.size(), res.detected_type.c_str(),
                             res.meta.protocol.empty() ? "h2" : res.meta.protocol.c_str(),
                             res.meta.scanned_row_groups, res.meta.total_row_groups, res.meta.pruned_row_groups,
                             human_bytes(res.meta.range_bytes).c_str(), res.meta.elapsed_ms);
            }
        }
    }

    Engine::instance().set_progress_callback(nullptr);
    if (out_json && targets.size() > 1) {
        batch_jw.end_arr();
        std::puts(batch_jw.buf.c_str());
    }
    return exit_code;
}
