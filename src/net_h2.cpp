#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include "net_h2.hpp"
#include "cache_db.hpp"
#include "ca_bundle_zst.h"
#include "common.hpp"
#include "registry.hpp"

#include "mbedtls/asn1.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"
#include "nghttp2/nghttp2.h"
#include "zstd.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  using sock_t = SOCKET;
  static constexpr sock_t kInvalidSock = INVALID_SOCKET;
  static void close_sock(sock_t s) { if (s != INVALID_SOCKET) closesocket(s); }
#else
  #include <arpa/inet.h>
  #include <errno.h>
  #include <fcntl.h>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <sys/select.h>
  #include <sys/socket.h>
  #include <unistd.h>
  using sock_t = int;
  static constexpr sock_t kInvalidSock = -1;
  static void close_sock(sock_t s) { if (s >= 0) close(s); }
#endif

namespace ctq {

namespace {

const mbedtls_x509_crt_profile kCtqVerifyProfile = {
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA1) |
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA224) |
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA256) |
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA384) |
    MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA512),
    0xFFFFFFFU,
    0xFFFFFFFU,
    1024U,
};

void parse_pem_blocks_into_chain(mbedtls_x509_crt* chain, std::string_view pem_data) {
    static constexpr std::string_view kBegin = "-----BEGIN CERTIFICATE-----";
    static constexpr std::string_view kEnd = "-----END CERTIFICATE-----";
    size_t pos = 0;
    while (pos < pem_data.size()) {
        size_t b = pem_data.find(kBegin, pos);
        if (b == std::string_view::npos) break;
        size_t body_start = b + kBegin.size();
        size_t e = pem_data.find(kEnd, body_start);
        if (e == std::string_view::npos) break;
        std::vector<uint8_t> der;
        if (base64_decode(pem_data.substr(body_start, e - body_start), der) && !der.empty()) {
            mbedtls_x509_crt_parse_der(chain, der.data(), der.size());
        }
        pos = e + kEnd.size();
    }
}

bool load_pem_file_into_chain(mbedtls_x509_crt* chain, const std::string& path) {
    std::string raw;
    if (!read_file_bounded(path, 12 * 1024 * 1024, raw) || raw.empty()) return false;
    parse_pem_blocks_into_chain(chain, raw);
    return true;
}

#if defined(_WIN32)
struct WinCertContextCompat {
    DWORD dwCertEncodingType;
    BYTE* pbCertEncoded;
    DWORD cbCertEncoded;
    void* pCertInfo;
    void* hCertStore;
};

void load_windows_system_roots(mbedtls_x509_crt* chain) {
    HMODULE hCrypt = LoadLibraryA("crypt32.dll");
    if (!hCrypt) return;
    using OpenStoreFn = void* (WINAPI*)(ULONG_PTR, LPCWSTR);
    using EnumCertsFn = const WinCertContextCompat* (WINAPI*)(void*, const WinCertContextCompat*);
    using CloseStoreFn = BOOL (WINAPI*)(void*, DWORD);

    auto fnOpen = reinterpret_cast<OpenStoreFn>(GetProcAddress(hCrypt, "CertOpenSystemStoreW"));
    auto fnEnum = reinterpret_cast<EnumCertsFn>(GetProcAddress(hCrypt, "CertEnumCertificatesInStore"));
    auto fnClose = reinterpret_cast<CloseStoreFn>(GetProcAddress(hCrypt, "CertCloseStore"));
    if (fnOpen && fnEnum && fnClose) {
        static const wchar_t* kStores[] = {L"ROOT", L"CA"};
        for (const wchar_t* sname : kStores) {
            void* store = fnOpen(0, sname);
            if (!store) continue;
            const WinCertContextCompat* cur = nullptr;
            while ((cur = fnEnum(store, cur)) != nullptr) {
                if ((cur->dwCertEncodingType & 1U) != 0 && cur->pbCertEncoded && cur->cbCertEncoded > 0) {
                    mbedtls_x509_crt_parse_der(chain, cur->pbCertEncoded, cur->cbCertEncoded);
                }
            }
            fnClose(store, 0);
        }
    }
}
#endif

struct GlobalTLS {
    std::once_flag once;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509_crt ca_chain;
    std::mutex rng_mu;

    static GlobalTLS& get() {
        static GlobalTLS inst;
        std::call_once(inst.once, [&]() {
#if defined(_WIN32)
            WSADATA wsa;
            WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
            psa_crypto_init();
            mbedtls_entropy_init(&inst.entropy);
            mbedtls_ctr_drbg_init(&inst.drbg);
            const char* pers = "ctq_tls_drbg";
            mbedtls_ctr_drbg_seed(&inst.drbg, mbedtls_entropy_func, &inst.entropy,
                                  reinterpret_cast<const unsigned char*>(pers), std::strlen(pers));

            mbedtls_x509_crt_init(&inst.ca_chain);

            /* 1. Embedded Mozilla WebPKI Root CAs */
            std::vector<uint8_t> ca_der(CTQ_CA_BUNDLE_UNCOMP_LEN);
            size_t dec = ZSTD_decompress(ca_der.data(), ca_der.size(),
                                         CTQ_CA_BUNDLE_ZST, sizeof(CTQ_CA_BUNDLE_ZST));
            if (!ZSTD_isError(dec)) {
                size_t pos = 0;
                while (pos + 2 <= dec) {
                    uint16_t clen = static_cast<uint16_t>(ca_der[pos] | (ca_der[pos + 1] << 8));
                    pos += 2;
                    if (pos + clen > dec) break;
                    mbedtls_x509_crt_parse_der(&inst.ca_chain, ca_der.data() + pos, clen);
                    pos += clen;
                }
            }

            /* 2. Explicit user CA bundle overrides */
            const char* env_cert = std::getenv("SSL_CERT_FILE");
            if (env_cert && *env_cert) load_pem_file_into_chain(&inst.ca_chain, env_cert);
            const char* env_curl = std::getenv("CURL_CA_BUNDLE");
            if (env_curl && *env_curl) load_pem_file_into_chain(&inst.ca_chain, env_curl);

            /* 3. Host OS Trust Store (trusts enterprise CAs, updated OS roots, and local proxy CAs) */
#if defined(_WIN32)
            load_windows_system_roots(&inst.ca_chain);
#elif defined(__APPLE__)
            if (!load_pem_file_into_chain(&inst.ca_chain, "/etc/ssl/cert.pem")) {
                load_pem_file_into_chain(&inst.ca_chain, "/System/Library/OpenSSL/certs/cert.pem");
            }
#else
            static const char* kSysBundles[] = {
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                "/etc/ssl/cert.pem",
            };
            for (const char* bp : kSysBundles) {
                if (load_pem_file_into_chain(&inst.ca_chain, bp)) break;
            }
#endif
        });
        return inst;
    }

    static int rng_cb(void* ctx, unsigned char* out, size_t len) {
        auto* self = static_cast<GlobalTLS*>(ctx);
        std::lock_guard<std::mutex> lk(self->rng_mu);
        return mbedtls_ctr_drbg_random(&self->drbg, out, len);
    }
};

struct ParsedURL {
    std::string scheme;
    std::string host;
    int port = 443;
    std::string path_query;
    std::string userinfo;
    bool is_tls = true;
};

bool parse_url(std::string_view u, ParsedURL& out) {
    out = ParsedURL{};
    size_t sp = u.find("://");
    if (sp == std::string_view::npos) return false;
    out.scheme = to_lower_ascii(u.substr(0, sp));
    out.is_tls = (out.scheme == "https" || out.scheme == "tls");
    out.port = out.is_tls ? 443 : 80;

    std::string_view rest = u.substr(sp + 3);
    size_t slash = rest.find('/');
    std::string_view auth = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    out.path_query = (slash == std::string_view::npos) ? "/" : std::string(rest.substr(slash));

    size_t at = auth.rfind('@');
    if (at != std::string_view::npos) {
        out.userinfo = std::string(auth.substr(0, at));
        auth.remove_prefix(at + 1);
    }

    if (!auth.empty() && auth.front() == '[') {
        size_t rb = auth.find(']');
        if (rb == std::string_view::npos) return false;
        out.host = std::string(auth.substr(1, rb - 1));
        if (rb + 1 < auth.size() && auth[rb + 1] == ':') {
            out.port = std::atoi(std::string(auth.substr(rb + 2)).c_str());
        }
    } else {
        size_t col = auth.rfind(':');
        if (col != std::string_view::npos) {
            out.host = std::string(auth.substr(0, col));
            out.port = std::atoi(std::string(auth.substr(col + 1)).c_str());
        } else {
            out.host = std::string(auth);
        }
    }
    return !out.host.empty() && out.port > 0;
}

bool is_huggingface_auth_host(std::string_view host) {
    std::string h = to_lower_ascii(host);
    return h == "huggingface.co" || (h.size() > 15 && h.substr(h.size() - 15) == ".huggingface.co");
}

std::string get_user_agent() {
    const char* env_ua = std::getenv("CTQ_USER_AGENT");
    if (env_ua && *env_ua) return env_ua;
    return "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)";
}

void set_sock_nonblock(sock_t s, bool nb) {
#if defined(_WIN32)
    u_long mode = nb ? 1 : 0;
    ioctlsocket(s, FIONBIO, &mode);
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags >= 0) fcntl(s, F_SETFL, nb ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
#endif
}

void set_sock_timeouts(sock_t s, int timeout_ms) {
#if defined(_WIN32)
    DWORD tv = static_cast<DWORD>(timeout_ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
}

sock_t raw_tcp_connect(const std::string& host, int port, int timeout_ms, std::string& err) {
    GlobalTLS::get();
    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char port_s[16];
    std::snprintf(port_s, sizeof(port_s), "%d", port);
    if (getaddrinfo(host.c_str(), port_s, &hints, &res) != 0 || !res) {
        err = "DNS lookup failed for " + host;
        return kInvalidSock;
    }
    sock_t sock = kInvalidSock;
    for (auto* p = res; p; p = p->ai_next) {
        sock_t s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == kInvalidSock) continue;
        set_sock_nonblock(s, true);
        int rc = connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
        bool connected = (rc == 0);
        if (!connected) {
#if defined(_WIN32)
            int e = WSAGetLastError();
            bool in_prog = (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS);
#else
            bool in_prog = (errno == EINPROGRESS);
#endif
            if (in_prog) {
                fd_set wfds;
                FD_ZERO(&wfds);
                FD_SET(s, &wfds);
                struct timeval tv;
                tv.tv_sec = timeout_ms / 1000;
                tv.tv_usec = (timeout_ms % 1000) * 1000;
                if (select(static_cast<int>(s) + 1, nullptr, &wfds, nullptr, &tv) > 0) {
                    int so_err = 0;
                    socklen_t slen = sizeof(so_err);
                    getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &slen);
                    if (so_err == 0) connected = true;
                }
            }
        }
        if (connected) {
            set_sock_nonblock(s, false);
            set_sock_timeouts(s, timeout_ms);
            sock = s;
            break;
        }
        close_sock(s);
    }
    freeaddrinfo(res);
    if (sock == kInvalidSock) err = "TCP connect timeout/refused to " + host + ":" + port_s;
    return sock;
}

bool sock_write_all(sock_t s, const void* data, size_t len) {
    const auto* p = static_cast<const char*>(data);
    size_t sent = 0;
    while (sent < len) {
#if defined(_WIN32)
        int n = send(s, p + sent, static_cast<int>(len - sent), 0);
#else
        int flags = 0;
  #ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
  #endif
        ssize_t n = send(s, p + sent, len - sent, flags);
#endif
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool sock_read_exact(sock_t s, void* buf, size_t len) {
    auto* p = static_cast<char*>(buf);
    size_t got = 0;
    while (got < len) {
#if defined(_WIN32)
        int n = recv(s, p + got, static_cast<int>(len - got), 0);
#else
        ssize_t n = recv(s, p + got, len - got, 0);
#endif
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

bool host_bypasses_proxy(std::string_view host) {
    std::string h = to_lower_ascii(host);
    if (h == "localhost" || h == "127.0.0.1" || h == "::1") return true;
    const char* np = std::getenv("NO_PROXY");
    if (!np || !*np) np = std::getenv("no_proxy");
    if (!np || !*np) return false;
    std::string_view sv(np);
    size_t pos = 0;
    while (pos <= sv.size()) {
        size_t cm = sv.find(',', pos);
        std::string item = to_lower_ascii(trim_sv(cm == std::string_view::npos ? sv.substr(pos) : sv.substr(pos, cm - pos)));
        if (item == "*") return true;
        if (!item.empty()) {
            if (item.front() == '.') item.erase(0, 1);
            if (h == item || (h.size() > item.size() + 1 && h.substr(h.size() - item.size() - 1) == ("." + item))) {
                return true;
            }
        }
        if (cm == std::string_view::npos) break;
        pos = cm + 1;
    }
    return false;
}

struct ProxyConfig {
    bool enabled = false;
    bool from_os_settings = false;
    bool is_socks5 = false;
    std::string host;
    int port = 0;
    std::string user;
    std::string pass;
};

ProxyConfig resolve_proxy_for_target(std::string_view target_host, bool is_tls) {
    ProxyConfig cfg;
    if (host_bypasses_proxy(target_host)) return cfg;

    std::string raw;
    auto check_env = [&](const char* k) -> bool {
        const char* v = std::getenv(k);
        if (v && *v) { raw = trim_sv(v); return !raw.empty(); }
        return false;
    };
    bool found = check_env("CTQ_PROXY");
    if (!found && is_tls) found = check_env("HTTPS_PROXY") || check_env("https_proxy");
    if (!found) found = check_env("HTTP_PROXY") || check_env("http_proxy") || check_env("ALL_PROXY") || check_env("all_proxy");

#if defined(_WIN32)
    if (!found) {
        HKEY hk = nullptr;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                          0, KEY_READ, &hk) == ERROR_SUCCESS) {
            DWORD en = 0, en_sz = sizeof(en), t1 = 0;
            if (RegQueryValueExA(hk, "ProxyEnable", nullptr, &t1, reinterpret_cast<LPBYTE>(&en), &en_sz) == ERROR_SUCCESS && en != 0) {
                char pbuf[512] = {0};
                DWORD psz = sizeof(pbuf) - 1, t2 = 0;
                if (RegQueryValueExA(hk, "ProxyServer", nullptr, &t2, reinterpret_cast<LPBYTE>(pbuf), &psz) == ERROR_SUCCESS) {
                    std::string ps = trim_sv(pbuf);
                    /* Windows ProxyServer may be "127.0.0.1:7890" or "http=127.0.0.1:7890;https=127.0.0.1:7890" */
                    size_t semi = ps.find(';');
                    if (semi != std::string::npos || ps.find('=') != std::string::npos) {
                        size_t p = 0;
                        while (p <= ps.size()) {
                            size_t nxt = ps.find(';', p);
                            std::string kv = (nxt == std::string::npos) ? ps.substr(p) : ps.substr(p, nxt - p);
                            size_t eq = kv.find('=');
                            if (eq != std::string::npos) {
                                std::string k = to_lower_ascii(trim_sv(kv.substr(0, eq)));
                                std::string v = trim_sv(kv.substr(eq + 1));
                                if ((is_tls && k == "https") || (!is_tls && k == "http") || (raw.empty() && (k == "http" || k == "socks"))) {
                                    raw = (k == "socks" ? "socks5://" : "http://") + v;
                                }
                            }
                            if (nxt == std::string::npos) break;
                            p = nxt + 1;
                        }
                    } else if (!ps.empty()) {
                        raw = ps;
                    }
                    if (!raw.empty()) cfg.from_os_settings = true;
                }
            }
            RegCloseKey(hk);
        }
    }
#endif

    if (raw.empty()) return cfg;
    if (raw.find("://") == std::string::npos) raw = "http://" + raw;

    ParsedURL pu;
    if (!parse_url(raw, pu)) return cfg;
    if (pu.scheme == "socks5" || pu.scheme == "socks5h" || pu.scheme == "socks") {
        cfg.is_socks5 = true;
    } else if (pu.scheme != "http") {
        return cfg;
    }
    cfg.enabled = true;
    cfg.host = pu.host;
    cfg.port = pu.port;
    if (!pu.userinfo.empty()) {
        size_t col = pu.userinfo.find(':');
        if (col != std::string::npos) {
            cfg.user = pu.userinfo.substr(0, col);
            cfg.pass = pu.userinfo.substr(col + 1);
        } else {
            cfg.user = pu.userinfo;
        }
    }
    return cfg;
}

sock_t connect_via_proxy(const ProxyConfig& px, const std::string& target_host, int target_port, int timeout_ms, std::string& err) {
    sock_t s = raw_tcp_connect(px.host, px.port, timeout_ms, err);
    if (s == kInvalidSock) return kInvalidSock;

    if (px.is_socks5) {
        bool has_auth = !px.user.empty();
        uint8_t greet[4] = {0x05, static_cast<uint8_t>(has_auth ? 2 : 1), 0x00, 0x02};
        if (!sock_write_all(s, greet, has_auth ? 4 : 3)) {
            close_sock(s); err = "SOCKS5 greeting write failed"; return kInvalidSock;
        }
        uint8_t gresp[2] = {0};
        if (!sock_read_exact(s, gresp, 2) || gresp[0] != 0x05 || gresp[1] == 0xFF) {
            close_sock(s); err = "SOCKS5 greeting rejected"; return kInvalidSock;
        }
        if (gresp[1] == 0x02) {
            if (px.user.size() > 255 || px.pass.size() > 255) {
                close_sock(s); err = "SOCKS5 credentials too long"; return kInvalidSock;
            }
            std::vector<uint8_t> apkt;
            apkt.push_back(0x01);
            apkt.push_back(static_cast<uint8_t>(px.user.size()));
            apkt.insert(apkt.end(), px.user.begin(), px.user.end());
            apkt.push_back(static_cast<uint8_t>(px.pass.size()));
            apkt.insert(apkt.end(), px.pass.begin(), px.pass.end());
            uint8_t aresp[2] = {0};
            if (!sock_write_all(s, apkt.data(), apkt.size()) || !sock_read_exact(s, aresp, 2) || aresp[1] != 0x00) {
                close_sock(s); err = "SOCKS5 authentication failed"; return kInvalidSock;
            }
        }
        if (target_host.size() > 255) {
            close_sock(s); err = "Target hostname too long for SOCKS5"; return kInvalidSock;
        }
        std::vector<uint8_t> cpkt;
        cpkt.push_back(0x05);
        cpkt.push_back(0x01);
        cpkt.push_back(0x00);
        cpkt.push_back(0x03); /* ATYP domain name (remote DNS resolution) */
        cpkt.push_back(static_cast<uint8_t>(target_host.size()));
        cpkt.insert(cpkt.end(), target_host.begin(), target_host.end());
        cpkt.push_back(static_cast<uint8_t>((target_port >> 8) & 0xFF));
        cpkt.push_back(static_cast<uint8_t>(target_port & 0xFF));
        if (!sock_write_all(s, cpkt.data(), cpkt.size())) {
            close_sock(s); err = "SOCKS5 connect write failed"; return kInvalidSock;
        }
        uint8_t cresp[4] = {0};
        if (!sock_read_exact(s, cresp, 4) || cresp[0] != 0x05 || cresp[1] != 0x00) {
            close_sock(s); err = "SOCKS5 connect failed"; return kInvalidSock;
        }
        size_t skip = 0;
        if (cresp[3] == 0x01) skip = 4 + 2;
        else if (cresp[3] == 0x04) skip = 16 + 2;
        else if (cresp[3] == 0x03) {
            uint8_t dlen = 0;
            if (!sock_read_exact(s, &dlen, 1)) { close_sock(s); return kInvalidSock; }
            skip = static_cast<size_t>(dlen) + 2;
        }
        uint8_t trash[260];
        if (skip > 0 && !sock_read_exact(s, trash, skip)) {
            close_sock(s); err = "SOCKS5 reply truncated"; return kInvalidSock;
        }
        return s;
    }

    /* HTTP CONNECT tunnel */
    std::string host_port = (target_host.find(':') != std::string::npos ? ("[" + target_host + "]") : target_host) +
                            ":" + std::to_string(target_port);
    std::string req = "CONNECT " + host_port + " HTTP/1.1\r\nHost: " + host_port + "\r\nUser-Agent: " + get_user_agent() + "\r\n";
    if (!px.user.empty()) {
        std::string cred = px.user + ":" + px.pass;
        req += "Proxy-Authorization: Basic " + base64_encode(reinterpret_cast<const uint8_t*>(cred.data()), cred.size()) + "\r\n";
    }
    req += "\r\n";
    if (!sock_write_all(s, req.data(), req.size())) {
        close_sock(s); err = "HTTP proxy CONNECT write failed"; return kInvalidSock;
    }
    std::string hdr;
    char ch = 0;
    while (hdr.size() < 16384) {
        if (!sock_read_exact(s, &ch, 1)) {
            close_sock(s); err = "HTTP proxy CONNECT closed"; return kInvalidSock;
        }
        hdr.push_back(ch);
        if (hdr.size() >= 4 && hdr.substr(hdr.size() - 4) == "\r\n\r\n") break;
    }
    size_t sp = hdr.find(' ');
    int code = (sp != std::string::npos) ? std::atoi(hdr.c_str() + sp + 1) : 0;
    if (code != 200) {
        close_sock(s);
        err = "HTTP proxy CONNECT failed (HTTP " + std::to_string(code) + ")";
        return kInvalidSock;
    }
    return s;
}

sock_t tcp_connect(const std::string& host, int port, bool is_tls, int timeout_ms, std::string& err) {
    ProxyConfig px = resolve_proxy_for_target(host, is_tls);
    if (px.enabled) {
        std::string px_err;
        sock_t s = connect_via_proxy(px, host, port, timeout_ms, px_err);
        if (s != kInvalidSock) return s;
        /* If proxy came from stale OS registry settings, fall back cleanly to direct connection */
        if (!px.from_os_settings) {
            err = px_err;
            return kInvalidSock;
        }
    }
    return raw_tcp_connect(host, port, timeout_ms, err);
}

struct NetConn {
    sock_t sock = kInvalidSock;
    bool is_tls = false;
    bool strict_verified = true;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    std::string host;
    int port = 443;
    std::string alpn;
    nghttp2_session* h2 = nullptr;

    NetConn() {
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
    }
    ~NetConn() { close_all(); }

    void close_all() {
        if (h2) {
            nghttp2_session_del(h2);
            h2 = nullptr;
        }
        if (is_tls && sock != kInvalidSock) {
            mbedtls_ssl_close_notify(&ssl);
        }
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
        if (sock != kInvalidSock) {
            close_sock(sock);
            sock = kInvalidSock;
        }
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
    }

    static int bio_send(void* ctx, const unsigned char* buf, size_t len) {
        sock_t s = *static_cast<sock_t*>(ctx);
#if defined(_WIN32)
        int n = send(s, reinterpret_cast<const char*>(buf), static_cast<int>(len), 0);
        if (n < 0) {
            int e = WSAGetLastError();
            if (e == WSAEWOULDBLOCK) return MBEDTLS_ERR_SSL_WANT_WRITE;
            return -1;
        }
#else
        int flags = 0;
  #ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
  #endif
        ssize_t n = send(s, buf, len, flags);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_WRITE;
            return -1;
        }
#endif
        return static_cast<int>(n);
    }

    static int bio_recv(void* ctx, unsigned char* buf, size_t len) {
        sock_t s = *static_cast<sock_t*>(ctx);
#if defined(_WIN32)
        int n = recv(s, reinterpret_cast<char*>(buf), static_cast<int>(len), 0);
        if (n == 0) return 0;
        if (n < 0) {
            int e = WSAGetLastError();
            if (e == WSAEWOULDBLOCK) return MBEDTLS_ERR_SSL_WANT_READ;
            return -1;
        }
#else
        ssize_t n = recv(s, buf, len, 0);
        if (n == 0) return 0;
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_READ;
            return -1;
        }
#endif
        return static_cast<int>(n);
    }

    int raw_write(const uint8_t* data, size_t len) {
        size_t sent = 0;
        while (sent < len) {
            int n = is_tls ? mbedtls_ssl_write(&ssl, data + sent, len - sent)
                           : bio_send(&sock, data + sent, len - sent);
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (n <= 0) return -1;
            sent += static_cast<size_t>(n);
        }
        return static_cast<int>(sent);
    }

    int raw_read(uint8_t* buf, size_t max_len) {
        while (true) {
            int n = is_tls ? mbedtls_ssl_read(&ssl, buf, max_len)
                           : bio_recv(&sock, buf, max_len);
            if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) continue;
            if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 0;
            return n;
        }
    }

    bool dial(const ParsedURL& u, int timeout_ms, bool allow_h2, bool strict_verify, std::string& err) {
        auto& gt = GlobalTLS::get();
        sock = tcp_connect(u.host, u.port, u.is_tls, timeout_ms, err);
        if (sock == kInvalidSock) return false;
        host = u.host;
        port = u.port;
        is_tls = u.is_tls;
        strict_verified = strict_verify;
        if (!is_tls) {
            alpn = "http/1.1";
            return true;
        }
        if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
            err = "TLS configuration failed";
            return false;
        }
        mbedtls_ssl_conf_cert_profile(&conf, &kCtqVerifyProfile);
        mbedtls_ssl_conf_authmode(&conf, strict_verify ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_OPTIONAL);
        mbedtls_ssl_conf_ca_chain(&conf, &gt.ca_chain, nullptr);
        mbedtls_ssl_conf_rng(&conf, GlobalTLS::rng_cb, &gt);

        static const char* alpn_h2[] = {"h2", "http/1.1", nullptr};
        static const char* alpn_h1[] = {"http/1.1", nullptr};
        mbedtls_ssl_conf_alpn_protocols(&conf, allow_h2 ? alpn_h2 : alpn_h1);

        if (mbedtls_ssl_setup(&ssl, &conf) != 0) {
            err = "TLS session setup failed";
            return false;
        }
        const bool host_is_ip = is_ip_literal(u.host);
        if (!host_is_ip) {
            mbedtls_ssl_set_hostname(&ssl, u.host.c_str());
        }
        mbedtls_ssl_set_bio(&ssl, &sock, bio_send, bio_recv, nullptr);

        int rc = 0;
        while ((rc = mbedtls_ssl_handshake(&ssl)) != 0) {
            if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (rc == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
                uint32_t vflags = mbedtls_ssl_get_verify_result(&ssl);
                char vbuf[256] = {0};
                mbedtls_x509_crt_verify_info(vbuf, sizeof(vbuf), "", vflags);
                std::string detail = trim_sv(vbuf);
                for (char& c : detail) { if (c == '\n' || c == '\r') c = ' '; }
                err = "TLS certificate verification failed for " + u.host + (detail.empty() ? "" : (": " + detail));
            } else {
                char ebuf[128] = {0};
                mbedtls_strerror(rc, ebuf, sizeof(ebuf));
                err = std::string("TLS handshake failed for ") + u.host + ": " + ebuf;
            }
            return false;
        }
        if (strict_verify && host_is_ip) {
            const mbedtls_x509_crt* peer = mbedtls_ssl_get_peer_cert(&ssl);
            ParsedCertInfo pci;
            std::string canon_ip;
            bool is_v6 = false;
            canonicalize_ip(u.host, canon_ip, is_v6);
            std::string want_san = "ip:" + canon_ip;
            bool ip_ok = false;
            if (peer && peer->raw.p && peer->raw.len > 0 && parse_x509_der_info(peer->raw.p, peer->raw.len, pci)) {
                for (const auto& ip_s : pci.ip_sans) {
                    if (iequals(ip_s, want_san) || iequals(ip_s, canon_ip)) { ip_ok = true; break; }
                }
                if (!ip_ok && pci.ip_sans.empty() && iequals(pci.subject_cn, canon_ip)) ip_ok = true;
            }
            if (!ip_ok) {
                err = "TLS certificate verification failed for " + u.host + ": IP address not present in certificate SAN";
                return false;
            }
        }
        const char* neg = mbedtls_ssl_get_alpn_protocol(&ssl);
        alpn = (neg && *neg) ? neg : "http/1.1";
        return true;
    }
};

int64_t parse_content_range_total(std::string_view cr) {
    size_t sl = cr.rfind('/');
    if (sl == std::string_view::npos || sl + 1 >= cr.size()) return -1;
    std::string_view tot = cr.substr(sl + 1);
    if (tot == "*") return -1;
    return std::atoll(std::string(tot).c_str());
}

struct H2StreamState {
    int32_t stream_id = -1;
    HttpResp* resp = nullptr;
    bool closed = false;
};

struct H2BatchCtx {
    std::unordered_map<int32_t, H2StreamState*> by_id;
    int open_count = 0;
};

int h2_on_header_cb(nghttp2_session*, const nghttp2_frame* frame,
                    const uint8_t* name, size_t namelen,
                    const uint8_t* value, size_t vallen,
                    uint8_t, void* user_data) {
    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_RESPONSE) return 0;
    auto* ctx = static_cast<H2BatchCtx*>(user_data);
    auto it = ctx->by_id.find(frame->hd.stream_id);
    if (it == ctx->by_id.end()) return 0;
    HttpResp* r = it->second->resp;
    std::string_view k(reinterpret_cast<const char*>(name), namelen);
    std::string_view v(reinterpret_cast<const char*>(value), vallen);
    if (k == ":status") {
        r->status = std::atoi(std::string(v).c_str());
    } else if (iequals(k, "location")) {
        r->location = std::string(v);
    } else if (iequals(k, "content-range")) {
        r->total_file_size = parse_content_range_total(v);
    } else if (iequals(k, "content-length") && r->total_file_size < 0) {
        int64_t cl = std::atoll(std::string(v).c_str());
        if (cl > 0) r->body.reserve(static_cast<size_t>(std::min<int64_t>(cl, 32 * 1024 * 1024)));
        if (r->status == 200) r->total_file_size = cl;
    }
    return 0;
}

int h2_on_data_chunk_cb(nghttp2_session*, uint8_t, int32_t stream_id,
                        const uint8_t* data, size_t len, void* user_data) {
    auto* ctx = static_cast<H2BatchCtx*>(user_data);
    auto it = ctx->by_id.find(stream_id);
    if (it != ctx->by_id.end()) {
        auto& b = it->second->resp->body;
        b.insert(b.end(), data, data + len);
    }
    return 0;
}

int h2_on_stream_close_cb(nghttp2_session*, int32_t stream_id, uint32_t error_code, void* user_data) {
    auto* ctx = static_cast<H2BatchCtx*>(user_data);
    auto it = ctx->by_id.find(stream_id);
    if (it != ctx->by_id.end() && !it->second->closed) {
        it->second->closed = true;
        if (error_code != NGHTTP2_NO_ERROR && it->second->resp->status == 0) {
            it->second->resp->error = std::string("HTTP/2 stream reset: ") + nghttp2_http2_strerror(error_code);
        }
        ctx->open_count--;
    }
    return 0;
}

bool pump_h2_send(NetConn& conn, nghttp2_session* sess) {
    while (true) {
        const uint8_t* data = nullptr;
        nghttp2_ssize len = nghttp2_session_mem_send2(sess, &data);
        if (len < 0) return false;
        if (len == 0) return true;
        if (conn.raw_write(data, static_cast<size_t>(len)) < 0) return false;
    }
}

bool exec_h2_batch_on_conn(NetConn& conn, const ParsedURL& u, const std::string& auth_hdr,
                           const std::vector<HttpRangeReq>& ranges, std::vector<HttpResp>& out) {
    H2BatchCtx bctx;
    nghttp2_session_callbacks* cbs = nullptr;
    if (nghttp2_session_callbacks_new(&cbs) != 0) return false;
    nghttp2_session_callbacks_set_on_header_callback(cbs, h2_on_header_cb);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, h2_on_data_chunk_cb);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs, h2_on_stream_close_cb);

    if (!conn.h2) {
        if (nghttp2_session_client_new(&conn.h2, cbs, &bctx) != 0) {
            nghttp2_session_callbacks_del(cbs);
            return false;
        }
        nghttp2_settings_entry iv[2] = {
            {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 64},
            {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 16 * 1024 * 1024}
        };
        nghttp2_submit_settings(conn.h2, NGHTTP2_FLAG_NONE, iv, 2);
        nghttp2_session_set_local_window_size(conn.h2, NGHTTP2_FLAG_NONE, 0, 64 * 1024 * 1024);
    } else {
        nghttp2_session_set_user_data(conn.h2, &bctx);
    }
    nghttp2_session_callbacks_del(cbs);

    std::string ua = get_user_agent();
    std::string authority = u.host;
    if ((u.is_tls && u.port != 443) || (!u.is_tls && u.port != 80)) {
        authority += ":" + std::to_string(u.port);
    }

    std::vector<H2StreamState> states(ranges.size());
    std::vector<std::string> range_strs(ranges.size());
    out.assign(ranges.size(), HttpResp{});

    for (size_t i = 0; i < ranges.size(); ++i) {
        out[i].protocol = "h2";
        std::vector<nghttp2_nv> nvs;
        auto add_nv = [&](const char* k, size_t kl, const char* v, size_t vl) {
            nghttp2_nv nv;
            nv.name = reinterpret_cast<uint8_t*>(const_cast<char*>(k));
            nv.namelen = kl;
            nv.value = reinterpret_cast<uint8_t*>(const_cast<char*>(v));
            nv.valuelen = vl;
            nv.flags = NGHTTP2_NV_FLAG_NONE;
            nvs.push_back(nv);
        };
        add_nv(":method", 7, "GET", 3);
        add_nv(":path", 5, u.path_query.c_str(), u.path_query.size());
        add_nv(":scheme", 7, u.scheme.c_str(), u.scheme.size());
        add_nv(":authority", 10, authority.c_str(), authority.size());
        add_nv("user-agent", 10, ua.c_str(), ua.size());
        add_nv("accept-encoding", 15, "identity", 8);

        if (ranges[i].start == -2 && ranges[i].end > 0) {
            char rb[64];
            std::snprintf(rb, sizeof(rb), "bytes=-%lld", static_cast<long long>(ranges[i].end));
            range_strs[i] = rb;
            add_nv("range", 5, range_strs[i].c_str(), range_strs[i].size());
        } else if (ranges[i].start >= 0 && ranges[i].end >= ranges[i].start) {
            char rb[96];
            std::snprintf(rb, sizeof(rb), "bytes=%lld-%lld",
                          static_cast<long long>(ranges[i].start),
                          static_cast<long long>(ranges[i].end));
            range_strs[i] = rb;
            add_nv("range", 5, range_strs[i].c_str(), range_strs[i].size());
        }
        if (!auth_hdr.empty()) {
            add_nv("authorization", 13, auth_hdr.c_str(), auth_hdr.size());
        }

        int32_t sid = nghttp2_submit_request2(conn.h2, nullptr, nvs.data(), nvs.size(), nullptr, nullptr);
        if (sid < 0) return false;
        states[i].stream_id = sid;
        states[i].resp = &out[i];
        bctx.by_id[sid] = &states[i];
        bctx.open_count++;
    }

    if (!pump_h2_send(conn, conn.h2)) return false;

    uint8_t rbuf[32768];
    while (bctx.open_count > 0) {
        if (!nghttp2_session_want_read(conn.h2) && !nghttp2_session_want_write(conn.h2)) break;
        int n = conn.raw_read(rbuf, sizeof(rbuf));
        if (n <= 0) return false;
        nghttp2_ssize proc = nghttp2_session_mem_recv2(conn.h2, rbuf, static_cast<size_t>(n));
        if (proc < 0) return false;
        if (!pump_h2_send(conn, conn.h2)) return false;
    }
    return bctx.open_count == 0;
}

bool exec_h1_single_on_conn(NetConn& conn, const ParsedURL& u, const std::string& auth_hdr,
                            HttpRangeReq range, HttpResp& out, bool& peer_closed) {
    out = HttpResp{};
    out.protocol = "http/1.1";
    peer_closed = false;

    std::string req;
    req.reserve(512);
    req.append("GET ").append(u.path_query).append(" HTTP/1.1\r\n");
    req.append("Host: ").append(u.host);
    if ((u.is_tls && u.port != 443) || (!u.is_tls && u.port != 80)) {
        req.append(":").append(std::to_string(u.port));
    }
    req.append("\r\nUser-Agent: ").append(get_user_agent());
    req.append("\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n");
    if (range.start == -2 && range.end > 0) {
        char rb[64];
        std::snprintf(rb, sizeof(rb), "Range: bytes=-%lld\r\n", static_cast<long long>(range.end));
        req.append(rb);
    } else if (range.start >= 0 && range.end >= range.start) {
        char rb[96];
        std::snprintf(rb, sizeof(rb), "Range: bytes=%lld-%lld\r\n",
                      static_cast<long long>(range.start), static_cast<long long>(range.end));
        req.append(rb);
    }
    if (!auth_hdr.empty()) {
        req.append("Authorization: ").append(auth_hdr).append("\r\n");
    }
    req.append("\r\n");

    if (conn.raw_write(reinterpret_cast<const uint8_t*>(req.data()), req.size()) < 0) {
        peer_closed = true;
        return false;
    }

    std::vector<uint8_t> buf;
    buf.reserve(16384);
    uint8_t tmp[16384];
    size_t hdr_end = std::string::npos;
    while (hdr_end == std::string::npos) {
        int n = conn.raw_read(tmp, sizeof(tmp));
        if (n <= 0) { peer_closed = true; return false; }
        buf.insert(buf.end(), tmp, tmp + n);
        std::string_view sv(reinterpret_cast<const char*>(buf.data()), buf.size());
        hdr_end = sv.find("\r\n\r\n");
        if (buf.size() > 65536 && hdr_end == std::string::npos) { peer_closed = true; return false; }
    }

    std::string_view hdr_sv(reinterpret_cast<const char*>(buf.data()), hdr_end);
    size_t fl_end = hdr_sv.find("\r\n");
    std::string_view status_line = hdr_sv.substr(0, fl_end);
    size_t sp1 = status_line.find(' ');
    if (sp1 == std::string_view::npos) { peer_closed = true; return false; }
    out.status = std::atoi(std::string(status_line.substr(sp1 + 1)).c_str());

    int64_t content_len = -1;
    bool chunked = false;
    size_t pos = (fl_end == std::string_view::npos) ? hdr_sv.size() : fl_end + 2;
    while (pos < hdr_sv.size()) {
        size_t nl = hdr_sv.find("\r\n", pos);
        std::string_view line = (nl == std::string_view::npos) ? hdr_sv.substr(pos) : hdr_sv.substr(pos, nl - pos);
        size_t col = line.find(':');
        if (col != std::string_view::npos) {
            std::string_view k = line.substr(0, col);
            std::string v = trim_sv(line.substr(col + 1));
            if (iequals(k, "content-length")) content_len = std::atoll(v.c_str());
            else if (iequals(k, "transfer-encoding") && icontains(v, "chunked")) chunked = true;
            else if (iequals(k, "location")) out.location = v;
            else if (iequals(k, "content-range")) out.total_file_size = parse_content_range_total(v);
            else if (iequals(k, "connection") && icontains(v, "close")) peer_closed = true;
        }
        if (nl == std::string_view::npos) break;
        pos = nl + 2;
    }
    if (out.status == 200 && out.total_file_size < 0 && content_len >= 0) out.total_file_size = content_len;

    size_t body_off = hdr_end + 4;
    if (chunked) {
        std::vector<uint8_t> raw_rem(buf.begin() + body_off, buf.end());
        size_t rp = 0;
        while (true) {
            size_t crlf = std::string::npos;
            while (true) {
                std::string_view rsv(reinterpret_cast<const char*>(raw_rem.data() + rp), raw_rem.size() - rp);
                crlf = rsv.find("\r\n");
                if (crlf != std::string_view::npos) break;
                int n = conn.raw_read(tmp, sizeof(tmp));
                if (n <= 0) { peer_closed = true; return false; }
                raw_rem.insert(raw_rem.end(), tmp, tmp + n);
            }
            std::string hex_s(reinterpret_cast<const char*>(raw_rem.data() + rp), crlf);
            size_t csz = std::strtoull(hex_s.c_str(), nullptr, 16);
            rp += crlf + 2;
            if (csz == 0) break;
            while (raw_rem.size() - rp < csz + 2) {
                int n = conn.raw_read(tmp, sizeof(tmp));
                if (n <= 0) { peer_closed = true; return false; }
                raw_rem.insert(raw_rem.end(), tmp, tmp + n);
            }
            out.body.insert(out.body.end(), raw_rem.begin() + rp, raw_rem.begin() + rp + csz);
            rp += csz + 2;
        }
        return true;
    }

    out.body.assign(buf.begin() + body_off, buf.end());
    if (content_len >= 0) {
        if (content_len > 0) out.body.reserve(static_cast<size_t>(std::min<int64_t>(content_len, 64 * 1024 * 1024)));
        while (static_cast<int64_t>(out.body.size()) < content_len) {
            int n = conn.raw_read(tmp, static_cast<size_t>(std::min<int64_t>(sizeof(tmp), content_len - out.body.size())));
            if (n <= 0) { peer_closed = true; return false; }
            out.body.insert(out.body.end(), tmp, tmp + n);
        }
        if (static_cast<int64_t>(out.body.size()) > content_len) {
            out.body.resize(static_cast<size_t>(content_len));
        }
    } else if (out.status != 204 && out.status != 304 && !(out.status >= 300 && out.status < 400)) {
        while (true) {
            int n = conn.raw_read(tmp, sizeof(tmp));
            if (n <= 0) break;
            out.body.insert(out.body.end(), tmp, tmp + n);
        }
        peer_closed = true;
    }
    return true;
}

struct RedirectEntry {
    std::string target_url;
    int64_t expires_unix = 0;
};

std::mutex g_pool_mu;
std::unordered_map<std::string, std::vector<std::unique_ptr<NetConn>>> g_idle_conns;
std::unordered_map<std::string, RedirectEntry> g_redir_cache;
std::string g_last_proto = "h2";

std::string conn_key(const ParsedURL& u, bool strict_verify) {
    return u.scheme + "://" + to_lower_ascii(u.host) + ":" + std::to_string(u.port) + (strict_verify ? "|v" : "|u");
}

std::unique_ptr<NetConn> checkout_conn(const ParsedURL& u, bool strict_verify) {
    std::lock_guard<std::mutex> lk(g_pool_mu);
    auto it = g_idle_conns.find(conn_key(u, strict_verify));
    if (it == g_idle_conns.end() || it->second.empty()) return nullptr;
    auto c = std::move(it->second.back());
    it->second.pop_back();
    return c;
}

void checkin_conn(const ParsedURL& u, bool strict_verify, std::unique_ptr<NetConn> c) {
    if (!c || c->sock == kInvalidSock) return;
    if (c->h2 && (!nghttp2_session_want_read(c->h2) && !nghttp2_session_want_write(c->h2))) return;
    std::lock_guard<std::mutex> lk(g_pool_mu);
    auto& vec = g_idle_conns[conn_key(u, strict_verify)];
    if (vec.size() < 8) vec.push_back(std::move(c));
}

std::string resolve_redirect_url(const ParsedURL& base, const std::string& loc) {
    if (loc.find("://") != std::string::npos) return loc;
    std::string origin = base.scheme + "://" + base.host;
    if ((base.is_tls && base.port != 443) || (!base.is_tls && base.port != 80)) {
        origin += ":" + std::to_string(base.port);
    }
    if (!loc.empty() && loc[0] == '/') return origin + loc;
    return origin + "/" + loc;
}

} // namespace

HttpPool& HttpPool::instance() {
    static HttpPool inst;
    return inst;
}

void HttpPool::clear_redirect_cache() {
    std::lock_guard<std::mutex> lk(g_pool_mu);
    g_redir_cache.clear();
    g_idle_conns.clear();
}

std::string HttpPool::last_protocol() const {
    std::lock_guard<std::mutex> lk(g_pool_mu);
    return g_last_proto;
}

std::vector<HttpResp> HttpPool::fetch_ranges_batch(std::string_view orig_url, const std::vector<HttpRangeReq>& ranges,
                                                   int timeout_ms, bool strict_verify, bool bypass_hf_cache) {
    std::vector<HttpResp> res(ranges.size());
    if (ranges.empty()) return res;

    ParsedURL orig_pu;
    bool cache_hf = !bypass_hf_cache && parse_url(orig_url, orig_pu) && is_huggingface_auth_host(orig_pu.host);
    if (cache_hf) {
        std::vector<size_t> miss_idxs;
        std::vector<HttpRangeReq> miss_ranges;
        for (size_t i = 0; i < ranges.size(); ++i) {
            const char* kind = (ranges[i].start < 0 && ranges[i].end < 0) ? "full" : "range";
            std::vector<uint8_t> cached;
            int64_t fsz = -1;
            int status = 200;
            if (CacheStore::instance().get_chunk(kind, orig_url, ranges[i].start, ranges[i].end, cached, &fsz, &status)) {
                res[i].status = status;
                res[i].total_file_size = fsz;
                res[i].protocol = "cache";
                res[i].body = std::move(cached);
            } else {
                miss_idxs.push_back(i);
                miss_ranges.push_back(ranges[i]);
            }
        }
        if (miss_idxs.empty()) return res;
        auto fetched = fetch_ranges_batch(orig_url, miss_ranges, timeout_ms, strict_verify, true);
        for (size_t k = 0; k < miss_idxs.size(); ++k) {
            size_t idx = miss_idxs[k];
            const auto& r = fetched[k];
            if ((r.status == 200 || r.status == 206) && !r.body.empty()) {
                const char* kind = (ranges[idx].start < 0 && ranges[idx].end < 0) ? "full" : "range";
                CacheStore::instance().put_chunk(kind, orig_url, orig_pu.path_query,
                                                 ranges[idx].start, ranges[idx].end,
                                                 r.total_file_size, r.status,
                                                 r.body.data(), r.body.size());
            }
            res[idx] = std::move(fetched[k]);
        }
        return res;
    }

    std::string cur_url(orig_url);
    {
        std::lock_guard<std::mutex> lk(g_pool_mu);
        auto it = g_redir_cache.find(cur_url);
        if (it != g_redir_cache.end() && it->second.expires_unix > now_unix_sec()) {
            cur_url = it->second.target_url;
        }
    }

    for (int redir = 0; redir < 5; ++redir) {
        ParsedURL pu;
        if (!parse_url(cur_url, pu)) {
            for (auto& r : res) r.error = "Invalid URL: " + cur_url;
            return res;
        }

        std::string auth_hdr;
        if (is_huggingface_auth_host(pu.host)) {
            HFTokenInfo ti = resolve_hf_token();
            if (!ti.token.empty()) auth_hdr = "Bearer " + ti.token;
        }

        if (is_huggingface_auth_host(pu.host) && ranges.size() > 1 && redir == 0) {
            HttpResp probe = fetch_single(orig_url, ranges[0], timeout_ms, strict_verify, true);
            std::string cached_target;
            {
                std::lock_guard<std::mutex> lk(g_pool_mu);
                auto it = g_redir_cache.find(std::string(orig_url));
                if (it != g_redir_cache.end()) cached_target = it->second.target_url;
            }
            if (!cached_target.empty() && cached_target != orig_url) {
                std::vector<HttpRangeReq> tail(ranges.begin() + 1, ranges.end());
                auto tail_res = fetch_ranges_batch(cached_target, tail, timeout_ms, strict_verify, true);
                res[0] = std::move(probe);
                for (size_t i = 0; i < tail_res.size(); ++i) res[i + 1] = std::move(tail_res[i]);
                return res;
            }
        }

        bool ok = false;
        for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
            auto conn = checkout_conn(pu, strict_verify);
            std::string dial_err;
            if (!conn) {
                conn = std::make_unique<NetConn>();
                if (!conn->dial(pu, timeout_ms, true, strict_verify, dial_err)) {
                    for (auto& r : res) r.error = dial_err;
                    conn.reset();
                    continue;
                }
            } else {
                set_sock_timeouts(conn->sock, timeout_ms);
            }

            if (conn->alpn == "h2") {
                if (exec_h2_batch_on_conn(*conn, pu, auth_hdr, ranges, res)) {
                    ok = true;
                    {
                        std::lock_guard<std::mutex> lk(g_pool_mu);
                        g_last_proto = "h2";
                    }
                    checkin_conn(pu, strict_verify, std::move(conn));
                }
            } else {
                bool all_h1_ok = true;
                for (size_t i = 0; i < ranges.size(); ++i) {
                    if (!conn) {
                        conn = std::make_unique<NetConn>();
                        if (!conn->dial(pu, timeout_ms, false, strict_verify, dial_err)) {
                            res[i].error = dial_err;
                            all_h1_ok = false;
                            break;
                        }
                    }
                    bool closed = false;
                    if (!exec_h1_single_on_conn(*conn, pu, auth_hdr, ranges[i], res[i], closed)) {
                        conn.reset();
                        all_h1_ok = false;
                        break;
                    }
                    if (closed) conn.reset();
                    if (i == 0 && (res[0].status == 301 || res[0].status == 302 || res[0].status == 303 || res[0].status == 307 || res[0].status == 308) && !res[0].location.empty()) {
                        break;
                    }
                }
                if (all_h1_ok) {
                    ok = true;
                    {
                        std::lock_guard<std::mutex> lk(g_pool_mu);
                        g_last_proto = "http/1.1";
                    }
                    if (conn) checkin_conn(pu, strict_verify, std::move(conn));
                }
            }
        }

        if (!ok) return res;

        int st = res[0].status;
        if ((st == 301 || st == 302 || st == 303 || st == 307 || st == 308) && !res[0].location.empty()) {
            std::string next_u = resolve_redirect_url(pu, res[0].location);
            if (is_huggingface_auth_host(pu.host)) {
                std::lock_guard<std::mutex> lk(g_pool_mu);
                g_redir_cache[std::string(orig_url)] = RedirectEntry{next_u, now_unix_sec() + 600};
            }
            cur_url = next_u;
            continue;
        }

        int64_t bytes_sum = 0;
        for (const auto& r : res) bytes_sum += static_cast<int64_t>(r.body.size());
        total_reqs_.fetch_add(static_cast<int64_t>(res.size()), std::memory_order_relaxed);
        total_bytes_.fetch_add(bytes_sum, std::memory_order_relaxed);
        return res;
    }
    for (auto& r : res) r.error = "Too many HTTP redirects";
    return res;
}

HttpResp HttpPool::fetch_single(std::string_view url, HttpRangeReq range, int timeout_ms,
                                bool strict_verify, bool bypass_hf_cache) {
    auto v = fetch_ranges_batch(url, {range}, timeout_ms, strict_verify, bypass_hf_cache);
    return v.empty() ? HttpResp{} : std::move(v[0]);
}

namespace {

int64_t x509_time_to_unix(const mbedtls_x509_time& t) {
    if (t.year < 1970) return 0;
    int y = t.year;
    int m = t.mon;
    int d = t.day;
    y -= (m <= 2) ? 1 : 0;
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = static_cast<unsigned>(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + static_cast<unsigned>(d) - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
    return days * 86400 + t.hour * 3600 + t.min * 60 + t.sec;
}

std::string find_dn_attr(const mbedtls_x509_name* name, const char* short_oid, size_t oid_len) {
    for (const auto* cur = name; cur != nullptr; cur = cur->next) {
        if (cur->oid.len == oid_len && std::memcmp(cur->oid.p, short_oid, oid_len) == 0) {
            return std::string(reinterpret_cast<const char*>(cur->val.p), cur->val.len);
        }
    }
    return "";
}

int count_mask_prefix_bits(const uint8_t* mask, size_t len) {
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = mask[i];
        if (b == 0xFFU) {
            bits += 8;
        } else {
            for (int k = 7; k >= 0; --k) {
                if (b & (1U << k)) ++bits;
                else return bits;
            }
            return bits;
        }
    }
    return bits;
}

void parse_name_constraints_subtrees(unsigned char* p, const unsigned char* end, bool permitted,
                                     std::vector<std::string>& out_nc) {
    while (p < end) {
        size_t st_len = 0;
        if (mbedtls_asn1_get_tag(&p, end, &st_len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) break;
        const unsigned char* st_end = p + st_len;
        if (p < st_end) {
            unsigned char tag = *p;
            /* GeneralName [7] iPAddress = 0x87 */
            if (tag == (MBEDTLS_ASN1_CONTEXT_SPECIFIC | 7)) {
                ++p;
                size_t ip_len = 0;
                if (mbedtls_asn1_get_len(&p, st_end, &ip_len) == 0 && p + ip_len <= st_end) {
                    std::string pfx = permitted ? "nc_ip:" : "nc_exclude_ip:";
                    if (ip_len == 8) {
                        uint32_t v4 = (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                                      (static_cast<uint32_t>(p[2]) << 8) | p[3];
                        int plen = count_mask_prefix_bits(p + 4, 4);
                        out_nc.push_back(pfx + format_ipv4(v4) + "/" + std::to_string(plen));
                    } else if (ip_len == 32) {
                        std::array<uint8_t, 16> v6{};
                        std::memcpy(v6.data(), p, 16);
                        int plen = count_mask_prefix_bits(p + 16, 16);
                        out_nc.push_back(pfx + format_ipv6(v6) + "/" + std::to_string(plen));
                    }
                }
            }
        }
        p = const_cast<unsigned char*>(st_end);
    }
}

void extract_v3_extensions(const uint8_t* ext_p, size_t ext_len, ParsedCertInfo& out) {
    if (!ext_p || ext_len == 0) return;
    unsigned char* p = const_cast<unsigned char*>(ext_p);
    const unsigned char* end = ext_p + ext_len;
    size_t seq_len = 0;
    if (mbedtls_asn1_get_tag(&p, end, &seq_len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) return;
    end = p + seq_len;

    static const uint8_t oid_ski[3] = {0x55, 0x1d, 0x0e}; /* 2.5.29.14 */
    static const uint8_t oid_aki[3] = {0x55, 0x1d, 0x23}; /* 2.5.29.35 */
    static const uint8_t oid_san[3] = {0x55, 0x1d, 0x11}; /* 2.5.29.17 */
    static const uint8_t oid_nc[3]  = {0x55, 0x1d, 0x1e}; /* 2.5.29.30 NameConstraints */

    while (p < end) {
        size_t elen = 0;
        if (mbedtls_asn1_get_tag(&p, end, &elen, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) break;
        const unsigned char* e_end = p + elen;
        size_t olen = 0;
        if (mbedtls_asn1_get_tag(&p, e_end, &olen, MBEDTLS_ASN1_OID) != 0) { p = const_cast<unsigned char*>(e_end); continue; }
        const uint8_t* oid_bytes = p;
        p += olen;
        if (p < e_end && *p == MBEDTLS_ASN1_BOOLEAN) {
            int crit = 0;
            mbedtls_asn1_get_bool(&p, e_end, &crit);
        }
        size_t vlen = 0;
        if (mbedtls_asn1_get_tag(&p, e_end, &vlen, MBEDTLS_ASN1_OCTET_STRING) == 0) {
            unsigned char* vp = p;
            const unsigned char* vend = p + vlen;
            if (olen == 3 && std::memcmp(oid_bytes, oid_ski, 3) == 0) {
                size_t klen = 0;
                if (mbedtls_asn1_get_tag(&vp, vend, &klen, MBEDTLS_ASN1_OCTET_STRING) == 0) {
                    out.ski = to_hex_upper(vp, klen);
                }
            } else if (olen == 3 && std::memcmp(oid_bytes, oid_aki, 3) == 0) {
                size_t alen = 0;
                if (mbedtls_asn1_get_tag(&vp, vend, &alen, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0) {
                    const unsigned char* aend = vp + alen;
                    size_t klen = 0;
                    if (mbedtls_asn1_get_tag(&vp, aend, &klen, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0) == 0) {
                        out.aki = to_hex_upper(vp, klen);
                    }
                }
            } else if (olen == 3 && std::memcmp(oid_bytes, oid_san, 3) == 0) {
                /* Direct GeneralNames walk for RFC822 [1], DNS [2], URI [6], and iPAddress [7] */
                size_t slen = 0;
                if (mbedtls_asn1_get_tag(&vp, vend, &slen, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0) {
                    const unsigned char* send = vp + slen;
                    while (vp < send) {
                        unsigned char gn_tag = *vp++;
                        size_t gn_len = 0;
                        if (mbedtls_asn1_get_len(&vp, send, &gn_len) != 0 || vp + gn_len > send) break;
                        unsigned char gtype = gn_tag & 0x1FU;
                        if ((gn_tag & 0xE0U) == MBEDTLS_ASN1_CONTEXT_SPECIFIC) {
                            if (gtype == 1 && gn_len > 0) {
                                out.other_sans.push_back("email:" + std::string(reinterpret_cast<const char*>(vp), gn_len));
                            } else if (gtype == 6 && gn_len > 0) {
                                out.other_sans.push_back("uri:" + std::string(reinterpret_cast<const char*>(vp), gn_len));
                            } else if (gtype == 7) {
                                if (gn_len == 4) {
                                    uint32_t v4 = (static_cast<uint32_t>(vp[0]) << 24) | (static_cast<uint32_t>(vp[1]) << 16) |
                                                  (static_cast<uint32_t>(vp[2]) << 8) | vp[3];
                                    std::string ips = format_ipv4(v4);
                                    out.ip_sans.push_back(ips);
                                    out.other_sans.push_back("ip:" + ips);
                                } else if (gn_len == 16) {
                                    std::array<uint8_t, 16> v6{};
                                    std::memcpy(v6.data(), vp, 16);
                                    std::string ips = format_ipv6(v6);
                                    out.ip_sans.push_back(ips);
                                    out.other_sans.push_back("ip:" + ips);
                                }
                            }
                        }
                        vp += gn_len;
                    }
                }
            } else if (olen == 3 && std::memcmp(oid_bytes, oid_nc, 3) == 0) {
                size_t nlen = 0;
                if (mbedtls_asn1_get_tag(&vp, vend, &nlen, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) == 0) {
                    const unsigned char* nend = vp + nlen;
                    while (vp < nend) {
                        unsigned char sub_tag = *vp;
                        if (sub_tag == (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 0) ||
                            sub_tag == (MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_CONTEXT_SPECIFIC | 1)) {
                            bool perm = (sub_tag & 0x1FU) == 0;
                            ++vp;
                            size_t blen = 0;
                            if (mbedtls_asn1_get_len(&vp, nend, &blen) != 0 || vp + blen > nend) break;
                            parse_name_constraints_subtrees(vp, vp + blen, perm, out.ip_name_constraints);
                            vp += blen;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
        p = const_cast<unsigned char*>(e_end);
    }
    for (const auto& nc : out.ip_name_constraints) {
        out.other_sans.push_back(nc);
    }
}

} // namespace

bool parse_x509_der_info(const uint8_t* der, size_t len, ParsedCertInfo& out) {
    out = ParsedCertInfo{};
    if (!der || len < 16) return false;

    uint8_t csha[32];
    sha256_sum(der, len, csha);
    out.cert_sha256 = to_hex_upper(csha, 32);
    out.pem = der_to_pem(der, len, "CERTIFICATE");

    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    int rc = mbedtls_x509_crt_parse_der(&crt, der, len);
    if (rc != 0) {
        mbedtls_x509_crt_free(&crt);
        out.text_dump = "ASN.1 DER (" + std::to_string(len) + " bytes)\nSHA-256: " + out.cert_sha256;
        return true;
    }

    out.version = crt.version;
    out.cert_serial = to_hex_upper(crt.serial.p, crt.serial.len);

    if (crt.issuer_raw.p && crt.issuer_raw.len > 0) {
        uint8_t isha[32];
        sha256_sum(crt.issuer_raw.p, crt.issuer_raw.len, isha);
        out.issuer_sha256 = to_hex_upper(isha, 32);
    }
    if (crt.pk_raw.p && crt.pk_raw.len > 0) {
        uint8_t ssha[32];
        sha256_sum(crt.pk_raw.p, crt.pk_raw.len, ssha);
        out.spki_sha256 = to_hex_upper(ssha, 32);
    }

    char dn_buf[512];
    if (mbedtls_x509_dn_gets(dn_buf, sizeof(dn_buf), &crt.subject) > 0) out.subject_dn = dn_buf;
    if (mbedtls_x509_dn_gets(dn_buf, sizeof(dn_buf), &crt.issuer) > 0) out.issuer_dn = dn_buf;

    /* CN=2.5.4.3(55 04 03), C=2.5.4.6(55 04 06), O=2.5.4.10(55 04 0a), OU=2.5.4.11(55 04 0b) */
    out.subject_cn = find_dn_attr(&crt.subject, "\x55\x04\x03", 3);
    out.subject_country = find_dn_attr(&crt.subject, "\x55\x04\x06", 3);
    out.subject_org = find_dn_attr(&crt.subject, "\x55\x04\x0a", 3);
    out.subject_ou = find_dn_attr(&crt.subject, "\x55\x04\x0b", 3);
    out.issuer_cn = find_dn_attr(&crt.issuer, "\x55\x04\x03", 3);
    out.issuer_country = find_dn_attr(&crt.issuer, "\x55\x04\x06", 3);
    out.issuer_org = find_dn_attr(&crt.issuer, "\x55\x04\x0a", 3);

    out.not_before_unix = x509_time_to_unix(crt.valid_from);
    out.not_after_unix = x509_time_to_unix(crt.valid_to);
    out.is_ca = (crt.ca_istrue != 0);
    if (crt.ca_istrue != 0 && crt.max_pathlen > 0) {
        out.has_path_len = true;
        out.path_len = crt.max_pathlen - 1;
    }

    /* Convert mbedTLS key_usage bitmask (0x80 = DigitalSignature, etc.) into standard 0..8 bit positions */
    if (crt.ext_types & MBEDTLS_X509_EXT_KEY_USAGE) {
        static constexpr struct { unsigned int mb; uint16_t bit; } kKuMap[] = {
            {MBEDTLS_X509_KU_DIGITAL_SIGNATURE, 1 << 0},
            {MBEDTLS_X509_KU_NON_REPUDIATION,   1 << 1},
            {MBEDTLS_X509_KU_KEY_ENCIPHERMENT,  1 << 2},
            {MBEDTLS_X509_KU_DATA_ENCIPHERMENT, 1 << 3},
            {MBEDTLS_X509_KU_KEY_AGREEMENT,     1 << 4},
            {MBEDTLS_X509_KU_KEY_CERT_SIGN,     1 << 5},
            {MBEDTLS_X509_KU_CRL_SIGN,          1 << 6},
            {MBEDTLS_X509_KU_ENCIPHER_ONLY,     1 << 7},
            {MBEDTLS_X509_KU_DECIPHER_ONLY,     1 << 8},
        };
        for (const auto& m : kKuMap) {
            if (crt.key_usage & m.mb) out.key_usage |= m.bit;
        }
    }

    if (crt.ext_types & MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE) {
        for (const auto* cur = &crt.ext_key_usage; cur != nullptr; cur = cur->next) {
            if (!cur->buf.p || cur->buf.len == 0) continue;
            const char* ename = nullptr;
            mbedtls_oid_get_extended_key_usage(&cur->buf, &ename);
            if (ename && *ename) {
                if (!out.ext_key_usage.empty()) out.ext_key_usage += ", ";
                out.ext_key_usage += ename;
            }
        }
    }

    const char* sig_desc = nullptr;
    if (mbedtls_oid_get_sig_alg_desc(&crt.sig_oid, &sig_desc) == 0 && sig_desc) {
        out.sig_alg = sig_desc;
    }

    out.pubkey_bits = static_cast<int>(mbedtls_pk_get_bitlen(&crt.pk));
    mbedtls_pk_type_t pkt = mbedtls_pk_get_type(&crt.pk);
    if (pkt == MBEDTLS_PK_RSA || pkt == MBEDTLS_PK_RSASSA_PSS) out.pubkey_alg = "RSA";
    else if (pkt == MBEDTLS_PK_ECKEY || pkt == MBEDTLS_PK_ECDSA) {
        if (out.pubkey_bits == 256) out.pubkey_alg = "ECDSA-P-256";
        else if (out.pubkey_bits == 384) out.pubkey_alg = "ECDSA-P-384";
        else if (out.pubkey_bits == 521) out.pubkey_alg = "ECDSA-P-521";
        else out.pubkey_alg = "ECDSA";
    } else {
        out.pubkey_alg = mbedtls_pk_get_name(&crt.pk);
    }

    for (const auto* cur = &crt.subject_alt_names; cur != nullptr; cur = cur->next) {
        if (cur->buf.p && cur->buf.len > 0) {
            mbedtls_x509_subject_alternative_name san;
            if (mbedtls_x509_parse_subject_alt_name(&cur->buf, &san) == 0) {
                if (san.type == MBEDTLS_X509_SAN_DNS_NAME) {
                    out.dns_sans.emplace_back(reinterpret_cast<const char*>(san.san.unstructured_name.p),
                                              san.san.unstructured_name.len);
                }
                mbedtls_x509_free_subject_alt_name(&san);
            }
        }
    }

    extract_v3_extensions(crt.v3_ext.p, crt.v3_ext.len, out);

    char info_buf[4096];
    int info_n = mbedtls_x509_crt_info(info_buf, sizeof(info_buf), "  ", &crt);
    if (info_n > 0) out.text_dump.assign(info_buf, static_cast<size_t>(info_n));

    mbedtls_x509_crt_free(&crt);
    return true;
}

LiveTLSProbeResult probe_live_tls(std::string_view host_port, int timeout_ms) {
    LiveTLSProbeResult res;
    int64_t t0 = now_mono_us();

    std::string hp = trim_sv(host_port);
    if (istarts_with(hp, "tls://")) hp.erase(0, 6);
    else if (istarts_with(hp, "https://")) hp.erase(0, 8);
    size_t slash = hp.find('/');
    if (slash != std::string::npos) hp.resize(slash);

    ParsedURL pu;
    if (!parse_url("tls://" + hp, pu)) {
        res.error = "Invalid host: " + hp;
        return res;
    }
    res.host = pu.host;
    res.port = pu.port;

    NetConn conn;
    std::string err;
    if (!conn.dial(pu, timeout_ms, true, false, err)) {
        res.error = err;
        return res;
    }

    res.tls_version = mbedtls_ssl_get_version(&conn.ssl);
    const char* cs = mbedtls_ssl_get_ciphersuite(&conn.ssl);
    res.ciphersuite = cs ? cs : "";
    res.alpn = conn.alpn;
    res.verify_ok = (mbedtls_ssl_get_verify_result(&conn.ssl) == 0);

    const mbedtls_x509_crt* peer = mbedtls_ssl_get_peer_cert(&conn.ssl);
    if (!peer || !peer->raw.p || peer->raw.len == 0) {
        res.error = "No X.509 certificate returned by peer";
        return res;
    }

    parse_x509_der_info(peer->raw.p, peer->raw.len, res.leaf);
    if (res.verify_ok && is_ip_literal(res.host)) {
        std::string canon_ip;
        bool is_v6 = false;
        canonicalize_ip(res.host, canon_ip, is_v6);
        std::string want_san = "ip:" + canon_ip;
        bool ip_ok = false;
        for (const auto& ip_s : res.leaf.ip_sans) {
            if (iequals(ip_s, want_san) || iequals(ip_s, canon_ip)) { ip_ok = true; break; }
        }
        if (!ip_ok && res.leaf.ip_sans.empty() && iequals(res.leaf.subject_cn, canon_ip)) ip_ok = true;
        res.verify_ok = ip_ok;
    }
    for (const mbedtls_x509_crt* cur = peer->next; cur != nullptr; cur = cur->next) {
        if (cur->raw.p && cur->raw.len > 0) {
            res.chain_pems.push_back(der_to_pem(cur->raw.p, cur->raw.len, "CERTIFICATE"));
            char dnb[512];
            if (mbedtls_x509_dn_gets(dnb, sizeof(dnb), &cur->subject) > 0) {
                res.chain_subjects.emplace_back(dnb);
            }
        }
    }

    res.ok = true;
    res.elapsed_ms = static_cast<double>(now_mono_us() - t0) / 1000.0;
    return res;
}

} // namespace ctq
