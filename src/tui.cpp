#include "tui.hpp"
#include "../include/ctq.h"
#include "common.hpp"
#include "engine.hpp"
#include "mcp_manage.hpp"
#include "net_h2.hpp"
#include "parquet.hpp"
#include "registry.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <conio.h>
  #include <io.h>
  #include <windows.h>
#else
  #include <csignal>
  #include <sys/ioctl.h>
  #include <sys/select.h>
  #include <termios.h>
  #include <unistd.h>
#endif

namespace ctq {

bool is_stdin_tty() {
#if defined(_WIN32)
    if (_isatty(_fileno(stdin)) == 0) return false;
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    return h != INVALID_HANDLE_VALUE && h != nullptr && GetConsoleMode(h, &mode) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

bool is_stdout_tty() {
#if defined(_WIN32)
    if (_isatty(_fileno(stdout)) == 0) return false;
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    return h != INVALID_HANDLE_VALUE && h != nullptr && GetConsoleMode(h, &mode) != 0;
#else
    return isatty(STDOUT_FILENO) != 0;
#endif
}

bool is_interactive_tty() {
    const char* no_tui = std::getenv("CTQ_NO_TUI");
    if (no_tui && *no_tui && std::strcmp(no_tui, "0") != 0) return false;
    if (!is_stdin_tty() || !is_stdout_tty()) return false;
#if !defined(_WIN32)
    const char* term = std::getenv("TERM");
    if (!term || !*term || std::strcmp(term, "dumb") == 0) return false;
    struct termios t{};
    if (tcgetattr(STDIN_FILENO, &t) != 0) return false;
#endif
    return true;
}

namespace {

enum KeyCode : int {
    K_NONE = 0,
    K_UP = 1001,
    K_DOWN = 1002,
    K_LEFT = 1003,
    K_RIGHT = 1004,
    K_PGUP = 1005,
    K_PGDN = 1006,
    K_HOME = 1007,
    K_END = 1008,
    K_CTRL_U = 21,
    K_CTRL_D = 4,
    K_ENTER = 13,
    K_ESC = 27,
    K_BACKSPACE = 127,
    K_TAB = 9,
};

#if defined(_WIN32)
static HANDLE g_win_hin = INVALID_HANDLE_VALUE;
static HANDLE g_win_hout = INVALID_HANDLE_VALUE;
static DWORD g_win_orig_in = 0;
static DWORD g_win_orig_out = 0;
static std::atomic<bool> g_term_active{false};

static BOOL WINAPI win_ctrl_handler(DWORD) {
    if (g_term_active.exchange(false)) {
        std::fputs("\x1b[0m\x1b[?25h\x1b[?1049l", stdout);
        std::fflush(stdout);
        if (g_win_hin != INVALID_HANDLE_VALUE) SetConsoleMode(g_win_hin, g_win_orig_in);
        if (g_win_hout != INVALID_HANDLE_VALUE) SetConsoleMode(g_win_hout, g_win_orig_out);
    }
    std::_Exit(130);
}
#else
static struct termios g_unix_orig{};
static std::atomic<bool> g_term_active{false};
static volatile sig_atomic_t g_sigwinch_flag = 0;

static void unix_cleanup_signal(int) {
    if (g_term_active.exchange(false)) {
        const char seq[] = "\x1b[0m\x1b[?25h\x1b[?1049l";
        (void)write(STDOUT_FILENO, seq, sizeof(seq) - 1);
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_unix_orig);
    }
    _exit(130);
}

static void unix_sigwinch(int) {
    g_sigwinch_flag = 1;
}
#endif

struct TermGuard {
    bool ok = false;
    TermGuard() {
#if defined(_WIN32)
        g_win_hin = GetStdHandle(STD_INPUT_HANDLE);
        g_win_hout = GetStdHandle(STD_OUTPUT_HANDLE);
        if (g_win_hin != INVALID_HANDLE_VALUE && g_win_hout != INVALID_HANDLE_VALUE &&
            GetConsoleMode(g_win_hin, &g_win_orig_in) && GetConsoleMode(g_win_hout, &g_win_orig_out)) {
            SetConsoleCP(65001);
            SetConsoleOutputCP(65001);
            DWORD out_mode = g_win_orig_out | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            SetConsoleMode(g_win_hout, out_mode);
            DWORD in_mode = g_win_orig_in & ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT);
            SetConsoleMode(g_win_hin, in_mode);
            g_term_active.store(true);
            SetConsoleCtrlHandler(win_ctrl_handler, TRUE);
            std::fputs("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H", stdout);
            std::fflush(stdout);
            ok = true;
        }
#else
        if (tcgetattr(STDIN_FILENO, &g_unix_orig) == 0) {
            struct termios raw = g_unix_orig;
            raw.c_lflag &= static_cast<tcflag_t>(~(ECHO | ICANON | ISIG | IEXTEN));
            raw.c_iflag &= static_cast<tcflag_t>(~(IXON | ICRNL | BRKINT | INPCK | ISTRIP));
            raw.c_oflag |= OPOST;
            raw.c_cc[VMIN] = 1;
            raw.c_cc[VTIME] = 0;
            if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == 0) {
                g_term_active.store(true);
                struct sigaction sa{};
                sa.sa_handler = unix_cleanup_signal;
                sigemptyset(&sa.sa_mask);
                sigaction(SIGINT, &sa, nullptr);
                sigaction(SIGTERM, &sa, nullptr);
                struct sigaction sw{};
                sw.sa_handler = unix_sigwinch;
                sigemptyset(&sw.sa_mask);
                sigaction(SIGWINCH, &sw, nullptr);
                std::fputs("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H", stdout);
                std::fflush(stdout);
                ok = true;
            }
        }
#endif
    }
    ~TermGuard() {
        if (!g_term_active.exchange(false)) return;
        std::fputs("\x1b[0m\x1b[?25h\x1b[?1049l", stdout);
        std::fflush(stdout);
#if defined(_WIN32)
        SetConsoleCtrlHandler(win_ctrl_handler, FALSE);
        if (g_win_hin != INVALID_HANDLE_VALUE) SetConsoleMode(g_win_hin, g_win_orig_in);
        if (g_win_hout != INVALID_HANDLE_VALUE) SetConsoleMode(g_win_hout, g_win_orig_out);
#else
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_unix_orig);
#endif
    }
};

void get_term_size(int& cols, int& rows) {
    cols = 100;
    rows = 30;
#if defined(_WIN32)
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &csbi)) {
        int c = csbi.srWindow.Right - csbi.srWindow.Left + 1;
        int r = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
        if (c >= 40) cols = c;
        if (r >= 12) rows = r;
    }
#else
    struct winsize ws{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 40 && ws.ws_row >= 12) {
        cols = ws.ws_col;
        rows = ws.ws_row;
    }
#endif
}

int read_key(std::string& utf8_char) {
    utf8_char.clear();
#if defined(_WIN32)
    int c = _getch();
    if (c == 0 || c == 0xE0) {
        int c2 = _getch();
        if (c2 == 72) return K_UP;
        if (c2 == 80) return K_DOWN;
        if (c2 == 75) return K_LEFT;
        if (c2 == 77) return K_RIGHT;
        if (c2 == 73) return K_PGUP;
        if (c2 == 81) return K_PGDN;
        if (c2 == 71) return K_HOME;
        if (c2 == 79) return K_END;
        return K_NONE;
    }
    if (c == '\r' || c == '\n') return K_ENTER;
    if (c == 8 || c == 127) return K_BACKSPACE;
    if (c == 27) return K_ESC;
    if (c == 9) return K_TAB;
    if (c == 3) return -1;
    if (c == 21) return K_CTRL_U;
    if (c == 4) return K_CTRL_D;
    utf8_char.push_back(static_cast<char>(c));
    return c;
#else
    while (true) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(STDIN_FILENO, &rfds);
        struct timeval tv{0, 250000};
        int sr = select(STDIN_FILENO + 1, &rfds, nullptr, nullptr, &tv);
        if (sr < 0) {
            if (g_sigwinch_flag) {
                g_sigwinch_flag = 0;
                return K_NONE;
            }
            return -1;
        }
        if (sr == 0) {
            if (g_sigwinch_flag) {
                g_sigwinch_flag = 0;
                return K_NONE;
            }
            continue;
        }
        break;
    }
    unsigned char b = 0;
    if (read(STDIN_FILENO, &b, 1) <= 0) return -1;
    if (b == '\r' || b == '\n') return K_ENTER;
    if (b == 127 || b == 8) return K_BACKSPACE;
    if (b == 9) return K_TAB;
    if (b == 3) return -1;
    if (b == 21) return K_CTRL_U;
    if (b == 4) return K_CTRL_D;
    if (b == 27) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(STDIN_FILENO, &rfds);
        struct timeval tv{0, 25000};
        if (select(STDIN_FILENO + 1, &rfds, nullptr, nullptr, &tv) <= 0) return K_ESC;
        unsigned char seq[6] = {0};
        if (read(STDIN_FILENO, &seq[0], 1) <= 0) return K_ESC;
        if (seq[0] == '[' || seq[0] == 'O') {
            if (read(STDIN_FILENO, &seq[1], 1) <= 0) return K_ESC;
            if (seq[1] == 'A') return K_UP;
            if (seq[1] == 'B') return K_DOWN;
            if (seq[1] == 'C') return K_RIGHT;
            if (seq[1] == 'D') return K_LEFT;
            if (seq[1] == 'H') return K_HOME;
            if (seq[1] == 'F') return K_END;
            if (seq[1] >= '0' && seq[1] <= '9') {
                (void)read(STDIN_FILENO, &seq[2], 1);
                if (seq[1] == '5') return K_PGUP;
                if (seq[1] == '6') return K_PGDN;
                if (seq[1] == '1' || seq[1] == '7') return K_HOME;
                if (seq[1] == '4' || seq[1] == '8') return K_END;
            }
        }
        return K_ESC;
    }
    utf8_char.push_back(static_cast<char>(b));
    int extra = 0;
    if ((b & 0xE0) == 0xC0) extra = 1;
    else if ((b & 0xF0) == 0xE0) extra = 2;
    else if ((b & 0xF8) == 0xF0) extra = 3;
    for (int i = 0; i < extra; ++i) {
        unsigned char nb = 0;
        if (read(STDIN_FILENO, &nb, 1) == 1) utf8_char.push_back(static_cast<char>(nb));
    }
    return b;
#endif
}

void pop_utf8_char(std::string& s) {
    if (s.empty()) return;
    while (!s.empty() && (static_cast<unsigned char>(s.back()) & 0xC0) == 0x80) s.pop_back();
    if (!s.empty()) s.pop_back();
}

size_t utf8_display_cols(std::string_view s) {
    size_t cols = 0;
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == 0x1b && i + 1 < s.size() && s[i + 1] == '[') {
            i += 2;
            while (i < s.size() && !((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z'))) ++i;
            if (i < s.size()) ++i;
            continue;
        }
        size_t clen = 1;
        size_t w = 1;
        if ((c & 0x80) == 0) { clen = 1; w = 1; }
        else if ((c & 0xE0) == 0xC0) { clen = 2; w = 1; }
        else if ((c & 0xF0) == 0xE0) { clen = 3; w = 1; }
        else if ((c & 0xF8) == 0xF0) { clen = 4; w = 2; }
        if (i + clen > s.size()) clen = 1;
        cols += w;
        i += clen;
    }
    return cols;
}

std::string trunc_plain(std::string_view s, size_t max_w) {
    if (max_w == 0) return {};
    std::string out;
    size_t cols = 0;
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 32) { ++i; continue; }
        size_t clen = 1;
        size_t w = 1;
        if ((c & 0x80) == 0) { clen = 1; w = 1; }
        else if ((c & 0xE0) == 0xC0) { clen = 2; w = 1; }
        else if ((c & 0xF0) == 0xE0) { clen = 3; w = 1; }
        else if ((c & 0xF8) == 0xF0) { clen = 4; w = 2; }
        if (i + clen > s.size()) clen = 1;
        if (cols + w > max_w) {
            if (max_w >= 2 && !out.empty()) {
                pop_utf8_char(out);
                out.append("…");
            }
            return out;
        }
        out.append(s.substr(i, clen));
        cols += w;
        i += clen;
    }
    return out;
}

std::string pad_col(std::string_view s, size_t width) {
    std::string t = trunc_plain(s, width);
    size_t cur = utf8_display_cols(t);
    if (cur < width) t.append(width - cur, ' ');
    return t;
}

std::string repeat_utf8(std::string_view unit, int count) {
    std::string out;
    if (count <= 0) return out;
    out.reserve(unit.size() * static_cast<size_t>(count));
    for (int i = 0; i < count; ++i) out.append(unit);
    return out;
}

bool open_url_in_browser(const char* url) {
#if defined(_WIN32)
    std::string cmd = std::string("cmd /c start \"\" \"") + url + "\" >nul 2>&1";
    return std::system(cmd.c_str()) == 0;
#elif defined(__APPLE__)
    std::string cmd = std::string("open \"") + url + "\" >/dev/null 2>&1 &";
    return std::system(cmd.c_str()) == 0;
#else
    const char* disp = std::getenv("DISPLAY");
    const char* wayl = std::getenv("WAYLAND_DISPLAY");
    if ((!disp || !*disp) && (!wayl || !*wayl)) return false;
    std::string cmd = std::string("xdg-open \"") + url + "\" >/dev/null 2>&1 &";
    return std::system(cmd.c_str()) == 0;
#endif
}

struct FilterModalState {
    bool deduplicate = true;
    int validity_idx = 0;  /* 0=All, 1=Valid, 2=Expired */
    int type_idx = 0;      /* 0=All, 1=Final, 2=Precert */
    int role_idx = 0;      /* 0=All, 1=Leaf, 2=CA */
    int level_idx = 0;     /* 0=All, 1=DV, 2=OV, 3=EV */
    int alg_idx = 0;       /* 0=All, 1=ECDSA, 2=RSA, 3=Ed25519 */
    bool exact_only = false;
    std::string issuer;
    std::string country;
    std::string grep;
    std::string since;
    std::string until;

    SearchOptions to_search_options(int limit = 200) const {
        static const char* kLevels[] = {"", "DV", "OV", "EV"};
        static const char* kAlgs[] = {"", "ECDSA", "RSA", "Ed25519"};
        SearchOptions o;
        o.deduplicate = deduplicate;
        o.exact_only = exact_only;
        o.include_subdomains = !exact_only;
        o.valid_only = (validity_idx == 1);
        o.expired_only = (validity_idx == 2);
        o.final_only = (type_idx == 1);
        o.precert_only = (type_idx == 2);
        o.leaf_only = (role_idx == 1);
        o.ca_only = (role_idx == 2);
        o.validation_level = kLevels[level_idx];
        o.pubkey_alg = kAlgs[alg_idx];
        o.issuer_contains = trim_sv(issuer);
        o.country = trim_sv(country);
        o.grep = trim_sv(grep);
        int64_t sm = 0, um = 0;
        if (!trim_sv(since).empty() && parse_flexible_date_ms(since, false, sm)) o.since_ms = sm;
        if (!trim_sv(until).empty() && parse_flexible_date_ms(until, true, um)) o.until_ms = um;
        o.limit = limit;
        return o;
    }

    std::string summary_badges() const {
        std::vector<std::string> p;
        p.push_back(deduplicate ? "Dedup:ON" : "Dedup:OFF");
        if (validity_idx == 1) p.push_back("Valid");
        else if (validity_idx == 2) p.push_back("Expired");
        if (type_idx == 1) p.push_back("Final");
        else if (type_idx == 2) p.push_back("Precert");
        if (role_idx == 1) p.push_back("Leaf");
        else if (role_idx == 2) p.push_back("CA");
        if (level_idx == 1) p.push_back("DV");
        else if (level_idx == 2) p.push_back("OV");
        else if (level_idx == 3) p.push_back("EV");
        if (alg_idx == 1) p.push_back("ECDSA");
        else if (alg_idx == 2) p.push_back("RSA");
        else if (alg_idx == 3) p.push_back("Ed25519");
        if (exact_only) p.push_back("ExactHost");
        if (!trim_sv(issuer).empty()) p.push_back("Issuer:" + trim_sv(issuer));
        if (!trim_sv(country).empty()) p.push_back("CC:" + to_upper_ascii(trim_sv(country)));
        if (!trim_sv(grep).empty()) p.push_back("Grep:" + trim_sv(grep));
        if (!trim_sv(since).empty()) p.push_back("Since:" + trim_sv(since));
        if (!trim_sv(until).empty()) p.push_back("Until:" + trim_sv(until));
        std::string s;
        for (size_t i = 0; i < p.size(); ++i) {
            if (i > 0) s += " · ";
            s += p[i];
        }
        return s;
    }
};

enum class TuiPage {
    MAIN_TABS,
    FILTER_MODAL,
    CERT_VISUAL,
    CERT_FULL_RAW
};

struct TuiState {
    TuiPage page = TuiPage::MAIN_TABS;
    int tab = 1; /* 1:Search, 2:Subdomains, 3:Logs & CAs, 4:Settings & MCP */

    bool input_focused = true;
    bool token_editing = false;
    std::string query;
    std::string token_buf;

    FilterModalState filters;
    int filter_cursor = 0;
    bool filter_editing_text = false;

    /* Live progress & last completed QueryMeta */
    bool busy = false;
    LookupProgress live_prog;
    bool has_last_meta = false;
    QueryMeta last_meta;

    /* Tab 1: Search results */
    AutoSearchResult search_res;
    /* Tab 2: Subdomain results */
    std::vector<SubdomainEntry> sub_res;
    /* Tab 3: Filtered logs & CAs */
    struct RegistryRow {
        bool is_ca = false;
        std::string col1;
        std::string col2;
        std::string col3;
        std::string col4;
        std::string copy_val;
    };
    std::vector<RegistryRow> reg_rows;
    /* Tab 4: MCP Agents */
    std::vector<McpAgentStatus> mcp_agents;
    int mcp_cursor = 0;

    int cursor = 0;
    int scroll = 0;

    /* Certificate Inspector */
    CertificateDetail cert_detail;
    bool has_detail = false;
    OriginFetchResult origin_res;
    bool has_origin = false;
    int cert_scroll = 0;
    int full_scroll = 0;

    std::string status_msg = "Type query and press Enter. [f] Filters  [Tab/1-4] Switch View  [q] Quit";
};

void rebuild_registry_rows(TuiState& st) {
    st.reg_rows.clear();
    std::string kw = trim_sv(st.query);
    for (const auto& ca : all_known_cas()) {
        if (!kw.empty() && !icontains(ca.alias, kw) && !icontains(ca.display_name, kw) && !icontains(ca.issuer_sha256, kw)) {
            continue;
        }
        TuiState::RegistryRow r;
        r.is_ca = true;
        r.col1 = std::string("[CA] ") + ca.display_name;
        r.col2 = std::string("alias:") + ca.alias;
        r.col3 = std::string("sha256:") + std::string(ca.issuer_sha256).substr(0, 20) + "…";
        r.col4 = "Enter -> Filter Issuer";
        r.copy_val = ca.display_name;
        st.reg_rows.push_back(std::move(r));
    }
    for (const auto& l : all_ct_logs()) {
        if (!kw.empty() && !icontains(l.op, kw) && !icontains(l.name, kw) &&
            !icontains(l.protocol, kw) && !icontains(l.hex_prefix_8, kw) && !icontains(l.base_url, kw)) {
            continue;
        }
        TuiState::RegistryRow r;
        r.is_ca = false;
        r.col1 = std::string(l.op) + " " + l.name;
        r.col2 = "id:" + std::to_string(l.log_id_16) + " pfx:" + l.hex_prefix_8;
        r.col3 = std::string(l.excluded ? "EXCLUDED" : l.protocol) + " tree:" + std::to_string(l.tree_size);
        r.col4 = l.base_url;
        r.copy_val = l.base_url;
        st.reg_rows.push_back(std::move(r));
    }
}

std::string build_top_banner(int cols) {
    auto& hp = HttpPool::instance();
    std::string proto = hp.last_protocol();
    if (proto.empty()) proto = "h2";
    int64_t rx = hp.total_bytes();
    int64_t reqs = hp.total_requests();
    int64_t chits = Engine::instance().main_store().total_cache_hits();
    HFTokenInfo ti = resolve_hf_token();

    char buf[512];
    std::snprintf(buf, sizeof(buf),
                  " %s v%s · Hugging Face (miniopendata/tls-ct) | Proto:%s | RX:%s (%lld reqs, cache:%lld) | Token:%s ",
                  CTQ_DISPLAY_NAME, CTQ_VERSION_STR,
                  proto.c_str(),
                  human_bytes(rx).c_str(),
                  static_cast<long long>(reqs),
                  static_cast<long long>(chits),
                  ti.token.empty() ? "none" : ti.masked.c_str());
    return "\x1b[1;37;44m" + pad_col(buf, static_cast<size_t>(cols)) + "\x1b[0m\x1b[K\r\n";
}

std::string build_telemetry_line(const TuiState& st, int cols) {
    if (st.busy) {
        const auto& p = st.live_prog;
        std::string bar;
        if (p.total_rgs > 0) {
            int bar_w = 14;
            int done = std::clamp(p.scanned_rgs + p.pruned_rgs, 0, p.total_rgs);
            int filled = (done * bar_w) / p.total_rgs;
            bar = "[" + repeat_utf8("█", filled) + repeat_utf8("░", bar_w - filled) + "] ";
        }
        char buf[512];
        if (p.hydrated_total > 0) {
            std::snprintf(buf, sizeof(buf),
                          " [%s] %s%s | Hydrated %d/%d | Matched %d | %lld reqs (%s) | %.0f ms",
                          p.phase.empty() ? "Query" : p.phase.c_str(),
                          bar.c_str(),
                          p.detail.empty() ? p.target_path.c_str() : p.detail.c_str(),
                          p.hydrated_done, p.hydrated_total, p.matched_rows,
                          static_cast<long long>(p.range_requests),
                          human_bytes(p.range_bytes).c_str(),
                          p.elapsed_ms);
        } else if (p.total_rgs > 0) {
            std::snprintf(buf, sizeof(buf),
                          " [%s] %s%s | RG %d scanned, %d pruned / %d | %d hits | %lld reqs (%s) | %.0f ms",
                          p.phase.empty() ? "Scan" : p.phase.c_str(),
                          bar.c_str(),
                          p.target_path.c_str(),
                          p.scanned_rgs, p.pruned_rgs, p.total_rgs, p.matched_rows,
                          static_cast<long long>(p.range_requests),
                          human_bytes(p.range_bytes).c_str(),
                          p.elapsed_ms);
        } else {
            std::snprintf(buf, sizeof(buf),
                          " [%s] %s %s | %lld reqs (%s) | %.0f ms",
                          p.phase.empty() ? "Working" : p.phase.c_str(),
                          p.target_path.c_str(),
                          p.detail.c_str(),
                          static_cast<long long>(p.range_requests),
                          human_bytes(p.range_bytes).c_str(),
                          p.elapsed_ms);
        }
        return "\x1b[1;33m" + trunc_plain(buf, static_cast<size_t>(cols)) + "\x1b[0m\x1b[K\r\n";
    }

    if (st.has_last_meta) {
        const auto& m = st.last_meta;
        std::string cache_tag = m.footer_cache_hit ? (m.disk_cache_hit ? "disk-hit" : "ram-hit") : "miss";
        char buf[512];
        std::snprintf(buf, sizeof(buf),
                      " Shard: %s (%s) | Type: %s | RGs: %d scanned, %d pruned / %d | Net: %lld reqs (%s, footer:%s) | %.1f ms",
                      m.target_path.empty() ? "-" : m.target_path.c_str(),
                      human_bytes(m.file_size_bytes).c_str(),
                      m.detected_type.empty() ? "Auto" : m.detected_type.c_str(),
                      m.scanned_row_groups, m.pruned_row_groups, m.total_row_groups,
                      static_cast<long long>(m.range_requests),
                      human_bytes(m.range_bytes).c_str(),
                      cache_tag.c_str(),
                      m.elapsed_ms);
        return "\x1b[36m" + trunc_plain(buf, static_cast<size_t>(cols)) + "\x1b[0m\x1b[K\r\n";
    }

    return "\x1b[2m Ready · Dataset: miniopendata/tls-ct (306 Parquet shards · 7.70B unique X.509 certificates)\x1b[0m\x1b[K\r\n";
}

void build_cert_visual_lines(const TuiState& st, int width, std::vector<std::string>& out) {
    out.clear();
    if (!st.has_detail) {
        out.push_back(" No certificate loaded.");
        return;
    }
    const auto& det = st.cert_detail;
    const auto& c = det.cert;
    int64_t now_u = now_unix_sec();

    auto add_sec = [&](const std::string& title) {
        out.push_back("");
        std::string prefix = "┌─ " + title + " ";
        int rem = std::max(2, width - 2 - static_cast<int>(utf8_display_cols(prefix)));
        out.push_back("\x1b[1;36m" + prefix + repeat_utf8("─", rem) + "\x1b[0m");
    };
    auto add_kv = [&](const char* k, const std::string& v) {
        if (v.empty()) return;
        char kbuf[40];
        std::snprintf(kbuf, sizeof(kbuf), "%-22s", (std::string(k) + ":").c_str());
        out.push_back(std::string("│ \x1b[33m") + kbuf + "\x1b[0m " + v);
    };

    std::string badges = " ";
    if (c.ct_poison) badges += "\x1b[1;30;43m RFC 6962 PRECERTIFICATE \x1b[0m";
    else badges += "\x1b[1;30;42m FINAL X.509 CERTIFICATE \x1b[0m";
    if (c.is_ca) badges += " \x1b[1;37;45m CA CERTIFICATE \x1b[0m";
    std::string lvl = c.validation_level.empty() ? (c.is_ca ? "CA" : "DV") : c.validation_level;
    badges += " \x1b[1;37;44m " + lvl + " \x1b[0m";

    std::string progress_line;
    if (c.not_after_unix > 0) {
        int64_t days = (c.not_after_unix - now_u) / 86400;
        if (c.not_after_unix >= now_u) {
            badges += " \x1b[1;32m[● VALID · " + std::to_string(days) + "d remaining]\x1b[0m";
        } else {
            badges += " \x1b[1;31m[✕ EXPIRED · " + std::to_string(-days) + "d ago]\x1b[0m";
        }
        if (c.not_before_unix > 0 && c.not_after_unix > c.not_before_unix) {
            double pct = static_cast<double>(now_u - c.not_before_unix) /
                         static_cast<double>(c.not_after_unix - c.not_before_unix);
            pct = std::clamp(pct, 0.0, 1.0);
            int bw = 28;
            int fl = static_cast<int>(pct * bw);
            char pbuf[128];
            std::snprintf(pbuf, sizeof(pbuf), " %.0f%% elapsed (%u hours total)", pct * 100.0, c.validity_hours);
            progress_line = "[" + repeat_utf8("█", fl) + repeat_utf8("░", bw - fl) + "]" + pbuf;
        }
    }
    out.push_back(badges);

    std::string act = " \x1b[1;36mActions:\x1b[0m \x1b[1;33m[o] Fetch Raw DER/PEM from CT Origin\x1b[0m  ·  \x1b[1;32m[x] Full 49-Field & Raw X.509 View\x1b[0m  ·  \x1b[1;37m[w] Save PEM/JSON\x1b[0m";
    if (!det.paired_final_sha256.empty()) {
        act += "  ·  \x1b[1;35m[p] Open Paired Final X.509\x1b[0m";
    } else if (!det.paired_precert_sha256.empty()) {
        act += "  ·  \x1b[1;35m[p] Open Paired Precert\x1b[0m";
    }
    out.push_back(act);

    add_sec("1. Subject & Identity");
    add_kv("Primary Domain", det.primary_domain.empty() ? c.domain : det.primary_domain);
    add_kv("Matched Via", c.matched_via);
    add_kv("Subject CN", c.subject_cn);
    add_kv("Organization", c.subject_org);
    add_kv("Org Unit", c.subject_ou);
    std::string loc;
    for (const auto* p : {&c.subject_locality, &c.subject_state, &c.subject_country}) {
        if (!p->empty()) {
            if (!loc.empty()) loc += ", ";
            loc += *p;
        }
    }
    add_kv("Location", loc);
    add_kv("Business Category", c.business_category);
    add_kv("Jurisdiction", c.jurisdiction_info);
    add_kv("Subject Serial", c.subject_serial_number);

    add_sec("2. Issuer & Authority");
    add_kv("Known CA", c.issuer_known_ca);
    add_kv("Issuer CN", c.issuer_cn);
    add_kv("Issuer Org", c.issuer_org);
    add_kv("Issuer Country", c.issuer_country);
    add_kv("Certificate Serial", c.cert_serial);
    add_kv("Issuer SHA-256", c.issuer_sha256);

    add_sec("3. Validity & Cryptographic Parameters");
    if (c.not_before_unix > 0) add_kv("Not Before", format_utc_iso(c.not_before_unix));
    if (c.not_after_unix > 0) add_kv("Not After", format_utc_iso(c.not_after_unix));
    add_kv("Lifecycle", progress_line);
    std::string pk = c.pubkey_alg;
    if (c.pubkey_bits > 0) pk += " (" + std::to_string(c.pubkey_bits) + "-bit)";
    add_kv("Public Key", pk);
    add_kv("Signature Alg", c.sig_alg);
    std::string bc = c.is_ca ? "CA=TRUE" : "CA=FALSE";
    if (c.has_path_len) bc += ", pathLen=" + std::to_string(c.path_len_constraint);
    add_kv("Basic Constraints", bc);
    if (!c.key_usage_names.empty()) {
        std::string ku;
        for (size_t i = 0; i < c.key_usage_names.size(); ++i) {
            if (i > 0) ku += ", ";
            ku += c.key_usage_names[i];
        }
        add_kv("Key Usage", ku);
    }
    add_kv("Ext Key Usage", c.ext_key_usage);
    if (c.must_staple) add_kv("TLS Must-Staple", "Enabled");
    add_kv("Policy OIDs", c.policy_oids);

    add_sec("4. Fingerprints & Key Identifiers");
    add_kv("Cert SHA-256", c.cert_sha256);
    add_kv("SPKI SHA-256", c.spki_sha256);
    add_kv("Subject Key ID (SKI)", c.ski);
    add_kv("Authority Key ID (AKI)", c.aki);
    add_kv("Paired Final SHA-256", det.paired_final_sha256);
    add_kv("Paired Precert SHA-256", det.paired_precert_sha256);
    add_kv("AIA CA Issuers", c.aia_ca_issuers);
    add_kv("AIA OCSP", c.aia_ocsp_urls);
    add_kv("CRL Distribution", c.crl_dp_urls);

    add_sec("5. Covered Identities & SANs (" + std::to_string(det.all_domains.size()) + " DNS)");
    size_t max_show = std::min<size_t>(det.all_domains.size(), 30);
    for (size_t i = 0; i < max_show; ++i) {
        out.push_back("│   • " + det.all_domains[i]);
    }
    if (det.all_domains.size() > max_show) {
        out.push_back("│   … " + std::to_string(det.all_domains.size() - max_show) + " additional DNS SANs (press [x] for full list)");
    }
    add_kv("Other SANs / IP / NC", c.san_other_names);

    add_sec("6. CT Log Sightings (" + std::to_string(c.ct_sightings.size()) + ")");
    if (c.ct_sightings.empty()) {
        out.push_back("│   No CT log sightings recorded in shard.");
    } else {
        for (const auto& s : c.ct_sightings) {
            char sbuf[512];
            std::snprintf(sbuf, sizeof(sbuf), "│   [%s] %-14s %-22s leaf #%lld  %s",
                          s.log_protocol.empty() ? "ct" : s.log_protocol.c_str(),
                          s.log_operator.c_str(),
                          s.log_name.c_str(),
                          static_cast<long long>(s.leaf_index),
                          s.timestamp_iso.c_str());
            out.push_back(sbuf);
        }
    }

    if (st.has_origin) {
        const auto& o = st.origin_res;
        add_sec("7. Upstream CT Log Origin Verification");
        add_kv("Origin Log", o.log_operator + " " + o.log_name + " (" + o.log_protocol + ")");
        add_kv("Origin URL", o.origin_url);
        add_kv("DER Payload", std::to_string(o.der_size_bytes) + " bytes in " + std::to_string(static_cast<int>(o.elapsed_ms)) + " ms");
        add_kv("SHA-256 Check", o.sha256_verified ? "\x1b[1;32mVERIFIED\x1b[0m" : "\x1b[1;31mMISMATCH\x1b[0m");
        for (size_t i = 0; i < o.chain_subjects.size(); ++i) {
            add_kv(("Issuer Chain [" + std::to_string(i + 1) + "]").c_str(), o.chain_subjects[i]);
        }
        if (!o.openssl_text.empty()) {
            out.push_back("│ \x1b[33mDecoded X.509:\x1b[0m");
            size_t pos = 0;
            while (pos < o.openssl_text.size()) {
                size_t nl = o.openssl_text.find('\n', pos);
                if (nl == std::string::npos) nl = o.openssl_text.size();
                out.push_back("│   " + o.openssl_text.substr(pos, nl - pos));
                pos = nl + 1;
            }
        }
    }
}

void build_cert_full_raw_lines(const TuiState& st, int width, std::vector<std::string>& out) {
    out.clear();
    if (!st.has_detail) {
        out.push_back(" No certificate loaded.");
        return;
    }
    const auto& d = st.cert_detail;
    const auto& c = d.cert;

    out.push_back("\x1b[1;36m┌─ All 49 Certificate Columns " + repeat_utf8("─", std::max(2, width - 32)) + "\x1b[0m");
    auto kv = [&](int idx, const char* name, const std::string& val) {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "│ %2d. %-26s : ", idx, name);
        out.push_back(std::string("\x1b[33m") + buf + "\x1b[0m" + (val.empty() ? "-" : val));
    };
    kv(1, "domain", c.domain);
    kv(2, "rev_domain", c.rev_domain);
    kv(3, "cert_sha256", c.cert_sha256);
    kv(4, "cert_serial", c.cert_serial);
    kv(5, "spki_sha256", c.spki_sha256);
    kv(6, "issuer_sha256", c.issuer_sha256);
    kv(7, "issuer_known_ca", c.issuer_known_ca);
    kv(8, "ski", c.ski);
    kv(9, "aki", c.aki);
    kv(10, "cert_version", std::to_string(c.cert_version));
    kv(11, "issuer_cn", c.issuer_cn);
    kv(12, "issuer_org", c.issuer_org);
    kv(13, "issuer_ou", c.issuer_ou);
    kv(14, "issuer_country", c.issuer_country);
    kv(15, "subject_cn", c.subject_cn);
    kv(16, "subject_org", c.subject_org);
    kv(17, "subject_ou", c.subject_ou);
    kv(18, "subject_country", c.subject_country);
    kv(19, "subject_state", c.subject_state);
    kv(20, "subject_locality", c.subject_locality);
    kv(21, "subject_street_or_postal", c.subject_street_or_postal);
    kv(22, "subject_serial_number", c.subject_serial_number);
    kv(23, "business_category", c.business_category);
    kv(24, "jurisdiction_info", c.jurisdiction_info);
    kv(25, "not_before_unix", std::to_string(c.not_before_unix) + (c.not_before_unix > 0 ? (" (" + format_utc_iso(c.not_before_unix) + ")") : ""));
    kv(26, "not_after_unix", std::to_string(c.not_after_unix) + (c.not_after_unix > 0 ? (" (" + format_utc_iso(c.not_after_unix) + ")") : ""));
    kv(27, "validity_hours", std::to_string(c.validity_hours));
    kv(28, "sig_alg", c.sig_alg);
    kv(29, "pubkey_alg", c.pubkey_alg);
    kv(30, "pubkey_bits", std::to_string(c.pubkey_bits));
    kv(31, "pubkey_exponent", c.has_pubkey_exponent ? std::to_string(c.pubkey_exponent) : "");
    kv(32, "key_usage", std::to_string(c.key_usage));
    kv(33, "ext_key_usage", c.ext_key_usage);
    kv(34, "is_ca", std::to_string(c.is_ca));
    kv(35, "path_len_constraint", c.has_path_len ? std::to_string(c.path_len_constraint) : "");
    kv(36, "validation_level", c.validation_level);
    kv(37, "policy_oids", c.policy_oids);
    kv(38, "must_staple", c.must_staple ? "true" : "false");
    kv(39, "ct_poison", c.ct_poison ? "true" : "false");
    kv(40, "critical_ext_oids", c.critical_ext_oids);
    kv(41, "aia_ocsp_urls", c.aia_ocsp_urls);
    kv(42, "aia_ca_issuers", c.aia_ca_issuers);
    kv(43, "crl_dp_urls", c.crl_dp_urls);
    kv(44, "san_dns_count", std::to_string(c.san_dns_count));
    kv(45, "san_other_names", c.san_other_names);
    kv(46, "embedded_sct_count", std::to_string(c.embedded_sct_count));
    kv(47, "first_log_id_prefix", c.first_log_id_prefix + (c.first_log_name.empty() ? "" : (" (" + c.first_log_name + ")")));
    kv(48, "first_ct_timestamp_ms", std::to_string(c.first_ct_timestamp_ms) + (c.first_ct_timestamp_ms > 0 ? (" (" + format_utc_iso_ms(c.first_ct_timestamp_ms) + ")") : ""));
    kv(49, "ct_sightings_count", std::to_string(c.ct_sightings.size()));

    out.push_back("");
    out.push_back("\x1b[1;36m┌─ Full Uncapped DNS SAN List (" + std::to_string(d.all_domains.size()) + ") " + repeat_utf8("─", std::max(2, width - 40)) + "\x1b[0m");
    for (size_t i = 0; i < d.all_domains.size(); ++i) {
        out.push_back("│   " + std::to_string(i + 1) + ". " + d.all_domains[i]);
    }

    if (st.has_origin && !st.origin_res.cert_pem.empty()) {
        out.push_back("");
        out.push_back("\x1b[1;36m┌─ Raw PEM Certificate & Chain " + repeat_utf8("─", std::max(2, width - 33)) + "\x1b[0m");
        auto append_pem = [&](const std::string& pem) {
            size_t pos = 0;
            while (pos < pem.size()) {
                size_t nl = pem.find('\n', pos);
                if (nl == std::string::npos) nl = pem.size();
                std::string ln = pem.substr(pos, nl - pos);
                if (!ln.empty() && ln.back() == '\r') ln.pop_back();
                if (!ln.empty()) out.push_back("│ " + ln);
                pos = nl + 1;
            }
        };
        append_pem(st.origin_res.cert_pem);
        for (const auto& cp : st.origin_res.chain_pem) append_pem(cp);
    }
}

void render_tui(const TuiState& st) {
    int cols = 100, rows = 30;
    get_term_size(cols, rows);
    std::string out;
    out.reserve(32768);
    out.append("\x1b[H");

    /* 1. Filter Modal Page */
    if (st.page == TuiPage::FILTER_MODAL) {
        std::string hdr = std::string(" ") + CTQ_DISPLAY_NAME + " v" CTQ_VERSION_STR " · Advanced Certificate Filters ([f] or [Esc] to apply & return) ";
        out.append("\x1b[1;37;45m").append(pad_col(hdr, static_cast<size_t>(cols))).append("\x1b[0m\x1b[K\r\n");
        out.append("\x1b[K\r\n");

        static const char* kValOpts[] = {"All", "Valid Only", "Expired Only"};
        static const char* kTypOpts[] = {"All", "Final X.509 Only", "Precertificates Only"};
        static const char* kRolOpts[] = {"All", "Leaf Certificates Only", "CA Certificates Only"};
        static const char* kLvlOpts[] = {"All", "DV", "OV", "EV"};
        static const char* kAlgOpts[] = {"All", "ECDSA", "RSA", "Ed25519"};

        struct RowDef { const char* label; std::string val; };
        std::vector<RowDef> items = {
            {"1. Deduplicate by Certificate SHA-256", st.filters.deduplicate ? "ON" : "OFF"},
            {"2. Validity Status", kValOpts[st.filters.validity_idx]},
            {"3. Certificate Entry Type", kTypOpts[st.filters.type_idx]},
            {"4. BasicConstraints Role", kRolOpts[st.filters.role_idx]},
            {"5. Validation Tier", kLvlOpts[st.filters.level_idx]},
            {"6. Public Key Algorithm", kAlgOpts[st.filters.alg_idx]},
            {"7. Hostname Scope", st.filters.exact_only ? "Exact Hostname Only" : "Include Subdomains"},
            {"8. Issuer CN / Org Substring", st.filters.issuer.empty() ? "-" : st.filters.issuer},
            {"9. Subject Country Code", st.filters.country.empty() ? "-" : st.filters.country},
            {"10. Result Grep Filter", st.filters.grep.empty() ? "-" : st.filters.grep},
            {"11. Logged Since (UTC Date)", st.filters.since.empty() ? "-" : st.filters.since},
            {"12. Logged Until (UTC Date)", st.filters.until.empty() ? "-" : st.filters.until},
            {"[ Reset All Filters ]", ""},
            {"[ Apply Filters & Run Search ]", ""},
        };

        int used = 2;
        for (int i = 0; i < static_cast<int>(items.size()) && used < rows - 3; ++i) {
            char line_buf[512];
            if (i >= 12) {
                std::snprintf(line_buf, sizeof(line_buf), "   %s", items[static_cast<size_t>(i)].label);
            } else {
                std::snprintf(line_buf, sizeof(line_buf), "   %-42s : %s",
                              items[static_cast<size_t>(i)].label,
                              items[static_cast<size_t>(i)].val.c_str());
            }
            std::string line = line_buf;
            if (i == st.filter_cursor) {
                if (st.filter_editing_text) line += "_  [typing · Enter when done]";
                out.append("\x1b[1;30;46m").append(pad_col(line, static_cast<size_t>(cols))).append("\x1b[0m\x1b[K\r\n");
            } else {
                out.append(trunc_plain(line, static_cast<size_t>(cols))).append("\x1b[K\r\n");
            }
            used++;
        }
        while (used < rows - 3) {
            out.append("\x1b[K\r\n");
            used++;
        }
        out.append("\x1b[2m").append(repeat_utf8("─", cols)).append("\x1b[0m\x1b[K\r\n");
        out.append(" \x1b[32m").append(trunc_plain(st.status_msg, static_cast<size_t>(std::max(10, cols - 2)))).append("\x1b[0m\x1b[K\r\n");
        std::string help = " [j/k]Move  [Enter/Space]Toggle or Edit  [Ctrl+U]Clear Field  [f/Esc]Apply & Back ";
        out.append("\x1b[7m").append(pad_col(help, static_cast<size_t>(cols))).append("\x1b[0m");
        std::fwrite(out.data(), 1, out.size(), stdout);
        std::fflush(stdout);
        return;
    }

    /* 2. Certificate Visual / Full Raw Pages */
    if (st.page == TuiPage::CERT_VISUAL || st.page == TuiPage::CERT_FULL_RAW) {
        out.append(build_top_banner(cols));
        std::vector<std::string> lines;
        if (st.page == TuiPage::CERT_VISUAL) build_cert_visual_lines(st, cols, lines);
        else build_cert_full_raw_lines(st, cols, lines);

        int body_h = std::max(4, rows - 4);
        int sc = (st.page == TuiPage::CERT_VISUAL) ? st.cert_scroll : st.full_scroll;
        int max_sc = std::max(0, static_cast<int>(lines.size()) - body_h);
        sc = std::clamp(sc, 0, max_sc);

        for (int i = 0; i < body_h; ++i) {
            int idx = sc + i;
            if (idx < static_cast<int>(lines.size())) {
                out.append(lines[static_cast<size_t>(idx)]);
            }
            out.append("\x1b[K\r\n");
        }
        out.append("\x1b[2m").append(repeat_utf8("─", cols)).append("\x1b[0m\x1b[K\r\n");
        out.append(" \x1b[32m").append(trunc_plain(st.status_msg, static_cast<size_t>(std::max(10, cols - 2)))).append("\x1b[0m\x1b[K\r\n");
        std::string help = (st.page == TuiPage::CERT_VISUAL)
            ? " [j/k/PgDn/PgUp]Scroll  [o]Origin PEM  [p]Paired Cert  [x]All 49 Fields  [w]Save PEM/JSON  [b/Esc]Back  [q]Quit "
            : " [j/k/PgDn/PgUp]Scroll  [o]Origin PEM  [w]Save PEM/JSON  [b/Esc]Back to Visual View  [q]Quit ";
        out.append("\x1b[7m").append(pad_col(help, static_cast<size_t>(cols))).append("\x1b[0m");
        std::fwrite(out.data(), 1, out.size(), stdout);
        std::fflush(stdout);
        return;
    }

    /* 3. Main 4-Tab Workspace */
    out.append(build_top_banner(cols));

    auto tab_pill = [&](int id, const char* label) -> std::string {
        if (st.tab == id) return std::string("\x1b[1;30;46m ") + label + " \x1b[0m ";
        return std::string("\x1b[2m ") + label + " \x1b[0m ";
    };
    out.append(" ")
       .append(tab_pill(1, "1:Search"))
       .append(tab_pill(2, "2:Subdomains"))
       .append(tab_pill(3, "3:Logs & CAs"))
       .append(tab_pill(4, "4:Settings & MCP"))
       .append("\x1b[K\r\n");

    /* Tab 4: Settings & MCP Manager */
    if (st.tab == 4) {
        HFTokenInfo ti = resolve_hf_token();
        int cache_files = 0;
        int64_t cache_bytes = 0;
        get_ctq_cache_stats(cache_files, cache_bytes);

        int used = 2;
        auto put_ln = [&](const std::string& s) {
            if (used < rows - 3) {
                out.append(s).append("\x1b[K\r\n");
                used++;
            }
        };
        put_ln(" \x1b[1;36m┌─ Configuration & Local Cache (~/.ctq)\x1b[0m");
        put_ln(" │ \x1b[33mApplication  :\x1b[0m " + std::string(CTQ_DISPLAY_NAME) + " v" + CTQ_VERSION_STR + " (command: ctq)");
        put_ln(" │ \x1b[33mDataset      :\x1b[0m https://huggingface.co/datasets/miniopendata/tls-ct");
        put_ln(" │ \x1b[33mHome Dir     :\x1b[0m " + get_ctq_home_dir());
        put_ln(" │ \x1b[33mConfig File  :\x1b[0m " + get_ctq_config_path());
        put_ln(" │ \x1b[33mFooter Cache :\x1b[0m " + get_ctq_cache_dir() + " (" + std::to_string(cache_files) + " shards · " + human_bytes(cache_bytes) + ")");
        if (st.token_editing) {
            put_ln(" │ \x1b[1;32mHF Token >\x1b[0m " + st.token_buf + "\x1b[7m \x1b[0m  [Enter to save, empty to clear, Esc to cancel]");
        } else {
            put_ln(" │ \x1b[33mHF Token     :\x1b[0m " + ti.masked + " (" + ti.source + ")");
        }
        put_ln(" \x1b[1;36m┌─ MCP Agent Auto-Installer (Staged Binary: " + get_default_mcp_bin_path() + ")\x1b[0m");

        int avail_agent_rows = std::max(2, (rows - 3) - used);
        int ag_scroll = 0;
        if (st.mcp_cursor >= avail_agent_rows) ag_scroll = st.mcp_cursor - avail_agent_rows + 1;
        for (int i = 0; i < avail_agent_rows && (ag_scroll + i) < static_cast<int>(st.mcp_agents.size()); ++i) {
            int idx = ag_scroll + i;
            const auto& a = st.mcp_agents[static_cast<size_t>(idx)];
            std::string badge = a.installed ? "[INSTALLED]" : (a.detected ? "[DETECTED] " : "[ - ]      ");
            std::string row = "   " + pad_col(a.display_name, 16) + " " +
                              pad_col("(" + a.id + ")", 18) + " " +
                              pad_col(badge, 12) + " " +
                              a.config_path;
            if (idx == st.mcp_cursor && !st.token_editing) {
                put_ln("\x1b[1;30;47m" + pad_col(row, static_cast<size_t>(cols)) + "\x1b[0m");
            } else {
                put_ln(trunc_plain(row, static_cast<size_t>(cols)));
            }
        }
        while (used < rows - 3) put_ln("");

        out.append("\x1b[2m").append(repeat_utf8("─", cols)).append("\x1b[0m\x1b[K\r\n");
        out.append(" \x1b[32m").append(trunc_plain(st.status_msg, static_cast<size_t>(std::max(10, cols - 2)))).append("\x1b[0m\x1b[K\r\n");
        std::string help = " [j/k]Select Agent  [Enter]Install/Uninstall MCP  [a]Install Detected  [t]HF Token  [c]Clear Cache  [h]Hugging Face  [q]Quit ";
        out.append("\x1b[7m").append(pad_col(help, static_cast<size_t>(cols))).append("\x1b[0m");
        std::fwrite(out.data(), 1, out.size(), stdout);
        std::fflush(stdout);
        return;
    }

    /* Tabs 1..3: Input Bar + Filters + Live Telemetry Strip */
    const char* prompt_lbl = (st.tab == 2) ? "Domain (/) >" : ((st.tab == 3) ? "Filter (/) >" : "Search (/) >");
    std::string p_style = st.input_focused ? "\x1b[1;32m" : "\x1b[36m";
    std::string cur_blk = st.input_focused ? "\x1b[7m \x1b[0m" : "";
    std::string det_badge;
    if (st.tab == 1 && !st.search_res.detected_type.empty()) {
        det_badge = "  \x1b[33m[" + st.search_res.detected_type + "]\x1b[0m";
    }
    out.append(" ").append(p_style).append(prompt_lbl).append("\x1b[0m ")
       .append(st.query).append(cur_blk).append(det_badge).append("\x1b[K\r\n");

    out.append(" \x1b[35m[f] Filters:\x1b[0m ").append(st.filters.summary_badges()).append("\x1b[K\r\n");
    out.append(build_telemetry_line(st, cols));
    out.append("\x1b[2m").append(repeat_utf8("─", cols)).append("\x1b[0m\x1b[K\r\n");

    /* Table Header + Body (top used: 6 lines, bottom used: 3 lines -> body = rows - 10 + header 1) */
    int body_h = std::max(3, rows - 10);

    size_t w1 = static_cast<size_t>(std::max(14, cols * 30 / 100));
    size_t w2 = static_cast<size_t>(std::max(12, cols * 20 / 100));
    size_t w3 = static_cast<size_t>(std::max(12, cols * 24 / 100));
    size_t w4 = static_cast<size_t>(std::max(10, cols - static_cast<int>(w1 + w2 + w3) - 6));

    auto emit_hdr = [&](const char* c1, const char* c2, const char* c3, const char* c4) {
        std::string h = " " + pad_col(c1, w1) + " " + pad_col(c2, w2) + " " + pad_col(c3, w3) + " " + pad_col(c4, w4);
        out.append("\x1b[1;4m").append(pad_col(h, static_cast<size_t>(cols))).append("\x1b[0m\x1b[K\r\n");
    };

    int list_len = 0;
    if (st.tab == 1) {
        emit_hdr("Identity / Domain", "Type · Key · Hash", "Issuer", "Logged · Expiry");
        list_len = static_cast<int>(st.search_res.certs.size());
    } else if (st.tab == 2) {
        emit_hdr("Subdomain", "Certificates", "First Logged", "Latest Expiry");
        list_len = static_cast<int>(st.sub_res.size());
    } else {
        emit_hdr("Authority / CT Log", "ID / Alias", "Protocol / Digest", "Endpoint / Action");
        list_len = static_cast<int>(st.reg_rows.size());
    }

    int scroll = st.scroll;
    if (st.cursor < scroll) scroll = st.cursor;
    if (st.cursor >= scroll + body_h) scroll = st.cursor - body_h + 1;
    if (scroll < 0) scroll = 0;

    for (int r = 0; r < body_h; ++r) {
        int idx = scroll + r;
        if (idx >= list_len) {
            if (list_len == 0 && r == body_h / 2) {
                const char* empty_msg = st.busy
                    ? "   Executing lookup against remote Parquet shards..."
                    : (st.query.empty() ? "   Press [/] to enter a query." : "   No matching records.");
                out.append("\x1b[2m").append(trunc_plain(empty_msg, static_cast<size_t>(cols))).append("\x1b[0m\x1b[K\r\n");
            } else {
                out.append("\x1b[K\r\n");
            }
            continue;
        }

        std::string c1, c2, c3, c4;
        if (st.tab == 1) {
            const auto& c = st.search_res.certs[static_cast<size_t>(idx)];
            c1 = !c.domain.empty() ? c.domain : (!c.subject_cn.empty() ? c.subject_cn : (!c.matched_via.empty() ? c.matched_via : "(no DNS SAN)"));
            if (!c.matched_via.empty() && c.matched_via != c1 && icontains(c.matched_via, "ip:")) {
                c1 = c.matched_via + " -> " + c1;
            }
            std::string typ = c.ct_poison ? "PRE" : "X509";
            if (c.is_ca) typ += "/CA";
            else if (!c.validation_level.empty()) typ += "/" + c.validation_level;
            std::string key = c.pubkey_alg.empty() ? "" : (" " + c.pubkey_alg);
            c2 = typ + key + " " + c.cert_sha256.substr(0, 10);
            c3 = !c.issuer_known_ca.empty() ? c.issuer_known_ca : (!c.issuer_cn.empty() ? c.issuer_cn : (c.issuer_org.empty() ? "-" : c.issuer_org));
            std::string lg = c.first_ct_timestamp_ms > 0 ? format_utc_date(c.first_ct_timestamp_ms / 1000) : "-";
            std::string ex = c.not_after_unix > 0 ? format_utc_date(c.not_after_unix) : "-";
            c4 = lg + " -> " + ex;
        } else if (st.tab == 2) {
            const auto& s = st.sub_res[static_cast<size_t>(idx)];
            c1 = s.domain;
            c2 = std::to_string(s.distinct_certs > 0 ? s.distinct_certs : s.cert_rows) + " certs (" + std::to_string(s.cert_rows) + " rows)";
            c3 = s.first_seen_ms > 0 ? format_utc_date(s.first_seen_ms / 1000) : "-";
            c4 = s.max_not_after_unix > 0 ? format_utc_date(s.max_not_after_unix) : "-";
        } else {
            const auto& rr = st.reg_rows[static_cast<size_t>(idx)];
            c1 = rr.col1;
            c2 = rr.col2;
            c3 = rr.col3;
            c4 = rr.col4;
        }

        std::string line = " " + pad_col(c1, w1) + " " + pad_col(c2, w2) + " " + pad_col(c3, w3) + " " + pad_col(c4, w4);
        if (idx == st.cursor && !st.input_focused) {
            out.append("\x1b[1;30;47m").append(pad_col(line, static_cast<size_t>(cols))).append("\x1b[0m\x1b[K\r\n");
        } else if (idx == st.cursor) {
            out.append("\x1b[4m").append(pad_col(line, static_cast<size_t>(cols))).append("\x1b[0m\x1b[K\r\n");
        } else {
            out.append(trunc_plain(line, static_cast<size_t>(cols))).append("\x1b[K\r\n");
        }
    }

    out.append("\x1b[2m").append(repeat_utf8("─", cols)).append("\x1b[0m\x1b[K\r\n");
    out.append(" \x1b[32m").append(trunc_plain(st.status_msg, static_cast<size_t>(std::max(10, cols - 2)))).append("\x1b[0m\x1b[K\r\n");
    std::string help = (st.tab == 1)
        ? " [/]Search  [Enter]Inspect Cert  [f]Filters  [v]Valid  [c]CA/Leaf  [d]Dedup  [e]Export JSON  [Tab/1-4]View  [q]Quit "
        : ((st.tab == 2)
            ? " [/]Domain  [Enter]Query Certs  [f]Filters  [v]Valid  [w]Export TXT  [Tab/1-4]View  [q]Quit "
            : " [/]Filter Registry  [Enter]Apply Issuer Filter  [Tab/1-4]View  [q]Quit ");
    out.append("\x1b[7m").append(pad_col(help, static_cast<size_t>(cols))).append("\x1b[0m");

    std::fwrite(out.data(), 1, out.size(), stdout);
    std::fflush(stdout);
}

struct ScopedProgressGuard {
    explicit ScopedProgressGuard(TuiState& st) : st_(st) {
        st_.busy = true;
        st_.live_prog = LookupProgress{};
        Engine::instance().set_progress_callback([&st](const LookupProgress& p) {
            st.live_prog = p;
            render_tui(st);
        });
    }
    ~ScopedProgressGuard() {
        Engine::instance().set_progress_callback(nullptr);
        st_.busy = false;
    }
    TuiState& st_;
};

void exec_active_query(TuiState& st) {
    if (st.tab == 3) {
        rebuild_registry_rows(st);
        st.cursor = 0;
        st.scroll = 0;
        st.status_msg = "Showing " + std::to_string(st.reg_rows.size()) + " registry entries.";
        return;
    }
    std::string q = trim_sv(st.query);
    if (q.empty()) {
        st.input_focused = true;
        st.status_msg = "Enter a query and press Enter.";
        return;
    }

    st.cursor = 0;
    st.scroll = 0;
    SearchOptions opts = st.filters.to_search_options(200);

    if (st.tab == 1) {
        st.status_msg = "Querying " + q + " ...";
        ScopedProgressGuard pg(st);
        render_tui(st);
        st.search_res = Engine::instance().auto_search(q, opts);
        if (!st.search_res.ok) {
            st.status_msg = "Error: " + st.search_res.error;
        } else {
            st.last_meta = st.search_res.meta;
            st.has_last_meta = true;
            char buf[320];
            std::snprintf(buf, sizeof(buf),
                          "OK: %zu certificates | %s | RGs %d/%d (%d pruned) | %lld reqs (%s) | %.1f ms",
                          st.search_res.certs.size(),
                          st.search_res.detected_type.c_str(),
                          st.search_res.meta.scanned_row_groups,
                          st.search_res.meta.total_row_groups,
                          st.search_res.meta.pruned_row_groups,
                          static_cast<long long>(st.search_res.meta.range_requests),
                          human_bytes(st.search_res.meta.range_bytes).c_str(),
                          st.search_res.meta.elapsed_ms);
            st.status_msg = buf;
        }
    } else if (st.tab == 2) {
        st.status_msg = "Enumerating subdomains for " + q + " ...";
        ScopedProgressGuard pg(st);
        render_tui(st);
        st.sub_res.clear();
        opts.with_stats = true;
        opts.limit = 1000;
        QueryMeta qm;
        std::string err;
        if (!Engine::instance().enumerate_subdomains(q, opts, st.sub_res, qm, err)) {
            st.status_msg = "Error: " + err;
        } else {
            qm.detected_type = "Subdomains";
            st.last_meta = qm;
            st.has_last_meta = true;
            char buf[320];
            std::snprintf(buf, sizeof(buf),
                          "OK: %zu subdomains | %s | RGs %d/%d (%d pruned) | %lld reqs (%s) | %.1f ms",
                          st.sub_res.size(),
                          qm.target_path.c_str(),
                          qm.scanned_row_groups,
                          qm.total_row_groups,
                          qm.pruned_row_groups,
                          static_cast<long long>(qm.range_requests),
                          human_bytes(qm.range_bytes).c_str(),
                          qm.elapsed_ms);
            st.status_msg = buf;
        }
    }
}

void open_cert_inspector(TuiState& st, std::string_view dom, std::string_view sha) {
    if (dom.empty() && sha.empty()) {
        st.status_msg = "Selected row has no certificate identifier.";
        return;
    }
    st.status_msg = "Loading full 49-column certificate & SANs (" + std::string(sha.substr(0, std::min<size_t>(16, sha.size()))) + ") ...";
    QueryMeta qm;
    std::string err;
    CertificateDetail det;
    bool ok = false;
    {
        ScopedProgressGuard pg(st);
        render_tui(st);
        ok = Engine::instance().inspect_certificate(dom, sha, det, qm, err);
    }
    if (!ok) {
        st.status_msg = "Certificate inspect error: " + err;
        return;
    }
    st.cert_detail = std::move(det);
    st.has_detail = true;
    st.has_origin = false;
    st.cert_scroll = 0;
    st.full_scroll = 0;
    st.page = TuiPage::CERT_VISUAL;
    char buf[256];
    std::snprintf(buf, sizeof(buf), "Loaded %s | %zu DNS SANs | %zu CT sightings | %.1f ms",
                  st.cert_detail.cert.cert_sha256.substr(0, 16).c_str(),
                  st.cert_detail.all_domains.size(),
                  st.cert_detail.cert.ct_sightings.size(),
                  qm.elapsed_ms);
    st.status_msg = buf;
}

void fetch_origin_in_tui(TuiState& st) {
    if (!st.has_detail) return;
    st.status_msg = "Fetching raw DER/PEM & issuer chain from upstream CT log origin ...";
    std::string err;
    OriginFetchResult orig;
    bool ok = false;
    {
        ScopedProgressGuard pg(st);
        render_tui(st);
        ok = Engine::instance().fetch_origin_certificate(st.cert_detail, -1, orig, err);
    }
    if (!ok) {
        st.status_msg = "CT Origin fetch failed: " + err;
        return;
    }
    st.origin_res = std::move(orig);
    st.has_origin = true;
    char buf[256];
    std::snprintf(buf, sizeof(buf), "CT Origin OK: %s %s (%s, leaf #%lld) | %d B DER | SHA-256 %s | %.0f ms",
                  st.origin_res.log_operator.c_str(),
                  st.origin_res.log_name.c_str(),
                  st.origin_res.log_protocol.c_str(),
                  static_cast<long long>(st.origin_res.leaf_index),
                  st.origin_res.der_size_bytes,
                  st.origin_res.sha256_verified ? "VERIFIED" : "MISMATCH",
                  st.origin_res.elapsed_ms);
    st.status_msg = buf;
}

void save_cert_artifact(TuiState& st) {
    if (!st.has_detail) return;
    if (st.has_origin && !st.origin_res.cert_pem.empty()) {
        std::string fn = "cert_" + to_lower_ascii(st.origin_res.cert_sha256.substr(0, 16)) + ".pem";
        std::string full_pem = st.origin_res.cert_pem;
        for (const auto& cp : st.origin_res.chain_pem) full_pem += cp;
        if (write_file_atomic(fn, full_pem, false)) {
            st.status_msg = "Saved PEM chain -> " + fn;
        } else {
            st.status_msg = "Failed to write " + fn;
        }
        return;
    }
    JsonWriter jw;
    write_cert_detail_json(jw, st.cert_detail);
    std::string fn = "cert_" + to_lower_ascii(st.cert_detail.cert.cert_sha256.substr(0, 16)) + ".json";
    if (write_file_atomic(fn, jw.buf + "\n", false)) {
        st.status_msg = "Saved 49-column JSON -> " + fn + " (press [o] first to save raw PEM)";
    } else {
        st.status_msg = "Failed to write " + fn;
    }
}

} // namespace

int run_tui(std::string_view initial_query) {
    if (!is_interactive_tty()) {
        std::fprintf(stderr, "Interactive TUI requires an interactive TTY terminal.\n");
        return 1;
    }

    TermGuard tg;
    if (!tg.ok) {
        std::fprintf(stderr, "Failed to initialize raw terminal mode.\n");
        return 1;
    }

    TuiState st;
    rebuild_registry_rows(st);
    st.mcp_agents = list_mcp_agents();

    if (!trim_sv(initial_query).empty()) {
        st.query = trim_sv(initial_query);
        st.input_focused = false;
        exec_active_query(st);
    }

    while (true) {
        render_tui(st);

        int cols = 100, rows = 30;
        get_term_size(cols, rows);
        int page_step = std::max(5, (rows - 8) / 2);

        std::string ch_utf8;
        int k = read_key(ch_utf8);
        if (k == -1) break;
        if (k == K_NONE) continue;

        /* --- Page: Full Raw 49-Col Certificate View --- */
        if (st.page == TuiPage::CERT_FULL_RAW) {
            if (k == K_ESC || k == K_BACKSPACE || k == 'b' || k == 'B') st.page = TuiPage::CERT_VISUAL;
            else if (k == 'q' || k == 'Q') break;
            else if (k == K_UP || k == 'k') { if (st.full_scroll > 0) st.full_scroll--; }
            else if (k == K_DOWN || k == 'j') st.full_scroll++;
            else if (k == K_PGUP || k == K_CTRL_U) st.full_scroll = std::max(0, st.full_scroll - page_step);
            else if (k == K_PGDN || k == K_CTRL_D || k == ' ') st.full_scroll += page_step;
            else if (k == K_HOME || k == 'g') st.full_scroll = 0;
            else if (k == 'o' || k == 'O') fetch_origin_in_tui(st);
            else if (k == 'w' || k == 'W') save_cert_artifact(st);
            continue;
        }

        /* --- Page: Visual Certificate View --- */
        if (st.page == TuiPage::CERT_VISUAL) {
            if (k == K_ESC || k == K_BACKSPACE || k == 'b' || k == 'B') {
                st.page = TuiPage::MAIN_TABS;
                st.status_msg = "Returned to results.";
            } else if (k == 'q' || k == 'Q') break;
            else if (k == K_UP || k == 'k') { if (st.cert_scroll > 0) st.cert_scroll--; }
            else if (k == K_DOWN || k == 'j') st.cert_scroll++;
            else if (k == K_PGUP || k == K_CTRL_U) st.cert_scroll = std::max(0, st.cert_scroll - page_step);
            else if (k == K_PGDN || k == K_CTRL_D || k == ' ') st.cert_scroll += page_step;
            else if (k == K_HOME || k == 'g') st.cert_scroll = 0;
            else if (k == 'x' || k == 'X') {
                st.full_scroll = 0;
                st.page = TuiPage::CERT_FULL_RAW;
            } else if (k == 'o' || k == 'O') {
                fetch_origin_in_tui(st);
            } else if (k == 'w' || k == 'W') {
                save_cert_artifact(st);
            } else if (k == 'p' || k == 'P') {
                std::string tsha = !st.cert_detail.paired_final_sha256.empty()
                    ? st.cert_detail.paired_final_sha256
                    : st.cert_detail.paired_precert_sha256;
                if (tsha.empty()) {
                    st.status_msg = "No paired Final/Precertificate found for this serial.";
                } else {
                    std::string dom = !st.cert_detail.paired_domain.empty()
                        ? st.cert_detail.paired_domain
                        : st.cert_detail.primary_domain;
                    open_cert_inspector(st, dom, tsha);
                }
            }
            continue;
        }

        /* --- Page: Advanced Filter Modal --- */
        if (st.page == TuiPage::FILTER_MODAL) {
            auto text_field_ptr = [&]() -> std::string* {
                if (st.filter_cursor == 7) return &st.filters.issuer;
                if (st.filter_cursor == 8) return &st.filters.country;
                if (st.filter_cursor == 9) return &st.filters.grep;
                if (st.filter_cursor == 10) return &st.filters.since;
                if (st.filter_cursor == 11) return &st.filters.until;
                return nullptr;
            };
            if (st.filter_editing_text) {
                std::string* ptr = text_field_ptr();
                if (!ptr || k == K_ESC || k == K_ENTER) {
                    st.filter_editing_text = false;
                } else if (k == K_BACKSPACE) {
                    pop_utf8_char(*ptr);
                } else if (k == K_CTRL_U) {
                    ptr->clear();
                } else if (!ch_utf8.empty() && static_cast<unsigned char>(ch_utf8[0]) >= 32) {
                    ptr->append(ch_utf8);
                }
                continue;
            }
            if (k == K_ESC || k == 'f' || k == 'F') {
                st.page = TuiPage::MAIN_TABS;
                if (!trim_sv(st.query).empty()) exec_active_query(st);
            } else if (k == 'q' || k == 'Q') {
                st.page = TuiPage::MAIN_TABS;
            } else if (k == K_UP || k == 'k') {
                st.filter_cursor = (st.filter_cursor + 13) % 14;
            } else if (k == K_DOWN || k == 'j') {
                st.filter_cursor = (st.filter_cursor + 1) % 14;
            } else if (k == K_CTRL_U) {
                if (std::string* ptr = text_field_ptr()) ptr->clear();
            } else if (k == K_ENTER || k == ' ') {
                switch (st.filter_cursor) {
                    case 0: st.filters.deduplicate = !st.filters.deduplicate; break;
                    case 1: st.filters.validity_idx = (st.filters.validity_idx + 1) % 3; break;
                    case 2: st.filters.type_idx = (st.filters.type_idx + 1) % 3; break;
                    case 3: st.filters.role_idx = (st.filters.role_idx + 1) % 3; break;
                    case 4: st.filters.level_idx = (st.filters.level_idx + 1) % 4; break;
                    case 5: st.filters.alg_idx = (st.filters.alg_idx + 1) % 4; break;
                    case 6: st.filters.exact_only = !st.filters.exact_only; break;
                    case 7: case 8: case 9: case 10: case 11:
                        st.filter_editing_text = true;
                        break;
                    case 12:
                        st.filters = FilterModalState{};
                        st.status_msg = "Filters reset to defaults.";
                        break;
                    case 13:
                        st.page = TuiPage::MAIN_TABS;
                        if (!trim_sv(st.query).empty()) exec_active_query(st);
                        break;
                }
            }
            continue;
        }

        /* --- Tab 4: Settings & MCP Manager --- */
        if (st.tab == 4) {
            if (st.token_editing) {
                if (k == K_ESC) {
                    st.token_editing = false;
                    st.token_buf.clear();
                    st.status_msg = "Token update cancelled.";
                } else if (k == K_ENTER) {
                    std::string tok = trim_sv(st.token_buf);
                    st.token_editing = false;
                    st.token_buf.clear();
                    if (save_hf_token_config(tok) == 0) {
                        st.status_msg = tok.empty() ? "HF Token cleared from ~/.ctq/config.json" : "HF Token saved to ~/.ctq/config.json";
                    } else {
                        st.status_msg = "Failed to write ~/.ctq/config.json";
                    }
                } else if (k == K_BACKSPACE) {
                    pop_utf8_char(st.token_buf);
                } else if (k == K_CTRL_U) {
                    st.token_buf.clear();
                } else if (!ch_utf8.empty() && static_cast<unsigned char>(ch_utf8[0]) >= 32) {
                    st.token_buf.append(ch_utf8);
                }
                continue;
            }

            if (k == 'q' || k == 'Q') break;
            if (k >= '1' && k <= '4') { st.tab = k - '0'; st.input_focused = (st.tab <= 3 && st.query.empty()); continue; }
            if (k == K_TAB) { st.tab = (st.tab % 4) + 1; st.input_focused = (st.tab <= 3 && st.query.empty()); continue; }
            if (k == K_UP || k == 'k') {
                if (st.mcp_cursor > 0) st.mcp_cursor--;
            } else if (k == K_DOWN || k == 'j') {
                if (st.mcp_cursor + 1 < static_cast<int>(st.mcp_agents.size())) st.mcp_cursor++;
            } else if (k == 't' || k == 'T') {
                st.token_editing = true;
                st.token_buf.clear();
            } else if (k == 'c' || k == 'C') {
                Engine::instance().clear_caches();
                st.status_msg = "Cleared Parquet footer cache in " + get_ctq_cache_dir();
            } else if (k == 'h' || k == 'H') {
                bool ok = open_url_in_browser(kHFMainDatasetPage);
                st.status_msg = ok ? ("Opened " + std::string(kHFMainDatasetPage)) : std::string(kHFMainDatasetPage);
            } else if (k == 'a' || k == 'A') {
                auto items = install_mcp_agents("detected", "");
                st.mcp_agents = list_mcp_agents();
                if (items.empty()) st.status_msg = "No detected agent folders found; select an agent and press Enter to create & install.";
                else st.status_msg = "Installed ctq MCP into " + std::to_string(items.size()) + " detected agent(s).";
            } else if (k == K_ENTER) {
                if (st.mcp_cursor >= 0 && st.mcp_cursor < static_cast<int>(st.mcp_agents.size())) {
                    const auto cur = st.mcp_agents[static_cast<size_t>(st.mcp_cursor)];
                    if (cur.installed) {
                        auto res = uninstall_mcp_agents(cur.id);
                        st.mcp_agents = list_mcp_agents();
                        st.status_msg = (!res.empty() && res[0].ok)
                            ? ("Removed ctq MCP from " + cur.display_name)
                            : ("Failed to update " + cur.config_path);
                    } else {
                        auto res = install_mcp_agents(cur.id, "");
                        st.mcp_agents = list_mcp_agents();
                        st.status_msg = (!res.empty() && res[0].ok)
                            ? ("Installed ctq MCP into " + cur.display_name + " (" + cur.config_path + ")")
                            : ("Failed: " + (!res.empty() ? res[0].message : "error"));
                    }
                }
            }
            continue;
        }

        /* --- Tabs 1..3: Focused Query Input Handling --- */
        if (st.input_focused) {
            if (k == K_ESC) {
                st.input_focused = false;
            } else if (k == K_ENTER) {
                st.input_focused = false;
                exec_active_query(st);
            } else if (k == K_TAB) {
                st.tab = (st.tab % 4) + 1;
                if (st.tab == 4) {
                    st.input_focused = false;
                    st.mcp_agents = list_mcp_agents();
                } else if (st.tab == 3) {
                    rebuild_registry_rows(st);
                }
            } else if (k == K_UP || k == K_DOWN) {
                st.input_focused = false;
            } else if (k == K_BACKSPACE) {
                pop_utf8_char(st.query);
                if (st.tab == 3) rebuild_registry_rows(st);
            } else if (k == K_CTRL_U) {
                st.query.clear();
                if (st.tab == 3) rebuild_registry_rows(st);
            } else if (!ch_utf8.empty() && static_cast<unsigned char>(ch_utf8[0]) >= 32) {
                st.query.append(ch_utf8);
                if (st.tab == 3) rebuild_registry_rows(st);
            }
            continue;
        }

        /* --- Tabs 1..3: Result List & Shortcuts --- */
        int list_len = (st.tab == 1)
            ? static_cast<int>(st.search_res.certs.size())
            : ((st.tab == 2) ? static_cast<int>(st.sub_res.size()) : static_cast<int>(st.reg_rows.size()));

        if (k == 'q' || k == 'Q') break;
        if (k >= '1' && k <= '4') {
            st.tab = k - '0';
            st.cursor = 0;
            st.scroll = 0;
            if (st.tab == 4) st.mcp_agents = list_mcp_agents();
            else if (st.tab == 3) rebuild_registry_rows(st);
            else if (!trim_sv(st.query).empty() && ((st.tab == 1 && st.search_res.certs.empty()) || (st.tab == 2 && st.sub_res.empty()))) {
                exec_active_query(st);
            }
            continue;
        }
        if (k == K_TAB) {
            st.tab = (st.tab % 4) + 1;
            st.cursor = 0;
            st.scroll = 0;
            if (st.tab == 4) st.mcp_agents = list_mcp_agents();
            else if (st.tab == 3) rebuild_registry_rows(st);
            continue;
        }
        if (k == '/' || k == 'i') {
            st.input_focused = true;
            continue;
        }
        if (k == 'f' || k == 'F') {
            st.page = TuiPage::FILTER_MODAL;
            st.filter_editing_text = false;
            continue;
        }
        if (k == K_UP || k == 'k') {
            if (st.cursor > 0) st.cursor--;
        } else if (k == K_DOWN || k == 'j') {
            if (st.cursor + 1 < list_len) st.cursor++;
        } else if (k == K_PGUP || k == K_CTRL_U) {
            st.cursor = std::max(0, st.cursor - page_step);
        } else if (k == K_PGDN || k == K_CTRL_D) {
            if (list_len > 0) st.cursor = std::min(list_len - 1, st.cursor + page_step);
        } else if (k == K_HOME || k == 'g') {
            st.cursor = 0;
        } else if (k == K_END || k == 'G') {
            if (list_len > 0) st.cursor = list_len - 1;
        } else if (k == 'r' || k == 'R') {
            exec_active_query(st);
        } else if (k == 'v') {
            st.filters.validity_idx = (st.filters.validity_idx + 1) % 3;
            if (!trim_sv(st.query).empty()) exec_active_query(st);
        } else if (k == 'c') {
            st.filters.role_idx = (st.filters.role_idx + 1) % 3;
            if (!trim_sv(st.query).empty()) exec_active_query(st);
        } else if (k == 'd') {
            st.filters.deduplicate = !st.filters.deduplicate;
            if (!trim_sv(st.query).empty()) exec_active_query(st);
        } else if (st.tab == 1 && k == 'e') {
            if (!st.search_res.certs.empty()) {
                JsonWriter jw;
                jw.begin_arr();
                for (const auto& c : st.search_res.certs) write_cert_record_json(jw, c);
                jw.end_arr();
                std::string fn = "ctq_export_" + std::to_string(now_unix_sec()) + ".json";
                if (write_file_atomic(fn, jw.buf + "\n", false)) {
                    st.status_msg = "Exported " + std::to_string(st.search_res.certs.size()) + " records -> " + fn;
                }
            }
        } else if (st.tab == 2 && k == 'w') {
            if (!st.sub_res.empty()) {
                std::string fn = clean_domain(st.query) + "-subdomains.txt";
                std::string body;
                for (const auto& s : st.sub_res) body += s.domain + "\n";
                if (write_file_atomic(fn, body, false)) {
                    st.status_msg = "Exported " + std::to_string(st.sub_res.size()) + " subdomains -> " + fn;
                }
            }
        } else if (k == K_ENTER) {
            if (list_len == 0) {
                st.input_focused = true;
                continue;
            }
            if (st.tab == 1 && st.cursor >= 0 && st.cursor < list_len) {
                const auto& sel = st.search_res.certs[static_cast<size_t>(st.cursor)];
                open_cert_inspector(st, sel.domain, sel.cert_sha256);
            } else if (st.tab == 2 && st.cursor >= 0 && st.cursor < list_len) {
                st.query = st.sub_res[static_cast<size_t>(st.cursor)].domain;
                st.filters.exact_only = true;
                st.tab = 1;
                exec_active_query(st);
            } else if (st.tab == 3 && st.cursor >= 0 && st.cursor < list_len) {
                const auto& rr = st.reg_rows[static_cast<size_t>(st.cursor)];
                if (rr.is_ca) {
                    st.filters.issuer = rr.copy_val;
                    st.tab = 1;
                    st.query.clear();
                    st.input_focused = true;
                    st.status_msg = "Applied Issuer filter: " + rr.copy_val;
                } else {
                    st.status_msg = rr.col1 + " -> " + rr.copy_val;
                }
            }
        }
    }
    return 0;
}

} // namespace ctq
