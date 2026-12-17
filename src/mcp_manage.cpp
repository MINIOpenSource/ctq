#include "mcp_manage.hpp"
#include "../include/ctq.h"
#include "common.hpp"
#include "mbedtls/sha256.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <sys/stat.h>
  #include <unistd.h>
#endif

namespace ctq {

namespace {

#if defined(_WIN32)
constexpr char kSep = '\\';
#else
constexpr char kSep = '/';
#endif

std::string join_path(std::string_view a, std::string_view b) {
    if (a.empty()) return std::string(b);
    std::string out(a);
    if (out.back() != '/' && out.back() != '\\') out.push_back(kSep);
    for (char c : b) {
        if (c == '/' || c == '\\') out.push_back(kSep);
        else out.push_back(c);
    }
    return out;
}

std::string parent_dir_of(std::string_view p) {
    size_t pos = p.find_last_of("/\\");
    if (pos == std::string_view::npos) return {};
    return std::string(p.substr(0, pos));
}

std::string get_os_config_root() {
#if defined(_WIN32)
    const char* appdata = std::getenv("APPDATA");
    if (appdata && *appdata) return std::string(appdata);
    return join_path(get_user_home_dir(), "AppData\\Roaming");
#elif defined(__APPLE__)
    return join_path(get_user_home_dir(), "Library/Application Support");
#else
    const char* xdg = std::getenv("XDG_CONFIG_HOME");
    if (xdg && *xdg) return std::string(xdg);
    return join_path(get_user_home_dir(), ".config");
#endif
}

std::string get_dot_config_root() {
    const char* xdg = std::getenv("XDG_CONFIG_HOME");
    if (xdg && *xdg) return std::string(xdg);
    return join_path(get_user_home_dir(), ".config");
}

enum class AgentSchema {
    MCP_SERVERS_STD,      /* {"mcpServers": {"ctq": {"command": bin, "args": ["mcp"]}}} */
    MCP_SERVERS_STDIO,    /* {"mcpServers": {"ctq": {"type": "stdio", "command": bin, "args": ["mcp"]}}} */
    MCP_SERVERS_CLINE,    /* {"mcpServers": {"ctq": {"command": bin, "args": ["mcp"], "disabled": false}}} */
    VSCODE_SERVERS,       /* {"servers": {"ctq": {"type": "stdio", "command": bin, "args": ["mcp"]}}} */
    ZED_CONTEXT_SERVERS,  /* {"context_servers": {"ctq": {"command": {"path": bin, "args": ["mcp"]}}}} */
    OPENCODE_MCP,         /* {"mcp": {"ctq": {"type": "local", "command": [bin, "mcp"], "enabled": true}}} */
    CODEX_TOML            /* [mcp_servers.ctq]\ncommand = "..."\nargs = ["mcp"]\n */
};

struct AgentSpec {
    const char* id;
    const char* display_name;
    std::string config_path;
    std::string detect_path;
    AgentSchema schema;
};

std::vector<AgentSpec> build_agent_specs() {
    const std::string home = get_user_home_dir();
    const std::string os_cfg = get_os_config_root();
    const std::string dot_cfg = get_dot_config_root();

    std::vector<AgentSpec> out;
    out.reserve(12);

    out.push_back({
        "claude-desktop",
        "Claude Desktop",
        join_path(os_cfg, "Claude/claude_desktop_config.json"),
        join_path(os_cfg, "Claude"),
        AgentSchema::MCP_SERVERS_STD
    });

    out.push_back({
        "claude-code",
        "Claude Code",
        join_path(home, ".claude.json"),
        join_path(home, ".claude"),
        AgentSchema::MCP_SERVERS_STDIO
    });

    out.push_back({
        "cursor",
        "Cursor",
        join_path(home, ".cursor/mcp.json"),
        join_path(home, ".cursor"),
        AgentSchema::MCP_SERVERS_STD
    });

    out.push_back({
        "windsurf",
        "Windsurf",
        join_path(home, ".codeium/windsurf/mcp_config.json"),
        join_path(home, ".codeium/windsurf"),
        AgentSchema::MCP_SERVERS_STD
    });

    out.push_back({
        "vscode",
        "VS Code",
        join_path(os_cfg, "Code/User/mcp.json"),
        join_path(os_cfg, "Code/User"),
        AgentSchema::VSCODE_SERVERS
    });

    out.push_back({
        "cline",
        "Cline",
        join_path(os_cfg, "Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"),
        join_path(os_cfg, "Code/User/globalStorage/saoudrizwan.claude-dev"),
        AgentSchema::MCP_SERVERS_CLINE
    });

    out.push_back({
        "roo-code",
        "Roo Code",
        join_path(os_cfg, "Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json"),
        join_path(os_cfg, "Code/User/globalStorage/rooveterinaryinc.roo-cline"),
        AgentSchema::MCP_SERVERS_CLINE
    });

    out.push_back({
        "antigravity",
        "Antigravity",
        join_path(home, ".gemini/config/mcp_config.json"),
        join_path(home, ".gemini/config"),
        AgentSchema::MCP_SERVERS_STD
    });

    out.push_back({
        "gemini",
        "Gemini CLI",
        join_path(home, ".gemini/settings.json"),
        join_path(home, ".gemini/settings.json"),
        AgentSchema::MCP_SERVERS_STD
    });

    out.push_back({
        "codex",
        "Codex CLI",
        join_path(home, ".codex/config.toml"),
        join_path(home, ".codex"),
        AgentSchema::CODEX_TOML
    });

#if defined(_WIN32)
    std::string zed_cfg = join_path(os_cfg, "Zed/settings.json");
    std::string zed_det = join_path(os_cfg, "Zed");
#else
    std::string zed_cfg = join_path(dot_cfg, "zed/settings.json");
    std::string zed_det = join_path(dot_cfg, "zed");
#endif
    out.push_back({
        "zed",
        "Zed",
        zed_cfg,
        zed_det,
        AgentSchema::ZED_CONTEXT_SERVERS
    });

    out.push_back({
        "opencode",
        "OpenCode",
        join_path(dot_cfg, "opencode/opencode.json"),
        join_path(dot_cfg, "opencode"),
        AgentSchema::OPENCODE_MCP
    });

    out.push_back({
        "trae",
        "Trae",
        join_path(os_cfg, "Trae/User/mcp.json"),
        join_path(os_cfg, "Trae/User"),
        AgentSchema::MCP_SERVERS_STD
    });

    return out;
}

/* Strip JSONC line/block comments and trailing commas for editor settings files (e.g. Zed / VS Code) */
std::string strip_jsonc_for_editor_config(std::string_view src) {
    std::string tmp;
    tmp.reserve(src.size());
    bool in_str = false;
    bool esc = false;
    for (size_t i = 0; i < src.size(); ++i) {
        char c = src[i];
        if (in_str) {
            tmp.push_back(c);
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') {
            in_str = true;
            tmp.push_back(c);
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            i += 2;
            while (i < src.size() && src[i] != '\n') ++i;
            if (i < src.size()) tmp.push_back('\n');
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < src.size() && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            ++i;
        } else {
            tmp.push_back(c);
        }
    }
    /* Second pass: remove trailing commas before } or ] outside strings */
    std::string out;
    out.reserve(tmp.size());
    in_str = false;
    esc = false;
    for (size_t i = 0; i < tmp.size(); ++i) {
        char c = tmp[i];
        if (in_str) {
            out.push_back(c);
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') {
            in_str = true;
            out.push_back(c);
            continue;
        }
        if (c == ',') {
            size_t j = i + 1;
            while (j < tmp.size() && (tmp[j] == ' ' || tmp[j] == '\t' || tmp[j] == '\r' || tmp[j] == '\n')) ++j;
            if (j < tmp.size() && (tmp[j] == '}' || tmp[j] == ']')) {
                continue;
            }
        }
        out.push_back(c);
    }
    return out;
}

bool load_json_config_file(const std::string& path, JsonVal& root_out, std::string& err) {
    if (!path_exists(path)) {
        root_out = JsonVal::make_obj();
        return true;
    }
    std::string raw;
    if (!read_file_bounded(path, 4 * 1024 * 1024, raw)) {
        err = "Failed to read config file";
        return false;
    }
    /* Strip UTF-8 BOM if present */
    std::string_view sv = raw;
    if (sv.size() >= 3 &&
        static_cast<unsigned char>(sv[0]) == 0xEF &&
        static_cast<unsigned char>(sv[1]) == 0xBB &&
        static_cast<unsigned char>(sv[2]) == 0xBF) {
        sv.remove_prefix(3);
    }
    if (trim_sv(sv).empty()) {
        root_out = JsonVal::make_obj();
        return true;
    }
    if (parse_json(sv, root_out)) {
        if (root_out.type != JsonVal::OBJ) {
            err = "Root JSON value is not an object";
            return false;
        }
        return true;
    }
    std::string stripped = strip_jsonc_for_editor_config(sv);
    if (parse_json(stripped, root_out) && root_out.type == JsonVal::OBJ) {
        return true;
    }
    err = "Invalid JSON in existing config file";
    return false;
}

const char* root_container_key(AgentSchema s) {
    switch (s) {
        case AgentSchema::VSCODE_SERVERS: return "servers";
        case AgentSchema::ZED_CONTEXT_SERVERS: return "context_servers";
        case AgentSchema::OPENCODE_MCP: return "mcp";
        default: return "mcpServers";
    }
}

JsonVal make_ctq_entry_json(AgentSchema s, std::string_view bin_path) {
    JsonVal entry = JsonVal::make_obj();
    if (s == AgentSchema::ZED_CONTEXT_SERVERS) {
        JsonVal cmd = JsonVal::make_obj();
        cmd.set_key("path", JsonVal::make_str(bin_path));
        JsonVal args = JsonVal::make_arr();
        args.arr.push_back(JsonVal::make_str("mcp"));
        cmd.set_key("args", std::move(args));
        entry.set_key("command", std::move(cmd));
        return entry;
    }
    if (s == AgentSchema::OPENCODE_MCP) {
        entry.set_key("type", JsonVal::make_str("local"));
        JsonVal cmd = JsonVal::make_arr();
        cmd.arr.push_back(JsonVal::make_str(bin_path));
        cmd.arr.push_back(JsonVal::make_str("mcp"));
        entry.set_key("command", std::move(cmd));
        entry.set_key("enabled", JsonVal::make_bool(true));
        return entry;
    }
    if (s == AgentSchema::MCP_SERVERS_STDIO || s == AgentSchema::VSCODE_SERVERS) {
        entry.set_key("type", JsonVal::make_str("stdio"));
    }
    entry.set_key("command", JsonVal::make_str(bin_path));
    JsonVal args = JsonVal::make_arr();
    args.arr.push_back(JsonVal::make_str("mcp"));
    entry.set_key("args", std::move(args));
    if (s == AgentSchema::MCP_SERVERS_CLINE) {
        entry.set_key("disabled", JsonVal::make_bool(false));
    }
    return entry;
}

/* Parse/update [mcp_servers.ctq] in Codex TOML config */
bool inspect_codex_toml(const std::string& path, std::string& cmd_out) {
    cmd_out.clear();
    if (!path_exists(path)) return false;
    std::string raw;
    if (!read_file_bounded(path, 2 * 1024 * 1024, raw)) return false;

    bool in_ctq_sec = false;
    bool found_sec = false;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        std::string line = trim_sv((nl == std::string::npos) ? std::string_view(raw).substr(pos)
                                                             : std::string_view(raw).substr(pos, nl - pos));
        if (!line.empty() && line.front() == '[' && line.back() == ']') {
            std::string sec = trim_sv(std::string_view(line).substr(1, line.size() - 2));
            in_ctq_sec = (sec == "mcp_servers.ctq");
            if (in_ctq_sec) found_sec = true;
        } else if (in_ctq_sec) {
            size_t eq = line.find('=');
            if (eq != std::string::npos && trim_sv(std::string_view(line).substr(0, eq)) == "command") {
                std::string val = trim_sv(std::string_view(line).substr(eq + 1));
                if (val.size() >= 2 && (val.front() == '"' || val.front() == '\'') && val.back() == val.front()) {
                    cmd_out = val.substr(1, val.size() - 2);
                } else {
                    cmd_out = val;
                }
            }
        }
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return found_sec;
}

std::string strip_codex_ctq_section(std::string_view raw, bool& removed_out) {
    removed_out = false;
    std::string out;
    out.reserve(raw.size());
    bool skip_sec = false;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        std::string_view line_full = (nl == std::string::npos) ? raw.substr(pos) : raw.substr(pos, nl - pos + 1);
        std::string trimmed = trim_sv(line_full);
        if (!trimmed.empty() && trimmed.front() == '[' && trimmed.back() == ']') {
            std::string sec = trim_sv(std::string_view(trimmed).substr(1, trimmed.size() - 2));
            if (sec == "mcp_servers.ctq" || sec.rfind("mcp_servers.ctq.", 0) == 0) {
                skip_sec = true;
                removed_out = true;
            } else {
                skip_sec = false;
            }
        }
        if (!skip_sec) out.append(line_full);
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    while (out.size() >= 2 && out[out.size() - 1] == '\n' && out[out.size() - 2] == '\n') {
        out.pop_back();
    }
    return out;
}

std::string toml_escape_str(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\\') out.append("\\\\");
        else if (c == '"') out.append("\\\"");
        else out.push_back(c);
    }
    return out;
}

void inspect_one_agent(const AgentSpec& sp, McpAgentStatus& st) {
    st.id = sp.id;
    st.display_name = sp.display_name;
    st.config_path = sp.config_path;
    st.detected = path_exists(sp.config_path) || path_exists(sp.detect_path);
    st.installed = false;
    st.configured_command.clear();

    if (!path_exists(sp.config_path)) return;

    if (sp.schema == AgentSchema::CODEX_TOML) {
        st.installed = inspect_codex_toml(sp.config_path, st.configured_command);
        return;
    }

    JsonVal root;
    std::string err;
    if (!load_json_config_file(sp.config_path, root, err)) return;
    const JsonVal* container = root.get(root_container_key(sp.schema));
    if (!container || container->type != JsonVal::OBJ) return;
    const JsonVal* ctq_obj = container->get("ctq");
    if (!ctq_obj || ctq_obj->type != JsonVal::OBJ) return;

    st.installed = true;
    const JsonVal* cmd_v = ctq_obj->get("command");
    if (cmd_v) {
        if (cmd_v->type == JsonVal::STR) st.configured_command = cmd_v->str;
        else if (cmd_v->type == JsonVal::OBJ) st.configured_command = cmd_v->get_str("path");
        else if (cmd_v->type == JsonVal::ARR && !cmd_v->arr.empty() && cmd_v->arr[0].type == JsonVal::STR) {
            st.configured_command = cmd_v->arr[0].str;
        }
    }
}

std::vector<std::string> split_csv_targets(std::string_view target) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < target.size()) {
        size_t c = target.find(',', pos);
        std::string item = to_lower_ascii(trim_sv((c == std::string_view::npos) ? target.substr(pos)
                                                                                 : target.substr(pos, c - pos)));
        if (!item.empty()) out.push_back(std::move(item));
        if (c == std::string_view::npos) break;
        pos = c + 1;
    }
    return out;
}

bool target_matches_spec(const std::vector<std::string>& wanted, const AgentSpec& sp, bool is_detected, bool is_installed, bool uninstall_mode) {
    if (wanted.empty()) {
        return uninstall_mode ? is_installed : is_detected;
    }
    for (const auto& w : wanted) {
        if (w == "all") return true;
        if (w == "detected" || w == "auto") return uninstall_mode ? is_installed : is_detected;
        if (w == sp.id) return true;
    }
    return false;
}

bool paths_refer_to_same_file(const std::string& a, const std::string& b) {
    if (a.empty() || b.empty()) return false;
#if defined(_WIN32)
    char fa[4096], fb[4096];
    DWORD na = GetFullPathNameA(a.c_str(), sizeof(fa), fa, nullptr);
    DWORD nb = GetFullPathNameA(b.c_str(), sizeof(fb), fb, nullptr);
    if (na > 0 && na < sizeof(fa) && nb > 0 && nb < sizeof(fb)) {
        return iequals(std::string_view(fa, na), std::string_view(fb, nb));
    }
    return iequals(a, b);
#else
    if (a == b) return true;
    struct stat sa{}, sb{};
    if (stat(a.c_str(), &sa) == 0 && stat(b.c_str(), &sb) == 0) {
        return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
    }
    return false;
#endif
}

bool compute_file_sha256(const std::string& path, uint64_t& size_out, uint8_t sha_out[32]) {
    size_out = 0;
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    unsigned char buf[65536];
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) {
        size_out += n;
        mbedtls_sha256_update(&ctx, buf, n);
    }
    bool io_err = std::ferror(f) != 0;
    std::fclose(f);
    if (io_err) {
        mbedtls_sha256_free(&ctx);
        return false;
    }
    mbedtls_sha256_finish(&ctx, sha_out);
    mbedtls_sha256_free(&ctx);
    return true;
}

bool files_have_same_content(const std::string& a, const std::string& b) {
    uint64_t sz_a = 0, sz_b = 0;
    uint8_t ha[32], hb[32];
    if (!compute_file_sha256(a, sz_a, ha)) return false;
    if (!compute_file_sha256(b, sz_b, hb)) return false;
    return sz_a == sz_b && std::memcmp(ha, hb, 32) == 0;
}

} // namespace

std::string get_default_mcp_bin_path() {
#if defined(_WIN32)
    return join_path(get_ctq_home_dir(), "bin\\ctq.exe");
#else
    return join_path(get_ctq_home_dir(), "bin/ctq");
#endif
}

bool stage_mcp_binary(std::string& out_bin_path, std::string& err) {
    std::string self_exe = get_self_exe_path();
    std::string dst = get_default_mcp_bin_path();
    std::string pdir = parent_dir_of(dst);
    if (!pdir.empty()) mkdir_p_path(pdir, false);

#if defined(_WIN32)
    /* Best-effort cleanup of any previous locked-binary backup */
    std::string old_bak = dst + ".old";
    if (path_exists(old_bak)) DeleteFileA(old_bak.c_str());
#endif

    if (self_exe.empty() || !path_exists(self_exe)) {
        if (path_exists(dst)) {
            out_bin_path = dst;
            return true;
        }
        err = "Unable to locate current ctq executable; pass --bin <path>";
        return false;
    }

    if (paths_refer_to_same_file(self_exe, dst)) {
        out_bin_path = dst;
        return true;
    }

    /* Check consistency with existing binary in ~ / %USERPROFILE%; skip replace if identical */
    if (path_exists(dst) && files_have_same_content(self_exe, dst)) {
        out_bin_path = dst;
        return true;
    }

    /* Inconsistent or missing: copy self_exe -> ~/ctq (%USERPROFILE%\ctq.exe) atomically */
    FILE* fin = std::fopen(self_exe.c_str(), "rb");
    if (!fin) {
        out_bin_path = self_exe;
        return true;
    }
    std::string tmp = dst + ".tmp." + std::to_string(static_cast<unsigned long long>(now_mono_us()));
    FILE* fout = std::fopen(tmp.c_str(), "wb");
    if (!fout) {
        std::fclose(fin);
        out_bin_path = self_exe;
        return true;
    }
    char buf[65536];
    bool copy_ok = true;
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), fin)) > 0) {
        if (std::fwrite(buf, 1, n, fout) != n) {
            copy_ok = false;
            break;
        }
    }
    if (std::ferror(fin)) copy_ok = false;
    std::fclose(fin);
    if (std::fflush(fout) != 0) copy_ok = false;
    std::fclose(fout);

    if (!copy_ok) {
        std::remove(tmp.c_str());
        out_bin_path = self_exe;
        return true;
    }

#if defined(_WIN32)
    if (!MoveFileExA(tmp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        /* If dst is locked by a running process on Windows, rename it aside first */
        bool swapped = false;
        if (MoveFileExA(dst.c_str(), old_bak.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            if (MoveFileExA(tmp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                swapped = true;
            } else {
                MoveFileExA(old_bak.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING);
            }
        }
        if (!swapped) {
            std::remove(tmp.c_str());
            out_bin_path = path_exists(dst) ? dst : self_exe;
            return true;
        }
    }
#else
    chmod(tmp.c_str(), 0755);
    if (std::rename(tmp.c_str(), dst.c_str()) != 0) {
        std::remove(tmp.c_str());
        out_bin_path = self_exe;
        return true;
    }
    chmod(dst.c_str(), 0755);
#endif
    out_bin_path = dst;
    return true;
}

bool sync_mcp_binary_if_needed() {
    std::string staged, err;
    return stage_mcp_binary(staged, err);
}

std::vector<McpAgentStatus> list_mcp_agents() {
    auto specs = build_agent_specs();
    std::vector<McpAgentStatus> out;
    out.reserve(specs.size());
    for (const auto& sp : specs) {
        McpAgentStatus st;
        inspect_one_agent(sp, st);
        out.push_back(std::move(st));
    }
    return out;
}

std::vector<McpActionItem> install_mcp_agents(std::string_view target, std::string_view bin_override) {
    std::vector<McpActionItem> results;
    std::string bin_path = trim_sv(bin_override);
    if (bin_path.empty()) {
        std::string err;
        if (!stage_mcp_binary(bin_path, err)) {
            McpActionItem fail;
            fail.id = "binary";
            fail.display_name = "Binary Stage";
            fail.ok = false;
            fail.message = err;
            results.push_back(std::move(fail));
            return results;
        }
    }

    auto specs = build_agent_specs();
    auto wanted = split_csv_targets(target);

    for (const auto& sp : specs) {
        McpAgentStatus st;
        inspect_one_agent(sp, st);
        if (!target_matches_spec(wanted, sp, st.detected, st.installed, false)) continue;

        McpActionItem act;
        act.id = sp.id;
        act.display_name = sp.display_name;
        act.config_path = sp.config_path;

        std::string pdir = parent_dir_of(sp.config_path);
        if (!pdir.empty()) mkdir_p_path(pdir, false);

        if (sp.schema == AgentSchema::CODEX_TOML) {
            std::string existing;
            if (path_exists(sp.config_path) && !read_file_bounded(sp.config_path, 2 * 1024 * 1024, existing)) {
                act.ok = false;
                act.message = "Failed to read existing TOML config";
                results.push_back(std::move(act));
                continue;
            }
            bool had_old = false;
            std::string base = strip_codex_ctq_section(existing, had_old);
            if (!base.empty() && base.back() != '\n') base.push_back('\n');
            if (!base.empty()) base.push_back('\n');
            base += "[mcp_servers.ctq]\n";
            base += "command = \"" + toml_escape_str(bin_path) + "\"\n";
            base += "args = [\"mcp\"]\n";

            if (write_file_atomic(sp.config_path, base, false)) {
                act.ok = true;
                act.changed = true;
                act.message = had_old ? "Updated" : "Installed";
            } else {
                act.ok = false;
                act.message = "Failed to write TOML config";
            }
            results.push_back(std::move(act));
            continue;
        }

        JsonVal root;
        std::string err;
        if (!load_json_config_file(sp.config_path, root, err)) {
            act.ok = false;
            act.message = err;
            results.push_back(std::move(act));
            continue;
        }

        const char* ckey = root_container_key(sp.schema);
        JsonVal* container = root.get_mut(ckey);
        if (!container || container->type != JsonVal::OBJ) {
            container = &root.set_key(ckey, JsonVal::make_obj());
        }
        bool existed = (container->get("ctq") != nullptr);
        container->set_key("ctq", make_ctq_entry_json(sp.schema, bin_path));

        std::string serialized = serialize_json_pretty(root, 2) + "\n";
        if (write_file_atomic(sp.config_path, serialized, false)) {
            act.ok = true;
            act.changed = true;
            act.message = existed ? "Updated" : "Installed";
        } else {
            act.ok = false;
            act.message = "Failed to write config file";
        }
        results.push_back(std::move(act));
    }

    return results;
}

std::vector<McpActionItem> uninstall_mcp_agents(std::string_view target) {
    std::vector<McpActionItem> results;
    auto specs = build_agent_specs();
    auto wanted = split_csv_targets(target);

    for (const auto& sp : specs) {
        McpAgentStatus st;
        inspect_one_agent(sp, st);
        if (!target_matches_spec(wanted, sp, st.detected, st.installed, true)) continue;

        McpActionItem act;
        act.id = sp.id;
        act.display_name = sp.display_name;
        act.config_path = sp.config_path;

        if (!path_exists(sp.config_path)) {
            act.ok = true;
            act.changed = false;
            act.message = "Not installed";
            results.push_back(std::move(act));
            continue;
        }

        if (sp.schema == AgentSchema::CODEX_TOML) {
            std::string existing;
            if (!read_file_bounded(sp.config_path, 2 * 1024 * 1024, existing)) {
                act.ok = false;
                act.message = "Failed to read TOML config";
                results.push_back(std::move(act));
                continue;
            }
            bool removed = false;
            std::string updated = strip_codex_ctq_section(existing, removed);
            if (!removed) {
                act.ok = true;
                act.changed = false;
                act.message = "Not present";
            } else if (write_file_atomic(sp.config_path, updated, false)) {
                act.ok = true;
                act.changed = true;
                act.message = "Removed";
            } else {
                act.ok = false;
                act.message = "Failed to write TOML config";
            }
            results.push_back(std::move(act));
            continue;
        }

        JsonVal root;
        std::string err;
        if (!load_json_config_file(sp.config_path, root, err)) {
            act.ok = false;
            act.message = err;
            results.push_back(std::move(act));
            continue;
        }
        const char* ckey = root_container_key(sp.schema);
        JsonVal* container = root.get_mut(ckey);
        if (!container || container->type != JsonVal::OBJ || !container->erase_key("ctq")) {
            act.ok = true;
            act.changed = false;
            act.message = "Not present";
            results.push_back(std::move(act));
            continue;
        }

        std::string serialized = serialize_json_pretty(root, 2) + "\n";
        if (write_file_atomic(sp.config_path, serialized, false)) {
            act.ok = true;
            act.changed = true;
            act.message = "Removed";
        } else {
            act.ok = false;
            act.message = "Failed to write config file";
        }
        results.push_back(std::move(act));
    }

    return results;
}

std::string mcp_agents_status_json() {
    auto list = list_mcp_agents();
    JsonWriter jw;
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.kv_str("ctq_home", get_ctq_home_dir());
    jw.kv_str("staged_binary", get_default_mcp_bin_path());
    jw.key("agents");
    jw.begin_arr();
    for (const auto& a : list) {
        jw.begin_obj();
        jw.kv_str("id", a.id);
        jw.kv_str("display_name", a.display_name);
        jw.kv_str("config_path", a.config_path);
        jw.kv_bool("detected", a.detected);
        jw.kv_bool("installed", a.installed);
        jw.kv_str_opt("configured_command", a.configured_command);
        jw.end_obj();
    }
    jw.end_arr();
    jw.end_obj();
    return jw.buf;
}

int run_mcp_manage_cli(int argc, char** argv) {
    /* argv[0] = ctq, argv[1] = mcp, argv[2] = subcommand */
    std::string sub = (argc >= 3) ? to_lower_ascii(argv[2]) : "status";
    bool out_json = false;
    std::string bin_override;
    std::string target;

    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json" || a == "-j") out_json = true;
        else if (a == "--all" || a == "-a") target = "all";
        else if (a == "--bin" && i + 1 < argc) bin_override = argv[++i];
        else if (!a.empty() && a[0] != '-') {
            if (!target.empty()) target.push_back(',');
            target.append(a);
        }
    }

    if (sub == "status" || sub == "list") {
        if (out_json) {
            std::puts(mcp_agents_status_json().c_str());
            return 0;
        }
        auto list = list_mcp_agents();
        std::printf("%s v%s MCP Manager\n", CTQ_DISPLAY_NAME, CTQ_VERSION_STR);
        std::printf("Home Dir   : %s\n", get_ctq_home_dir().c_str());
        std::printf("Staged Bin : %s\n\n", get_default_mcp_bin_path().c_str());
        std::printf("%-16s %-16s %-10s %-11s %s\n", "AGENT ID", "NAME", "DETECTED", "INSTALLED", "CONFIG PATH");
        for (const auto& a : list) {
            std::printf("%-16s %-16s %-10s %-11s %s\n",
                        a.id.c_str(),
                        a.display_name.c_str(),
                        a.detected ? "yes" : "no",
                        a.installed ? "yes" : "no",
                        a.config_path.c_str());
        }
        return 0;
    }

    if (sub == "install") {
        if (target.empty()) target = "detected";
        auto items = install_mcp_agents(target, bin_override);
        if (out_json) {
            JsonWriter jw;
            jw.begin_obj();
            jw.kv_bool("ok", !items.empty());
            jw.key("items");
            jw.begin_arr();
            for (const auto& it : items) {
                jw.begin_obj();
                jw.kv_str("id", it.id);
                jw.kv_str("display_name", it.display_name);
                jw.kv_str("config_path", it.config_path);
                jw.kv_bool("ok", it.ok);
                jw.kv_bool("changed", it.changed);
                jw.kv_str("message", it.message);
                jw.end_obj();
            }
            jw.end_arr();
            jw.end_obj();
            std::puts(jw.buf.c_str());
            return 0;
        }
        if (items.empty()) {
            std::puts("No detected agent directories found. Pass 'all' or an agent ID (ctq mcp status to list IDs).");
            return 0;
        }
        int fail_cnt = 0;
        for (const auto& it : items) {
            if (!it.ok) fail_cnt++;
            std::printf("[%-4s] %-16s %-10s %s\n",
                        it.ok ? "OK" : "FAIL",
                        it.id.c_str(),
                        it.message.c_str(),
                        it.config_path.c_str());
        }
        return fail_cnt == 0 ? 0 : 1;
    }

    if (sub == "uninstall" || sub == "remove") {
        if (target.empty()) target = "detected";
        auto items = uninstall_mcp_agents(target);
        if (out_json) {
            JsonWriter jw;
            jw.begin_obj();
            jw.kv_bool("ok", true);
            jw.key("items");
            jw.begin_arr();
            for (const auto& it : items) {
                jw.begin_obj();
                jw.kv_str("id", it.id);
                jw.kv_str("display_name", it.display_name);
                jw.kv_str("config_path", it.config_path);
                jw.kv_bool("ok", it.ok);
                jw.kv_bool("changed", it.changed);
                jw.kv_str("message", it.message);
                jw.end_obj();
            }
            jw.end_arr();
            jw.end_obj();
            std::puts(jw.buf.c_str());
            return 0;
        }
        if (items.empty()) {
            std::puts("No installed MCP agent configurations found.");
            return 0;
        }
        int fail_cnt = 0;
        for (const auto& it : items) {
            if (!it.ok) fail_cnt++;
            std::printf("[%-4s] %-16s %-12s %s\n",
                        it.ok ? "OK" : "FAIL",
                        it.id.c_str(),
                        it.message.c_str(),
                        it.config_path.c_str());
        }
        return fail_cnt == 0 ? 0 : 1;
    }

    std::fprintf(stderr,
        "Usage:\n"
        "  ctq mcp                                   Start stdio MCP server\n"
        "  ctq mcp status [--json]                   List supported agents and install state\n"
        "  ctq mcp install [agent|all] [--bin PATH]  Install ctq MCP into detected or specified agents\n"
        "  ctq mcp uninstall [agent|all]             Remove ctq MCP from agent configurations\n");
    return 1;
}

} // namespace ctq
