#pragma once
#include <string>
#include <string_view>
#include <vector>

namespace ctq {

struct McpAgentStatus {
    std::string id;
    std::string display_name;
    std::string config_path;
    bool detected = false;
    bool installed = false;
    std::string configured_command;
};

struct McpActionItem {
    std::string id;
    std::string display_name;
    std::string config_path;
    bool ok = false;
    bool changed = false;
    std::string message;
};

std::string get_default_mcp_bin_path();
bool stage_mcp_binary(std::string& out_bin_path, std::string& err);
bool sync_mcp_binary_if_needed();

std::vector<McpAgentStatus> list_mcp_agents();

std::vector<McpActionItem> install_mcp_agents(std::string_view target = "detected",
                                              std::string_view bin_override = "");

std::vector<McpActionItem> uninstall_mcp_agents(std::string_view target = "all");

std::string mcp_agents_status_json();

int run_mcp_manage_cli(int argc, char** argv);

} // namespace ctq
