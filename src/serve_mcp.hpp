#pragma once
#include <string>
#include <string_view>

namespace ctq {

std::string handle_mcp_jsonrpc_request(std::string_view req_body);
int run_mcp_stdio();
int run_http_server(std::string_view listen_addr);

} // namespace ctq
