#pragma once
#include <string_view>

namespace ctq {

bool is_stdin_tty();
bool is_stdout_tty();
bool is_interactive_tty();
int run_tui(std::string_view initial_query = "");

} // namespace ctq
