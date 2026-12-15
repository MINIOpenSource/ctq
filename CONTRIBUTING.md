# Contributing to CTQuery

Thank you for your interest in contributing to **CTQuery (`ctq`)**! We welcome bug reports, feature requests, documentation improvements, and pull requests.

## Prerequisites

- **CMake** >= 3.16
- **C11 / C++20 compiler** (GCC 10+, Clang 12+, MSVC 2022+, or Zig `cc`/`c++`)
- **Git** (used automatically by CMake to derive version strings from tags)

All runtime dependencies (`mbedtls`, `nghttp2`, `zstd`, `miniz`) are vendored under `vendor/`, so no external package manager is required.

## Building from Source

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

The build produces:
- `build/ctq` (or `build/ctq.exe` on Windows): CLI / TUI / HTTP / MCP executable
- `build/libctq.a` (or `ctq.lib`): Static library
- `build/libctq.so` / `libctq.dylib` / `ctq.dll`: Shared library

### Versioning

CTQuery does not hardcode version numbers in source code. CMake automatically resolves the version in the following order:

1. Explicit override via `-DCTQ_VERSION=x.y.z`
2. Exact Git tag (`git describe --tags --exact-match`) or `git describe --tags --always --dirty`
3. Fallback to `0.0.0-dev`

## Project Layout

- `include/`: Public C ABI (`ctq.h`) and C++20 wrapper (`ctq.hpp`)
- `src/`: Core implementation
  - `net_h2.{hpp,cpp}`: HTTP/2 multiplexed Range client, X.509 parser, live TLS probe
  - `parquet.{hpp,cpp}`: Remote Parquet reader with Zone-Map & Bloom Filter pruning
  - `registry.{hpp,cpp}`: CT log & CA registry and shard routing
  - `engine.{hpp,cpp}`: Unified search, subdomain enumeration, inspect, and origin fetch
  - `tui.{hpp,cpp}`: Interactive terminal UI
  - `serve_mcp.{hpp,cpp}`: Local Web UI, REST API, and MCP server
  - `mcp_manage.{hpp,cpp}`: AI Agent MCP configuration installer/manager
  - `main.cpp`: CLI entry point
- `vendor/`: Self-contained third-party C libraries
- `webapp/`: Pure client-side WebApp sources (`src/`) and single-file builder (`build_webapp.py`) for GitHub Pages
- `examples/`: External C integration example

## Submitting Changes

1. Fork the repository and create a feature branch from `main`.
2. Keep changes focused, clean, and compatible with C++20 across Linux, macOS, and Windows.
3. Verify your build succeeds locally (including linking `examples/external_app.c` against `libctq` if you modified public headers or library code).
4. Open a Pull Request describing the motivation, changes, and test steps.

## Release Process (Maintainers)

Releases are automated via GitHub Actions (`.github/workflows/release.yml`). Pushing a semantic version tag triggers cross-platform builds and publishes binaries, libraries, headers, and `SHA256SUMS.txt` directly to GitHub Releases:

```bash
git tag -a 0.1.2 -m "Release 0.1.2"
git push origin 0.1.2
```

## License

By contributing to CTQuery, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
