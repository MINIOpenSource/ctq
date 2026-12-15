# CTQuery

[![Release](https://img.shields.io/github/v/release/MINIOpenSource/ctq?sort=semver)](https://github.com/MINIOpenSource/ctq/releases/latest)
[![WebApp](https://img.shields.io/badge/WebApp-GitHub_Pages-brightgreen)](https://miniopensource.github.io/ctq/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Dataset](https://img.shields.io/badge/HuggingFace-miniopendata%2Ftls--ct-yellow)](https://huggingface.co/datasets/miniopendata/tls-ct)

Self-contained Certificate Transparency client (`ctq`), linkable C/C++ library (`libctq`), and zero-dependency browser WebApp for [`miniopendata/tls-ct`](https://huggingface.co/datasets/miniopendata/tls-ct) by **MINI OpenSource**.

## Online WebApp

Try CTQuery directly in your browser (100% client-side, powered by GitHub Pages):

- **Live Demo**: https://miniopensource.github.io/ctq/
- **Build Locally**: `python3 webapp/build_webapp.py` (outputs `webapp/dist/index.html`)

## Download & Installation

Prebuilt binaries (`ctq`) and static/shared libraries (`libctq`) for Linux (`x86`, `x86_64`, `arm32`, `arm64`, `riscv64`), Windows (`x86`, `x86_64`, `arm32`, `arm64`), and macOS (`arm64`, `x86_64`) are published on [GitHub Releases](https://github.com/MINIOpenSource/ctq/releases).

### Build from Source

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

Version metadata is automatically resolved from the Git tag (or via `-DCTQ_VERSION=<semver>`).

## Storage & Configuration

Configuration and local Parquet footer caches are stored in `~/.ctq` (`%USERPROFILE%\.ctq` on Windows):

- `~/.ctq/config.json`: Hugging Face token (`0600` permissions on POSIX)
- `~/.ctq/cache/`: Local Hugging Face resource cache (`blobs/` + `cache.db` SQLite metadata)
- `~/ctq` (`%USERPROFILE%\ctq.exe` on Windows): Staged executable used by installed MCP server definitions (auto-checked & synced on `ctq mcp` startup)

## CLI Usage

```bash
ctq
ctq <domain | *.wildcard | sha256 | ski | ca:serial | ip | cidr | org | url | file.pem | tls://host:443>
ctq 1.1.1.1 --ca
ctq subs <domain> --stats
ctq inspect <sha256>
ctq origin <sha256> -o chain.pem
ctq tls <host:443>
ctq auth set <hf_token>
ctq auth status
ctq cache status
ctq cache clear
ctq serve --listen 127.0.0.1:8080
ctq mcp
ctq mcp status
ctq mcp install
ctq mcp install all
ctq mcp uninstall
```

## TUI Shortcuts

- Views: `1` Search | `2` Subdomains | `3` Logs & CAs | `4` Settings & MCP | `Tab` Next View | `q` Quit
- Search & Subdomains: `/` Focus Input | `Enter` Inspect Certificate | `f` Advanced Filters | `v` Validity | `c` CA/Leaf Role | `d` Deduplicate | `e` Export JSON | `w` Export Subdomains
- Certificate Inspector: `o` Fetch Origin PEM | `p` Open Paired Final/Precert | `x` All 49 Fields & Raw PEM | `w` Save PEM/JSON | `b` / `Esc` Back
- Settings & MCP: `j`/`k` Select Agent | `Enter` Toggle Install/Uninstall | `a` Install Detected Agents | `t` Set/Clear HF Token | `c` Clear Cache | `h` Open Dataset Page

## Linking `libctq`

Headers: `include/ctq.h` (C ABI) and `include/ctq.hpp` (C++20). Release returned JSON buffers with `ctq_free()`.

```bash
# Static (Linux)
zig c++ -target x86_64-linux-musl -static -Os -Iinclude examples/external_app.c lib/linux-x86_64/libctq.a -o app

# Static (Windows MinGW)
gcc -Os -Iinclude examples/external_app.c lib/windows-x86_64/libctq.a -lws2_32 -lbcrypt -ladvapi32 -o app.exe

# Dynamic (Linux)
gcc -Os -Iinclude examples/external_app.c -Llib/linux-x86_64 -lctq -Wl,-rpath,'$ORIGIN/../lib/linux-x86_64' -o app

# Dynamic (macOS)
clang -Os -Iinclude examples/external_app.c -Llib/macos-arm64 -lctq -Wl,-rpath,@executable_path/../lib/macos-arm64 -o app
```

## Dataset

CTQuery queries the open Certificate Transparency Parquet dataset hosted on Hugging Face:

- **Dataset**: [`miniopendata/tls-ct`](https://huggingface.co/datasets/miniopendata/tls-ct)
- **Maintainer**: MINI OpenSource

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for build instructions, project structure, and pull request guidelines.

## Open Source Acknowledgments

CTQuery embeds the following third-party open-source libraries and data:

| Component | Version | Upstream | License |
| :--- | :--- | :--- | :--- |
| **Mbed TLS** | 3.6.2 | https://github.com/Mbed-TLS/mbedtls | Apache-2.0 OR GPL-2.0-or-later |
| **nghttp2** | 1.64.0 | https://github.com/nghttp2/nghttp2 | MIT |
| **Zstandard (zstd)** & **xxHash** | 1.5.6 | https://github.com/facebook/zstd | BSD-3-Clause OR GPL-2.0-only |
| **miniz** | 3.0.0 | https://github.com/richgel999/miniz | MIT |
| **SQLite** | 3.55.0 | https://www.sqlite.org | Public Domain |
| **fzstd** (`zstd_dec.js`) | 0.1.1 | https://github.com/101arrowz/fzstd | MIT |
| **Mozilla Root CA Bundle** | — | https://wiki.mozilla.org/CA/Included_Certificates | MPL-2.0 |

### Community

Special thanks to the **[LINUX DO](https://linux.do)** community for their support, feedback, and open-source spirit.

## Copyright & License

Copyright 2026 MINI OpenSource.

Licensed under the **Apache License, Version 2.0**; you may not use this project except in compliance with the License. See [LICENSE](LICENSE) for the full text.

All third-party components retain their respective copyrights and licenses as listed above.
