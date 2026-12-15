#!/usr/bin/env python3
"""Cross-platform builder for CTQuery (ctq + libctq) using Zig cc/c++."""

from __future__ import annotations

import argparse
import concurrent.futures
import glob
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ZIG = os.environ.get("ZIG", shutil.which("zig") or "zig")

# target -> (exe_zig_target, shlib_zig_target, exe_name, shlib_name, is_windows, is_macos)
TARGETS: dict[str, tuple[str, str, str, str, bool, bool]] = {
    "linux-x86":      ("x86-linux-musl",       "x86-linux-gnu.2.17",       "ctq",     "libctq.so",    False, False),
    "linux-x86_64":   ("x86_64-linux-musl",    "x86_64-linux-gnu.2.17",    "ctq",     "libctq.so",    False, False),
    "linux-arm32":    ("arm-linux-musleabihf", "arm-linux-gnueabihf.2.17", "ctq",     "libctq.so",    False, False),
    "linux-arm64":    ("aarch64-linux-musl",   "aarch64-linux-gnu.2.17",   "ctq",     "libctq.so",    False, False),
    "linux-riscv64":  ("riscv64-linux-musl",   "riscv64-linux-musl",       "ctq",     "libctq.so",    False, False),
    "windows-x86":    ("x86-windows-gnu",      "x86-windows-gnu",          "ctq.exe", "ctq.dll",      True,  False),
    "windows-x86_64": ("x86_64-windows-gnu",   "x86_64-windows-gnu",       "ctq.exe", "ctq.dll",      True,  False),
    "windows-arm32":  ("thumb-windows-gnu",    "thumb-windows-gnu",        "ctq.exe", "ctq.dll",      True,  False),
    "windows-arm64":  ("aarch64-windows-gnu",  "aarch64-windows-gnu",      "ctq.exe", "ctq.dll",      True,  False),
    "macos-arm64":    ("aarch64-macos-none",   "aarch64-macos-none",       "ctq",     "libctq.dylib", False, True),
    "macos-x86_64":   ("x86_64-macos-none",    "x86_64-macos-none",        "ctq",     "libctq.dylib", False, True),
}


def resolve_version(explicit: str | None) -> tuple[str, int, int, int]:
    raw = (explicit or os.environ.get("CTQ_VERSION") or "").strip()
    if not raw:
        for cmd in (
            ["git", "describe", "--tags", "--exact-match"],
            ["git", "describe", "--tags", "--always", "--dirty"],
        ):
            try:
                res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=True)
                if res.stdout.strip():
                    raw = res.stdout.strip()
                    break
            except Exception:
                continue
    if not raw:
        raw = "0.0.0-dev"
    ver = raw.lstrip("vV")
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", ver)
    if m:
        return ver, int(m.group(1)), int(m.group(2)), int(m.group(3))
    return ver, 0, 0, 0


def base_includes(ver: str, major: int, minor: int, patch: int) -> list[str]:
    return [
        f"-DCTQ_VERSION_MAJOR={major}",
        f"-DCTQ_VERSION_MINOR={minor}",
        f"-DCTQ_VERSION_PATCH={patch}",
        f'-DCTQ_VERSION_STR="{ver}"',
        f"-I{ROOT}/include",
        f"-I{ROOT}/src",
        f"-I{ROOT}/vendor/mbedtls/include",
        f"-I{ROOT}/vendor/mbedtls/library",
        f'-DMBEDTLS_CONFIG_FILE="{ROOT}/vendor/mbedtls/ctq_mbedtls_config.h"',
        f"-I{ROOT}/vendor/nghttp2/includes",
        f"-I{ROOT}/vendor/nghttp2",
        "-DBUILDING_NGHTTP2", "-DNGHTTP2_STATICLIB",
        f"-I{ROOT}/vendor/zstd_dec",
        f"-I{ROOT}/vendor/zstd_dec/common",
        "-DZSTD_LEGACY_SUPPORT=0", "-DZSTD_DISABLE_ASM=1",
        "-DHUF_FORCE_DECOMPRESS_X1=1", "-DZSTD_FORCE_DECOMPRESS_SEQUENCES_SHORT=1",
        f"-I{ROOT}/vendor/miniz",
        "-DMINIZ_NO_STDIO", "-DMINIZ_NO_TIME", "-DMINIZ_NO_DEFLATE_APIS",
        "-DMINIZ_NO_ARCHIVE_APIS", "-DMINIZ_NO_ZLIB_COMPATIBLE_NAMES",
        f"-I{ROOT}/vendor/sqlite3",
        "-DSQLITE_THREADSAFE=1", "-DSQLITE_OMIT_LOAD_EXTENSION=1",
        "-DSQLITE_OMIT_DEPRECATED=1", "-DSQLITE_OMIT_PROGRESS_CALLBACK=1",
        "-DSQLITE_OMIT_TCL_VARIABLE=1", "-DSQLITE_DEFAULT_MEMSTATUS=0",
        "-DSQLITE_DQS=0", "-DSQLITE_LIKE_DOESNT_MATCH_BLOBS=1",
        "-DSQLITE_TEMP_STORE=2",
    ]


def collect_sources() -> tuple[list[tuple[str, str]], list[str], list[str]]:
    c_files = (
        [("zstd", p) for p in sorted(glob.glob(f"{ROOT}/vendor/zstd_dec/**/*.c", recursive=True))]
        + [("miniz", p) for p in sorted(glob.glob(f"{ROOT}/vendor/miniz/*.c"))]
        + [("nghttp2", p) for p in sorted(glob.glob(f"{ROOT}/vendor/nghttp2/*.c"))]
        + [("mbedtls", p) for p in sorted(glob.glob(f"{ROOT}/vendor/mbedtls/library/*.c"))]
        + [("sqlite3", p) for p in sorted(glob.glob(f"{ROOT}/vendor/sqlite3/*.c"))]
    )
    lib_cpp = [f"{ROOT}/src/{x}.cpp" for x in ("registry", "common", "cache_db", "net_h2", "parquet", "engine")]
    cli_cpp = [f"{ROOT}/src/{x}.cpp" for x in ("mcp_manage", "tui", "serve_mcp", "main")]
    return c_files, lib_cpp, cli_cpp


def compile_objects(
    zig_target: str,
    odir: Path,
    inc_flags: list[str],
    c_files: list[tuple[str, str]],
    cpp_files: list[str],
    is_windows: bool,
    shared_export: bool,
    workers: int,
) -> tuple[list[str], list[str]]:
    odir.mkdir(parents=True, exist_ok=True)
    extra = [] if is_windows else ["-DHAVE_ARPA_INET_H", "-DHAVE_NETINET_IN_H", "-fPIC"]
    if shared_export:
        extra.append("-DCTQ_BUILD_SHARED")

    def cc_one(item: tuple[str, str]) -> str:
        mod, src = item
        obj = str(odir / f"v_{mod}_{os.path.basename(src)}.o")
        subprocess.run(
            [ZIG, "cc", "-target", zig_target, "-Oz", "-ffunction-sections", "-fdata-sections",
             "-fvisibility=hidden", *inc_flags, *extra, "-c", src, "-o", obj],
            check=True,
        )
        return obj

    def cxx_one(src: str) -> str:
        obj = str(odir / f"cpp_{os.path.basename(src)}.o")
        subprocess.run(
            [ZIG, "c++", "-target", zig_target, "-std=c++20", "-Oz", "-fno-exceptions", "-fno-rtti",
             "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden", *inc_flags, *extra, "-c", src, "-o", obj],
            check=True,
        )
        return obj

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        f_v = [ex.submit(cc_one, it) for it in c_files]
        f_c = [ex.submit(cxx_one, s) for s in cpp_files]
        return [f.result() for f in f_v], [f.result() for f in f_c]


def build_target(plat: str, out_dir: Path, obj_root: Path, inc_flags: list[str], workers: int) -> None:
    exe_tgt, so_tgt, exe_name, shlib_name, is_win, is_mac = TARGETS[plat]
    c_files, lib_cpp, cli_cpp = collect_sources()
    print(f"==> Building {plat} (exe={exe_tgt}, shlib={so_tgt})", flush=True)

    bin_dir = out_dir / "bin"
    lib_dir = out_dir / "lib"
    bin_dir.mkdir(parents=True, exist_ok=True)
    lib_dir.mkdir(parents=True, exist_ok=True)

    v_objs, all_cpp_objs = compile_objects(
        exe_tgt, obj_root / f"{plat}_exe", inc_flags, c_files, lib_cpp + cli_cpp,
        is_windows=is_win, shared_export=False, workers=workers,
    )
    l_objs = all_cpp_objs[:len(lib_cpp)]
    c_objs = all_cpp_objs[len(lib_cpp):]

    exe_out = str(bin_dir / exe_name)
    if is_win:
        subprocess.run(
            [ZIG, "c++", "-target", exe_tgt, "-static", "-Oz", "-fno-exceptions", "-fno-rtti",
             "-Wl,--gc-sections", "-s", *c_objs, *l_objs, *v_objs,
             "-lws2_32", "-lbcrypt", "-ladvapi32", "-o", exe_out],
            check=True,
        )
    elif is_mac:
        subprocess.run(
            [ZIG, "c++", "-target", exe_tgt, "-Oz", "-fno-exceptions", "-fno-rtti",
             "-Wl,-dead_strip", *c_objs, *l_objs, *v_objs, "-o", exe_out],
            check=True,
        )
    else:
        subprocess.run(
            [ZIG, "c++", "-target", exe_tgt, "-static", "-Oz", "-fno-exceptions", "-fno-rtti",
             "-Wl,--gc-sections", "-s", *c_objs, *l_objs, *v_objs, "-o", exe_out],
            check=True,
        )

    subprocess.run([ZIG, "ar", "rcs", str(lib_dir / "libctq.a"), *l_objs, *v_objs], check=True)

    # Shared library objects: recompile vendor C only if shlib target differs from exe target;
    # always compile lib C++ with CTQ_BUILD_SHARED so DLL/SO exports are intact.
    if so_tgt != exe_tgt:
        sv_objs, sl_objs = compile_objects(
            so_tgt, obj_root / f"{plat}_so", inc_flags, c_files, lib_cpp,
            is_windows=is_win, shared_export=True, workers=workers,
        )
    else:
        sv_objs = v_objs
        _, sl_objs = compile_objects(
            so_tgt, obj_root / f"{plat}_so", inc_flags, [], lib_cpp,
            is_windows=is_win, shared_export=True, workers=workers,
        )

    sh_out = str(lib_dir / shlib_name)
    if is_win:
        implib = str(lib_dir / "libctq.dll.a")
        subprocess.run(
            [ZIG, "c++", "-target", so_tgt, "-shared", "-static", "-Oz", "-fno-exceptions", "-fno-rtti",
             "-Wl,--gc-sections", f"-Wl,--out-implib,{implib}", "-s", *sl_objs, *sv_objs,
             "-lws2_32", "-lbcrypt", "-ladvapi32", "-o", sh_out],
            check=True,
        )
    elif is_mac:
        subprocess.run(
            [ZIG, "c++", "-target", so_tgt, "-dynamiclib", "-Oz", "-fno-exceptions", "-fno-rtti",
             "-Wl,-dead_strip", "-Wl,-install_name,@rpath/libctq.dylib", *sl_objs, *sv_objs, "-o", sh_out],
            check=True,
        )
    else:
        subprocess.run(
            [ZIG, "c++", "-target", so_tgt, "-shared", "-Oz", "-fno-exceptions", "-fno-rtti",
             "-Wl,--gc-sections", "-Wl,-soname,libctq.so", "-s", *sl_objs, *sv_objs, "-o", sh_out],
            check=True,
        )

    print(f"==> Finished {plat}: {exe_out}, {sh_out}", flush=True)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Build CTQuery for one or all targets using Zig")
    parser.add_argument("--target", required=True, choices=["all", *TARGETS.keys()])
    parser.add_argument("--version", default=None, help="Explicit version string")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "build_out", help="Output directory")
    parser.add_argument("--obj-dir", type=Path, default=ROOT / "build_objs", help="Intermediate object directory")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    args = parser.parse_args(argv)

    ver, major, minor, patch = resolve_version(args.version)
    inc_flags = base_includes(ver, major, minor, patch)
    print(f"CTQuery version: {ver} ({major}.{minor}.{patch})")

    if args.target == "all":
        for plat in TARGETS:
            build_target(plat, args.out_dir / plat, args.obj_dir, inc_flags, args.jobs)
    else:
        build_target(args.target, args.out_dir, args.obj_dir, inc_flags, args.jobs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
