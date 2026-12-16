#include "cache_db.hpp"
#include "common.hpp"
#include "registry.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <dirent.h>
  #include <sys/stat.h>
  #include <unistd.h>
#endif

namespace ctq {

namespace {

constexpr char kIdxMagic[8] = {'C', 'T', 'Q', 'I', 'D', 'X', '0', '1'};
constexpr uint8_t kOpResource = 1;
constexpr uint8_t kOpChunk    = 2;
constexpr uint8_t kOpTouch    = 3;
constexpr uint8_t kOpDelChunk = 4;

#if defined(_WIN32)
constexpr char kCacheSep = '\\';
#else
constexpr char kCacheSep = '/';
#endif

std::string join_cache_path(std::string_view a, std::string_view b) {
    if (a.empty()) return std::string(b);
    std::string out(a);
    if (out.back() != '/' && out.back() != '\\') out.push_back(kCacheSep);
    for (char c : b) {
        out.push_back((c == '/' || c == '\\') ? kCacheSep : c);
    }
    return out;
}

uint32_t checksum32(const uint8_t* data, size_t len) noexcept {
    return static_cast<uint32_t>(xxh64_bytes(data, len, 0xC701D801ULL));
}

void put_u32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
}

void put_i64(std::vector<uint8_t>& b, int64_t v) {
    uint64_t u = static_cast<uint64_t>(v);
    for (int i = 0; i < 8; ++i) b.push_back(static_cast<uint8_t>((u >> (i * 8)) & 0xFF));
}

void put_str(std::vector<uint8_t>& b, std::string_view s) {
    put_u32(b, static_cast<uint32_t>(s.size()));
    b.insert(b.end(), reinterpret_cast<const uint8_t*>(s.data()),
             reinterpret_cast<const uint8_t*>(s.data()) + s.size());
}

struct BinReader {
    const uint8_t* p = nullptr;
    size_t len = 0;
    size_t pos = 0;

    bool u32(uint32_t& out) noexcept {
        if (pos + 4 > len) return false;
        out = static_cast<uint32_t>(p[pos]) |
              (static_cast<uint32_t>(p[pos + 1]) << 8) |
              (static_cast<uint32_t>(p[pos + 2]) << 16) |
              (static_cast<uint32_t>(p[pos + 3]) << 24);
        pos += 4;
        return true;
    }
    bool i64(int64_t& out) noexcept {
        if (pos + 8 > len) return false;
        uint64_t u = 0;
        for (int i = 0; i < 8; ++i) u |= static_cast<uint64_t>(p[pos + i]) << (i * 8);
        pos += 8;
        out = static_cast<int64_t>(u);
        return true;
    }
    bool str(std::string& out) {
        uint32_t n = 0;
        if (!u32(n) || pos + n > len) return false;
        out.assign(reinterpret_cast<const char*>(p + pos), n);
        pos += n;
        return true;
    }
};

int remove_files_recursive(const std::string& dir, bool remove_self) {
    int removed = 0;
#if defined(_WIN32)
    std::string pat = dir + "\\*";
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            const char* name = fd.cFileName;
            if (std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0) continue;
            std::string fp = dir + "\\" + name;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                removed += remove_files_recursive(fp, true);
            } else {
                if (DeleteFileA(fp.c_str())) ++removed;
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    if (remove_self) RemoveDirectoryA(dir.c_str());
#else
    DIR* d = opendir(dir.c_str());
    if (d) {
        while (auto* ent = readdir(d)) {
            const char* name = ent->d_name;
            if (std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0) continue;
            std::string fp = dir + "/" + name;
            struct stat st{};
            if (stat(fp.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
                removed += remove_files_recursive(fp, true);
            } else {
                if (unlink(fp.c_str()) == 0) ++removed;
            }
        }
        closedir(d);
    }
    if (remove_self) rmdir(dir.c_str());
#endif
    return removed;
}

bool read_blob_file(const std::string& path, std::vector<uint8_t>& out) {
    out.clear();
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    if (std::fseek(f, 0, SEEK_END) != 0) { std::fclose(f); return false; }
    long sz = std::ftell(f);
    if (sz < 0) { std::fclose(f); return false; }
    std::fseek(f, 0, SEEK_SET);
    out.resize(static_cast<size_t>(sz));
    if (sz > 0) {
        size_t n = std::fread(out.data(), 1, static_cast<size_t>(sz), f);
        if (n != static_cast<size_t>(sz)) {
            std::fclose(f);
            out.clear();
            return false;
        }
    }
    std::fclose(f);
    return true;
}

void encode_record(std::vector<uint8_t>& dst, uint8_t op, const std::vector<uint8_t>& payload) {
    dst.push_back(op);
    put_u32(dst, static_cast<uint32_t>(payload.size()));
    put_u32(dst, checksum32(payload.data(), payload.size()));
    dst.insert(dst.end(), payload.begin(), payload.end());
}

} // namespace

CacheStore& CacheStore::instance() {
    static CacheStore inst;
    return inst;
}

void CacheStore::close() {
    std::lock_guard<std::mutex> lk(mu_);
    loaded_ = false;
    opened_dir_.clear();
    idx_path_.clear();
    log_records_ = 0;
    resources_.clear();
    chunks_.clear();
}

std::string CacheStore::make_key(std::string_view kind, std::string_view url,
                                 int64_t range_start, int64_t range_end) const {
    std::string raw;
    raw.reserve(kind.size() + url.size() + 48);
    raw.append(kind);
    raw.push_back('|');
    raw.append(url);
    raw.push_back('|');
    raw.append(std::to_string(range_start));
    raw.push_back('|');
    raw.append(std::to_string(range_end));
    uint8_t digest[32];
    sha256_sum(reinterpret_cast<const uint8_t*>(raw.data()), raw.size(), digest);
    return to_hex_lower(digest, 32);
}

std::string CacheStore::blob_full_path_locked(std::string_view relpath) const {
    return join_cache_path(opened_dir_, relpath);
}

bool CacheStore::ensure_loaded_locked() {
    std::string dir = get_ctq_cache_dir();
    if (loaded_ && opened_dir_ == dir) return true;
    mkdir_p_path(dir, true);
    opened_dir_ = dir;
    idx_path_ = join_cache_path(dir, "cache.idx");
    resources_.clear();
    chunks_.clear();
    log_records_ = 0;
    load_index_locked();
    loaded_ = true;
    return true;
}

void CacheStore::load_index_locked() {
    std::vector<uint8_t> raw;
    if (!read_blob_file(idx_path_, raw) || raw.size() < sizeof(kIdxMagic)) return;
    if (std::memcmp(raw.data(), kIdxMagic, sizeof(kIdxMagic)) != 0) return;

    size_t off = sizeof(kIdxMagic);
    while (off + 9 <= raw.size()) {
        uint8_t op = raw[off];
        uint32_t blen = static_cast<uint32_t>(raw[off + 1]) |
                        (static_cast<uint32_t>(raw[off + 2]) << 8) |
                        (static_cast<uint32_t>(raw[off + 3]) << 16) |
                        (static_cast<uint32_t>(raw[off + 4]) << 24);
        uint32_t crc = static_cast<uint32_t>(raw[off + 5]) |
                       (static_cast<uint32_t>(raw[off + 6]) << 8) |
                       (static_cast<uint32_t>(raw[off + 7]) << 16) |
                       (static_cast<uint32_t>(raw[off + 8]) << 24);
        off += 9;
        if (off + blen > raw.size()) break;
        const uint8_t* body = raw.data() + off;
        off += blen;
        if (checksum32(body, blen) != crc) break;

        ++log_records_;
        BinReader r{body, blen, 0};
        if (op == kOpResource) {
            ResourceMeta rm;
            if (r.str(rm.url) && r.str(rm.rel_path) && r.i64(rm.file_size) &&
                r.str(rm.etag) && r.i64(rm.created_at) && r.i64(rm.last_access_at) && r.i64(rm.access_count)) {
                resources_[rm.url] = std::move(rm);
            }
        } else if (op == kOpChunk) {
            ChunkMeta cm;
            uint32_t st = 200;
            if (r.str(cm.cache_key) && r.str(cm.url) && r.str(cm.kind) &&
                r.i64(cm.range_start) && r.i64(cm.range_end) && r.str(cm.blob_relpath) &&
                r.i64(cm.size_bytes) && r.str(cm.sha256) && r.u32(st) &&
                r.i64(cm.created_at) && r.i64(cm.last_access_at) && r.i64(cm.hit_count)) {
                cm.http_status = static_cast<int32_t>(st);
                chunks_[cm.cache_key] = std::move(cm);
            }
        } else if (op == kOpTouch) {
            std::string key;
            int64_t ts = 0;
            if (r.str(key) && r.i64(ts)) {
                auto it = chunks_.find(key);
                if (it != chunks_.end()) {
                    it->second.last_access_at = ts;
                    ++it->second.hit_count;
                    auto rit = resources_.find(it->second.url);
                    if (rit != resources_.end()) {
                        rit->second.last_access_at = ts;
                        ++rit->second.access_count;
                    }
                }
            }
        } else if (op == kOpDelChunk) {
            std::string key;
            if (r.str(key)) chunks_.erase(key);
        }
    }
}

bool CacheStore::append_record_locked(uint8_t op, const std::vector<uint8_t>& payload) {
    bool need_header = !path_exists(idx_path_);
    FILE* f = std::fopen(idx_path_.c_str(), need_header ? "wb" : "ab");
    if (!f) return false;
    std::vector<uint8_t> frame;
    frame.reserve(payload.size() + 24);
    if (need_header) frame.insert(frame.end(), kIdxMagic, kIdxMagic + sizeof(kIdxMagic));
    encode_record(frame, op, payload);
    size_t w = std::fwrite(frame.data(), 1, frame.size(), f);
    std::fflush(f);
    std::fclose(f);
    if (w != frame.size()) return false;

    ++log_records_;
    size_t live = resources_.size() + chunks_.size();
    if (log_records_ > std::max<size_t>(512, live * 4)) {
        compact_index_locked();
    }
    return true;
}

bool CacheStore::compact_index_locked() {
    std::vector<uint8_t> out;
    out.reserve(4096 + (resources_.size() + chunks_.size()) * 160);
    out.insert(out.end(), kIdxMagic, kIdxMagic + sizeof(kIdxMagic));

    std::vector<uint8_t> pay;
    for (const auto& kv : resources_) {
        const auto& rm = kv.second;
        pay.clear();
        put_str(pay, rm.url);
        put_str(pay, rm.rel_path);
        put_i64(pay, rm.file_size);
        put_str(pay, rm.etag);
        put_i64(pay, rm.created_at);
        put_i64(pay, rm.last_access_at);
        put_i64(pay, rm.access_count);
        encode_record(out, kOpResource, pay);
    }
    for (const auto& kv : chunks_) {
        const auto& cm = kv.second;
        pay.clear();
        put_str(pay, cm.cache_key);
        put_str(pay, cm.url);
        put_str(pay, cm.kind);
        put_i64(pay, cm.range_start);
        put_i64(pay, cm.range_end);
        put_str(pay, cm.blob_relpath);
        put_i64(pay, cm.size_bytes);
        put_str(pay, cm.sha256);
        put_u32(pay, static_cast<uint32_t>(cm.http_status));
        put_i64(pay, cm.created_at);
        put_i64(pay, cm.last_access_at);
        put_i64(pay, cm.hit_count);
        encode_record(out, kOpChunk, pay);
    }

    std::string_view sv(reinterpret_cast<const char*>(out.data()), out.size());
    if (!write_file_atomic(idx_path_, sv, false)) return false;
    log_records_ = resources_.size() + chunks_.size();
    return true;
}

bool CacheStore::get_chunk(std::string_view kind, std::string_view url,
                           int64_t range_start, int64_t range_end,
                           std::vector<uint8_t>& data_out,
                           int64_t* file_size_out,
                           int* http_status_out) {
    data_out.clear();
    std::string key = make_key(kind, url, range_start, range_end);

    std::lock_guard<std::mutex> lk(mu_);
    if (!ensure_loaded_locked()) return false;

    auto it = chunks_.find(key);
    if (it == chunks_.end()) return false;

    std::string full_path = blob_full_path_locked(it->second.blob_relpath);
    if (!read_blob_file(full_path, data_out) ||
        static_cast<int64_t>(data_out.size()) != it->second.size_bytes) {
        data_out.clear();
        chunks_.erase(it);
        std::vector<uint8_t> pay;
        put_str(pay, key);
        append_record_locked(kOpDelChunk, pay);
        return false;
    }

    int64_t now = now_unix_sec();
    it->second.last_access_at = now;
    ++it->second.hit_count;

    int64_t fsz = -1;
    auto rit = resources_.find(it->second.url);
    if (rit != resources_.end()) {
        rit->second.last_access_at = now;
        ++rit->second.access_count;
        fsz = rit->second.file_size;
    }

    std::vector<uint8_t> pay;
    put_str(pay, key);
    put_i64(pay, now);
    append_record_locked(kOpTouch, pay);

    if (file_size_out) *file_size_out = fsz;
    if (http_status_out) *http_status_out = it->second.http_status;
    return true;
}

bool CacheStore::put_chunk(std::string_view kind, std::string_view url, std::string_view rel_path,
                           int64_t range_start, int64_t range_end,
                           int64_t file_size, int http_status,
                           const uint8_t* data, size_t len,
                           std::string_view etag) {
    if (!data && len > 0) return false;
    std::string key = make_key(kind, url, range_start, range_end);
    uint8_t csha[32];
    sha256_sum(data ? data : reinterpret_cast<const uint8_t*>(""), len, csha);
    std::string sha_hex = to_hex_lower(csha, 32);
    std::string blob_rel = "blobs/" + key.substr(0, 2) + "/" + key + ".bin";

    std::lock_guard<std::mutex> lk(mu_);
    if (!ensure_loaded_locked()) return false;

    std::string full_path = blob_full_path_locked(blob_rel);
    std::string_view sv(reinterpret_cast<const char*>(data), len);
    if (!write_file_atomic(full_path, sv, false)) return false;

    int64_t now = now_unix_sec();
    std::string url_s(url);
    auto& rm = resources_[url_s];
    if (rm.url.empty()) {
        rm.url = url_s;
        rm.created_at = now;
        rm.access_count = 1;
    } else {
        ++rm.access_count;
    }
    if (!rel_path.empty()) rm.rel_path = std::string(rel_path);
    if (file_size > 0) rm.file_size = file_size;
    if (!etag.empty()) rm.etag = std::string(etag);
    rm.last_access_at = now;

    std::vector<uint8_t> rpay;
    put_str(rpay, rm.url);
    put_str(rpay, rm.rel_path);
    put_i64(rpay, rm.file_size);
    put_str(rpay, rm.etag);
    put_i64(rpay, rm.created_at);
    put_i64(rpay, rm.last_access_at);
    put_i64(rpay, rm.access_count);
    append_record_locked(kOpResource, rpay);

    auto& cm = chunks_[key];
    cm.cache_key = key;
    cm.url = url_s;
    cm.kind = std::string(kind);
    cm.range_start = range_start;
    cm.range_end = range_end;
    cm.blob_relpath = blob_rel;
    cm.size_bytes = static_cast<int64_t>(len);
    cm.sha256 = sha_hex;
    cm.http_status = http_status;
    if (cm.created_at == 0) cm.created_at = now;
    cm.last_access_at = now;

    std::vector<uint8_t> cpay;
    put_str(cpay, cm.cache_key);
    put_str(cpay, cm.url);
    put_str(cpay, cm.kind);
    put_i64(cpay, cm.range_start);
    put_i64(cpay, cm.range_end);
    put_str(cpay, cm.blob_relpath);
    put_i64(cpay, cm.size_bytes);
    put_str(cpay, cm.sha256);
    put_u32(cpay, static_cast<uint32_t>(cm.http_status));
    put_i64(cpay, cm.created_at);
    put_i64(cpay, cm.last_access_at);
    put_i64(cpay, cm.hit_count);
    return append_record_locked(kOpChunk, cpay);
}

CacheStats CacheStore::get_stats() {
    CacheStats cs;
    std::lock_guard<std::mutex> lk(mu_);
    cs.cache_dir = get_ctq_cache_dir();
    if (!ensure_loaded_locked()) return cs;
    cs.db_path = idx_path_;
    cs.resource_count = static_cast<int64_t>(resources_.size());
    cs.chunk_count = static_cast<int64_t>(chunks_.size());
    for (const auto& kv : chunks_) {
        const auto& cm = kv.second;
        cs.total_bytes += cm.size_bytes;
        cs.total_hits += cm.hit_count;
        if (cm.kind == "footer") ++cs.footer_count;
        else if (cm.kind == "bloom") ++cs.bloom_count;
        else if (cm.kind == "column") ++cs.column_count;
        else ++cs.other_count;
    }
    return cs;
}

int CacheStore::clear_all() {
    std::lock_guard<std::mutex> lk(mu_);
    int removed = static_cast<int>(chunks_.size());
    resources_.clear();
    chunks_.clear();
    log_records_ = 0;

    std::string dir = get_ctq_cache_dir();
    std::string idx_p = join_cache_path(dir, "cache.idx");
    std::remove(idx_p.c_str());
    /* Also clean up any legacy SQLite files if present */
    std::remove(join_cache_path(dir, "cache.db").c_str());
    std::remove(join_cache_path(dir, "cache.db-wal").c_str());
    std::remove(join_cache_path(dir, "cache.db-shm").c_str());

    std::string blobs_dir = join_cache_path(dir, "blobs");
    int blob_files = remove_files_recursive(blobs_dir, true);
    if (blob_files > removed) removed = blob_files;

#if defined(_WIN32)
    std::string pat = dir + "\\*.bin";
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                std::string fp = dir + "\\" + fd.cFileName;
                if (DeleteFileA(fp.c_str())) ++removed;
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
#else
    DIR* d = opendir(dir.c_str());
    if (d) {
        while (auto* ent = readdir(d)) {
            std::string fn = ent->d_name;
            if (fn.size() > 4 && fn.substr(fn.size() - 4) == ".bin") {
                std::string fp = dir + "/" + fn;
                if (unlink(fp.c_str()) == 0) ++removed;
            }
        }
        closedir(d);
    }
#endif
    loaded_ = true;
    opened_dir_ = dir;
    idx_path_ = idx_p;
    return removed;
}

} // namespace ctq
