#include "cache_db.hpp"
#include "common.hpp"
#include "registry.hpp"
#include "sqlite3.h"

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

} // namespace

CacheStore& CacheStore::instance() {
    static CacheStore inst;
    return inst;
}

CacheStore::~CacheStore() {
    close();
}

void CacheStore::close() {
    std::lock_guard<std::mutex> lk(mu_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
    opened_dir_.clear();
    db_path_.clear();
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

bool CacheStore::ensure_open_locked() {
    std::string dir = get_ctq_cache_dir();
    if (db_ && opened_dir_ == dir) return true;
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
    mkdir_p_path(dir, true);
    opened_dir_ = dir;
    db_path_ = join_cache_path(dir, "cache.db");

    int rc = sqlite3_open_v2(
        db_path_.c_str(), &db_,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
        nullptr);
    if (rc != SQLITE_OK || !db_) {
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return false;
    }

    sqlite3_busy_timeout(db_, 5000);
    const char* init_sql =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;"
        "PRAGMA temp_store=MEMORY;"
        "CREATE TABLE IF NOT EXISTS resources ("
        "  url TEXT PRIMARY KEY,"
        "  rel_path TEXT NOT NULL DEFAULT '',"
        "  file_size INTEGER NOT NULL DEFAULT -1,"
        "  etag TEXT NOT NULL DEFAULT '',"
        "  created_at INTEGER NOT NULL,"
        "  last_access_at INTEGER NOT NULL,"
        "  access_count INTEGER NOT NULL DEFAULT 1"
        ");"
        "CREATE TABLE IF NOT EXISTS chunks ("
        "  cache_key TEXT PRIMARY KEY,"
        "  url TEXT NOT NULL,"
        "  kind TEXT NOT NULL,"
        "  range_start INTEGER NOT NULL,"
        "  range_end INTEGER NOT NULL,"
        "  blob_relpath TEXT NOT NULL,"
        "  size_bytes INTEGER NOT NULL,"
        "  sha256 TEXT NOT NULL,"
        "  http_status INTEGER NOT NULL DEFAULT 200,"
        "  created_at INTEGER NOT NULL,"
        "  last_access_at INTEGER NOT NULL,"
        "  hit_count INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_chunks_url_range ON chunks(url, kind, range_start, range_end);"
        "CREATE INDEX IF NOT EXISTS idx_chunks_lru ON chunks(last_access_at);";

    if (sqlite3_exec(db_, init_sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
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
    if (!ensure_open_locked()) return false;

    const char* q =
        "SELECT c.blob_relpath, c.size_bytes, c.http_status, COALESCE(r.file_size, -1) "
        "FROM chunks c LEFT JOIN resources r ON c.url = r.url "
        "WHERE c.cache_key = ?1;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, q, -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, key.c_str(), static_cast<int>(key.size()), SQLITE_TRANSIENT);

    bool found = false;
    std::string blob_rel;
    int64_t expected_size = 0;
    int status = 200;
    int64_t fsz = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* bp = sqlite3_column_text(st, 0);
        if (bp) blob_rel = reinterpret_cast<const char*>(bp);
        expected_size = sqlite3_column_int64(st, 1);
        status = sqlite3_column_int(st, 2);
        fsz = sqlite3_column_int64(st, 3);
        found = !blob_rel.empty();
    }
    sqlite3_finalize(st);
    if (!found) return false;

    std::string full_path = blob_full_path_locked(blob_rel);
    if (!read_blob_file(full_path, data_out) || static_cast<int64_t>(data_out.size()) != expected_size) {
        data_out.clear();
        /* Prune stale metadata entry if blob is missing or corrupted */
        sqlite3_stmt* del = nullptr;
        if (sqlite3_prepare_v2(db_, "DELETE FROM chunks WHERE cache_key = ?1;", -1, &del, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(del, 1, key.c_str(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
            sqlite3_step(del);
            sqlite3_finalize(del);
        }
        return false;
    }

    int64_t now = now_unix_sec();
    sqlite3_stmt* upd = nullptr;
    if (sqlite3_prepare_v2(db_,
            "UPDATE chunks SET last_access_at = ?1, hit_count = hit_count + 1 WHERE cache_key = ?2;",
            -1, &upd, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(upd, 1, now);
        sqlite3_bind_text(upd, 2, key.c_str(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
        sqlite3_step(upd);
        sqlite3_finalize(upd);
    }
    sqlite3_stmt* updr = nullptr;
    if (sqlite3_prepare_v2(db_,
            "UPDATE resources SET last_access_at = ?1, access_count = access_count + 1 WHERE url = ?2;",
            -1, &updr, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(updr, 1, now);
        sqlite3_bind_text(updr, 2, url.data(), static_cast<int>(url.size()), SQLITE_TRANSIENT);
        sqlite3_step(updr);
        sqlite3_finalize(updr);
    }

    if (file_size_out) *file_size_out = fsz;
    if (http_status_out) *http_status_out = status;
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
    if (!ensure_open_locked()) return false;

    std::string full_path = blob_full_path_locked(blob_rel);
    std::string_view sv(reinterpret_cast<const char*>(data), len);
    if (!write_file_atomic(full_path, sv, false)) return false;

    int64_t now = now_unix_sec();
    const char* res_sql =
        "INSERT INTO resources(url, rel_path, file_size, etag, created_at, last_access_at, access_count) "
        "VALUES(?1, ?2, ?3, ?4, ?5, ?5, 1) "
        "ON CONFLICT(url) DO UPDATE SET "
        "  rel_path = CASE WHEN excluded.rel_path != '' THEN excluded.rel_path ELSE resources.rel_path END,"
        "  file_size = CASE WHEN excluded.file_size > 0 THEN excluded.file_size ELSE resources.file_size END,"
        "  etag = CASE WHEN excluded.etag != '' THEN excluded.etag ELSE resources.etag END,"
        "  last_access_at = excluded.last_access_at,"
        "  access_count = resources.access_count + 1;";
    sqlite3_stmt* sr = nullptr;
    if (sqlite3_prepare_v2(db_, res_sql, -1, &sr, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(sr, 1, url.data(), static_cast<int>(url.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(sr, 2, rel_path.data(), static_cast<int>(rel_path.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(sr, 3, file_size);
        sqlite3_bind_text(sr, 4, etag.data(), static_cast<int>(etag.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(sr, 5, now);
        sqlite3_step(sr);
        sqlite3_finalize(sr);
    }

    const char* chk_sql =
        "INSERT INTO chunks(cache_key, url, kind, range_start, range_end, blob_relpath, size_bytes, sha256, http_status, created_at, last_access_at, hit_count) "
        "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, 0) "
        "ON CONFLICT(cache_key) DO UPDATE SET "
        "  blob_relpath = excluded.blob_relpath,"
        "  size_bytes = excluded.size_bytes,"
        "  sha256 = excluded.sha256,"
        "  http_status = excluded.http_status,"
        "  last_access_at = excluded.last_access_at;";
    sqlite3_stmt* sc = nullptr;
    bool ok = false;
    if (sqlite3_prepare_v2(db_, chk_sql, -1, &sc, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(sc, 1, key.c_str(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(sc, 2, url.data(), static_cast<int>(url.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(sc, 3, kind.data(), static_cast<int>(kind.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(sc, 4, range_start);
        sqlite3_bind_int64(sc, 5, range_end);
        sqlite3_bind_text(sc, 6, blob_rel.c_str(), static_cast<int>(blob_rel.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(sc, 7, static_cast<int64_t>(len));
        sqlite3_bind_text(sc, 8, sha_hex.c_str(), static_cast<int>(sha_hex.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(sc, 9, http_status);
        sqlite3_bind_int64(sc, 10, now);
        ok = (sqlite3_step(sc) == SQLITE_DONE);
        sqlite3_finalize(sc);
    }
    return ok;
}

CacheStats CacheStore::get_stats() {
    CacheStats cs;
    std::lock_guard<std::mutex> lk(mu_);
    cs.cache_dir = get_ctq_cache_dir();
    if (!ensure_open_locked()) return cs;
    cs.db_path = db_path_;

    sqlite3_stmt* s1 = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM resources;", -1, &s1, nullptr) == SQLITE_OK) {
        if (sqlite3_step(s1) == SQLITE_ROW) cs.resource_count = sqlite3_column_int64(s1, 0);
        sqlite3_finalize(s1);
    }

    const char* q2 =
        "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0), COALESCE(SUM(hit_count), 0), "
        "  COALESCE(SUM(CASE WHEN kind='footer' THEN 1 ELSE 0 END), 0), "
        "  COALESCE(SUM(CASE WHEN kind='bloom' THEN 1 ELSE 0 END), 0), "
        "  COALESCE(SUM(CASE WHEN kind='column' THEN 1 ELSE 0 END), 0), "
        "  COALESCE(SUM(CASE WHEN kind NOT IN ('footer','bloom','column') THEN 1 ELSE 0 END), 0) "
        "FROM chunks;";
    sqlite3_stmt* s2 = nullptr;
    if (sqlite3_prepare_v2(db_, q2, -1, &s2, nullptr) == SQLITE_OK) {
        if (sqlite3_step(s2) == SQLITE_ROW) {
            cs.chunk_count = sqlite3_column_int64(s2, 0);
            cs.total_bytes = sqlite3_column_int64(s2, 1);
            cs.total_hits = sqlite3_column_int64(s2, 2);
            cs.footer_count = sqlite3_column_int64(s2, 3);
            cs.bloom_count = sqlite3_column_int64(s2, 4);
            cs.column_count = sqlite3_column_int64(s2, 5);
            cs.other_count = sqlite3_column_int64(s2, 6);
        }
        sqlite3_finalize(s2);
    }
    return cs;
}

int CacheStore::clear_all() {
    std::lock_guard<std::mutex> lk(mu_);
    int removed = 0;
    if (ensure_open_locked()) {
        sqlite3_stmt* cnt = nullptr;
        if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM chunks;", -1, &cnt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(cnt) == SQLITE_ROW) removed = sqlite3_column_int(cnt, 0);
            sqlite3_finalize(cnt);
        }
        sqlite3_exec(db_, "DELETE FROM chunks; DELETE FROM resources; VACUUM;", nullptr, nullptr, nullptr);
    }
    std::string dir = get_ctq_cache_dir();
    std::string blobs_dir = join_cache_path(dir, "blobs");
    int blob_files = remove_files_recursive(blobs_dir, true);
    if (blob_files > removed) removed = blob_files;

    /* Also clean up any legacy *.bin files in cache root */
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
    return removed;
}

} // namespace ctq
