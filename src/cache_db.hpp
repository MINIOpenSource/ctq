#pragma once
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace ctq {

struct CacheStats {
    int64_t resource_count = 0;
    int64_t chunk_count = 0;
    int64_t total_bytes = 0;
    int64_t footer_count = 0;
    int64_t bloom_count = 0;
    int64_t column_count = 0;
    int64_t other_count = 0;
    int64_t total_hits = 0;
    std::string cache_dir;
    std::string db_path;
};

class CacheStore {
public:
    static CacheStore& instance();

    bool get_chunk(std::string_view kind, std::string_view url,
                   int64_t range_start, int64_t range_end,
                   std::vector<uint8_t>& data_out,
                   int64_t* file_size_out = nullptr,
                   int* http_status_out = nullptr);

    bool put_chunk(std::string_view kind, std::string_view url, std::string_view rel_path,
                   int64_t range_start, int64_t range_end,
                   int64_t file_size, int http_status,
                   const uint8_t* data, size_t len,
                   std::string_view etag = "");

    CacheStats get_stats();
    int clear_all();
    void close();

private:
    CacheStore() = default;
    ~CacheStore();

    bool ensure_open_locked();
    std::string make_key(std::string_view kind, std::string_view url, int64_t range_start, int64_t range_end) const;
    std::string blob_full_path_locked(std::string_view relpath) const;

    std::mutex mu_;
    sqlite3* db_ = nullptr;
    std::string opened_dir_;
    std::string db_path_;
};

} // namespace ctq
