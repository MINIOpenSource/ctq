#pragma once
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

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
    struct ResourceMeta {
        std::string url;
        std::string rel_path;
        int64_t file_size = -1;
        std::string etag;
        int64_t created_at = 0;
        int64_t last_access_at = 0;
        int64_t access_count = 1;
    };

    struct ChunkMeta {
        std::string cache_key;
        std::string url;
        std::string kind;
        int64_t range_start = -1;
        int64_t range_end = -1;
        std::string blob_relpath;
        int64_t size_bytes = 0;
        std::string sha256;
        int32_t http_status = 200;
        int64_t created_at = 0;
        int64_t last_access_at = 0;
        int64_t hit_count = 0;
    };

    CacheStore() = default;
    ~CacheStore() = default;

    bool ensure_loaded_locked();
    void load_index_locked();
    bool append_record_locked(uint8_t op, const std::vector<uint8_t>& payload);
    bool compact_index_locked();
    std::string make_key(std::string_view kind, std::string_view url, int64_t range_start, int64_t range_end) const;
    std::string blob_full_path_locked(std::string_view relpath) const;

    std::mutex mu_;
    bool loaded_ = false;
    std::string opened_dir_;
    std::string idx_path_;
    size_t log_records_ = 0;
    std::unordered_map<std::string, ResourceMeta> resources_;
    std::unordered_map<std::string, ChunkMeta> chunks_;
};

} // namespace ctq
