#pragma once
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ctq {

/* Parquet Physical Types */
enum PqType : int32_t {
    PQ_BOOLEAN = 0,
    PQ_INT32 = 1,
    PQ_INT64 = 2,
    PQ_INT96 = 3,
    PQ_FLOAT = 4,
    PQ_DOUBLE = 5,
    PQ_BYTE_ARRAY = 6,
    PQ_FIXED_LEN_BYTE_ARRAY = 7,
};

/* Parquet Repetition */
enum PqRep : int32_t {
    PQ_REQUIRED = 0,
    PQ_OPTIONAL = 1,
    PQ_REPEATED = 2,
};

/* Parquet Encodings */
enum PqEnc : int32_t {
    PQ_ENC_PLAIN = 0,
    PQ_ENC_PLAIN_DICT = 2,
    PQ_ENC_RLE = 3,
    PQ_ENC_BIT_PACKED = 4,
    PQ_ENC_RLE_DICT = 8,
};

/* Parquet Codecs */
enum PqCodec : int32_t {
    PQ_CODEC_UNCOMPRESSED = 0,
    PQ_CODEC_SNAPPY = 1,
    PQ_CODEC_GZIP = 2,
    PQ_CODEC_ZSTD = 6,
    PQ_CODEC_LZ4_RAW = 7,
};

/* Parquet Page Types */
enum PqPage : int32_t {
    PQ_PAGE_DATA = 0,
    PQ_PAGE_INDEX = 1,
    PQ_PAGE_DICT = 2,
    PQ_PAGE_DATA_V2 = 3,
};

struct SchemaElement {
    int32_t type = 0;
    bool has_type = false;
    int32_t type_length = 0;
    int32_t repetition_type = 0;
    bool has_repetition = false;
    std::string name;
    int32_t num_children = 0;
    int32_t converted_type = 0;
};

struct LeafColumn {
    int index = 0;
    std::string path;
    int32_t phys_type = 0;
    int32_t type_length = 0;
    int max_def = 0;
    int max_rep = 0;
    int repeated_at_def = 0;
};

struct Statistics {
    std::vector<uint8_t> max_deprecated;
    std::vector<uint8_t> min_deprecated;
    int64_t null_count = 0;
    std::vector<uint8_t> max_value;
    std::vector<uint8_t> min_value;
    bool has_min_max = false;

    const std::vector<uint8_t>& eff_min() const { return !min_value.empty() ? min_value : min_deprecated; }
    const std::vector<uint8_t>& eff_max() const { return !max_value.empty() ? max_value : max_deprecated; }
};

struct ColumnChunkMeta {
    int64_t file_offset = 0;
    int32_t type = 0;
    int32_t codec = 0;
    int64_t num_values = 0;
    int64_t total_uncompressed_size = 0;
    int64_t total_compressed_size = 0;
    int64_t data_page_offset = 0;
    int64_t dictionary_page_offset = 0;
    bool has_dictionary_offset = false;
    int64_t bloom_filter_offset = 0;
    int32_t bloom_filter_length = 0;
    Statistics stats;

    void chunk_range(int64_t& start_out, int64_t& len_out) const {
        start_out = data_page_offset;
        if (has_dictionary_offset && dictionary_page_offset > 0 && dictionary_page_offset < start_out) {
            start_out = dictionary_page_offset;
        }
        len_out = total_compressed_size;
    }
};

struct RowGroupMeta {
    std::vector<ColumnChunkMeta> columns;
    int64_t total_byte_size = 0;
    int64_t num_rows = 0;
};

struct FileMetaData {
    int32_t version = 0;
    std::vector<SchemaElement> schema;
    int64_t num_rows = 0;
    std::vector<RowGroupMeta> row_groups;
    std::vector<LeafColumn> leaves;
    std::unordered_map<std::string, int> leaf_by_path;
};

struct ColumnValues {
    LeafColumn leaf;
    std::vector<bool> nulls;
    std::vector<std::string> bytes;
    std::vector<int64_t> i64;
    std::vector<int32_t> i32;
    std::vector<bool> bools;

    std::vector<std::vector<std::string>> list_bytes;
    std::vector<std::vector<int64_t>> list_i64;
    std::vector<std::vector<int32_t>> list_i32;

    bool is_null(size_t row) const { return !nulls.empty() && row < nulls.size() && nulls[row]; }
    std::string_view str_at(size_t row) const {
        if (is_null(row) || row >= bytes.size()) return {};
        return bytes[row];
    }
    bool has_str(size_t row) const {
        return !is_null(row) && row < bytes.size();
    }
};

bool parse_file_metadata(const uint8_t* raw, size_t len, FileMetaData& out, std::string& err);
bool decode_column_chunk(const LeafColumn& leaf, const ColumnChunkMeta& cc,
                         const uint8_t* raw, size_t raw_len, int num_rows,
                         ColumnValues& out, std::string& err);

/* Zone-Map & Split-Block XXH64 Bloom Filter Pruning */
bool zone_map_overlaps_range(const Statistics& st, std::string_view lo, std::string_view hi_excl, bool exact);
bool zone_map_overlaps_i64(const Statistics& st, int64_t lo, bool has_lo, int64_t hi, bool has_hi);
bool split_block_bloom_might_contain(const uint8_t* bloom_bytes, size_t bloom_len, std::string_view value);

/* Remote Parquet Store backed by HttpPool (HTTP/2 multiplexed Range + local disk footer cache) */
class ParquetStore {
public:
    explicit ParquetStore(std::string base_url);

    bool get_footer(std::string_view rel_path, std::shared_ptr<FileMetaData>& meta_out,
                    int64_t& file_size_out, bool& mem_hit_out, bool& disk_hit_out, std::string& err);

    bool fetch_columns_in_row_group(std::string_view rel_path, const FileMetaData& meta, int rg_idx,
                                    const std::vector<int>& col_idxs,
                                    std::map<int, ColumnValues>& out_cols, std::string& err);

    bool bloom_might_contain(std::string_view rel_path, const ColumnChunkMeta& cc, std::string_view exact_val);

    void clear_mem_cache();
    int64_t total_cache_hits() const noexcept { return cache_hits_.load(std::memory_order_relaxed); }

private:
    std::string base_url_;
    struct CachedFooter {
        std::shared_ptr<FileMetaData> meta;
        int64_t file_size = 0;
    };
    std::mutex mu_;
    std::unordered_map<std::string, CachedFooter> cache_;
    std::atomic<int64_t> cache_hits_{0};
};

} // namespace ctq
