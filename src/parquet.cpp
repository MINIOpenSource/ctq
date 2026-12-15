#include "parquet.hpp"
#include "cache_db.hpp"
#include "common.hpp"
#include "net_h2.hpp"
#include "registry.hpp"
#include "zstd.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace ctq {

namespace {

struct ThriftReader {
    const uint8_t* buf = nullptr;
    size_t len = 0;
    size_t pos = 0;

    bool read_byte(uint8_t& out) noexcept {
        if (pos >= len) return false;
        out = buf[pos++];
        return true;
    }
    bool read_varint(uint64_t& out) noexcept {
        out = 0;
        unsigned shift = 0;
        while (true) {
            if (pos >= len) return false;
            uint8_t b = buf[pos++];
            out |= static_cast<uint64_t>(b & 0x7f) << shift;
            if ((b & 0x80) == 0) return true;
            shift += 7;
            if (shift >= 64) return false;
        }
    }
    bool read_zz32(int32_t& out) noexcept {
        uint64_t v = 0;
        if (!read_varint(v)) return false;
        uint32_t u = static_cast<uint32_t>(v);
        out = static_cast<int32_t>((u >> 1) ^ static_cast<uint32_t>(-static_cast<int32_t>(u & 1)));
        return true;
    }
    bool read_zz64(int64_t& out) noexcept {
        uint64_t v = 0;
        if (!read_varint(v)) return false;
        out = static_cast<int64_t>((v >> 1) ^ static_cast<uint64_t>(-static_cast<int64_t>(v & 1)));
        return true;
    }
    bool read_bytes(std::vector<uint8_t>& out) {
        uint64_t ln = 0;
        if (!read_varint(ln) || pos + ln > len) return false;
        out.assign(buf + pos, buf + pos + static_cast<size_t>(ln));
        pos += static_cast<size_t>(ln);
        return true;
    }
    bool read_str(std::string& out) {
        uint64_t ln = 0;
        if (!read_varint(ln) || pos + ln > len) return false;
        out.assign(reinterpret_cast<const char*>(buf + pos), static_cast<size_t>(ln));
        pos += static_cast<size_t>(ln);
        return true;
    }
    bool read_field_hdr(int16_t last_id, int16_t& fid, uint8_t& ttype, bool& stop) noexcept {
        uint8_t hdr = 0;
        if (!read_byte(hdr)) return false;
        if (hdr == 0) { stop = true; fid = 0; ttype = 0; return true; }
        stop = false;
        int16_t delta = static_cast<int16_t>((hdr >> 4) & 0x0f);
        ttype = hdr & 0x0f;
        if (delta == 0) {
            int32_t z = 0;
            if (!read_zz32(z)) return false;
            fid = static_cast<int16_t>(z);
        } else {
            fid = static_cast<int16_t>(last_id + delta);
        }
        return true;
    }
    bool read_list_hdr(int& count, uint8_t& elem_type) noexcept {
        uint8_t b = 0;
        if (!read_byte(b)) return false;
        int sz = (b >> 4) & 0x0f;
        elem_type = b & 0x0f;
        if (sz == 15) {
            uint64_t v = 0;
            if (!read_varint(v)) return false;
            sz = static_cast<int>(v);
        }
        count = sz;
        return count >= 0;
    }
    bool skip_val(uint8_t ttype, int depth = 0) noexcept {
        if (depth > 32) return false;
        switch (ttype) {
            case 1: case 2: return true;
            case 3: { uint8_t b; return read_byte(b); }
            case 4: case 5: case 6: { uint64_t v; return read_varint(v); }
            case 7: if (pos + 8 > len) return false; pos += 8; return true;
            case 8: {
                uint64_t ln = 0;
                if (!read_varint(ln) || pos + ln > len) return false;
                pos += static_cast<size_t>(ln);
                return true;
            }
            case 9: case 10: {
                int cnt = 0; uint8_t et = 0;
                if (!read_list_hdr(cnt, et)) return false;
                for (int i = 0; i < cnt; ++i) if (!skip_val(et, depth + 1)) return false;
                return true;
            }
            case 11: {
                uint64_t cnt = 0;
                if (!read_varint(cnt)) return false;
                if (cnt == 0) return true;
                uint8_t kv = 0;
                if (!read_byte(kv)) return false;
                uint8_t kt = (kv >> 4) & 0x0f, vt = kv & 0x0f;
                for (uint64_t i = 0; i < cnt; ++i) {
                    if (!skip_val(kt, depth + 1) || !skip_val(vt, depth + 1)) return false;
                }
                return true;
            }
            case 12: {
                int16_t last = 0;
                while (true) {
                    int16_t fid = 0; uint8_t ft = 0; bool stop = false;
                    if (!read_field_hdr(last, fid, ft, stop)) return false;
                    if (stop) return true;
                    last = fid;
                    if (!skip_val(ft, depth + 1)) return false;
                }
            }
            case 13: if (pos + 16 > len) return false; pos += 16; return true;
            default: return false;
        }
    }
};

bool parse_stats(ThriftReader& r, Statistics& st) {
    int16_t last = 0;
    while (true) {
        int16_t fid = 0; uint8_t ft = 0; bool stop = false;
        if (!r.read_field_hdr(last, fid, ft, stop)) return false;
        if (stop) {
            st.has_min_max = !st.eff_min().empty() || !st.eff_max().empty();
            return true;
        }
        last = fid;
        bool ok = false;
        if (fid == 1 && ft == 8) ok = r.read_bytes(st.max_deprecated);
        else if (fid == 2 && ft == 8) ok = r.read_bytes(st.min_deprecated);
        else if (fid == 3 && ft == 6) ok = r.read_zz64(st.null_count);
        else if (fid == 5 && ft == 8) ok = r.read_bytes(st.max_value);
        else if (fid == 6 && ft == 8) ok = r.read_bytes(st.min_value);
        else ok = r.skip_val(ft);
        if (!ok) return false;
    }
}

bool parse_col_meta(ThriftReader& r, ColumnChunkMeta& cc) {
    int16_t last = 0;
    while (true) {
        int16_t fid = 0; uint8_t ft = 0; bool stop = false;
        if (!r.read_field_hdr(last, fid, ft, stop)) return false;
        if (stop) return true;
        last = fid;
        bool ok = false;
        if (fid == 1 && ft == 5) ok = r.read_zz32(cc.type);
        else if (fid == 4 && ft == 5) ok = r.read_zz32(cc.codec);
        else if (fid == 5 && ft == 6) ok = r.read_zz64(cc.num_values);
        else if (fid == 6 && ft == 6) ok = r.read_zz64(cc.total_uncompressed_size);
        else if (fid == 7 && ft == 6) ok = r.read_zz64(cc.total_compressed_size);
        else if (fid == 9 && ft == 6) ok = r.read_zz64(cc.data_page_offset);
        else if (fid == 11 && ft == 6) { ok = r.read_zz64(cc.dictionary_page_offset); cc.has_dictionary_offset = true; }
        else if (fid == 12 && ft == 12) ok = parse_stats(r, cc.stats);
        else if (fid == 14 && ft == 6) ok = r.read_zz64(cc.bloom_filter_offset);
        else if (fid == 15 && ft == 5) ok = r.read_zz32(cc.bloom_filter_length);
        else ok = r.skip_val(ft);
        if (!ok) return false;
    }
}

bool parse_col_chunk(ThriftReader& r, ColumnChunkMeta& cc) {
    int16_t last = 0;
    while (true) {
        int16_t fid = 0; uint8_t ft = 0; bool stop = false;
        if (!r.read_field_hdr(last, fid, ft, stop)) return false;
        if (stop) return true;
        last = fid;
        bool ok = false;
        if (fid == 2 && ft == 6) ok = r.read_zz64(cc.file_offset);
        else if (fid == 3 && ft == 12) ok = parse_col_meta(r, cc);
        else ok = r.skip_val(ft);
        if (!ok) return false;
    }
}

bool parse_row_group(ThriftReader& r, RowGroupMeta& rg) {
    int16_t last = 0;
    while (true) {
        int16_t fid = 0; uint8_t ft = 0; bool stop = false;
        if (!r.read_field_hdr(last, fid, ft, stop)) return false;
        if (stop) return true;
        last = fid;
        bool ok = false;
        if (fid == 1 && ft == 9) {
            int cnt = 0; uint8_t et = 0;
            if (!r.read_list_hdr(cnt, et)) return false;
            rg.columns.resize(static_cast<size_t>(cnt));
            ok = true;
            for (int i = 0; i < cnt; ++i) {
                if (!parse_col_chunk(r, rg.columns[static_cast<size_t>(i)])) { ok = false; break; }
            }
        } else if (fid == 2 && ft == 6) ok = r.read_zz64(rg.total_byte_size);
        else if (fid == 3 && ft == 6) ok = r.read_zz64(rg.num_rows);
        else ok = r.skip_val(ft);
        if (!ok) return false;
    }
}

bool parse_schema_elem(ThriftReader& r, SchemaElement& se) {
    int16_t last = 0;
    while (true) {
        int16_t fid = 0; uint8_t ft = 0; bool stop = false;
        if (!r.read_field_hdr(last, fid, ft, stop)) return false;
        if (stop) return true;
        last = fid;
        bool ok = false;
        if (fid == 1 && ft == 5) { ok = r.read_zz32(se.type); se.has_type = true; }
        else if (fid == 2 && ft == 5) ok = r.read_zz32(se.type_length);
        else if (fid == 3 && ft == 5) { ok = r.read_zz32(se.repetition_type); se.has_repetition = true; }
        else if (fid == 4 && ft == 8) ok = r.read_str(se.name);
        else if (fid == 5 && ft == 5) ok = r.read_zz32(se.num_children);
        else if (fid == 6 && ft == 5) ok = r.read_zz32(se.converted_type);
        else ok = r.skip_val(ft);
        if (!ok) return false;
    }
}

void build_schema_leaves(FileMetaData& md) {
    if (md.schema.empty()) return;
    size_t idx = 1;
    int root_children = md.schema[0].num_children;
    auto walk = [&](auto& self, int n, std::vector<std::string>& path, int def, int rep, int rep_at_def) -> void {
        for (int c = 0; c < n && idx < md.schema.size(); ++c) {
            const auto& se = md.schema[idx++];
            int d = def, rp = rep, rdef = rep_at_def;
            if (se.has_repetition) {
                if (se.repetition_type == PQ_OPTIONAL) ++d;
                else if (se.repetition_type == PQ_REPEATED) {
                    ++d; ++rp;
                    if (rdef == 0) rdef = d;
                }
            }
            path.push_back(se.name);
            if (se.num_children > 0 && !se.has_type) {
                self(self, se.num_children, path, d, rp, rdef);
            } else {
                int lidx = static_cast<int>(md.leaves.size());
                std::string joined;
                for (size_t i = 0; i < path.size(); ++i) {
                    if (i > 0) joined.push_back('.');
                    joined.append(path[i]);
                }
                LeafColumn lc;
                lc.index = lidx;
                lc.path = joined;
                lc.phys_type = se.type;
                lc.type_length = se.type_length;
                lc.max_def = d;
                lc.max_rep = rp;
                lc.repeated_at_def = rdef;
                md.leaves.push_back(lc);
                md.leaf_by_path[joined] = lidx;
                if (path.size() == 3 && path[1] == "list" && path[2] == "element") {
                    md.leaf_by_path[path[0]] = lidx;
                }
            }
            path.pop_back();
        }
    };
    std::vector<std::string> p;
    walk(walk, root_children, p, 0, 0, 0);
}

struct PageHeader {
    int32_t type = 0;
    int32_t uncomp_size = 0;
    int32_t comp_size = 0;
    int32_t num_values = 0;
    int32_t encoding = 0;
    int32_t dict_num_values = 0;
    bool is_v2 = false;
    int32_t v2_def_len = 0;
    int32_t v2_rep_len = 0;
    bool v2_is_compressed = true;
};

bool parse_page_header(const uint8_t* buf, size_t avail, PageHeader& ph, size_t& consumed) {
    ThriftReader r{buf, avail, 0};
    ph = PageHeader{};
    int16_t last = 0;
    while (true) {
        int16_t fid = 0; uint8_t ft = 0; bool stop = false;
        if (!r.read_field_hdr(last, fid, ft, stop)) return false;
        if (stop) { consumed = r.pos; return true; }
        last = fid;
        bool ok = false;
        if (fid == 1 && ft == 5) ok = r.read_zz32(ph.type);
        else if (fid == 2 && ft == 5) ok = r.read_zz32(ph.uncomp_size);
        else if (fid == 3 && ft == 5) ok = r.read_zz32(ph.comp_size);
        else if (fid == 5 && ft == 12) {
            int16_t l2 = 0;
            ok = true;
            while (true) {
                int16_t f2 = 0; uint8_t t2 = 0; bool s2 = false;
                if (!r.read_field_hdr(l2, f2, t2, s2)) { ok = false; break; }
                if (s2) break;
                l2 = f2;
                if (f2 == 1 && t2 == 5) ok = r.read_zz32(ph.num_values);
                else if (f2 == 2 && t2 == 5) ok = r.read_zz32(ph.encoding);
                else ok = r.skip_val(t2);
                if (!ok) break;
            }
        } else if (fid == 7 && ft == 12) {
            int16_t l2 = 0;
            ok = true;
            while (true) {
                int16_t f2 = 0; uint8_t t2 = 0; bool s2 = false;
                if (!r.read_field_hdr(l2, f2, t2, s2)) { ok = false; break; }
                if (s2) break;
                l2 = f2;
                if (f2 == 1 && t2 == 5) ok = r.read_zz32(ph.dict_num_values);
                else ok = r.skip_val(t2);
                if (!ok) break;
            }
        } else if (fid == 8 && ft == 12) {
            ph.is_v2 = true;
            int16_t l2 = 0;
            ok = true;
            while (true) {
                int16_t f2 = 0; uint8_t t2 = 0; bool s2 = false;
                if (!r.read_field_hdr(l2, f2, t2, s2)) { ok = false; break; }
                if (s2) break;
                l2 = f2;
                if (f2 == 1 && t2 == 5) ok = r.read_zz32(ph.num_values);
                else if (f2 == 4 && t2 == 5) ok = r.read_zz32(ph.encoding);
                else if (f2 == 5 && t2 == 5) ok = r.read_zz32(ph.v2_def_len);
                else if (f2 == 6 && t2 == 5) ok = r.read_zz32(ph.v2_rep_len);
                else if (f2 == 7 && (t2 == 1 || t2 == 2)) { ph.v2_is_compressed = (t2 == 1); ok = true; }
                else ok = r.skip_val(t2);
                if (!ok) break;
            }
        } else {
            ok = r.skip_val(ft);
        }
        if (!ok) return false;
    }
}

int bit_width_for_max(int v) noexcept {
    int bw = 0;
    while (v > 0) { ++bw; v >>= 1; }
    return bw;
}

bool decode_rle_bitpacked(const uint8_t* buf, size_t len, int bit_width, int count, std::vector<uint32_t>& out) {
    out.assign(static_cast<size_t>(count), 0);
    if (count <= 0 || bit_width == 0) return true;
    size_t pos = 0;
    int produced = 0;
    int byte_width = (bit_width + 7) / 8;
    uint64_t mask = (bit_width == 32) ? 0xFFFFFFFFULL : ((1ULL << bit_width) - 1ULL);

    while (produced < count && pos < len) {
        uint64_t hdr = 0;
        unsigned shift = 0;
        while (true) {
            if (pos >= len) return false;
            uint8_t b = buf[pos++];
            hdr |= static_cast<uint64_t>(b & 0x7f) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
        }
        if ((hdr & 1ULL) == 0) {
            int run_len = static_cast<int>(hdr >> 1);
            if (pos + static_cast<size_t>(byte_width) > len) return false;
            uint32_t val = 0;
            for (int b = 0; b < byte_width; ++b) {
                val |= static_cast<uint32_t>(buf[pos + static_cast<size_t>(b)]) << (8 * b);
            }
            pos += static_cast<size_t>(byte_width);
            int end = std::min(count, produced + run_len);
            while (produced < end) out[static_cast<size_t>(produced++)] = val;
        } else {
            int num_groups = static_cast<int>(hdr >> 1);
            int total_vals = num_groups * 8;
            size_t total_bytes = static_cast<size_t>(num_groups * bit_width);
            size_t avail = std::min(total_bytes, len - pos);
            const uint8_t* pack = buf + pos;
            pos += avail;
            int to_read = std::min(total_vals, count - produced);
            int bit_pos = 0;
            for (int v = 0; v < to_read; ++v) {
                size_t bidx = static_cast<size_t>(bit_pos >> 3);
                unsigned boff = static_cast<unsigned>(bit_pos & 7);
                uint64_t acc = 0;
                for (size_t k = 0; k < 8 && bidx + k < avail; ++k) {
                    acc |= static_cast<uint64_t>(pack[bidx + k]) << (8 * k);
                }
                out[static_cast<size_t>(produced++)] = static_cast<uint32_t>((acc >> boff) & mask);
                bit_pos += bit_width;
            }
        }
    }
    return true;
}

bool decompress_page(int32_t codec, const uint8_t* src, size_t src_len, size_t uncomp_len, std::vector<uint8_t>& out) {
    if (codec == PQ_CODEC_UNCOMPRESSED) {
        out.assign(src, src + src_len);
        return true;
    }
    if (codec == PQ_CODEC_ZSTD) {
        out.resize(std::max(uncomp_len, size_t(1)));
        size_t res = ZSTD_decompress(out.data(), out.size(), src, src_len);
        if (ZSTD_isError(res)) return false;
        out.resize(res);
        return true;
    }
    if (codec == PQ_CODEC_GZIP) {
        return gunzip_decompress(src, src_len, out);
    }
    if (codec == PQ_CODEC_LZ4_RAW) {
        out.clear();
        out.reserve(std::max(uncomp_len, src_len * 2));
        size_t i = 0;
        while (i < src_len) {
            uint8_t token = src[i++];
            size_t lit = token >> 4;
            if (lit == 15) {
                while (i < src_len) { uint8_t b = src[i++]; lit += b; if (b != 255) break; }
            }
            if (i + lit > src_len) return false;
            out.insert(out.end(), src + i, src + i + lit);
            i += lit;
            if (i >= src_len) break;
            if (i + 2 > src_len) return false;
            size_t off = static_cast<size_t>(src[i]) | (static_cast<size_t>(src[i + 1]) << 8);
            i += 2;
            if (off == 0 || off > out.size()) return false;
            size_t mlen = (token & 0x0f) + 4;
            if (mlen == 19) {
                while (i < src_len) { uint8_t b = src[i++]; mlen += b; if (b != 255) break; }
            }
            size_t start = out.size() - off;
            for (size_t m = 0; m < mlen; ++m) out.push_back(out[start + m]);
        }
        return true;
    }
    return false;
}

} // namespace

bool parse_file_metadata(const uint8_t* raw, size_t len, FileMetaData& out, std::string& err) {
    out = FileMetaData{};
    ThriftReader r{raw, len, 0};
    int16_t last = 0;
    while (true) {
        int16_t fid = 0; uint8_t ft = 0; bool stop = false;
        if (!r.read_field_hdr(last, fid, ft, stop)) { err = "Truncated Thrift FileMetaData"; return false; }
        if (stop) break;
        last = fid;
        bool ok = false;
        if (fid == 1 && ft == 5) ok = r.read_zz32(out.version);
        else if (fid == 2 && ft == 9) {
            int cnt = 0; uint8_t et = 0;
            if (!r.read_list_hdr(cnt, et)) return false;
            out.schema.resize(static_cast<size_t>(cnt));
            ok = true;
            for (int i = 0; i < cnt; ++i) {
                if (!parse_schema_elem(r, out.schema[static_cast<size_t>(i)])) { ok = false; break; }
            }
        } else if (fid == 3 && ft == 6) ok = r.read_zz64(out.num_rows);
        else if (fid == 4 && ft == 9) {
            int cnt = 0; uint8_t et = 0;
            if (!r.read_list_hdr(cnt, et)) return false;
            out.row_groups.resize(static_cast<size_t>(cnt));
            ok = true;
            for (int i = 0; i < cnt; ++i) {
                if (!parse_row_group(r, out.row_groups[static_cast<size_t>(i)])) { ok = false; break; }
            }
        } else {
            ok = r.skip_val(ft);
        }
        if (!ok) { err = "Malformed Thrift FileMetaData field"; return false; }
    }
    build_schema_leaves(out);
    return true;
}

bool decode_column_chunk(const LeafColumn& leaf, const ColumnChunkMeta& cc,
                         const uint8_t* raw, size_t raw_len, int num_rows,
                         ColumnValues& out, std::string& err) {
    out = ColumnValues{};
    out.leaf = leaf;
    bool is_list = (leaf.max_rep > 0);

    std::vector<std::string> dict_bytes;
    std::vector<int64_t> dict_i64;
    std::vector<int32_t> dict_i32;

    if (!is_list) {
        if (leaf.max_def > 0) out.nulls.reserve(static_cast<size_t>(num_rows));
        if (leaf.phys_type == PQ_BYTE_ARRAY || leaf.phys_type == PQ_FIXED_LEN_BYTE_ARRAY) out.bytes.reserve(static_cast<size_t>(num_rows));
        else if (leaf.phys_type == PQ_INT64) out.i64.reserve(static_cast<size_t>(num_rows));
        else if (leaf.phys_type == PQ_INT32) out.i32.reserve(static_cast<size_t>(num_rows));
        else if (leaf.phys_type == PQ_BOOLEAN) out.bools.reserve(static_cast<size_t>(num_rows));
    }

    int cur_row = -1;
    size_t pos = 0;
    int64_t vals_seen = 0;

    auto dec_plain_ba = [](const uint8_t* p, size_t plen, int cnt, std::vector<std::string>& dst) -> bool {
        dst.resize(static_cast<size_t>(cnt));
        size_t o = 0;
        for (int i = 0; i < cnt; ++i) {
            if (o + 4 > plen) return false;
            uint32_t ln = 0;
            std::memcpy(&ln, p + o, 4);
            o += 4;
            if (o + ln > plen) return false;
            dst[static_cast<size_t>(i)].assign(reinterpret_cast<const char*>(p + o), ln);
            o += ln;
        }
        return true;
    };
    auto dec_plain_fixed = [](const uint8_t* p, size_t plen, int cnt, int flen, std::vector<std::string>& dst) -> bool {
        if (flen < 0 || static_cast<size_t>(cnt) * static_cast<size_t>(flen) > plen) return false;
        dst.resize(static_cast<size_t>(cnt));
        for (int i = 0; i < cnt; ++i) {
            dst[static_cast<size_t>(i)].assign(reinterpret_cast<const char*>(p + static_cast<size_t>(i * flen)), static_cast<size_t>(flen));
        }
        return true;
    };
    auto dec_plain_i64 = [](const uint8_t* p, size_t plen, int cnt, std::vector<int64_t>& dst) -> bool {
        if (static_cast<size_t>(cnt) * 8 > plen) return false;
        dst.resize(static_cast<size_t>(cnt));
        if (cnt > 0) std::memcpy(dst.data(), p, static_cast<size_t>(cnt) * 8);
        return true;
    };
    auto dec_plain_i32 = [](const uint8_t* p, size_t plen, int cnt, std::vector<int32_t>& dst) -> bool {
        if (static_cast<size_t>(cnt) * 4 > plen) return false;
        dst.resize(static_cast<size_t>(cnt));
        if (cnt > 0) std::memcpy(dst.data(), p, static_cast<size_t>(cnt) * 4);
        return true;
    };

    while (pos < raw_len && vals_seen < cc.num_values) {
        PageHeader ph;
        size_t hdr_len = 0;
        if (!parse_page_header(raw + pos, raw_len - pos, ph, hdr_len)) {
            err = "PageHeader parse error on " + leaf.path;
            return false;
        }
        pos += hdr_len;
        if (ph.comp_size < 0 || pos + static_cast<size_t>(ph.comp_size) > raw_len) {
            err = "Page payload out of bounds on " + leaf.path;
            return false;
        }
        const uint8_t* payload = raw + pos;
        size_t comp_len = static_cast<size_t>(ph.comp_size);
        pos += comp_len;

        if (ph.type == PQ_PAGE_DICT) {
            std::vector<uint8_t> uncomp;
            if (!decompress_page(cc.codec, payload, comp_len, static_cast<size_t>(std::max(0, ph.uncomp_size)), uncomp)) {
                err = "Dict page decompress failed on " + leaf.path;
                return false;
            }
            bool ok = false;
            if (leaf.phys_type == PQ_BYTE_ARRAY) ok = dec_plain_ba(uncomp.data(), uncomp.size(), ph.dict_num_values, dict_bytes);
            else if (leaf.phys_type == PQ_FIXED_LEN_BYTE_ARRAY) ok = dec_plain_fixed(uncomp.data(), uncomp.size(), ph.dict_num_values, leaf.type_length, dict_bytes);
            else if (leaf.phys_type == PQ_INT64) ok = dec_plain_i64(uncomp.data(), uncomp.size(), ph.dict_num_values, dict_i64);
            else if (leaf.phys_type == PQ_INT32) ok = dec_plain_i32(uncomp.data(), uncomp.size(), ph.dict_num_values, dict_i32);
            if (!ok) { err = "Dict decode failed on " + leaf.path; return false; }
            continue;
        }
        if (ph.type != PQ_PAGE_DATA && ph.type != PQ_PAGE_DATA_V2) continue;

        int nvals = ph.num_values;
        vals_seen += nvals;
        std::vector<uint32_t> rep_levels, def_levels;
        std::vector<uint8_t> uncomp_holder;
        const uint8_t* val_ptr = nullptr;
        size_t val_len = 0;

        if (!ph.is_v2) {
            if (!decompress_page(cc.codec, payload, comp_len, static_cast<size_t>(std::max(0, ph.uncomp_size)), uncomp_holder)) {
                err = "Data page decompress failed on " + leaf.path;
                return false;
            }
            size_t p = 0;
            if (leaf.max_rep > 0) {
                if (p + 4 > uncomp_holder.size()) return false;
                uint32_t rlen = 0; std::memcpy(&rlen, uncomp_holder.data() + p, 4); p += 4;
                if (p + rlen > uncomp_holder.size()) return false;
                if (!decode_rle_bitpacked(uncomp_holder.data() + p, rlen, bit_width_for_max(leaf.max_rep), nvals, rep_levels)) return false;
                p += rlen;
            }
            if (leaf.max_def > 0) {
                if (p + 4 > uncomp_holder.size()) return false;
                uint32_t dlen = 0; std::memcpy(&dlen, uncomp_holder.data() + p, 4); p += 4;
                if (p + dlen > uncomp_holder.size()) return false;
                if (!decode_rle_bitpacked(uncomp_holder.data() + p, dlen, bit_width_for_max(leaf.max_def), nvals, def_levels)) return false;
                p += dlen;
            }
            val_ptr = uncomp_holder.data() + p;
            val_len = uncomp_holder.size() - p;
        } else {
            size_t rlen = static_cast<size_t>(std::max(0, ph.v2_rep_len));
            size_t dlen = static_cast<size_t>(std::max(0, ph.v2_def_len));
            if (rlen + dlen > comp_len) return false;
            if (leaf.max_rep > 0 && rlen > 0) {
                if (!decode_rle_bitpacked(payload, rlen, bit_width_for_max(leaf.max_rep), nvals, rep_levels)) return false;
            }
            if (leaf.max_def > 0 && dlen > 0) {
                if (!decode_rle_bitpacked(payload + rlen, dlen, bit_width_for_max(leaf.max_def), nvals, def_levels)) return false;
            }
            const uint8_t* rem = payload + rlen + dlen;
            size_t rem_len = comp_len - rlen - dlen;
            if (ph.v2_is_compressed && cc.codec != PQ_CODEC_UNCOMPRESSED && rem_len > 0) {
                size_t uv = static_cast<size_t>(std::max<int>(0, ph.uncomp_size - static_cast<int>(rlen + dlen)));
                if (!decompress_page(cc.codec, rem, rem_len, uv, uncomp_holder)) return false;
                val_ptr = uncomp_holder.data();
                val_len = uncomp_holder.size();
            } else {
                val_ptr = rem;
                val_len = rem_len;
            }
        }

        int non_null = nvals;
        if (leaf.max_def > 0) {
            non_null = 0;
            uint32_t md = static_cast<uint32_t>(leaf.max_def);
            for (uint32_t dl : def_levels) if (dl == md) ++non_null;
        }

        std::vector<std::string> pg_bytes;
        std::vector<int64_t> pg_i64;
        std::vector<int32_t> pg_i32;
        std::vector<bool> pg_bools;

        if (non_null > 0) {
            if (ph.encoding == PQ_ENC_PLAIN_DICT || ph.encoding == PQ_ENC_RLE_DICT) {
                if (val_len == 0) return false;
                int bw = val_ptr[0];
                std::vector<uint32_t> idxs;
                if (!decode_rle_bitpacked(val_ptr + 1, val_len - 1, bw, non_null, idxs)) return false;
                if (leaf.phys_type == PQ_BYTE_ARRAY || leaf.phys_type == PQ_FIXED_LEN_BYTE_ARRAY) {
                    pg_bytes.resize(static_cast<size_t>(non_null));
                    for (int i = 0; i < non_null; ++i) {
                        if (idxs[static_cast<size_t>(i)] >= dict_bytes.size()) return false;
                        pg_bytes[static_cast<size_t>(i)] = dict_bytes[idxs[static_cast<size_t>(i)]];
                    }
                } else if (leaf.phys_type == PQ_INT64) {
                    pg_i64.resize(static_cast<size_t>(non_null));
                    for (int i = 0; i < non_null; ++i) {
                        if (idxs[static_cast<size_t>(i)] >= dict_i64.size()) return false;
                        pg_i64[static_cast<size_t>(i)] = dict_i64[idxs[static_cast<size_t>(i)]];
                    }
                } else if (leaf.phys_type == PQ_INT32) {
                    pg_i32.resize(static_cast<size_t>(non_null));
                    for (int i = 0; i < non_null; ++i) {
                        if (idxs[static_cast<size_t>(i)] >= dict_i32.size()) return false;
                        pg_i32[static_cast<size_t>(i)] = dict_i32[idxs[static_cast<size_t>(i)]];
                    }
                }
            } else if (ph.encoding == PQ_ENC_PLAIN) {
                bool ok = false;
                if (leaf.phys_type == PQ_BYTE_ARRAY) ok = dec_plain_ba(val_ptr, val_len, non_null, pg_bytes);
                else if (leaf.phys_type == PQ_FIXED_LEN_BYTE_ARRAY) ok = dec_plain_fixed(val_ptr, val_len, non_null, leaf.type_length, pg_bytes);
                else if (leaf.phys_type == PQ_INT64) ok = dec_plain_i64(val_ptr, val_len, non_null, pg_i64);
                else if (leaf.phys_type == PQ_INT32) ok = dec_plain_i32(val_ptr, val_len, non_null, pg_i32);
                else if (leaf.phys_type == PQ_BOOLEAN) {
                    if (static_cast<size_t>((non_null + 7) / 8) <= val_len) {
                        pg_bools.resize(static_cast<size_t>(non_null));
                        for (int i = 0; i < non_null; ++i) pg_bools[static_cast<size_t>(i)] = ((val_ptr[i >> 3] >> (i & 7)) & 1) != 0;
                        ok = true;
                    }
                }
                if (!ok) return false;
            } else if (ph.encoding == PQ_ENC_RLE && leaf.phys_type == PQ_BOOLEAN) {
                const uint8_t* bp = val_ptr;
                size_t bl = val_len;
                if (!ph.is_v2 && bl >= 4) { bp += 4; bl -= 4; }
                std::vector<uint32_t> u32s;
                if (!decode_rle_bitpacked(bp, bl, 1, non_null, u32s)) return false;
                pg_bools.resize(static_cast<size_t>(non_null));
                for (int i = 0; i < non_null; ++i) pg_bools[static_cast<size_t>(i)] = (u32s[static_cast<size_t>(i)] != 0);
            } else {
                err = "Unsupported Parquet encoding on " + leaf.path;
                return false;
            }
        }

        size_t vidx = 0;
        uint32_t max_def = static_cast<uint32_t>(leaf.max_def);
        if (!is_list) {
            for (int i = 0; i < nvals; ++i) {
                bool present = (leaf.max_def == 0) || (def_levels[static_cast<size_t>(i)] == max_def);
                if (leaf.max_def > 0) out.nulls.push_back(!present);
                if (leaf.phys_type == PQ_BYTE_ARRAY || leaf.phys_type == PQ_FIXED_LEN_BYTE_ARRAY) {
                    out.bytes.push_back(present ? std::move(pg_bytes[vidx++]) : std::string());
                } else if (leaf.phys_type == PQ_INT64) {
                    out.i64.push_back(present ? pg_i64[vidx++] : 0);
                } else if (leaf.phys_type == PQ_INT32) {
                    out.i32.push_back(present ? pg_i32[vidx++] : 0);
                } else if (leaf.phys_type == PQ_BOOLEAN) {
                    out.bools.push_back(present ? pg_bools[vidx++] : false);
                }
            }
        } else {
            for (int i = 0; i < nvals; ++i) {
                uint32_t rl = rep_levels.empty() ? 0 : rep_levels[static_cast<size_t>(i)];
                uint32_t dl = def_levels.empty() ? max_def : def_levels[static_cast<size_t>(i)];
                if (rl == 0) {
                    ++cur_row;
                    if (leaf.phys_type == PQ_BYTE_ARRAY || leaf.phys_type == PQ_FIXED_LEN_BYTE_ARRAY) out.list_bytes.emplace_back();
                    else if (leaf.phys_type == PQ_INT64) out.list_i64.emplace_back();
                    else if (leaf.phys_type == PQ_INT32) out.list_i32.emplace_back();
                }
                if (cur_row < 0) continue;
                size_t r = static_cast<size_t>(cur_row);
                if (dl == max_def) {
                    if (leaf.phys_type == PQ_BYTE_ARRAY || leaf.phys_type == PQ_FIXED_LEN_BYTE_ARRAY) out.list_bytes[r].push_back(std::move(pg_bytes[vidx++]));
                    else if (leaf.phys_type == PQ_INT64) out.list_i64[r].push_back(pg_i64[vidx++]);
                    else if (leaf.phys_type == PQ_INT32) out.list_i32[r].push_back(pg_i32[vidx++]);
                } else if (leaf.repeated_at_def > 0 && dl >= static_cast<uint32_t>(leaf.repeated_at_def)) {
                    if (leaf.phys_type == PQ_BYTE_ARRAY || leaf.phys_type == PQ_FIXED_LEN_BYTE_ARRAY) out.list_bytes[r].emplace_back();
                    else if (leaf.phys_type == PQ_INT64) out.list_i64[r].push_back(0);
                    else if (leaf.phys_type == PQ_INT32) out.list_i32[r].push_back(0);
                }
            }
        }
    }
    return true;
}

static int cmp_bytes(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen) noexcept {
    size_t m = std::min(alen, blen);
    if (m > 0) {
        int c = std::memcmp(a, b, m);
        if (c != 0) return c;
    }
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    return 0;
}

bool zone_map_overlaps_range(const Statistics& st, std::string_view lo, std::string_view hi_excl, bool exact) {
    if (!st.has_min_max) return true;
    const auto& mn = st.eff_min();
    const auto& mx = st.eff_max();
    const auto* lob = reinterpret_cast<const uint8_t*>(lo.data());
    if (exact) {
        if (!mn.empty() && cmp_bytes(lob, lo.size(), mn.data(), mn.size()) < 0) return false;
        if (!mx.empty() && cmp_bytes(lob, lo.size(), mx.data(), mx.size()) > 0) return false;
        return true;
    }
    if (!mx.empty() && !lo.empty() && cmp_bytes(mx.data(), mx.size(), lob, lo.size()) < 0) return false;
    if (!mn.empty() && !hi_excl.empty()) {
        const auto* hib = reinterpret_cast<const uint8_t*>(hi_excl.data());
        if (cmp_bytes(mn.data(), mn.size(), hib, hi_excl.size()) >= 0) return false;
    }
    return true;
}

bool zone_map_overlaps_i64(const Statistics& st, int64_t lo, bool has_lo, int64_t hi, bool has_hi) {
    if (!st.has_min_max) return true;
    const auto& mn = st.eff_min();
    const auto& mx = st.eff_max();
    if (mn.size() != 8 || mx.size() != 8) return true;
    int64_t min_v = 0, max_v = 0;
    std::memcpy(&min_v, mn.data(), 8);
    std::memcpy(&max_v, mx.data(), 8);
    if (has_lo && max_v < lo) return false;
    if (has_hi && min_v > hi) return false;
    return true;
}

bool split_block_bloom_might_contain(const uint8_t* raw, size_t len, std::string_view value) {
    /* Parquet BloomFilterHeader is a Compact Thrift struct at start of raw:
     * field 1 (i32): numBytes (must be multiple of 32 >= 32)
     * followed by algorithm/hash/compression structs and STOP (0x00), then `numBytes` bitset */
    if (!raw || len < 36) return true;
    ThriftReader tr{raw, std::min<size_t>(len, 128), 0};
    int32_t num_bytes = 0;
    int16_t last = 0;
    while (true) {
        int16_t fid = 0; uint8_t ft = 0; bool stop = false;
        if (!tr.read_field_hdr(last, fid, ft, stop)) return true;
        if (stop) break;
        last = fid;
        if (fid == 1 && ft == 5) { if (!tr.read_zz32(num_bytes)) return true; }
        else { if (!tr.skip_val(ft)) return true; }
    }
    if (num_bytes < 32 || (num_bytes & 31) != 0 || tr.pos + static_cast<size_t>(num_bytes) > len) return true;
    const uint8_t* bitset = raw + tr.pos;
    uint32_t num_blocks = static_cast<uint32_t>(num_bytes / 32);

    uint64_t h = xxh64_bytes(reinterpret_cast<const uint8_t*>(value.data()), value.size(), 0);
    uint32_t block_idx = static_cast<uint32_t>(((h >> 32) * static_cast<uint64_t>(num_blocks)) >> 32);
    const uint8_t* blk = bitset + static_cast<size_t>(block_idx) * 32;

    static constexpr uint32_t SALT[8] = {
        0x47b6137bU, 0x44974d91U, 0x8824ad5bU, 0xa2b7289dU,
        0x705495c7U, 0x2df1424bU, 0x9efc4947U, 0x5c6bfb31U
    };
    uint32_t key = static_cast<uint32_t>(h);
    for (int i = 0; i < 8; ++i) {
        uint32_t word = 0;
        std::memcpy(&word, blk + i * 4, 4);
        uint32_t mask = 1U << ((key * SALT[i]) >> 27);
        if ((word & mask) == 0) return false;
    }
    return true;
}

/* ParquetStore Implementation */
ParquetStore::ParquetStore(std::string base_url) : base_url_(std::move(base_url)) {
    while (!base_url_.empty() && base_url_.back() == '/') base_url_.pop_back();
}

void ParquetStore::clear_mem_cache() {
    std::lock_guard<std::mutex> lk(mu_);
    cache_.clear();
}

bool ParquetStore::get_footer(std::string_view rel_path, std::shared_ptr<FileMetaData>& meta_out,
                              int64_t& file_size_out, bool& mem_hit_out, bool& disk_hit_out, std::string& err) {
    mem_hit_out = false;
    disk_hit_out = false;
    std::string key(rel_path);
    while (!key.empty() && key.front() == '/') key.erase(0, 1);

    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = cache_.find(key);
        if (it != cache_.end()) {
            meta_out = it->second.meta;
            file_size_out = it->second.file_size;
            mem_hit_out = true;
            cache_hits_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
    }

    std::string url = base_url_ + "/" + key;

    {
        std::vector<uint8_t> fbytes;
        int64_t fsz = -1;
        if (CacheStore::instance().get_chunk("footer", url, -2, 0, fbytes, &fsz) && !fbytes.empty()) {
            auto md = std::make_shared<FileMetaData>();
            if (parse_file_metadata(fbytes.data(), fbytes.size(), *md, err)) {
                std::lock_guard<std::mutex> lk(mu_);
                cache_[key] = CachedFooter{md, fsz};
                meta_out = md;
                file_size_out = fsz;
                disk_hit_out = true;
                cache_hits_.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
        }
    }

    /* Adaptive 1-RTT cold tail prefetch: 1.25 MiB for 306 main shards (~939 KiB footers), 256 KiB for index shards */
    int64_t tail_Window = (key.find("base/v1/data/") != std::string::npos) ? 1310720 : 262144;
    HttpResp resp = HttpPool::instance().fetch_single(url, HttpRangeReq{-2, tail_Window}, 15000, true, true);
    if ((resp.status != 206 && resp.status != 200) || resp.body.size() < 8) {
        err = !resp.error.empty() ? resp.error : ("HTTP " + std::to_string(resp.status) + " fetching Parquet tail " + key);
        return false;
    }

    size_t blen = resp.body.size();
    if (std::memcmp(resp.body.data() + blen - 4, "PAR1", 4) != 0) {
        err = "Invalid Parquet tail magic on " + key;
        return false;
    }
    uint32_t footer_len = 0;
    std::memcpy(&footer_len, resp.body.data() + blen - 8, 4);
    int64_t fsz = resp.total_file_size > 0 ? resp.total_file_size : static_cast<int64_t>(blen);

    std::vector<uint8_t> footer_bytes;
    if (static_cast<size_t>(footer_len) + 8 <= blen) {
        /* 1-RTT FAST PATH HIT! */
        size_t start = blen - 8 - static_cast<size_t>(footer_len);
        footer_bytes.assign(resp.body.begin() + start, resp.body.begin() + start + footer_len);
    } else {
        int64_t fstart = fsz - 8 - static_cast<int64_t>(footer_len);
        HttpResp r2 = HttpPool::instance().fetch_single(url, HttpRangeReq{fstart, fstart + footer_len - 1}, 15000, true, true);
        if ((r2.status != 206 && r2.status != 200) || r2.body.size() < footer_len) {
            err = "HTTP failed fetching oversized Parquet footer on " + key;
            return false;
        }
        footer_bytes = std::move(r2.body);
    }

    auto md = std::make_shared<FileMetaData>();
    if (!parse_file_metadata(footer_bytes.data(), footer_bytes.size(), *md, err)) return false;

    /* Save footer and shard metadata to SQLite-backed local cache */
    CacheStore::instance().put_chunk("footer", url, key, -2, 0, fsz, resp.status,
                                     footer_bytes.data(), footer_bytes.size());

    {
        std::lock_guard<std::mutex> lk(mu_);
        cache_[key] = CachedFooter{md, fsz};
    }
    meta_out = md;
    file_size_out = fsz;
    return true;
}

bool ParquetStore::bloom_might_contain(std::string_view rel_path, const ColumnChunkMeta& cc, std::string_view exact_val) {
    if (cc.bloom_filter_offset <= 0) return true;
    std::string key(rel_path);
    while (!key.empty() && key.front() == '/') key.erase(0, 1);
    std::string url = base_url_ + "/" + key;

    int64_t b_len = cc.bloom_filter_length > 0 ? cc.bloom_filter_length : 32768;
    if (b_len > 262144) return true; /* Skip fetching large bloom filters when direct column is comparable */
    int64_t b_start = cc.bloom_filter_offset;
    int64_t b_end = b_start + b_len - 1;

    std::vector<uint8_t> cached;
    if (CacheStore::instance().get_chunk("bloom", url, b_start, b_end, cached) && !cached.empty()) {
        cache_hits_.fetch_add(1, std::memory_order_relaxed);
        return split_block_bloom_might_contain(cached.data(), cached.size(), exact_val);
    }

    HttpResp r = HttpPool::instance().fetch_single(url, HttpRangeReq{b_start, b_end}, 15000, true, true);
    if (r.status != 206 && r.status != 200) return true;
    if (!r.body.empty()) {
        CacheStore::instance().put_chunk("bloom", url, key, b_start, b_end, r.total_file_size, r.status,
                                         r.body.data(), r.body.size());
    }
    return split_block_bloom_might_contain(r.body.data(), r.body.size(), exact_val);
}

bool ParquetStore::fetch_columns_in_row_group(std::string_view rel_path, const FileMetaData& meta, int rg_idx,
                                              const std::vector<int>& col_idxs,
                                              std::map<int, ColumnValues>& out_cols, std::string& err) {
    if (col_idxs.empty()) return true;
    if (rg_idx < 0 || static_cast<size_t>(rg_idx) >= meta.row_groups.size()) {
        err = "RowGroup index out of range";
        return false;
    }
    const auto& rg = meta.row_groups[static_cast<size_t>(rg_idx)];

    std::string key(rel_path);
    while (!key.empty() && key.front() == '/') key.erase(0, 1);
    std::string url = base_url_ + "/" + key;

    struct ColSlice {
        int col_idx;
        int64_t start;
        int64_t len;
    };
    std::vector<ColSlice> slices;
    slices.reserve(col_idxs.size());
    for (int ci : col_idxs) {
        if (ci < 0 || static_cast<size_t>(ci) >= rg.columns.size()) continue;
        int64_t st = 0, ln = 0;
        rg.columns[static_cast<size_t>(ci)].chunk_range(st, ln);
        if (ln <= 0) continue;

        /* Check SQLite-backed local disk cache for this exact column chunk first */
        std::vector<uint8_t> cached_col;
        if (CacheStore::instance().get_chunk("column", url, st, st + ln - 1, cached_col) &&
            static_cast<int64_t>(cached_col.size()) == ln) {
            ColumnValues cv;
            if (decode_column_chunk(meta.leaves[static_cast<size_t>(ci)],
                                    rg.columns[static_cast<size_t>(ci)],
                                    cached_col.data(), cached_col.size(),
                                    static_cast<int>(rg.num_rows), cv, err)) {
                out_cols[ci] = std::move(cv);
                cache_hits_.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
        }
        slices.push_back({ci, st, ln});
    }
    if (slices.empty()) return true;
    std::sort(slices.begin(), slices.end(), [](const ColSlice& a, const ColSlice& b) { return a.start < b.start; });

    /* Coalesce adjacent uncached ColumnChunks separated by <= 64 KiB, and fetch disjoint spans concurrently over HTTP/2! */
    struct MergedSpan {
        int64_t start;
        int64_t end_incl;
        std::vector<ColSlice> items;
    };
    std::vector<MergedSpan> spans;
    for (const auto& s : slices) {
        int64_t s_end = s.start + s.len - 1;
        if (!spans.empty() && s.start - spans.back().end_incl <= 65536 &&
            (s_end - spans.back().start) <= 16 * 1024 * 1024) {
            spans.back().end_incl = std::max(spans.back().end_incl, s_end);
            spans.back().items.push_back(s);
        } else {
            spans.push_back({s.start, s_end, {s}});
        }
    }

    std::vector<HttpRangeReq> reqs;
    reqs.reserve(spans.size());
    for (const auto& sp : spans) reqs.push_back({sp.start, sp.end_incl});

    auto resps = HttpPool::instance().fetch_ranges_batch(url, reqs, 20000, true, true);
    for (size_t i = 0; i < spans.size(); ++i) {
        const auto& r = resps[i];
        if (r.status != 206 && r.status != 200) {
            err = !r.error.empty() ? r.error : ("HTTP " + std::to_string(r.status) + " fetching column range");
            return false;
        }
        for (const auto& item : spans[i].items) {
            int64_t rel_off = (r.status == 200) ? item.start : (item.start - spans[i].start);
            if (rel_off < 0 || static_cast<size_t>(rel_off + item.len) > r.body.size()) {
                err = "Column slice truncated in HTTP Range response";
                return false;
            }
            const uint8_t* slice_ptr = r.body.data() + rel_off;
            size_t slice_len = static_cast<size_t>(item.len);
            CacheStore::instance().put_chunk("column", url, key, item.start, item.start + item.len - 1,
                                             r.total_file_size, r.status, slice_ptr, slice_len);
            ColumnValues cv;
            if (!decode_column_chunk(meta.leaves[static_cast<size_t>(item.col_idx)],
                                     rg.columns[static_cast<size_t>(item.col_idx)],
                                     slice_ptr, slice_len,
                                     static_cast<int>(rg.num_rows), cv, err)) {
                return false;
            }
            out_cols[item.col_idx] = std::move(cv);
        }
    }
    return true;
}

} // namespace ctq
