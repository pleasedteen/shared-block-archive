#include "gen.h"

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include "util.h"

// Deterministic, fast avalanche mix (splitmix64-style).
static inline uint64_t mix64(uint64_t x) {
  x += 0x9E3779B97F4A7C15ull;
  x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
  x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
  return x ^ (x >> 31);
}

void fill_block_range(uint32_t id, uint64_t pos, uint64_t len, uint8_t* out) {
  uint64_t end = pos + len;
  uint64_t word = pos / 8;
  while (word * 8 < end) {
    uint64_t v = mix64(((uint64_t)id << 32) ^ word);
    uint64_t wstart = word * 8;
    // Intersect [wstart, wstart+8) with [pos, end).
    uint64_t a = std::max(wstart, pos);
    uint64_t b = std::min(wstart + 8, end);
    for (uint64_t k = a; k < b; ++k)
      out[k - pos] = (uint8_t)(v >> (8 * (k - wstart)));
    ++word;
  }
}

std::string block_sha_hex(uint32_t id, uint64_t size) {
  Sha256 sha;
  std::vector<uint8_t> buf(256 * 1024);
  uint64_t pos = 0;
  while (pos < size) {
    size_t n = (size_t)std::min<uint64_t>(size - pos, buf.size());
    fill_block_range(id, pos, n, buf.data());
    sha.update(buf.data(), n);
    pos += n;
  }
  return sha.finish_hex();
}

std::string file_sha_hex(const FileSpec& f) {
  Sha256 sha;
  std::vector<uint8_t> buf(256 * 1024);
  for (const auto& r : f.refs) {
    uint64_t pos = 0;
    while (pos < r.len) {
      size_t n = (size_t)std::min<uint64_t>(r.len - pos, buf.size());
      fill_block_range(r.block, r.pos + pos, n, buf.data());
      sha.update(buf.data(), n);
      pos += n;
    }
  }
  return sha.finish_hex();
}

Manifest VolumePlan::to_manifest() const {
  Manifest m;
  const std::vector<FileSpec>* list = &files;
  std::vector<FileSpec> composed;
  if (list->empty()) {
    composed.reserve(small_before.size() + small_after.size() + big_files.size());
    composed.insert(composed.end(), small_before.begin(), small_before.end());
    composed.insert(composed.end(), small_after.begin(), small_after.end());
    composed.insert(composed.end(), big_files.begin(), big_files.end());
    list = &composed;
  }
  for (const auto& b : blocks) {
    ManifestBlock mb;
    mb.id = b.id;
    mb.size = b.size;
    mb.sha256_hex = b.sha_hex;
    m.blocks.push_back(std::move(mb));
  }
  {
    for (const auto& f : *list) {
      ManifestFile mf;
      mf.id = (uint32_t)m.files.size();
      mf.path = f.path;
      mf.size = f.size;
      mf.sha256_hex = f.sha_hex;
      for (const auto& r : f.refs) {
        Extent e;
        e.block = r.block;
        e.pos = r.pos;
        e.len = r.len;
        mf.extents.push_back(e);
      }
      m.files.push_back(std::move(mf));
    }
  }
  return m;
}

std::string VolumePlan::manifest_json() const {
  return manifest_to_json(to_manifest());
}

// ---------------------------------------------------------------------------
// Demo workload
// ---------------------------------------------------------------------------
namespace {

constexpr uint32_t kDemoBlockSize = 1u << 20;   // 1 MiB
constexpr uint32_t kBulkBlocks = 160;           // 160 MiB of distinct valid data
constexpr uint32_t kLateBlockId = 10000;
constexpr uint64_t kLateBlockSize = 1u << 20;
constexpr uint32_t kSmallBeforeId = 9000;
constexpr uint32_t kSmallAfterId = 9001;
constexpr uint64_t kSmallSize = 4096;

FileSpec small_file(const std::string& path, uint32_t block, uint64_t size) {
  FileSpec f;
  f.path = path;
  BlockRef r;
  r.block = block;
  r.pos = 0;
  r.len = size;
  f.refs.push_back(r);
  f.size = size;
  f.sha_hex = file_sha_hex(f);
  return f;
}

}  // namespace

VolumePlan make_demo_plan() {
  VolumePlan p;
  // Bulk blocks: distinct, shipped exactly once, never resent.
  for (uint32_t i = 0; i < kBulkBlocks; ++i) {
    BlockSpec b;
    b.id = i;
    b.size = kDemoBlockSize;
    b.sha_hex = block_sha_hex(b.id, b.size);
    p.blocks.push_back(b);
  }
  p.late_block = kLateBlockId;
  p.late_block_size = kLateBlockSize;
  {
    BlockSpec b;
    b.id = kLateBlockId;
    b.size = kLateBlockSize;
    b.sha_hex = block_sha_hex(b.id, b.size);
    p.blocks.push_back(b);
  }
  for (auto id_size : {std::make_pair(kSmallBeforeId, kSmallSize),
                       std::make_pair(kSmallAfterId, kSmallSize)}) {
    BlockSpec b;
    b.id = id_size.first;
    b.size = id_size.second;
    b.sha_hex = block_sha_hex(b.id, b.size);
    p.blocks.push_back(b);
  }

  p.small_before.push_back(small_file("small/before-late.bin", kSmallBeforeId, kSmallSize));
  p.small_after.push_back(small_file("small/after-late.bin", kSmallAfterId, kSmallSize));

  // Two large files both reference every bulk block and the late block.
  // alpha places the late block mid-file and repeats block 7 twice;
  // beta references the bulk in reverse order and ends with the late block.
  for (int which = 0; which < 2; ++which) {
    FileSpec f;
    f.path = which == 0 ? "big/alpha.bin" : "big/beta.bin";
    for (uint32_t i = 0; i < kBulkBlocks; ++i) {
      uint32_t idx = which == 0 ? i : (kBulkBlocks - 1 - i);
      BlockRef r;
      r.block = idx;
      r.pos = 0;
      r.len = kDemoBlockSize;
      f.refs.push_back(r);
      f.size += r.len;
    }
    BlockRef late;
    late.block = kLateBlockId;
    late.pos = 0;
    late.len = kLateBlockSize;
    if (which == 0)
      f.refs.insert(f.refs.begin() + kBulkBlocks / 2, late);
    else
      f.refs.push_back(late);
    f.size += late.len;
    if (which == 0) {
      // Same block twice in one file, and a partial extent as well.
      BlockRef dup = f.refs[0];
      f.refs.push_back(dup);
      f.size += dup.len;
      BlockRef part;
      part.block = 7;
      part.pos = 4096;
      part.len = 1024;
      f.refs.push_back(part);
      f.size += part.len;
    }
    f.sha_hex = file_sha_hex(f);
    p.big_files.push_back(f);
  }

  // Ship: small-before block, all bulk blocks, LATE block, small-after block.
  p.ship_before.push_back(kSmallBeforeId);
  for (uint32_t i = 0; i < kBulkBlocks; ++i) p.ship_before.push_back(i);
  p.ship_after.push_back(kLateBlockId);
  p.ship_after.push_back(kSmallAfterId);
  return p;
}

// ---------------------------------------------------------------------------
// Emitters
// ---------------------------------------------------------------------------
size_t emit_pad(std::string* out, size_t n) {
  static const std::string zeros(64 * 1024, '\0');
  size_t before = out->size();
  size_t left = n;
  while (left > 0) {
    size_t chunk = std::min(left, zeros.size());
    append_record(out, RecType::Pad, zeros.data(), chunk);
    left -= chunk;
  }
  return out->size() - before;
}

size_t emit_manifest(std::string* out, const VolumePlan& plan) {
  size_t before = out->size();
  std::string json = plan.manifest_json();
  append_record(out, RecType::Manifest, json.data(), json.size());
  return out->size() - before;
}

size_t emit_block(std::string* out, const VolumePlan& plan, uint32_t id,
                  uint64_t truncate_after) {
  size_t before = out->size();
  const BlockSpec* spec = nullptr;
  for (const auto& b : plan.blocks)
    if (b.id == id) {
      spec = &b;
      break;
  }
  if (!spec) throw std::runtime_error("emit_block: unknown block id");
  uint64_t ship = spec->size;
  if (truncate_after < ship) ship = truncate_after;

  std::vector<uint8_t> data((size_t)ship);
  fill_block_range(id, 0, ship, data.data());

  // Block payload = 44-byte sub-header + data, then the container record.
  std::vector<uint8_t> payload((size_t)(kBlockSubHdrLen + ship));
  wr_u32(payload.data(), id);
  wr_u64(payload.data() + 4, spec->size);  // declares the full size
  std::vector<uint8_t> digest;
  hex_decode(spec->sha_hex, &digest);
  std::memcpy(payload.data() + 12, digest.data(), 32);
  if (ship) std::memcpy(payload.data() + kBlockSubHdrLen, data.data(), (size_t)ship);
  append_record(out, RecType::Block, payload.data(), payload.size());
  return out->size() - before;
}

size_t emit_end(std::string* out, uint64_t total_data_bytes, uint32_t block_records) {
  size_t before = out->size();
  uint8_t buf[12];
  wr_u64(buf, total_data_bytes);
  wr_u32(buf + 8, block_records);
  append_record(out, RecType::End, buf, sizeof buf);
  return out->size() - before;
}
