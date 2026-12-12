// Deterministic archive content used by the demo and integration tests.
//
// Every block's bytes are a pure function of its id, so neither the demo nor
// the test suite needs to store the expected payloads: they regenerate them.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "format.h"

// Fills `len` bytes of block `id` starting at block offset `pos`.
void fill_block_range(uint32_t id, uint64_t pos, uint64_t len, uint8_t* out);
std::string block_sha_hex(uint32_t id, uint64_t size);

struct BlockRef {
  uint32_t block = 0;
  uint64_t pos = 0;
  uint64_t len = 0;
};

struct FileSpec {
  std::string path;
  std::vector<BlockRef> refs;  // in file order; duplicates allowed
  uint64_t size = 0;
  std::string sha_hex;
};

struct BlockSpec {
  uint32_t id = 0;
  uint64_t size = 0;
  std::string sha_hex;
};

struct VolumePlan {
  std::vector<BlockSpec> blocks;  // manifest block table
  std::vector<FileSpec> files;
  std::vector<FileSpec> big_files;
  std::vector<FileSpec> small_before;  // readable before the late block
  std::vector<FileSpec> small_after;   // readable after the late block
  uint32_t late_block = 0;
  uint64_t late_block_size = 0;
  // Blocks to ship before / after the late block, in stream order.
  std::vector<uint32_t> ship_before;
  std::vector<uint32_t> ship_after;

  Manifest to_manifest() const;
  std::string manifest_json() const;
};

// The demo's fixed workload: >=128 MiB of distinct valid blocks, two large
// files sharing every block and both waiting on one late block, plus one small
// file shipped before and one after the late block.
VolumePlan make_demo_plan();

// Streams the concatenated content of a file (regenerating block bytes) into
// SHA-256 and returns its hex digest.
std::string file_sha_hex(const FileSpec& f);

// Record emitters; `out` grows as a full record.
size_t emit_pad(std::string* out, size_t n);
size_t emit_manifest(std::string* out, const VolumePlan& plan);
// Sends block `id`.  When truncate_after is < size only that many payload bytes
// are shipped while the block header still declares the full size, so the outer
// record stays complete but the block body is short.
size_t emit_block(std::string* out, const VolumePlan& plan, uint32_t id,
                  uint64_t truncate_after);
size_t emit_end(std::string* out, uint64_t total_data_bytes, uint32_t block_records);
