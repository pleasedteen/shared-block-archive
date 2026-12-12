// Archive stream format and an incremental parser.
//
// Container records (all integers little-endian):
//
//   magic "ARX1" | type u8 | payload_len u32 | payload[payload_len] | crc32 u32
//
//   crc32 covers type|payload_len|payload.
//   'M' manifest : payload = UTF-8 JSON describing every file and every block
//                  *before* any block data.  Exactly one, first.
//   'B' block    : payload = id u32 | inner_len u64 | sha256[32] | data[...]
//                  payload_len = 44 + bytes(data actually shipped).
//   'E' end      : payload = total_data_bytes u64 | block_records u32.
//   'P' padding  : payload ignored; lets a sender pad a batch arbitrarily.
//
// "Outer boundary complete, block body short" is representable: the 'B' record
// keeps its own payload_len/CRC intact while the 44-byte block sub-header
// declares inner_len > shipped data.  Such a block is reported Truncated and
// every file whose extents use it is failed.
//
// The parser accepts arbitrary byte slices and never holds a whole block in
// RAM: block data streams to a temp file while being SHA-256 hashed.
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "util.h"

constexpr size_t kRecordHdrLen = 9;     // magic + type + len
constexpr size_t kBlockSubHdrLen = 44;  // id + inner_len + sha256
constexpr char kMagic[4] = {'A', 'R', 'X', '1'};
constexpr uint64_t kMaxManifestBytes = 16ull << 20;
constexpr uint64_t kMaxSmallRecord = 4096;

enum class RecType : uint8_t { Manifest = 'M', Block = 'B', End = 'E', Pad = 'P' };

struct Extent {
  uint32_t block = 0;
  uint64_t pos = 0;  // offset inside the block payload
  uint64_t len = 0;  // bytes contributed to the file
};

struct ManifestBlock {
  uint32_t id = 0;
  uint64_t size = 0;
  std::string sha256_hex;
};

struct ManifestFile {
  uint32_t id = 0;
  std::string path;
  uint64_t size = 0;
  std::string sha256_hex;       // whole-file digest, checked before readable
  std::vector<Extent> extents;  // in output order; a block may repeat
};

struct Manifest {
  std::vector<ManifestBlock> blocks;
  std::vector<ManifestFile> files;
};

std::string manifest_to_json(const Manifest& m);
bool manifest_from_json(const std::string& text, Manifest* m, std::string* err);

// Record builders used by the producer/demo.
void append_record(std::string* out, RecType type, const void* payload, size_t n);
void append_block_record(std::string* out, uint32_t id, uint64_t inner_len,
                         const std::string& sha256_hex, const void* data,
                         size_t data_len);

class StreamParser {
 public:
  enum class BlockResult { Ok, Truncated, ShaMismatch, Malformed };

  struct Sink {
    virtual ~Sink() = default;
    virtual void on_manifest(const Manifest& m) = 0;
    // The outer record was consumed. `tmp_path` holds `avail` bytes (empty
    // when avail == 0). The sink owns that temp file from here on.
    virtual void on_block(uint32_t id, uint64_t declared, uint64_t avail,
                          BlockResult result, const std::string& tmp_path) = 0;
    virtual void on_notice(const std::string& msg) = 0;
    // `explicit_end` is true only when an 'E' record closed the volume; a
    // clean EOF at a record boundary means "batch paused", not "volume over".
    virtual void on_end(uint64_t total_data_bytes, uint32_t block_records,
                        bool complete, bool explicit_end) = 0;
  };

  StreamParser(Sink* sink, std::string tmp_dir);
  ~StreamParser();

  void feed(const uint8_t* data, size_t n);
  // Ends a *batch*: EOF at a record boundary is a clean pause (the sender may
  // append more later), so this is not an error.  Returns false when EOF hit
  // in the middle of a record; a pending truncated block is delivered first.
  bool finish();

 private:
  void begin_payload();
  void block_bytes(const uint8_t* p, size_t n);
  void end_record();
  void deliver_block(BlockResult r);
  void reset_record();
  void notice(const std::string& msg);

  Sink* sink_;
  std::string tmp_dir_;

  enum class St { Hdr, Payload, Crc, Stopped } st_ = St::Hdr;
  uint8_t hdr_[kRecordHdrLen];
  size_t hdr_pos_ = 0;
  RecType type_ = RecType::Pad;
  uint64_t payload_len_ = 0;

  uint64_t payload_got_ = 0;
  uint32_t crc_ = 0;
  uint8_t crc_bytes_[4];
  size_t crc_pos_ = 0;
  uint32_t crc_want_ = 0;

  std::string small_;       // manifest / end payload accumulation
  bool manifest_seen_ = false;
  bool have_manifest_ = false;

  uint8_t sub_[kBlockSubHdrLen];
  size_t sub_got_ = 0;
  uint32_t blk_id_ = 0;
  uint64_t blk_inner_ = 0;
  std::string blk_sha_;
  uint64_t blk_avail_ = 0;
  std::FILE* tmp_ = nullptr;
  std::string tmp_path_;
  Sha256* sha_ = nullptr;
  bool block_active_ = false;

  bool ended_ = false;  // explicit 'E' record consumed
  uint64_t bytes_in_ = 0;
  uint64_t blocks_seen_ = 0;
  uint64_t data_bytes_ = 0;
};
