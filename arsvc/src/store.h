// Archive state: manifest index, block store on disk, per-file readiness.
//
// Block bytes are appended to one data file ("blocks.dat") and referenced by
// (offset,size).  Only the manifest and small bookkeeping live in RAM, so peak
// RSS is independent of how large the volume is.
#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "format.h"

struct BlockInfo {
  uint64_t declared = 0;
  std::string sha_hex;
  uint64_t off = 0;
  uint64_t size = 0;
  bool ok = false;
  bool bad = false;
  std::string bad_reason;
  bool duplicate = false;
};

struct BadBlock {
  uint32_t id = 0;
  uint64_t declared = 0;
  uint64_t arrived = 0;
  std::string reason;
  std::vector<std::string> files;  // affected file paths
};

enum class FileState { Waiting, Verifying, Readable, Failed };

const char* file_state_name(FileState s);

struct FileInfo {
  uint32_t id = 0;
  std::string path;
  uint64_t size = 0;
  std::string sha_hex;
  std::vector<Extent> extents;
  FileState state = FileState::Waiting;
  std::set<uint32_t> missing;      // blocks still awaited
  std::vector<uint32_t> bad_blocks;
  std::string failure;
};

// One piece of an assembled file: source offset in blocks.dat + length.
struct DownloadPiece {
  uint64_t src_off = 0;
  uint64_t len = 0;
};

class ArchiveStore {
 public:
  explicit ArchiveStore(std::string data_path);
  ~ArchiveStore();
  ArchiveStore(const ArchiveStore&) = delete;
  ArchiveStore& operator=(const ArchiveStore&) = delete;

  bool open(std::string* err);

  // ---- ingest side -------------------------------------------------------
  void install_manifest(Manifest&& m);
  // Block bytes are available in `tmp_path` (avail bytes) and match `sha`.
  // The store takes ownership of the temp file.
  void add_block_ok(uint32_t id, uint64_t declared, uint64_t avail,
                    const std::string& tmp_path);
  // The outer record was complete but the block is unusable.
  void add_block_bad(uint32_t id, uint64_t declared, uint64_t avail,
                     const std::string& reason);
  void end_of_volume(bool clean_end);

  // ---- query / download side --------------------------------------------
  bool has_manifest() const;
  bool known_file(const std::string& name) const;
  bool file_status(const std::string& name, FileInfo* out) const;
  std::vector<FileInfo> all_files() const;
  std::vector<BadBlock> bad_blocks() const;
  // Fills the read plan for a readable file; false otherwise.
  bool download_plan(const std::string& name, std::vector<DownloadPiece>* pieces,
                     uint64_t* size, FileState* state,
                     std::string* failure) const;
  bool pread_data(void* buf, size_t n, uint64_t off) const;

  struct Stats {
    uint64_t ingest_bytes = 0;
    uint64_t blocks_ok = 0;
    uint64_t blocks_bad = 0;
    uint64_t files_waiting = 0;
    uint64_t files_readable = 0;
    uint64_t files_failed = 0;
    uint64_t data_bytes = 0;
    bool volume_ended = false;
  };
  Stats stats() const;
  void add_ingest_bytes(uint64_t n);

 private:
  struct PendingVerify {
    uint32_t file_id = 0;
    std::vector<Extent> extents;
    std::vector<uint64_t> offsets;
    std::string sha_hex;
  };

  bool append_copy(const std::string& tmp_path, uint64_t size, uint64_t* off,
                   std::string* err);
  void verify_pending(std::vector<PendingVerify> work);

  mutable std::mutex mu_;
  std::mutex write_mu_;  // serialises appends to blocks.dat
  int data_fd_ = -1;
  std::atomic<uint64_t> data_end_{0};
  std::string data_path_;

  bool have_manifest_ = false;
  bool volume_ended_ = false;
  std::unordered_map<uint32_t, BlockInfo> blocks_;
  std::unordered_map<uint32_t, std::vector<uint32_t>> dependents_;
  std::unordered_map<uint32_t, size_t> file_index_;
  std::unordered_map<std::string, uint32_t> path_to_id_;
  std::vector<FileInfo> files_;
  std::vector<BadBlock> bad_;

  uint64_t ingest_bytes_ = 0;
  uint64_t blocks_ok_ = 0;
  uint64_t blocks_bad_ = 0;
};
