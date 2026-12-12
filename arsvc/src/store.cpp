#include "store.h"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <stdexcept>

namespace {
constexpr size_t kCopyBuf = 256 * 1024;
// SHA-256 of the empty string.
constexpr const char* kEmptySha256 =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
}

const char* file_state_name(FileState s) {
  switch (s) {
    case FileState::Waiting: return "waiting";
    case FileState::Verifying: return "verifying";
    case FileState::Readable: return "readable";
    case FileState::Failed: return "failed";
  }
  return "?";
}

ArchiveStore::ArchiveStore(std::string data_path) : data_path_(std::move(data_path)) {}

ArchiveStore::~ArchiveStore() {
  if (data_fd_ >= 0) ::close(data_fd_);
}

bool ArchiveStore::open(std::string* err) {
  data_fd_ = ::open(data_path_.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
  if (data_fd_ < 0) {
    if (err) *err = "open " + data_path_ + ": " + std::strerror(errno);
    return false;
  }
  return true;
}

bool ArchiveStore::append_copy(const std::string& tmp_path, uint64_t size,
                               uint64_t* off_out, std::string* err) {
  int in = ::open(tmp_path.c_str(), O_RDONLY);
  if (in < 0) {
    if (err) *err = std::string("open temp block: ") + std::strerror(errno);
    return false;
  }
  std::lock_guard<std::mutex> wl(write_mu_);
  uint64_t off = data_end_;
  std::vector<char> buf(kCopyBuf);
  uint64_t left = size;
  while (left > 0) {
    size_t want = (size_t)std::min<uint64_t>(left, buf.size());
    ssize_t r = ::read(in, buf.data(), want);
    if (r <= 0) {
      ::close(in);
      if (err) *err = "short read from block temp file";
      return false;
    }
    size_t done = 0;
    while (done < (size_t)r) {
      ssize_t w = ::pwrite(data_fd_, buf.data() + done, (size_t)r - done,
                           (off_t)(off + done));
      if (w <= 0) {
        ::close(in);
        if (err) *err = std::string("pwrite: ") + std::strerror(errno);
        return false;
      }
      done += (size_t)w;
    }
    off += (uint64_t)r;
    left -= (uint64_t)r;
  }
  ::close(in);
  data_end_ = off;
  *off_out = off - size;
  return true;
}

void ArchiveStore::install_manifest(Manifest&& m) {
  std::lock_guard<std::mutex> lk(mu_);
  if (have_manifest_) return;
  have_manifest_ = true;
  for (const auto& b : m.blocks) {
    if (blocks_.count(b.id)) continue;
    BlockInfo bi;
    bi.declared = b.size;
    bi.sha_hex = b.sha256_hex;
    blocks_.emplace(b.id, bi);
  }
  files_.reserve(m.files.size());
  for (const auto& f : m.files) {
    FileInfo fi;
    fi.id = f.id;
    fi.path = f.path;
    fi.size = f.size;
    fi.sha_hex = f.sha256_hex;
    fi.extents = f.extents;
    std::string why;
    uint64_t pos = 0;
    for (const auto& e : f.extents) {
      auto it = blocks_.find(e.block);
      if (it == blocks_.end()) {
        why = "manifest references unknown block " + std::to_string(e.block);
        break;
      }
      if (e.pos + e.len > it->second.declared) {
        why = "extent beyond block " + std::to_string(e.block) + " size";
        break;
      }
      pos += e.len;
    }
    if (why.empty() && pos != f.size)
      why = "extents cover " + std::to_string(pos) + " of " + std::to_string(f.size);
    if (why.empty() && f.sha256_hex.size() != 64) why = "file has no valid sha256";
    for (const auto& e : f.extents) dependents_[e.block].push_back(f.id);
    if (!why.empty()) {
      fi.state = FileState::Failed;
      fi.failure = why;
    } else {
      for (const auto& e : f.extents) {
        auto bit = blocks_.find(e.block);
        if (!bit->second.ok && !bit->second.bad) fi.missing.insert(e.block);
      }
      // An empty file depends on no block; decide it now.
      if (f.extents.empty()) {
        if (f.sha256_hex == kEmptySha256)
          fi.state = FileState::Readable;
        else {
          fi.state = FileState::Failed;
          fi.failure = "empty file with non-empty sha256";
        }
      }
    }
    file_index_[f.id] = files_.size();
    path_to_id_[f.path] = f.id;
    files_.push_back(std::move(fi));
  }
  for (auto& kv : dependents_) {
    std::vector<uint32_t>& ids = kv.second;
    std::sort(ids.begin(), ids.end());
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
  }
}

void ArchiveStore::add_block_ok(uint32_t id, uint64_t declared, uint64_t avail,
                                const std::string& tmp_path) {
  if (avail != declared) {
    add_block_bad(id, declared, avail, "length mismatch");
    ::unlink(tmp_path.c_str());
    return;
  }
  {
    // Cheap pre-check: never store bytes for an unknown or already-decided
    // block.  Ingest is single-flight, so this cannot race with another copy.
    std::lock_guard<std::mutex> lk(mu_);
    auto it = blocks_.find(id);
    if (it == blocks_.end()) {
      ::unlink(tmp_path.c_str());
      return;  // not referenced by the manifest
    }
    if (it->second.ok || it->second.bad) {
      it->second.duplicate = true;
      ::unlink(tmp_path.c_str());
      return;
    }
  }
  uint64_t off = 0;
  std::string err;
  try {
    if (!append_copy(tmp_path, avail, &off, &err)) throw std::runtime_error(err);
  } catch (...) {
    ::unlink(tmp_path.c_str());
    throw;
  }
  ::unlink(tmp_path.c_str());

  std::vector<PendingVerify> verify;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = blocks_.find(id);
    if (it == blocks_.end()) return;  // manifest changed underneath us
    BlockInfo& bi = it->second;
    if (bi.ok || bi.bad) return;
    bi.ok = true;
    bi.off = off;
    bi.size = avail;
    ++blocks_ok_;
    auto deps = dependents_.find(id);
    if (deps == dependents_.end()) return;
    for (uint32_t fid : deps->second) {
      auto fi = file_index_.find(fid);
      if (fi == file_index_.end()) continue;
      FileInfo& f = files_[fi->second];
      if (f.state != FileState::Waiting) continue;
      f.missing.erase(id);
      if (!f.missing.empty()) continue;
      PendingVerify pv;
      pv.file_id = fid;
      pv.extents = f.extents;
      pv.sha_hex = f.sha_hex;
      pv.offsets.reserve(f.extents.size());
      bool ok = true;
      for (const auto& e : f.extents) {
        auto b2 = blocks_.find(e.block);
        if (b2 == blocks_.end() || !b2->second.ok) {
          ok = false;
          break;
        }
        pv.offsets.push_back(b2->second.off + e.pos);
      }
      if (ok) {
        f.state = FileState::Verifying;
        verify.push_back(std::move(pv));
      } else {
        f.state = FileState::Failed;
        f.failure = "internal: block metadata missing at verification";
      }
    }
  }
  if (!verify.empty()) verify_pending(std::move(verify));
}

void ArchiveStore::add_block_bad(uint32_t id, uint64_t declared, uint64_t avail,
                                 const std::string& reason) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = blocks_.find(id);
  if (it != blocks_.end()) {
    BlockInfo& bi = it->second;
    if (bi.ok || bi.bad) return;  // first outcome wins
    bi.bad = true;
    bi.bad_reason = reason;
  }
  ++blocks_bad_;
  BadBlock bb;
  bb.id = id;
  bb.declared = declared;
  bb.arrived = avail;
  bb.reason = reason;
  auto deps = dependents_.find(id);
  if (deps != dependents_.end()) {
    for (uint32_t fid : deps->second) {
      auto fi = file_index_.find(fid);
      if (fi == file_index_.end()) continue;
      FileInfo& f = files_[fi->second];
      if (f.state == FileState::Readable) continue;
      f.bad_blocks.push_back(id);
      if (f.state == FileState::Waiting || f.state == FileState::Verifying) {
        f.state = FileState::Failed;
        f.failure = "depends on bad block " + std::to_string(id) + " (" + reason + ")";
      }
      bb.files.push_back(f.path);
    }
  }
  bad_.push_back(std::move(bb));
}

void ArchiveStore::verify_pending(std::vector<PendingVerify> work) {
  std::vector<uint8_t> buf(kCopyBuf);
  for (auto& pv : work) {
    Sha256 sha;
    bool io_ok = true;
    for (size_t i = 0; i < pv.extents.size() && io_ok; ++i) {
      uint64_t left = pv.extents[i].len;
      uint64_t src = pv.offsets[i];
      while (left > 0) {
        size_t want = (size_t)std::min<uint64_t>(left, buf.size());
        ssize_t r = ::pread(data_fd_, buf.data(), want, (off_t)src);
        if (r <= 0) {
          io_ok = false;
          break;
        }
        sha.update(buf.data(), (size_t)r);
        src += (uint64_t)r;
        left -= (uint64_t)r;
      }
    }
    std::string digest = io_ok ? sha.finish_hex() : std::string();
    std::lock_guard<std::mutex> lk(mu_);
    auto fi = file_index_.find(pv.file_id);
    if (fi == file_index_.end()) continue;
    FileInfo& f = files_[fi->second];
    if (f.state != FileState::Verifying) continue;
    if (!io_ok) {
      f.state = FileState::Failed;
      f.failure = "I/O error while verifying assembled file";
    } else if (digest != pv.sha_hex) {
      f.state = FileState::Failed;
      f.failure = "assembled file sha256 mismatch";
    } else {
      f.state = FileState::Readable;
    }
  }
}

void ArchiveStore::end_of_volume(bool clean_end) {
  std::lock_guard<std::mutex> lk(mu_);
  volume_ended_ = true;
  for (auto& f : files_) {
    if (f.state != FileState::Waiting && f.state != FileState::Verifying) continue;
    f.state = FileState::Failed;
    if (!f.missing.empty()) {
      std::string ids;
      for (uint32_t b : f.missing) {
        if (!ids.empty()) ids += ",";
        ids += std::to_string(b);
      }
      f.failure = (clean_end ? "volume ended without blocks: "
                             : "input ended (truncated volume) without blocks: ") +
                  ids;
    } else {
      f.failure = "volume ended before verification completed";
    }
  }
}

bool ArchiveStore::has_manifest() const {
  std::lock_guard<std::mutex> lk(mu_);
  return have_manifest_;
}

bool ArchiveStore::known_file(const std::string& name) const {
  std::lock_guard<std::mutex> lk(mu_);
  return path_to_id_.count(name) > 0;
}

bool ArchiveStore::file_status(const std::string& name, FileInfo* out) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = path_to_id_.find(name);
  if (it == path_to_id_.end()) return false;
  *out = files_[file_index_.at(it->second)];
  return true;
}

std::vector<FileInfo> ArchiveStore::all_files() const {
  std::lock_guard<std::mutex> lk(mu_);
  return files_;
}

std::vector<BadBlock> ArchiveStore::bad_blocks() const {
  std::lock_guard<std::mutex> lk(mu_);
  return bad_;
}

bool ArchiveStore::download_plan(const std::string& name,
                                 std::vector<DownloadPiece>* pieces,
                                 uint64_t* size, FileState* state,
                                 std::string* failure) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = path_to_id_.find(name);
  if (it == path_to_id_.end()) {
    if (failure) *failure = "unknown file";
    if (state) *state = FileState::Failed;
    return false;
  }
  const FileInfo& f = files_[file_index_.at(it->second)];
  if (state) *state = f.state;
  if (failure) *failure = f.failure;
  if (f.state != FileState::Readable) return false;
  pieces->clear();
  pieces->reserve(f.extents.size());
  for (const auto& e : f.extents) {
    auto bi = blocks_.find(e.block);
    DownloadPiece p;
    p.src_off = bi->second.off + e.pos;
    p.len = e.len;
    pieces->push_back(p);
  }
  *size = f.size;
  return true;
}

bool ArchiveStore::pread_data(void* buf, size_t n, uint64_t off) const {
  size_t done = 0;
  while (done < n) {
    ssize_t r = ::pread(data_fd_, (char*)buf + done, n - done, (off_t)(off + done));
    if (r > 0) {
      done += (size_t)r;
      continue;
    }
    if (r < 0 && errno == EINTR) continue;
    return false;
  }
  return true;
}

ArchiveStore::Stats ArchiveStore::stats() const {
  std::lock_guard<std::mutex> lk(mu_);
  Stats s;
  s.ingest_bytes = ingest_bytes_;
  s.blocks_ok = blocks_ok_;
  s.blocks_bad = blocks_bad_;
  s.data_bytes = data_end_;
  s.volume_ended = volume_ended_;
  for (const auto& f : files_) {
    if (f.state == FileState::Waiting || f.state == FileState::Verifying) ++s.files_waiting;
    else if (f.state == FileState::Readable) ++s.files_readable;
    else ++s.files_failed;
  }
  return s;
}

void ArchiveStore::add_ingest_bytes(uint64_t n) {
  std::lock_guard<std::mutex> lk(mu_);
  ingest_bytes_ += n;
}
