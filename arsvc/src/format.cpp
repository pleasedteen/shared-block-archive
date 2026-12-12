#include "format.h"

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <unistd.h>

#include <algorithm>

#include "json.h"

// ---------------------------------------------------------------------------
// JSON manifest codec
// ---------------------------------------------------------------------------
std::string manifest_to_json(const Manifest& m) {
  std::string s;
  s.reserve(256 + m.files.size() * 160 + m.blocks.size() * 64);
  s += "{\"format\":\"arx/1\",\"blocks\":[";
  for (size_t i = 0; i < m.blocks.size(); ++i) {
    const auto& b = m.blocks[i];
    if (i) s += ',';
    s += "{\"id\":" + std::to_string(b.id) + ",\"size\":" + std::to_string(b.size) +
         ",\"sha256\":\"" + json_escape(b.sha256_hex) + "\"}";
  }
  s += "],\"files\":[";
  for (size_t i = 0; i < m.files.size(); ++i) {
    const auto& f = m.files[i];
    if (i) s += ',';
    s += "{\"id\":" + std::to_string(f.id) + ",\"path\":\"" + json_escape(f.path) +
         "\",\"size\":" + std::to_string(f.size) + ",\"sha256\":\"" +
         json_escape(f.sha256_hex) + "\",\"extents\":[";
    for (size_t k = 0; k < f.extents.size(); ++k) {
      const auto& e = f.extents[k];
      if (k) s += ',';
      s += "{\"block\":" + std::to_string(e.block) + ",\"pos\":" +
           std::to_string(e.pos) + ",\"len\":" + std::to_string(e.len) + "}";
    }
    s += "]}";
  }
  s += "]}";
  return s;
}

bool manifest_from_json(const std::string& text, Manifest* m, std::string* err) {
  JsonValue root;
  if (!json_parse(text, &root, err)) return false;
  if (root.type != JsonValue::OBJ) {
    if (err) *err = "manifest is not an object";
    return false;
  }
  if (root.S("format") != "arx/1") {
    if (err) *err = "unsupported manifest format";
    return false;
  }
  const JsonValue* blocks = root.A("blocks");
  const JsonValue* files = root.A("files");
  if (!blocks || !files) {
    if (err) *err = "manifest needs blocks[] and files[]";
    return false;
  }
  m->blocks.clear();
  m->files.clear();
  m->blocks.reserve(blocks->arr.size());
  for (const auto& b : blocks->arr) {
    ManifestBlock mb;
    mb.id = (uint32_t)b.N("id");
    mb.size = (uint64_t)b.N("size");
    mb.sha256_hex = b.S("sha256");
    if (mb.sha256_hex.size() != 64) {
      if (err) *err = "block " + std::to_string(mb.id) + ": bad sha256";
      return false;
    }
    m->blocks.push_back(std::move(mb));
  }
  m->files.reserve(files->arr.size());
  for (const auto& f : files->arr) {
    ManifestFile mf;
    mf.id = (uint32_t)f.N("id");
    mf.path = f.S("path");
    mf.size = (uint64_t)f.N("size");
    mf.sha256_hex = f.S("sha256");
    const JsonValue* ex = f.A("extents");
    if (!ex) {
      if (err) *err = "file " + mf.path + ": missing extents";
      return false;
    }
    for (const auto& e : ex->arr) {
      Extent x;
      x.block = (uint32_t)e.N("block");
      x.pos = (uint64_t)e.N("pos");
      x.len = (uint64_t)e.N("len");
      mf.extents.push_back(x);
    }
    m->files.push_back(std::move(mf));
  }
  return true;
}

// ---------------------------------------------------------------------------
// Record builders
// ---------------------------------------------------------------------------
void append_record(std::string* out, RecType type, const void* payload, size_t n) {
  size_t off = out->size();
  out->resize(off + kRecordHdrLen + n + 4);
  uint8_t* p = reinterpret_cast<uint8_t*>(&(*out)[off]);
  std::memcpy(p, kMagic, 4);
  p[4] = (uint8_t)type;
  wr_u32(p + 5, (uint32_t)n);
  if (n) std::memcpy(p + kRecordHdrLen, payload, n);
  wr_u32(p + kRecordHdrLen + n, crc32_update(0, p + 4, 5 + n));
}

void append_block_record(std::string* out, uint32_t id, uint64_t inner_len,
                         const std::string& sha256_hex, const void* data,
                         size_t data_len) {
  std::string payload;
  payload.resize(kBlockSubHdrLen + data_len);
  wr_u32(reinterpret_cast<uint8_t*>(&payload[0]), id);
  wr_u64(reinterpret_cast<uint8_t*>(&payload[4]), inner_len);
  std::vector<uint8_t> digest;
  if (!hex_decode(sha256_hex, &digest) || digest.size() != 32)
    throw std::runtime_error("bad sha256 hex");
  std::memcpy(&payload[8], digest.data(), 32);
  if (data_len) std::memcpy(&payload[kBlockSubHdrLen], data, data_len);
  append_record(out, RecType::Block, payload.data(), payload.size());
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------
StreamParser::StreamParser(Sink* sink, std::string tmp_dir)
    : sink_(sink), tmp_dir_(std::move(tmp_dir)) {}

StreamParser::~StreamParser() {
  if (tmp_) std::fclose(tmp_);
  if (!tmp_path_.empty()) ::unlink(tmp_path_.c_str());
  delete sha_;
}

void StreamParser::notice(const std::string& msg) { sink_->on_notice(msg); }

void StreamParser::reset_record() {
  st_ = St::Hdr;
  hdr_pos_ = 0;
  payload_got_ = 0;
  crc_pos_ = 0;
  crc_ = 0;
  small_.clear();
  sub_got_ = 0;
  blk_avail_ = 0;
  blk_sha_.clear();
  block_active_ = false;
  if (tmp_) {
    std::fclose(tmp_);
    tmp_ = nullptr;
  }
  if (!tmp_path_.empty()) {
    ::unlink(tmp_path_.c_str());
    tmp_path_.clear();
  }
  delete sha_;
  sha_ = nullptr;
}

void StreamParser::feed(const uint8_t* p, size_t n) {
  bytes_in_ += n;
  while (n > 0 && st_ != St::Stopped) {
    if (st_ == St::Hdr) {
      size_t take = std::min(n, kRecordHdrLen - hdr_pos_);
      std::memcpy(hdr_ + hdr_pos_, p, take);
      hdr_pos_ += take;
      p += take;
      n -= take;
      if (hdr_pos_ < kRecordHdrLen) return;
      hdr_pos_ = 0;
      if (std::memcmp(hdr_, kMagic, 4) != 0) {
        notice("lost record framing; resynchronising");
        size_t found = kRecordHdrLen;
        for (size_t i = 1; i + 4 <= kRecordHdrLen; ++i)
          if (std::memcmp(hdr_ + i, kMagic, 4) == 0) {
            found = i;
            break;
          }
        if (found == kRecordHdrLen) {
          std::memmove(hdr_, hdr_ + kRecordHdrLen - 3, 3);
          hdr_pos_ = 3;
        } else {
          std::memmove(hdr_, hdr_ + found, kRecordHdrLen - found);
          hdr_pos_ = kRecordHdrLen - found;
        }
        continue;
      }
      type_ = (RecType)hdr_[4];
      payload_len_ = rd_u32(hdr_ + 5);
      crc_ = crc32_update(0, hdr_ + 4, 5);
      payload_got_ = 0;
      crc_pos_ = 0;
      begin_payload();
      st_ = St::Payload;
      continue;
    }

    if (st_ == St::Payload) {
      uint64_t left = payload_len_ - payload_got_;
      size_t take = (size_t)std::min<uint64_t>(n, left);
      crc_ = crc32_update(crc_, p, take);
      block_bytes(p, take);
      payload_got_ += take;
      p += take;
      n -= take;
      if (payload_got_ == payload_len_) {
        if (type_ == RecType::Block && tmp_) std::fflush(tmp_);
        st_ = St::Crc;
        crc_pos_ = 0;
      }
      continue;
    }

    // St::Crc
    size_t take = std::min(n, (size_t)(4 - crc_pos_));
    std::memcpy(crc_bytes_ + crc_pos_, p, take);
    crc_pos_ += take;
    p += take;
    n -= take;
    if (crc_pos_ < 4) return;
    crc_want_ = rd_u32(crc_bytes_);
    bool ok = (crc_ == crc_want_);
    switch (type_) {
      case RecType::Manifest: {
        if (!manifest_seen_) {
          manifest_seen_ = true;
          if (!ok) {
            notice("manifest CRC mismatch; archive unusable");
            break;
          }
          Manifest m;
          std::string err;
          if (!manifest_from_json(small_, &m, &err)) {
            notice("manifest parse error: " + err);
            break;
          }
          small_.clear();
          small_.shrink_to_fit();
          sink_->on_manifest(m);
        }
        break;
      }
      case RecType::Block: {
        if (!block_active_) {
          notice("malformed block record ignored");
          break;
        }
        BlockResult r;
        if (!ok)
          r = BlockResult::Malformed;
        else if (blk_avail_ < blk_inner_)
          r = BlockResult::Truncated;
        else if (sha_ && sha_->finish_hex() != blk_sha_)
          r = BlockResult::ShaMismatch;
        else
          r = BlockResult::Ok;
        deliver_block(r);
        break;
      }
      case RecType::End: {
        uint64_t total = 0;
        uint32_t nblk = 0;
        if (small_.size() >= 12) {
          total = rd_u64((const uint8_t*)small_.data());
          nblk = rd_u32((const uint8_t*)small_.data() + 8);
        }
        if (!ok) notice("end record CRC mismatch");
        ended_ = true;
        sink_->on_end(total, nblk, true, true);
        reset_record();
        st_ = St::Stopped;
        return;
      }
      case RecType::Pad:
        if (!ok) notice("padding record CRC mismatch (ignored)");
        break;
    }
    reset_record();
  }
}

void StreamParser::begin_payload() {
  switch (type_) {
    case RecType::Manifest:
      if (payload_len_ > kMaxManifestBytes)
        throw std::runtime_error("manifest payload exceeds limit");
      small_.clear();
      break;
    case RecType::End:
      if (payload_len_ > kMaxSmallRecord)
        throw std::runtime_error("end payload exceeds limit");
      small_.clear();
      break;
    case RecType::Block: {
      if (payload_len_ < kBlockSubHdrLen) {
        notice("block record shorter than sub-header");
        block_active_ = false;
        break;
      }
      block_active_ = true;
      sub_got_ = 0;
      blk_avail_ = 0;
      blk_sha_.clear();
      std::string tpl = tmp_dir_ + "/blk-XXXXXX";
      std::vector<char> buf(tpl.begin(), tpl.end());
      buf.push_back('\0');
      int fd = ::mkstemp(buf.data());
      if (fd < 0)
        throw std::runtime_error("mkstemp: " + std::string(std::strerror(errno)));
      tmp_path_.assign(buf.data());
      tmp_ = ::fdopen(fd, "w+b");
      if (!tmp_) {
        ::close(fd);
        throw std::runtime_error("fdopen failed");
      }
      delete sha_;
      sha_ = new Sha256();
      break;
    }
    default:
      notice(std::string("unknown record type 0x") + hex_encode(&hdr_[4], 1) +
             "; skipped");
      break;
  }
}

void StreamParser::block_bytes(const uint8_t* p, size_t n) {
  switch (type_) {
    case RecType::Manifest:
    case RecType::End:
      small_.append(reinterpret_cast<const char*>(p), n);
      break;
    case RecType::Block:
      if (!block_active_) break;
      if (sub_got_ < kBlockSubHdrLen) {
        size_t take = std::min(n, kBlockSubHdrLen - sub_got_);
        std::memcpy(sub_ + sub_got_, p, take);
        sub_got_ += take;
        p += take;
        n -= take;
        if (sub_got_ == kBlockSubHdrLen) {
          blk_id_ = rd_u32(sub_);
          blk_inner_ = rd_u64(sub_ + 4);
          blk_sha_ = hex_encode(sub_ + 12, 32);
        }
      }
      if (n) {
        if (tmp_ && std::fwrite(p, 1, n, tmp_) != n)
          throw std::runtime_error("short write to block temp file");
        if (sha_) sha_->update(p, n);
        blk_avail_ += n;
      }
      break;
    default:
      break;  // 'P' payload is skipped
  }
}

void StreamParser::deliver_block(BlockResult r) {
  std::string path = tmp_path_;
  tmp_path_.clear();
  if (tmp_) {
    std::fclose(tmp_);
    tmp_ = nullptr;
  }
  ++blocks_seen_;
  data_bytes_ += blk_avail_;
  sink_->on_block(blk_id_, blk_inner_, blk_avail_, r, path);
  block_active_ = false;
}

bool StreamParser::finish() {
  if (ended_) return true;  // explicit END already closed the volume
  if (st_ == St::Hdr && hdr_pos_ == 0) {
    // Clean pause at a record boundary: stay ready for the next batch.
    sink_->on_end(data_bytes_, (uint32_t)blocks_seen_, true, false);
    reset_record();
    return true;
  }
  if (st_ == St::Payload && type_ == RecType::Block && block_active_) {
    // EOF cut the outer record itself mid-payload.  Surface it as truncated so
    // dependent files fail instead of waiting forever.
    if (tmp_) std::fflush(tmp_);
    deliver_block(BlockResult::Truncated);
  } else {
    notice("input ended in the middle of a record");
  }
  sink_->on_end(data_bytes_, (uint32_t)blocks_seen_, false, false);
  reset_record();
  st_ = St::Stopped;
  return false;
}
