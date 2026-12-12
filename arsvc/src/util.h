// Tiny utility layer shared by the service and the demo tools.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// ---- little-endian helpers -------------------------------------------------
inline uint32_t rd_u32(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
inline uint64_t rd_u64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
  return v;
}
inline void wr_u32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}
inline void wr_u64(uint8_t* p, uint64_t v) {
  for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

// ---- CRC-32 (IEEE) ---------------------------------------------------------
uint32_t crc32_update(uint32_t crc, const void* data, size_t n);

// ---- SHA-256 (OpenSSL EVP) -------------------------------------------------
class Sha256 {
 public:
  Sha256();
  ~Sha256();
  Sha256(const Sha256&) = delete;
  Sha256& operator=(const Sha256&) = delete;

  void update(const void* data, size_t n);
  // Returns lowercase hex; may be called once.
  std::string finish_hex();

 private:
  void* ctx_ = nullptr;
};

std::string hex_encode(const uint8_t* p, size_t n);
bool hex_decode(const std::string& s, std::vector<uint8_t>* out);

// ---- misc ------------------------------------------------------------------
std::string json_escape(const std::string& s);
bool mkdir_p(const std::string& path, std::string* err);
bool parse_size(const std::string& s, uint64_t* out);  // "128MiB", "4096"
uint64_t peak_rss_kib();
std::string now_iso8601();
