// Blocking HTTP/1.1 client used by the demo and integration tests.
#pragma once

#include <cstdint>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

class HttpClient {
 public:
  HttpClient() = default;
  ~HttpClient();
  HttpClient(const HttpClient&) = delete;
  HttpClient& operator=(const HttpClient&) = delete;

  bool connect_to(const std::string& host, int port, std::string* err, int timeout_ms = 10000);
  void close();

  // Sends the request head. body_len must match what is written via write().
  bool send_head(const std::string& method, const std::string& target,
                 const std::vector<std::pair<std::string, std::string>>& headers,
                 uint64_t body_len, std::string* err);
  bool write(const void* data, size_t n);
  bool write(const std::string& s) { return write(s.data(), s.size()); }
  bool write_chunk(const void* data, size_t n);
  bool write_chunk(const std::string& s) { return write_chunk(s.data(), s.size()); }
  bool write_chunk_end();

  // Reads the status line and headers. Sets body_remaining from
  // Content-Length (-1 if unknown/close-delimited).
  bool read_head(int* status, std::string* err);
  std::string header(const std::string& lower_name) const;

  // Streams response body. Returns bytes read; 0 at EOF.
  size_t read_body(void* buf, size_t n, std::string* err);
  // Reads the whole body into a string (for small JSON responses).
  bool read_all(std::string* out, std::string* err);
  uint64_t body_remaining() const { return body_remaining_; }
  int fd_debug() const { return fd_; }

 private:
  bool fill(size_t want);
  size_t take(void* dst, size_t n);

  int fd_ = -1;
  std::string host_;
  int port_ = 0;
  std::string in_;
  size_t in_pos_ = 0;
  std::map<std::string, std::string> headers_;
  uint64_t body_remaining_ = 0;
  bool body_eof_ = false;
};

// Convenience one-shot GET returning status + body.
int http_get(const std::string& host, int port, const std::string& target,
             std::string* body, std::string* err);
