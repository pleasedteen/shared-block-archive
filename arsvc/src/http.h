// Minimal HTTP/1.1 server and client-side helpers.
//
// Server: one thread per connection, streaming request bodies with
// Content-Length or chunked transfer encoding, and streaming responses.  The
// service answers a request and closes the connection (Connection: close),
// which keeps the implementation small and predictable.
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <thread>

struct HttpRequest {
  std::string method;
  std::string target;  // raw request target
  std::string path;    // decoded path without query
  std::string query;   // raw query string
  std::map<std::string, std::string> headers;  // lower-case names

  int fd = -1;
  bool chunked = false;
  uint64_t content_length = 0;
  uint64_t body_remaining = 0;  // Content-Length mode
  bool body_done = false;
  bool is_head = false;

  // chunked decoding state
  uint64_t chunk_left = 0;
  bool chunk_need_crlf = false;

  std::string header(const std::string& lower_name) const {
    auto it = headers.find(lower_name);
    return it == headers.end() ? std::string() : it->second;
  }
  std::string query_param(const std::string& key) const;  // percent-decoded
};

class HttpConn {
 public:
  explicit HttpConn(int fd) : fd_(fd) {}
  ~HttpConn();

  // Blocks until a full request head is read.  Returns false on EOF/error.
  bool read_request(HttpRequest* req, std::string* err);
  // Streams up to n bytes of the request body.  Returns bytes read; 0 when the
  // body is exhausted.
  size_t read_body(HttpRequest* req, void* buf, size_t n, std::string* err);
  void drain_body(HttpRequest* req);

  // Response helpers.
  void status(int code, const std::string& reason = "");
  void header(const std::string& name, const std::string& value);
  // Ends the response head with Content-Length.
  void begin_body(uint64_t length);
  void write_all(const void* data, size_t n);
  void end();  // flush and shutdown

 private:
  bool read_more(size_t max_bytes);
  size_t buffered() const { return in_.size() - in_pos_; }
  size_t take_buffered(void* dst, size_t n);

  int fd_ = -1;
  std::string in_;
  size_t in_pos_ = 0;
  std::string out_;
};

// Accept loop in a background thread; `handler` runs per connection on its own
// thread and owns the HttpConn.
class HttpServer {
 public:
  using Handler = std::function<void(std::unique_ptr<HttpConn>)>;

  HttpServer(std::string bind_addr, int port, Handler handler);
  ~HttpServer();

  bool start(int* port_out, std::string* err);
  void stop();

 private:
  void accept_loop();

  std::string bind_addr_;
  int port_;
  Handler handler_;
  int listen_fd_ = -1;
  std::atomic<bool> running_{false};
  std::thread thread_;
};
