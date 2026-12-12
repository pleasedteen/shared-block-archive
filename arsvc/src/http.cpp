#include "http.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <memory>

namespace {

std::string lower(std::string s) {
  for (auto& c : s) c = (char)tolower((unsigned char)c);
  return s;
}

std::string trim(const std::string& s) {
  size_t a = s.find_first_not_of(" \t\r\n");
  if (a == std::string::npos) return "";
  size_t b = s.find_last_not_of(" \t\r\n");
  return s.substr(a, b - a + 1);
}

int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string url_decode(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      int a = hexval(s[i + 1]), b = hexval(s[i + 2]);
      if (a >= 0 && b >= 0) {
        out += (char)((a << 4) | b);
        i += 2;
        continue;
      }
    }
    if (s[i] == '+') {
      out += ' ';
      continue;
    }
    out += s[i];
  }
  return out;
}

const char* reason_for(int code) {
  switch (code) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 425: return "Too Early";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default: return "Unknown";
  }
}

}  // namespace

std::string HttpRequest::query_param(const std::string& key) const {
  size_t i = 0;
  while (i < query.size()) {
    size_t amp = query.find('&', i);
    if (amp == std::string::npos) amp = query.size();
    std::string kv = query.substr(i, amp - i);
    size_t eq = kv.find('=');
    std::string k = eq == std::string::npos ? kv : kv.substr(0, eq);
    std::string v = eq == std::string::npos ? "" : kv.substr(eq + 1);
    if (url_decode(k) == key) return url_decode(v);
    i = amp + 1;
  }
  return "";
}

// ---------------------------------------------------------------------------
HttpConn::~HttpConn() {
  if (fd_ >= 0) ::close(fd_);
}

bool HttpConn::read_more(size_t max_bytes) {
  if (in_pos_ > 65536) {
    in_.erase(0, in_pos_);
    in_pos_ = 0;
  }
  char buf[16384];
  size_t want = std::min(max_bytes, sizeof buf);
  if (want == 0) want = 1;
  while (true) {
    ssize_t r = ::recv(fd_, buf, want, 0);
    if (r > 0) {
      in_.append(buf, (size_t)r);
      return true;
    }
    if (r < 0 && errno == EINTR) continue;
    return false;
  }
}

size_t HttpConn::take_buffered(void* dst, size_t n) {
  size_t take = std::min(n, buffered());
  std::memcpy(dst, in_.data() + in_pos_, take);
  in_pos_ += take;
  if (in_pos_ == in_.size()) {
    in_.clear();
    in_pos_ = 0;
  }
  return take;
}

bool HttpConn::read_request(HttpRequest* req, std::string* err) {
  *req = HttpRequest{};
  req->fd = fd_;
  size_t head_end;
  while (true) {
    size_t pos = in_.find("\r\n\r\n", in_pos_);
    if (pos != std::string::npos) {
      head_end = pos;
      break;
    }
    if (buffered() > 64 * 1024) {
      if (err) *err = "request head too large";
      return false;
    }
    // Read once and re-scan: never wait for bytes beyond the head.
    char tmp[8192];
    ssize_t r = ::recv(fd_, tmp, sizeof tmp, 0);
    if (r > 0) {
      in_.append(tmp, (size_t)r);
      continue;
    }
    if (r < 0 && errno == EINTR) continue;
    if (err) *err = "connection closed before request head";
    return false;
  }
  std::string head = in_.substr(in_pos_, head_end - in_pos_);
  in_pos_ = head_end + 4;
  if (in_pos_ == in_.size()) {
    in_.clear();
    in_pos_ = 0;
  }

  size_t line_end = head.find("\r\n");
  std::string first = head.substr(0, line_end == std::string::npos ? head.size() : line_end);
  size_t sp1 = first.find(' ');
  size_t sp2 = first.rfind(' ');
  if (sp1 == std::string::npos || sp2 == sp1) {
    if (err) *err = "malformed request line";
    return false;
  }
  req->method = first.substr(0, sp1);
  req->target = first.substr(sp1 + 1, sp2 - sp1 - 1);
  req->is_head = (req->method == "HEAD");
  size_t q = req->target.find('?');
  req->path = url_decode(q == std::string::npos ? req->target : req->target.substr(0, q));
  if (q != std::string::npos) req->query = req->target.substr(q + 1);

  size_t i = line_end == std::string::npos ? head.size() : line_end + 2;
  while (i < head.size()) {
    size_t e = head.find("\r\n", i);
    if (e == std::string::npos) e = head.size();
    std::string line = head.substr(i, e - i);
    i = e + 2;
    size_t colon = line.find(':');
    if (colon == std::string::npos) continue;
    std::string name = lower(trim(line.substr(0, colon)));
    std::string value = trim(line.substr(colon + 1));
    auto it = req->headers.find(name);
    if (it != req->headers.end())
      it->second += "," + value;
    else
      req->headers[name] = value;
  }
  std::string te = lower(req->header("transfer-encoding"));
  req->chunked = te.find("chunked") != std::string::npos;
  std::string cl = req->header("content-length");
  req->content_length = cl.empty() ? 0 : std::strtoull(cl.c_str(), nullptr, 10);
  req->body_remaining = req->content_length;
  req->body_done = !req->chunked && req->content_length == 0;
  return true;
}

size_t HttpConn::read_body(HttpRequest* req, void* buf, size_t n, std::string* err) {
  if (req->body_done || n == 0) return 0;
  uint8_t* out = static_cast<uint8_t*>(buf);
  size_t total = 0;

  if (!req->chunked) {
    // Serve whatever is already buffered first.
    if (buffered() && req->body_remaining > 0) {
      size_t take = (size_t)std::min<uint64_t>(
          std::min<uint64_t>(buffered(), n), req->body_remaining);
      take = take_buffered(out, take);
      req->body_remaining -= take;
      total += take;
      if (req->body_remaining == 0) req->body_done = true;
      return total;
    }
    while (total < n && req->body_remaining > 0) {
      size_t want = (size_t)std::min<uint64_t>(n - total, req->body_remaining);
      ssize_t r = ::recv(fd_, out + total, want, 0);
      if (r > 0) {
        total += (size_t)r;
        req->body_remaining -= (size_t)r;
        continue;
      }
      if (r < 0 && errno == EINTR) continue;
      if (err) *err = r == 0 ? "connection closed mid-body"
                             : std::string("recv: ") + std::strerror(errno);
      req->body_done = true;
      return total;
    }
    if (req->body_remaining == 0) req->body_done = true;
    return total;
  }

  // chunked
  while (total < n && !req->body_done) {
    if (req->chunk_need_crlf) {
      if (buffered() < 2 && !read_more(64)) {
        if (err) *err = "connection closed before chunk terminator";
        req->body_done = true;
        return total;
      }
      if (in_[in_pos_] == '\r' && in_[in_pos_ + 1] == '\n') in_pos_ += 2;
      else if (in_[in_pos_] == '\n') in_pos_ += 1;
      req->chunk_need_crlf = false;
    }
    if (req->chunk_left == 0) {
      std::string line;
      while (true) {
        size_t e = in_.find("\r\n", in_pos_);
        if (e != std::string::npos) {
          line = in_.substr(in_pos_, e - in_pos_);
          in_pos_ = e + 2;
          break;
        }
        if (buffered() > 4096) {
          if (err) *err = "malformed chunk size line";
          req->body_done = true;
          return total;
        }
        if (!read_more(512)) {
          if (err) *err = "connection closed in chunk size";
          req->body_done = true;
          return total;
        }
      }
      if (in_pos_ == in_.size()) {
        in_.clear();
        in_pos_ = 0;
      }
      size_t semi = line.find(';');
      if (semi != std::string::npos) line = line.substr(0, semi);
      unsigned long long sz = std::strtoull(trim(line).c_str(), nullptr, 16);
      if (sz == 0) {
        // trailers until blank line
        while (true) {
          size_t e = in_.find("\r\n", in_pos_);
          if (e == std::string::npos) {
            if (!read_more(512)) break;
            continue;
          }
          bool blank = (e == in_pos_);
          in_pos_ = e + 2;
          if (blank) break;
        }
        if (in_pos_ > in_.size()) in_pos_ = in_.size();
        req->body_done = true;
        break;
      }
      req->chunk_left = sz;
    }
    size_t take = 0;
    if (buffered())
      take = take_buffered(out + total, (size_t)std::min<uint64_t>(
                                            std::min<uint64_t>(buffered(), n - total),
                                            req->chunk_left));
    total += take;
    req->chunk_left -= take;
    if (req->chunk_left == 0) {
      req->chunk_need_crlf = true;
      continue;
    }
    if (total >= n) break;
    // Need more bytes from the socket.
    size_t want = (size_t)std::min<uint64_t>(n - total, req->chunk_left);
    if (buffered() == 0 && !read_more(65536)) {
      if (err) *err = "connection closed mid-chunk";
      req->body_done = true;
      return total;
    }
    // Loop: buffered bytes will be consumed next iteration.
    (void)want;
  }
  return total;
}

void HttpConn::drain_body(HttpRequest* req) {
  char buf[4096];
  while (!req->body_done) {
    size_t r = read_body(req, buf, sizeof buf, nullptr);
    if (r == 0 && (req->body_done || buffered() == 0)) break;
  }
}

void HttpConn::status(int code, const std::string& reason) {
  out_ += "HTTP/1.1 " + std::to_string(code) + " " +
          (reason.empty() ? reason_for(code) : reason) + "\r\n";
}

void HttpConn::header(const std::string& name, const std::string& value) {
  out_ += name + ": " + value + "\r\n";
}

void HttpConn::begin_body(uint64_t length) {
  out_ += "Content-Length: " + std::to_string(length) + "\r\n";
  out_ += "Connection: close\r\n\r\n";
}

void HttpConn::write_all(const void* data, size_t n) {
  if (n == 0) return;
  out_.append(static_cast<const char*>(data), n);
  if (out_.size() >= 256 * 1024) {
    // Flush in place.
    size_t off = 0;
    while (off < out_.size()) {
      ssize_t w = ::send(fd_, out_.data() + off, out_.size() - off, MSG_NOSIGNAL);
      if (w > 0) {
        off += (size_t)w;
        continue;
      }
      if (w < 0 && errno == EINTR) continue;
      out_.clear();
      return;
    }
    out_.clear();
  }
}

void HttpConn::end() {
  size_t off = 0;
  while (off < out_.size()) {
    ssize_t w = ::send(fd_, out_.data() + off, out_.size() - off, MSG_NOSIGNAL);
    if (w > 0) {
      off += (size_t)w;
      continue;
    }
    if (w < 0 && errno == EINTR) continue;
    break;
  }
  out_.clear();
  ::shutdown(fd_, SHUT_WR);
}

// ---------------------------------------------------------------------------
HttpServer::HttpServer(std::string bind_addr, int port, Handler handler)
    : bind_addr_(std::move(bind_addr)), port_(port), handler_(std::move(handler)) {}

HttpServer::~HttpServer() { stop(); }

bool HttpServer::start(int* port_out, std::string* err) {
  listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
  if (listen_fd_ < 0) {
    if (err) *err = std::string("socket: ") + std::strerror(errno);
    return false;
  }
  int one = 1;
  ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port_);
  if (::inet_pton(AF_INET, bind_addr_.c_str(), &addr.sin_addr) != 1) {
    if (err) *err = "bad bind address " + bind_addr_;
    return false;
  }
  if (::bind(listen_fd_, (sockaddr*)&addr, sizeof addr) != 0) {
    if (err) *err = std::string("bind: ") + std::strerror(errno);
    return false;
  }
  if (::listen(listen_fd_, 64) != 0) {
    if (err) *err = std::string("listen: ") + std::strerror(errno);
    return false;
  }
  socklen_t alen = sizeof addr;
  ::getsockname(listen_fd_, (sockaddr*)&addr, &alen);
  if (port_out) *port_out = ntohs(addr.sin_port);
  running_ = true;
  thread_ = std::thread([this] { accept_loop(); });
  return true;
}

void HttpServer::stop() {
  bool expected = true;
  if (!running_.compare_exchange_strong(expected, false)) return;
  if (listen_fd_ >= 0) ::shutdown(listen_fd_, SHUT_RDWR);
  if (thread_.joinable()) thread_.join();
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
}

void HttpServer::accept_loop() {
  while (running_) {
    int fd = ::accept(listen_fd_, nullptr, nullptr);
    if (fd < 0) {
      if (!running_) break;
      if (errno == EINTR) continue;
      break;
    }
    std::thread([this, fd] {
      std::unique_ptr<HttpConn> conn(new HttpConn(fd));
      handler_(std::move(conn));
    }).detach();
  }
}
