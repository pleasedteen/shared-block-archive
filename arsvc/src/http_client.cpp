#include "http_client.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>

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
}  // namespace

HttpClient::~HttpClient() { close(); }

void HttpClient::close() {
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
}

bool HttpClient::connect_to(const std::string& host, int port, std::string* err,
                            int timeout_ms) {
  close();
  host_ = host;
  port_ = port;
  fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd_ < 0) {
    if (err) *err = std::string("socket: ") + std::strerror(errno);
    return false;
  }
  timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
  ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  ::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port);
  if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
    if (err) *err = "bad address";
    return false;
  }
  if (::connect(fd_, (sockaddr*)&addr, sizeof addr) != 0) {
    if (err) *err = std::string("connect: ") + std::strerror(errno);
    return false;
  }
  int one = 1;
  ::setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  in_.clear();
  in_pos_ = 0;
  headers_.clear();
  body_remaining_ = 0;
  body_eof_ = false;
  return true;
}

bool HttpClient::send_head(const std::string& method, const std::string& target,
                           const std::vector<std::pair<std::string, std::string>>& headers,
                           uint64_t body_len, std::string* /*err*/) {
  std::string head = method + " " + target + " HTTP/1.1\r\n";
  bool have_host = false, have_len = false;
  for (const auto& h : headers) {
    std::string ln = lower(h.first);
    if (ln == "host") have_host = true;
    if (ln == "content-length") have_len = true;
    if (ln == "transfer-encoding" &&
        lower(h.second).find("chunked") != std::string::npos)
      have_len = true;  // chunked: do not add Content-Length
    head += h.first + ": " + h.second + "\r\n";
  }
  if (!have_host)
    head += "Host: " + host_ + ":" + std::to_string(port_) + "\r\n";
  if (!have_len) head += "Content-Length: " + std::to_string(body_len) + "\r\n";
  head += "Connection: close\r\n\r\n";
  return write(head);
}

bool HttpClient::write_chunk(const void* data, size_t n) {
  if (n == 0) return true;
  char sz[32];
  int k = std::snprintf(sz, sizeof sz, "%zx\r\n", n);
  if (!write(sz, (size_t)k)) return false;
  if (!write(data, n)) return false;
  return write("\r\n", 2);
}

bool HttpClient::write_chunk_end() {
  return write("0\r\n\r\n", 5);
}

bool HttpClient::write(const void* data, size_t n) {
  const char* p = static_cast<const char*>(data);
  size_t off = 0;
  while (off < n) {
    ssize_t w = ::send(fd_, p + off, n - off, MSG_NOSIGNAL);
    if (w > 0) {
      off += (size_t)w;
      continue;
    }
    if (w < 0 && errno == EINTR) continue;
    return false;
  }
  return true;
}

bool HttpClient::fill(size_t want) {
  char buf[16384];
  while (in_.size() - in_pos_ < want) {
    if (in_pos_ > 65536) {
      in_.erase(0, in_pos_);
      in_pos_ = 0;
    }
    ssize_t r = ::recv(fd_, buf, sizeof buf, 0);
    if (r > 0) {
      in_.append(buf, (size_t)r);
      continue;
    }
    if (r < 0 && errno == EINTR) continue;
    return false;
  }
  return true;
}

size_t HttpClient::take(void* dst, size_t n) {
  size_t avail = in_.size() - in_pos_;
  size_t t = std::min(n, avail);
  std::memcpy(dst, in_.data() + in_pos_, t);
  in_pos_ += t;
  if (in_pos_ == in_.size()) {
    in_.clear();
    in_pos_ = 0;
  }
  return t;
}

bool HttpClient::read_head(int* status, std::string* err) {
  size_t end;
  while (true) {
    size_t pos = in_.find("\r\n\r\n", in_pos_);
    if (pos != std::string::npos) {
      end = pos;
      break;
    }
    // Read one packet and rescan; never wait for more bytes than the head
    // needs, or a close-delimited response would starve the scan.
    char tmp[8192];
    ssize_t r = ::recv(fd_, tmp, sizeof tmp, 0);
    if (r > 0) {
      in_.append(tmp, (size_t)r);
      continue;
    }
    if (r < 0 && errno == EINTR) continue;
    if (err) *err = "connection closed before response head";
    return false;
  }
  std::string head = in_.substr(in_pos_, end - in_pos_);
  in_pos_ = end + 4;
  size_t le = head.find("\r\n");
  std::string first = head.substr(0, le);
  size_t sp = first.find(' ');
  if (sp == std::string::npos) {
    if (err) *err = "malformed status line";
    return false;
  }
  *status = std::atoi(first.c_str() + sp + 1);
  size_t i = le == std::string::npos ? head.size() : le + 2;
  while (i < head.size()) {
    size_t e = head.find("\r\n", i);
    if (e == std::string::npos) e = head.size();
    std::string line = head.substr(i, e - i);
    i = e + 2;
    size_t c = line.find(':');
    if (c == std::string::npos) continue;
    headers_[lower(trim(line.substr(0, c)))] = trim(line.substr(c + 1));
  }
  auto cl = headers_.find("content-length");
  body_remaining_ = cl == headers_.end() ? (uint64_t)-1
                                        : std::strtoull(cl->second.c_str(), nullptr, 10);
  body_eof_ = false;
  return true;
}

std::string HttpClient::header(const std::string& lower_name) const {
  auto it = headers_.find(lower_name);
  return it == headers_.end() ? std::string() : it->second;
}

size_t HttpClient::read_body(void* buf, size_t n, std::string* err) {
  if (body_eof_ || n == 0) return 0;
  uint64_t limit = std::min<uint64_t>(n, body_remaining_);
  if (limit == 0) {
    body_eof_ = true;
    return 0;
  }
  if (in_.size() - in_pos_ == 0) {
    char tmp[1];
    if (!fill(1)) {
      body_eof_ = true;
      if (err) *err = "connection closed mid-body";
      return 0;
    }
    (void)tmp;
  }
  size_t t = take(buf, (size_t)limit);
  if (body_remaining_ != (uint64_t)-1) body_remaining_ -= t;
  if (body_remaining_ == 0) body_eof_ = true;
  return t;
}

bool HttpClient::read_all(std::string* out, std::string* err) {
  out->clear();
  char buf[16384];
  while (true) {
    size_t n = read_body(buf, sizeof buf, err);
    if (n == 0) return body_eof_ || body_remaining_ == 0;
    out->append(buf, n);
  }
}

int http_get(const std::string& host, int port, const std::string& target,
             std::string* body, std::string* err) {
  HttpClient c;
  if (!c.connect_to(host, port, err)) return -1;
  if (!c.send_head("GET", target, {}, 0, err)) return -1;
  int status = 0;
  if (!c.read_head(&status, err)) return -1;
  if (!c.read_all(body, err)) return -1;
  return status;
}
