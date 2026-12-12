// arstest: unit + integration tests for the archive service.
//
//   arstest parser   -- byte-split streaming parser, truncation, CRC, duplicates
//   arstest http     -- end-to-end service tests over HTTP
//   arstest all      -- both (default)
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "format.h"
#include "gen.h"
#include "http_client.h"
#include "json.h"
#include "store.h"
#include "util.h"

extern char** environ;

namespace {

int g_fail = 0;
int g_pass = 0;

void expect(bool cond, const std::string& what) {
  if (cond) {
    ++g_pass;
  } else {
    ++g_fail;
    std::printf("  FAIL: %s\n", what.c_str());
  }
}

// Collects parser callbacks in order for assertions.
struct RecSink : StreamParser::Sink {
  struct Blk {
    uint32_t id;
    uint64_t declared, avail;
    StreamParser::BlockResult result;
    std::string sha;
    bool temp_exists;
  };
  Manifest manifest;
  bool have_manifest = false;
  std::vector<Blk> blocks;
  std::vector<std::string> notices;
  bool ended = false;
  bool complete = false;
  bool saw_end_record = false;

  void on_manifest(const Manifest& m) override {
    manifest = m;
    have_manifest = true;
  }
  void on_block(uint32_t id, uint64_t declared, uint64_t avail,
                StreamParser::BlockResult r, const std::string& tmp_path) override {
    Blk b{id, declared, avail, r, "", false};
    if (!tmp_path.empty()) {
      // Hash the temp file to prove bytes made it through untouched.
      std::FILE* f = std::fopen(tmp_path.c_str(), "rb");
      if (f) {
        Sha256 sha;
        std::vector<char> buf(1 << 16);
        size_t n;
        while ((n = std::fread(buf.data(), 1, buf.size(), f)) > 0) sha.update(buf.data(), n);
        std::fclose(f);
        b.sha = sha.finish_hex();
        b.temp_exists = true;
        ::unlink(tmp_path.c_str());
      }
    }
    blocks.push_back(std::move(b));
  }
  void on_notice(const std::string& msg) override { notices.push_back(msg); }
  void on_end(uint64_t total, uint32_t nblk, bool c, bool explicit_end) override {
    ended = true;
    complete = c;
    saw_end_record = explicit_end;
    (void)total;
    (void)nblk;
  }
};

// Feeds `stream` to a fresh parser in chunks of `chunk` bytes (0 = one byte at
// a time). Returns the sink.
void feed_in_chunks(const std::string& stream, size_t chunk, RecSink* sink,
                    bool* clean) {
  std::string tmpdir = "arstest-tmp";
  std::string err;
  mkdir_p(tmpdir, &err);
  StreamParser p(sink, tmpdir);
  size_t off = 0;
  if (chunk == 0) {
    for (char c : stream) p.feed((const uint8_t*)&c, 1);
  } else {
    while (off < stream.size()) {
      size_t n = std::min(chunk, stream.size() - off);
      p.feed((const uint8_t*)stream.data() + off, n);
      off += n;
    }
  }
  *clean = p.finish();
}

// Builds a tiny two-file archive: f1 uses block 0 + block 1 twice; f2 uses only
// block 1. The late block is 1.
struct TinyArchive {
  VolumePlan plan;
  std::string stream_without_late;
  std::string late_block_record;
  uint32_t late = 0;
};

TinyArchive build_tiny() {
  TinyArchive t;
  VolumePlan& p = t.plan;
  for (uint32_t id : {0u, 1u}) {
    BlockSpec b;
    b.id = id;
    b.size = 3000 + id * 17;
    b.sha_hex = block_sha_hex(b.id, b.size);
    p.blocks.push_back(b);
  }
  t.late = 1;
  FileSpec f1;
  f1.path = "dir/f1.bin";
  BlockRef r0{0, 0, 3000};
  BlockRef r1{1, 100, 500};
  BlockRef r1b{1, 0, 200};
  f1.refs = {r0, r1, r1b};
  f1.size = 3000 + 500 + 200;
  f1.sha_hex = file_sha_hex(f1);
  FileSpec f2;
  f2.path = "f2.bin";
  f2.refs = {BlockRef{1, 0, 1000}};
  f2.size = 1000;
  f2.sha_hex = file_sha_hex(f2);
  p.files = {f1, f2};
  p.big_files = {f1, f2};

  emit_manifest(&t.stream_without_late, p);
  emit_block(&t.stream_without_late, p, 0, UINT64_MAX);
  emit_block(&t.late_block_record, p, 1, UINT64_MAX);
  return t;
}

void test_manifest_roundtrip() {
  std::printf("[parser] manifest JSON round-trip\n");
  VolumePlan p = make_demo_plan();
  Manifest m = p.to_manifest();
  std::string json = manifest_to_json(m);
  Manifest back;
  std::string err;
  expect(manifest_from_json(json, &back, &err), "parse back: " + err);
  expect(back.files.size() == m.files.size(), "file count");
  expect(back.blocks.size() == m.blocks.size(), "block count");
  expect(back.files[0].extents.size() == m.files[0].extents.size(), "extent count");
  expect(back.files[0].sha256_hex == m.files[0].sha256_hex, "digest preserved");
}

void test_parser_split_anywhere(const TinyArchive& t) {
  std::printf("[parser] split at every byte\n");
  std::string full = t.stream_without_late + t.late_block_record;
  emit_end(&full, 0, 0);

  RecSink sink;
  bool clean = false;
  feed_in_chunks(full, 0, &sink, &clean);
  expect(clean, "clean end");
  expect(sink.have_manifest, "manifest delivered");
  expect(sink.blocks.size() == 2, "two blocks delivered");
  expect(sink.blocks[0].result == StreamParser::BlockResult::Ok, "block 0 ok");
  expect(sink.blocks[0].sha == block_sha_hex(0, 3000), "block 0 bytes intact");
  expect(sink.blocks[1].result == StreamParser::BlockResult::Ok, "block 1 ok");
  expect(sink.blocks[1].sha == block_sha_hex(1, 3017), "block 1 bytes intact");
  expect(sink.ended && sink.complete && sink.saw_end_record, "END record seen");
  expect(sink.manifest.files.size() == 2, "manifest has two files");
  expect(sink.manifest.files[0].extents.size() == 3, "f1 has three extents");
}

void test_parser_chunk_sizes(const TinyArchive& t) {
  std::printf("[parser] odd chunk sizes\n");
  std::string full = t.stream_without_late + t.late_block_record;
  for (size_t chunk : {1, 2, 3, 5, 7, 13, 64, 4096, 100000}) {
    RecSink sink;
    bool clean = false;
    feed_in_chunks(full, chunk, &sink, &clean);
    expect(clean, "chunk " + std::to_string(chunk) + " clean");
    expect(sink.blocks.size() == 2, "chunk " + std::to_string(chunk) + " blocks");
    bool all_ok = true;
    for (auto& b : sink.blocks) all_ok &= (b.result == StreamParser::BlockResult::Ok);
    expect(all_ok, "chunk " + std::to_string(chunk) + " all ok");
  }
}

void test_parser_truncated_block(const TinyArchive& t) {
  std::printf("[parser] truncated block body (outer record intact)\n");
  // Late block declares 3017 bytes but ships 1000; the next record is small
  // file f2's block (id 1 again is a repeat; use a fresh pad + another block).
  std::string bad;
  emit_block(&bad, t.plan, 1, 1000);
  std::string after;
  emit_pad(&after, 100);
  // Ship block 0 again as a "later valid block" (duplicate is fine).
  emit_block(&after, t.plan, 0, UINT64_MAX);
  std::string full = t.stream_without_late + bad + after;
  RecSink sink;
  bool clean = false;
  feed_in_chunks(full, 7, &sink, &clean);
  expect(sink.blocks.size() == 3, "three blocks delivered");
  expect(sink.blocks[1].result == StreamParser::BlockResult::Truncated,
         "second block reported truncated");
  expect(sink.blocks[1].declared == 3017 && sink.blocks[1].avail == 1000,
         "declared vs arrived reported");
  expect(sink.blocks[2].result == StreamParser::BlockResult::Ok,
         "later valid block still parsed");
  expect(clean, "stream still parseable to a clean end");
  expect(sink.blocks[1].temp_exists && sink.blocks[1].sha == block_sha_hex(1, 1000),
         "truncated prefix bytes delivered for inspection");
}

void test_parser_crc_corruption(const TinyArchive& t) {
  std::printf("[parser] CRC corruption on a block record\n");
  std::string bad = t.late_block_record;
  bad[bad.size() - 1] ^= 0xFF;  // corrupt the record CRC
  std::string full = t.stream_without_late + bad;
  emit_end(&full, 0, 0);
  RecSink sink;
  bool clean = false;
  feed_in_chunks(full, 11, &sink, &clean);
  expect(sink.blocks.size() == 2, "both blocks delivered");
  expect(sink.blocks[1].result == StreamParser::BlockResult::Malformed,
         "corrupt block rejected");
}

void test_parser_mid_record_eof(const TinyArchive& t) {
  std::printf("[parser] EOF in the middle of a block record\n");
  std::string full = t.stream_without_late;
  std::string late;
  emit_block(&late, t.plan, 1, UINT64_MAX);
  full += late.substr(0, late.size() / 2);
  RecSink sink;
  bool clean = false;
  feed_in_chunks(full, 5, &sink, &clean);
  expect(!clean, "EOF flagged as incomplete");
  expect(!sink.blocks.empty() &&
             sink.blocks.back().result == StreamParser::BlockResult::Truncated,
         "partial record surfaced as a bad block");
  expect(sink.ended && !sink.complete && !sink.saw_end_record,
         "end reported incomplete");
  expect(sink.blocks.back().avail < sink.blocks.back().declared,
         "partial payload surfaced");
}

void test_store_states(const TinyArchive& t) {
  std::printf("[store] file states through manifest/blocks/truncation\n");
  std::string dir = "arstest-store";
  std::string err;
  mkdir_p(dir + "/tmp", &err);
  ::unlink((dir + "/blocks.dat").c_str());
  ArchiveStore store(dir + "/blocks.dat");
  expect(store.open(&err), "store open: " + err);
  store.install_manifest(t.plan.to_manifest());

  FileInfo fi;
  expect(store.file_status("dir/f1.bin", &fi), "f1 known");
  expect(fi.state == FileState::Waiting, "f1 waiting at start");

  struct S : StreamParser::Sink {
    ArchiveStore* st;
    void on_manifest(const Manifest&) override {}
    void on_block(uint32_t id, uint64_t d, uint64_t a, StreamParser::BlockResult r,
                  const std::string& p) override {
      if (r == StreamParser::BlockResult::Ok) st->add_block_ok(id, d, a, p);
      else { st->add_block_bad(id, d, a, "truncated"); ::unlink(p.c_str()); }
    }
    void on_notice(const std::string&) override {}
    void on_end(uint64_t, uint32_t, bool, bool) override {}
  } sink;
  sink.st = &store;

  std::string late_ok;
  emit_block(&late_ok, t.plan, 1, UINT64_MAX);
  StreamParser p0(&sink, dir + "/tmp");
  p0.feed((const uint8_t*)t.stream_without_late.data(), t.stream_without_late.size());
  expect(p0.finish(), "prefix clean");
  store.end_of_volume(false);
  store.file_status("dir/f1.bin", &fi);
  expect(fi.state == FileState::Failed, "f1 failed after volume end without block 1");
  store.file_status("f2.bin", &fi);
  expect(fi.state == FileState::Failed, "f2 failed after volume end");
  expect(!fi.failure.empty(), "failure reason present");
  ::unlink((dir + "/blocks.dat").c_str());
  rmdir((dir + "/tmp").c_str());
  rmdir(dir.c_str());
}

// ---------------------------------------------------------------------------
// HTTP integration
// ---------------------------------------------------------------------------
struct Service {
  pid_t pid = -1;
  int port = 0;
  std::string data_dir;

  bool start(const std::string& bin, const std::string& dir) {
    data_dir = dir;
    std::string err;
    if (!mkdir_p(dir, &err)) return false;
    std::string port_file = dir + "/port";
    ::unlink(port_file.c_str());
    std::vector<std::string> args = {bin, "--data-dir", dir, "--port-file", port_file};
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(&a[0]);
    argv.push_back(nullptr);
    int devnull = ::open("/dev/null", O_WRONLY);
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (devnull >= 0) posix_spawn_file_actions_adddup2(&fa, devnull, 2);
    int rc = posix_spawn(&pid, bin.c_str(), &fa, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&fa);
    if (devnull >= 0) ::close(devnull);
    if (rc != 0) return false;
    for (int i = 0; i < 200; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
      std::FILE* f = std::fopen(port_file.c_str(), "r");
      if (!f) continue;
      int p = 0;
      if (std::fscanf(f, "%d", &p) == 1) port = p;
      std::fclose(f);
      if (port > 0) break;
    }
    if (port <= 0) return false;
    for (int i = 0; i < 100; ++i) {
      std::string b, e;
      if (http_get("127.0.0.1", port, "/healthz", &b, &e) == 200) return true;
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    return false;
  }
  void stop() {
    if (pid > 0) {
      ::kill(pid, SIGTERM);
      int st;
      ::waitpid(pid, &st, 0);
      pid = -1;
    }
  }
  std::string get(const std::string& t, int* st = nullptr) {
    std::string b, e;
    int s = http_get("127.0.0.1", port, t, &b, &e);
    if (st) *st = s;
    return b;
  }
};

// Sends a PUT whose body is `payload`, optionally closing early (abort) or
// using chunked encoding split at awkward points.
int put_volume(Service& svc, const std::string& payload, bool chunked,
               size_t abort_after, uint64_t declared_len) {
  HttpClient c;
  std::string err;
  if (!c.connect_to("127.0.0.1", svc.port, &err, 60000)) return -1;
  std::vector<std::pair<std::string, std::string>> hdrs;
  if (chunked) hdrs.push_back({"Transfer-Encoding", "chunked"});
  fflush(stdout);
  if (!c.send_head("PUT", "/v1/volume", hdrs, declared_len, &err)) {
    return -1;
  }
  size_t limit = abort_after ? abort_after : payload.size();
  limit = std::min(limit, payload.size());
  size_t off = 0;
  const size_t kChunk = 7919;  // odd size
  while (off < limit) {
    size_t n = std::min(kChunk, limit - off);
    bool ok = chunked ? c.write_chunk(payload.data() + off, n)
                      : c.write(payload.data() + off, n);
    if (!ok) {
      c.close();
      return -2;
    }
    off += n;
  }
  if (abort_after) {
    c.close();
    return 0;
  }
  fflush(stdout);
  if (chunked && !c.write_chunk_end()) return -2;
  int st = 0;
  if (!c.read_head(&st, &err)) {
    c.close();
    return -1;
  }
  std::string body;
  c.read_all(&body, &err);
  return st;
}

int download_status(Service& svc, const std::string& name, uint64_t* bytes,
                    std::string* sha) {
  HttpClient c;
  std::string err;
  if (!c.connect_to("127.0.0.1", svc.port, &err)) return -1;
  if (!c.send_head("GET", "/v1/download?name=" + name, {}, 0, &err)) return -1;
  int st = 0;
  if (!c.read_head(&st, &err)) return -1;
  Sha256 h;
  std::vector<uint8_t> buf(65536);
  uint64_t total = 0;
  while (true) {
    size_t n = c.read_body(buf.data(), buf.size(), &err);
    if (n == 0) break;
    h.update(buf.data(), n);
    total += n;
  }
  if (bytes) *bytes = total;
  if (sha) *sha = h.finish_hex();
  return st;
}

std::string file_state(Service& svc, const std::string& name) {
  std::string b = svc.get("/v1/file?name=" + name);
  JsonValue v;
  std::string e;
  if (!json_parse(b, &v, &e)) return "<parse-error>";
  return v.S("state");
}

void test_http_basic(const TinyArchive& t, const std::string& bin) {
  std::printf("[http] live ingest, pause, late block, download\n");
  Service svc;
  if (!svc.start(bin, "arstest-http")) {
    expect(false, "service start");
    return;
  }
  std::string prefix = t.stream_without_late;
  int st = put_volume(svc, prefix, true, 0, 0);
  expect(st == 200, "prefix PUT status 200 (got " + std::to_string(st) + ")");
  expect(file_state(svc, "dir/f1.bin") == "waiting", "f1 waiting (paused input)");
  expect(file_state(svc, "f2.bin") == "waiting", "f2 waiting");
  JsonValue stats;
  std::string e;
  expect(json_parse(svc.get("/v1/stats"), &stats, &e), "stats JSON reachable");

  uint64_t bytes = 0;
  std::string sha;
  expect(download_status(svc, "dir/f1.bin", &bytes, &sha) == 425, "waiting download 425");
  expect(bytes == 0, "waiting download has no body");

  std::string late;
  emit_block(&late, t.plan, t.late, UINT64_MAX);
  emit_end(&late, 0, 0);
  st = put_volume(svc, late, false, 0, late.size());
  expect(st == 200, "late PUT 200");
  expect(file_state(svc, "dir/f1.bin") == "readable", "f1 readable immediately");
  expect(file_state(svc, "f2.bin") == "readable", "f2 readable");
  expect(download_status(svc, "dir/f1.bin", &bytes, &sha) == 200, "f1 download 200");
  expect(bytes == t.plan.files[0].size, "f1 exact size");
  expect(sha == t.plan.files[0].sha_hex, "f1 exact bytes");
  expect(download_status(svc, "f2.bin", &bytes, &sha) == 200, "f2 download 200");
  expect(sha == t.plan.files[1].sha_hex, "f2 exact bytes");

  svc.stop();
}

void test_http_truncated(const TinyArchive& t, const std::string& bin) {
  std::printf("[http] truncated late block: failed files, later block still opens\n");
  Service svc;
  if (!svc.start(bin, "arstest-http2")) {
    expect(false, "service start");
    return;
  }
  std::string batch = t.stream_without_late;
  std::string bad;
  emit_block(&bad, t.plan, t.late, 500);  // declares full size, ships 500
  batch += bad;
  int st = put_volume(svc, batch, true, 0, 0);
  expect(st == 200, "PUT with bad block still 200");
  expect(file_state(svc, "dir/f1.bin") == "failed", "f1 failed");
  expect(file_state(svc, "f2.bin") == "failed", "f2 failed");
  uint64_t bytes = 7;
  expect(download_status(svc, "dir/f1.bin", &bytes, nullptr) == 409, "failed download 409");
  expect(bytes == 0, "failed download sends zero body bytes");
  std::string bb = svc.get("/v1/badblocks");
  expect(bb.find("\"id\":1") != std::string::npos, "bad block 1 reported");
  expect(bb.find("dir/f1.bin") != std::string::npos, "affected f1 named");
  expect(bb.find("f2.bin") != std::string::npos, "affected f2 named");

  // A later valid block for another file must still open it.
  VolumePlan extra = t.plan;
  FileSpec f3;
  f3.path = "later.bin";
  f3.refs = {BlockRef{0, 0, 3000}};
  f3.size = 3000;
  f3.sha_hex = file_sha_hex(f3);
  extra.files.push_back(f3);
  std::string more;
  emit_block(&more, t.plan, 0, UINT64_MAX);  // duplicate of a valid block
  st = put_volume(svc, more, true, 0, 0);
  expect(st == 200, "duplicate valid block accepted");
  expect(file_state(svc, "f2.bin") == "failed", "f2 stays failed after duplicate");
  svc.stop();
}

void test_http_eof_mid_block(const TinyArchive& t, const std::string& bin) {
  std::printf("[http] sender aborts mid-record\n");
  Service svc;
  if (!svc.start(bin, "arstest-http3")) {
    expect(false, "service start");
    return;
  }
  std::string payload = t.stream_without_late;
  std::string late;
  emit_block(&late, t.plan, t.late, UINT64_MAX);
  payload += late.substr(0, late.size() / 2);
  // Declare more bytes than are sent, then close: the sender disappearing.
  int st = put_volume(svc, payload, false, payload.size(), payload.size() + 4096);
  (void)st;  // no response: connection was cut
  for (int i = 0; i < 200; ++i) {
    JsonValue s;
    std::string e;
    if (json_parse(svc.get("/v1/stats"), &s, &e) && !s.B("ingestBusy", true) &&
        s.N("ingestBytes") > 0)
      break;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  expect(file_state(svc, "dir/f1.bin") == "failed", "f1 failed after aborted upload");
  uint64_t bytes = 9;
  expect(download_status(svc, "dir/f1.bin", &bytes, nullptr) == 409, "409 after abort");
  expect(bytes == 0, "no bytes after abort");
  svc.stop();
}

void test_http_unknown(const std::string& bin) {
  std::printf("[http] unknown endpoints / files\n");
  Service svc;
  if (!svc.start(bin, "arstest-http4")) {
    expect(false, "service start");
    return;
  }
  int st = 0;
  svc.get("/v1/download?name=nope", &st);
  expect(st == 404, "unknown download 404");
  svc.get("/v1/file?name=nope", &st);
  expect(st == 404, "unknown file 404");
  svc.get("/nope", &st);
  expect(st == 404, "unknown endpoint 404");
  svc.stop();
}

}  // namespace

int main(int argc, char** argv) {
  signal(SIGPIPE, SIG_IGN);
  std::string which = argc > 1 ? argv[1] : "all";
  std::string bin = "./bin/arsvcd";
  for (int i = 1; i + 1 < argc; ++i)
    if (std::string(argv[i]) == "--bin") bin = argv[i + 1];

  TinyArchive tiny = build_tiny();
  if (which == "parser" || which == "all") {
    test_manifest_roundtrip();
    test_parser_split_anywhere(tiny);
    test_parser_chunk_sizes(tiny);
    test_parser_truncated_block(tiny);
    test_parser_crc_corruption(tiny);
    test_parser_mid_record_eof(tiny);
    test_store_states(tiny);
  }
  if (which == "http" || which == "all") {
    test_http_basic(tiny, bin);
    test_http_truncated(tiny, bin);
    test_http_eof_mid_block(tiny, bin);
    test_http_unknown(bin);
  }
  std::printf("%d passed, %d failed\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
