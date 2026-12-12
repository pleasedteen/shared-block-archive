// arsvcd: archive ingest + read service.
//
// HTTP API (all responses JSON unless noted):
//   PUT  /v1/volume                body = archive byte stream (chunked or CL)
//                                  -> 200 JSON summary when the stream ends
//   GET  /v1/files                 -> list of {name,state,size,missing,badBlocks,...}
//   GET  /v1/file?name=...         -> single file record (404 if unknown)
//   GET  /v1/download?name=...     -> 200 raw bytes + X-File-* headers when
//                                     readable; 409 JSON when waiting/failed;
//                                     404 JSON when unknown. No bytes of a
//                                     failed file are ever sent (not even a
//                                     partial prefix): the whole plan is
//                                     validated before the first byte.
//   GET  /v1/badblocks             -> [{id,declared,arrived,reason,files[]}]
//   GET  /v1/stats                 -> counters + peak RSS
//   GET  /healthz                  -> "ok"
//
// Options:
//   --port N        listen port (0 = ephemeral, default 0)
//   --bind ADDR     default 127.0.0.1
//   --data-dir DIR  where blocks.dat and temp files live (default arsvc-data)
//   --port-file P   write the bound port here once listening
//   --idle-exit SEC exit after SEC seconds with no active request (0 = never)
//   --rw/--no-rw    read-write vs read-only ingest (default read-write)
#include <signal.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "format.h"
#include "http.h"
#include "store.h"
#include "util.h"

namespace {

std::atomic<bool> g_stop{false};
std::atomic<int64_t> g_last_activity_ms{0};

int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

// Parser sink that forwards to the store.
class StoreSink : public StreamParser::Sink {
 public:
  explicit StoreSink(ArchiveStore* store) : store_(store) {}
  void on_manifest(const Manifest& m) override {
    Manifest copy = m;  // store takes ownership of the index
    store_->install_manifest(std::move(copy));
    notice_ += "manifest: " + std::to_string(m.files.size()) + " files, " +
               std::to_string(m.blocks.size()) + " blocks\n";
  }
  void on_block(uint32_t id, uint64_t declared, uint64_t avail,
                StreamParser::BlockResult r, const std::string& tmp_path) override {
    switch (r) {
      case StreamParser::BlockResult::Ok:
        store_->add_block_ok(id, declared, avail, tmp_path);
        break;
      case StreamParser::BlockResult::Truncated:
        store_->add_block_bad(id, declared, avail,
                              "body truncated: " + std::to_string(avail) + " of " +
                                  std::to_string(declared) + " bytes arrived");
        ::unlink(tmp_path.c_str());
        break;
      case StreamParser::BlockResult::ShaMismatch:
        store_->add_block_bad(id, declared, avail, "sha256 mismatch");
        ::unlink(tmp_path.c_str());
        break;
      case StreamParser::BlockResult::Malformed:
        store_->add_block_bad(id, declared, avail, "malformed block record");
        ::unlink(tmp_path.c_str());
        break;
    }
  }
  void on_notice(const std::string& msg) override { notice_ += msg + "\n"; }
  void on_end(uint64_t, uint32_t, bool, bool explicit_end) override {
    explicit_end_ = explicit_end;
  }

  std::string notice_;
  bool explicit_end_ = false;

 private:
  ArchiveStore* store_;
};

// One volume is ingested per process: the parser state spans batches.
struct IngestState {
  std::mutex mu;
  bool busy = false;
  uint64_t bytes = 0;
  std::unique_ptr<StoreSink> sink;
  std::unique_ptr<StreamParser> parser;
};

std::string json_state_file(const FileInfo& f) {
  std::string s = "{";
  s += "\"name\":\"" + json_escape(f.path) + "\"";
  s += ",\"state\":\"" + std::string(file_state_name(f.state)) + "\"";
  s += ",\"size\":" + std::to_string(f.size);
  s += ",\"refs\":" + std::to_string(f.extents.size());
  s += ",\"missing\":[";
  bool first = true;
  for (uint32_t b : f.missing) {
    if (!first) s += ',';
    s += std::to_string(b);
    first = false;
  }
  s += "],\"badBlocks\":[";
  first = true;
  for (uint32_t b : f.bad_blocks) {
    if (!first) s += ',';
    s += std::to_string(b);
    first = false;
  }
  s += "]";
  if (!f.failure.empty()) s += ",\"failure\":\"" + json_escape(f.failure) + "\"";
  s += "}";
  return s;
}

bool send_json(HttpConn& c, int code, const std::string& body, bool head) {
  c.status(code);
  c.header("Content-Type", "application/json");
  c.begin_body(body.size());
  if (!head) c.write_all(body.data(), body.size());
  c.end();
  return true;
}

bool send_text(HttpConn& c, int code, const std::string& body) {
  c.status(code);
  c.header("Content-Type", "text/plain; charset=utf-8");
  c.begin_body(body.size());
  c.write_all(body.data(), body.size());
  c.end();
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  signal(SIGPIPE, SIG_IGN);

  std::string bind_addr = "127.0.0.1";
  int port = 0;
  std::string data_dir = "arsvc-data";
  std::string port_file;
  int idle_exit = 0;

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    auto need = [&](const char* what) -> std::string {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "missing value for %s\n", what);
        std::exit(2);
      }
      return argv[++i];
    };
    if (a == "--port") port = std::atoi(need("--port").c_str());
    else if (a == "--bind") bind_addr = need("--bind");
    else if (a == "--data-dir") data_dir = need("--data-dir");
    else if (a == "--port-file") port_file = need("--port-file");
    else if (a == "--idle-exit") idle_exit = std::atoi(need("--idle-exit").c_str());
    else if (a == "--help" || a == "-h") {
      std::printf(
          "usage: %s [--port N] [--bind ADDR] [--data-dir DIR] [--port-file P]\n"
          "          [--idle-exit SECONDS]\n",
          argv[0]);
      return 0;
    } else {
      std::fprintf(stderr, "unknown option %s\n", a.c_str());
      return 2;
    }
  }

  std::string err;
  if (!mkdir_p(data_dir + "/tmp", &err)) {
    std::fprintf(stderr, "data dir: %s\n", err.c_str());
    return 1;
  }
  ArchiveStore store(data_dir + "/blocks.dat");
  if (!store.open(&err)) {
    std::fprintf(stderr, "%s\n", err.c_str());
    return 1;
  }

  IngestState ingest;
  ingest.sink.reset(new StoreSink(&store));
  ingest.parser.reset(new StreamParser(ingest.sink.get(), data_dir + "/tmp"));

  auto handler = [&](std::unique_ptr<HttpConn> conn) {
    HttpRequest req;
    std::string rerr;
    if (!conn->read_request(&req, &rerr)) {
      conn.reset();
      return;
    }
    g_last_activity_ms = now_ms();
    const bool head = req.is_head;

    if (req.method == "PUT" && req.path == "/v1/volume") {
      // Claim the single ingest slot, but never hold the mutex while idling in
      // read(): queries must stay responsive during the long upload.
      {
        std::lock_guard<std::mutex> lk(ingest.mu);
        if (ingest.busy) {
          send_json(*conn, 409, "{\"error\":\"another volume ingest is active\"}", head);
          return;
        }
        if (store.stats().volume_ended) {
          send_json(*conn, 409, "{\"error\":\"volume already closed\"}", head);
          return;
        }
        ingest.busy = true;
      }
      StoreSink& sink = *ingest.sink;
      StreamParser& parser = *ingest.parser;
      size_t notices_before = sink.notice_.size();
      std::vector<uint8_t> buf(256 * 1024);
      uint64_t fed_bytes = 0;
      std::string perr;
      bool body_ok = true;
      while (!req.body_done) {
        perr.clear();
        size_t n = conn->read_body(&req, buf.data(), buf.size(), &perr);
        if (!perr.empty()) body_ok = false;
        if (n == 0) {
          if (!body_ok) break;  // sender vanished mid-body
          if (!req.body_done) body_ok = false;
          break;
        }
        fed_bytes += n;
        store.add_ingest_bytes(n);
        parser.feed(buf.data(), n);
      }

      // finish() ends the batch: at a record boundary it is a clean pause; in
      // the middle of a record it delivers the partial block as bad.
      bool stream_ok = parser.finish();
      if (!body_ok) stream_ok = false;
      // Only an explicit 'E' record closes the volume.  A batch ending at a
      // record boundary means "more is coming" (the sender may pause), so
      // waiting files stay waiting.  A body cut mid-record is structural EOF:
      // pending files fail.
      if (sink.explicit_end_) store.end_of_volume(true);
      else if (!stream_ok) store.end_of_volume(false);
      {
        std::lock_guard<std::mutex> lk(ingest.mu);
        ingest.busy = false;
        ingest.bytes = fed_bytes;
      }

      ArchiveStore::Stats st = store.stats();
      std::string body = "{";
      body += "\"receivedBytes\":" + std::to_string(fed_bytes);
      body += ",\"streamComplete\":" + std::string(stream_ok ? "true" : "false");
      body += ",\"volumeClosed\":" + std::string(sink.explicit_end_ ? "true" : "false");
      body += ",\"blocksOk\":" + std::to_string(st.blocks_ok);
      body += ",\"blocksBad\":" + std::to_string(st.blocks_bad);
      body += ",\"filesReadable\":" + std::to_string(st.files_readable);
      body += ",\"filesFailed\":" + std::to_string(st.files_failed);
      body += ",\"peakRssKiB\":" + std::to_string(peak_rss_kib());
      body += ",\"notices\":" +
              json_escape(sink.notice_.substr(notices_before)) + "}";
      send_json(*conn, 200, body, head);
      return;
    }

    if ((req.method == "POST" || req.method == "PUT") &&
        req.path == "/v1/volume/close") {
      conn->drain_body(&req);
      store.end_of_volume(true);
      ArchiveStore::Stats st = store.stats();
      send_json(*conn, 200,
                "{\"volumeEnded\":true,\"filesReadable\":" +
                    std::to_string(st.files_readable) + ",\"filesFailed\":" +
                    std::to_string(st.files_failed) + "}",
                head);
      return;
    }

    if (req.method == "GET" && req.path == "/healthz") {
      send_text(*conn, 200, "ok\n");
      return;
    }

    if (req.method == "GET" && req.path == "/v1/files") {
      auto files = store.all_files();
      std::string body = "{\"files\":[";
      bool first = true;
      for (const auto& f : files) {
        if (!first) body += ',';
        body += json_state_file(f);
        first = false;
      }
      ArchiveStore::Stats st = store.stats();
      body += "],\"volumeEnded\":";
      body += st.volume_ended ? "true" : "false";
      body += ",\"manifest\":" + std::string(store.has_manifest() ? "true" : "false");
      body += "}";
      send_json(*conn, 200, body, head);
      return;
    }

    if (req.method == "GET" && req.path == "/v1/file") {
      std::string name = req.query_param("name");
      FileInfo f;
      if (!store.file_status(name, &f)) {
        send_json(*conn, 404, "{\"error\":\"unknown file\"}", head);
        return;
      }
      send_json(*conn, 200, json_state_file(f), head);
      return;
    }

    if (req.method == "GET" && req.path == "/v1/badblocks") {
      auto bad = store.bad_blocks();
      std::string body = "{\"badBlocks\":[";
      bool first = true;
      for (const auto& b : bad) {
        if (!first) body += ',';
        body += "{\"id\":" + std::to_string(b.id) + ",\"declared\":" +
                std::to_string(b.declared) + ",\"arrived\":" +
                std::to_string(b.arrived) + ",\"reason\":\"" + json_escape(b.reason) +
                "\",\"files\":[";
        for (size_t i = 0; i < b.files.size(); ++i) {
          if (i) body += ',';
          body += "\"" + json_escape(b.files[i]) + "\"";
        }
        body += "]}";
        first = false;
      }
      body += "]}";
      send_json(*conn, 200, body, head);
      return;
    }

    if (req.method == "GET" && req.path == "/v1/stats") {
      ArchiveStore::Stats st = store.stats();
      std::string body = "{";
      body += "\"manifest\":" + std::string(store.has_manifest() ? "true" : "false");
      body += ",\"volumeEnded\":" + std::string(st.volume_ended ? "true" : "false");
      body += ",\"ingestBytes\":" + std::to_string(st.ingest_bytes);
      body += ",\"blocksOk\":" + std::to_string(st.blocks_ok);
      body += ",\"blocksBad\":" + std::to_string(st.blocks_bad);
      body += ",\"filesWaiting\":" + std::to_string(st.files_waiting);
      body += ",\"filesReadable\":" + std::to_string(st.files_readable);
      body += ",\"filesFailed\":" + std::to_string(st.files_failed);
      body += ",\"storedBytes\":" + std::to_string(st.data_bytes);
      body += ",\"ingestBusy\":" + std::string(ingest.busy ? "true" : "false");
      body += ",\"peakRssKiB\":" + std::to_string(peak_rss_kib());
      body += ",\"pid\":" + std::to_string((long)getpid());
      body += "}";
      send_json(*conn, 200, body, head);
      return;
    }

    if (req.method == "GET" && req.path == "/v1/download") {
      std::string name = req.query_param("name");
      std::vector<DownloadPiece> plan;
      uint64_t size = 0;
      FileState state = FileState::Failed;
      std::string failure;
      bool ok = store.download_plan(name, &plan, &size, &state, &failure);
      if (!ok) {
        // No bytes of a failed or unfinished file are ever sent: the response
        // has an empty body and carries the reason in headers only.
        int code = failure == "unknown file"
                       ? 404
                       : (state == FileState::Waiting || state == FileState::Verifying
                              ? 425
                              : 409);
        conn->status(code);
        conn->header("X-File-Name", name);
        conn->header("X-File-State", file_state_name(state));
        conn->header("X-File-Error", failure);
        conn->begin_body(0);
        conn->end();
        return;
      }
      FileInfo fi;
      store.file_status(name, &fi);
      conn->status(200);
      conn->header("Content-Type", "application/octet-stream");
      conn->header("X-File-Name", name);
      conn->header("X-File-Sha256", fi.sha_hex);
      conn->header("X-File-Size", std::to_string(size));
      conn->begin_body(size);
      if (!head) {
        std::vector<uint8_t> buf(256 * 1024);
        uint64_t sent = 0;
        bool read_ok = true;
        for (const auto& p : plan) {
          uint64_t left = p.len;
          uint64_t src = p.src_off;
          while (left > 0) {
            size_t want = (size_t)std::min<uint64_t>(left, buf.size());
            if (!store.pread_data(buf.data(), want, src)) {
              read_ok = false;
              break;
            }
            conn->write_all(buf.data(), want);
            src += want;
            left -= want;
            sent += want;
          }
          if (!read_ok) break;
        }
        (void)sent;
      }
      conn->end();
      return;
    }

    send_json(*conn, 404, "{\"error\":\"no such endpoint\"}", head);
  };

  HttpServer server(bind_addr, port, handler);
  int bound = 0;
  if (!server.start(&bound, &err)) {
    std::fprintf(stderr, "listen: %s\n", err.c_str());
    return 1;
  }
  if (!port_file.empty()) {
    std::FILE* pf = std::fopen(port_file.c_str(), "w");
    if (pf) {
      std::fprintf(pf, "%d\n", bound);
      std::fclose(pf);
    }
  }
  std::fprintf(stderr, "arsvcd listening on %s:%d data=%s\n", bind_addr.c_str(), bound,
               data_dir.c_str());

  while (!g_stop) {
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    if (idle_exit > 0) {
      std::lock_guard<std::mutex> lk(ingest.mu);
      if (!ingest.busy) {
        int64_t idle = (now_ms() - g_last_activity_ms) / 1000;
        if (idle >= idle_exit) break;
      }
    }
  }
  server.stop();
  return 0;
}
