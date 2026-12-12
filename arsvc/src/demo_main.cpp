// arsdemo: reproducible control experiment for the archive service.
//
// It starts arsvcd as a child process, streams a synthetic archive volume into
// it in batches over HTTP in TWO rounds:
//
//   round A ("complete")  : the late block arrives intact
//   round B ("truncated") : the late block's record is complete but its body is
//                           cut short, while later blocks stay valid
//
// Each round: manifest first, then the bulk (>=128 MiB of distinct blocks, sent
// once), an optional pause, the late block, then a small file's block. Between
// those it queries every file's state and downloads what is readable, checks
// the bytes against deterministically regenerated expected content, checks that
// no failed file ever yields body bytes, and finally reports the service's peak
// RSS.
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include "gen.h"
#include "http_client.h"
#include "json.h"
#include "util.h"

extern char** environ;

namespace {

int g_failures = 0;

void check(bool ok, const std::string& what) {
  std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what.c_str());
  if (!ok) ++g_failures;
}

struct Service {
  std::string bin;
  std::string data_dir;
  pid_t pid = -1;
  int port = 0;

  bool start(std::string* err) {
    std::string port_file = data_dir + "/port";
    ::unlink(port_file.c_str());
    std::string pf = "--port-file";
    std::string dd = "--data-dir";
    std::string data = data_dir;
    std::vector<std::string> args = {bin, dd, data, pf, port_file};
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(&a[0]);
    argv.push_back(nullptr);
    pid = -1;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) posix_spawn_file_actions_adddup2(&fa, devnull, 2);
    int rc = posix_spawn(&pid, bin.c_str(), &fa, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&fa);
    if (devnull >= 0) ::close(devnull);
    if (rc != 0) {
      if (err) *err = std::string("spawn: ") + std::strerror(rc);
      return false;
    }
    for (int i = 0; i < 200; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
      std::FILE* f = std::fopen(port_file.c_str(), "r");
      if (!f) continue;
      int p = 0;
      if (std::fscanf(f, "%d", &p) == 1 && p > 0) port = p;
      std::fclose(f);
      if (port > 0) break;
    }
    if (port <= 0) {
      if (err) *err = "service did not report a port";
      return false;
    }
    return true;
  }

  bool wait_healthy() {
    for (int i = 0; i < 200; ++i) {
      std::string body, err;
      int st = http_get("127.0.0.1", port, "/healthz", &body, &err);
      if (st == 200) return true;
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    return false;
  }

  std::string get(const std::string& target, int* status = nullptr) {
    std::string body, err;
    int st = http_get("127.0.0.1", port, target, &body, &err);
    if (status) *status = st;
    if (st < 0) return "";
    return body;
  }

  void stop() {
    if (pid > 0) {
      ::kill(pid, SIGTERM);
      int st = 0;
      ::waitpid(pid, &st, 0);
      pid = -1;
    }
  }
};

uint64_t parse_json_u64(const JsonValue& v, const std::string& key) {
  return (uint64_t)v.N(key);
}

struct FileStates {
  std::map<std::string, JsonValue> by_name;
  bool volume_ended = false;
  bool manifest = false;
};

FileStates fetch_files(Service& svc) {
  FileStates fs;
  std::string body = svc.get("/v1/files");
  JsonValue v;
  std::string err;
  if (!json_parse(body, &v, &err)) {
    std::printf("  !! could not parse /v1/files: %s\n", err.c_str());
    return fs;
  }
  fs.volume_ended = v.B("volumeEnded");
  fs.manifest = v.B("manifest");
  const JsonValue* files = v.A("files");
  if (files)
    for (const auto& f : files->arr) fs.by_name[f.S("name")] = f;
  return fs;
}

std::string state_of(const FileStates& fs, const std::string& name) {
  auto it = fs.by_name.find(name);
  return it == fs.by_name.end() ? "<missing>" : it->second.S("state");
}

struct DownloadResult {
  int status = 0;
  uint64_t bytes = 0;
  std::string sha_hex;
  bool body_nonempty = false;
};

// Streams the download, hashing it, and compares the bytes against the expected
// regenerated content piece by piece.
DownloadResult download(Service& svc, const std::string& name, const FileSpec* expect) {
  DownloadResult r;
  HttpClient c;
  std::string err;
  if (!c.connect_to("127.0.0.1", svc.port, &err)) {
    std::printf("  !! connect: %s\n", err.c_str());
    return r;
  }
  std::string target = "/v1/download?name=";
  // Simple percent encoding for the path.
  for (unsigned char ch : name) {
    if (isalnum(ch) || ch == '-' || ch == '_' || ch == '.' ) {
      target += (char)ch;
    } else {
      char buf[4];
      std::snprintf(buf, sizeof buf, "%%%02X", ch);
      target += buf;
    }
  }
  if (!c.send_head("GET", target, {}, 0, &err)) return r;
  int st = 0;
  if (!c.read_head(&st, &err)) return r;
  r.status = st;
  std::vector<uint8_t> buf(256 * 1024);
  Sha256 sha;
  bool mismatch = false;
  // Comparison cursor over the expected file: extent index + offset inside it.
  size_t ext_i = 0;
  uint64_t ext_off = 0;
  std::vector<uint8_t> expect_buf;
  if (expect) expect_buf.resize(1 << 20);
  while (true) {
    size_t n = c.read_body(buf.data(), buf.size(), &err);
    if (n == 0) break;
    r.bytes += n;
    r.body_nonempty = true;
    sha.update(buf.data(), n);
    if (!expect) continue;
    // Walk the chunk extent by extent so comparisons never cross a boundary.
    size_t pos = 0;
    while (pos < n && !mismatch) {
      if (ext_i >= expect->refs.size()) {
        mismatch = true;  // more bytes than the file should have
        break;
      }
      const BlockRef& ref = expect->refs[ext_i];
      uint64_t left = ref.len - ext_off;
      size_t take = (size_t)std::min<uint64_t>(left, n - pos);
      fill_block_range(ref.block, ref.pos + ext_off, take, expect_buf.data());
      if (std::memcmp(expect_buf.data(), buf.data() + pos, take) != 0) {
        mismatch = true;
        break;
      }
      pos += take;
      ext_off += take;
      if (ext_off == ref.len) {
        ++ext_i;
        ext_off = 0;
      }
    }
  }
  if (expect) {
    if (ext_i != expect->refs.size()) mismatch = true;
    r.sha_hex = sha.finish_hex();
    if (mismatch) r.sha_hex = "CONTENT-MISMATCH";
    if (r.bytes != expect->size) r.sha_hex += "-SIZE-MISMATCH";
  }
  return r;
}

// Uploads one batch as a chunked PUT /v1/volume and reads the JSON result.
bool put_batch(Service& svc, const std::string& batch, std::string* body,
               std::string* err) {
  HttpClient c;
  if (!c.connect_to("127.0.0.1", svc.port, err, 60000)) return false;
  std::vector<std::pair<std::string, std::string>> hdrs = {
      {"Content-Type", "application/octet-stream"},
      {"Transfer-Encoding", "chunked"}};
  if (!c.send_head("PUT", "/v1/volume", hdrs, 0, err)) return false;
  // Send in 64 KiB chunks so the server sees arbitrary byte boundaries.
  size_t off = 0;
  const size_t kChunk = 64 * 1024;
  while (off < batch.size()) {
    size_t n = std::min(kChunk, batch.size() - off);
    if (!c.write_chunk(batch.data() + off, n)) {
      if (err) *err = "write failed";
      return false;
    }
    off += n;
  }
  if (!c.write_chunk_end()) {
    if (err) *err = "write end failed";
    return false;
  }
  int st = 0;
  if (!c.read_head(&st, err)) return false;
  if (!c.read_all(body, err)) return false;
  if (st != 200) {
    if (err) *err = "HTTP " + std::to_string(st) + ": " + *body;
    return false;
  }
  return true;
}

bool post_close(Service& svc, std::string* body, std::string* err) {
  HttpClient c;
  if (!c.connect_to("127.0.0.1", svc.port, err, 10000)) return false;
  if (!c.send_head("POST", "/v1/volume/close", {}, 0, err)) return false;
  int st = 0;
  if (!c.read_head(&st, err)) return false;
  if (!c.read_all(body, err)) return false;
  return st == 200;
}

double now_ms() {
  return std::chrono::duration<double, std::milli>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

struct RoundResult {
  std::string sent_final_tail;  // "<tag> late block" etc.
};

// Runs one round. Returns true if every check passed.
bool run_round(Service& svc, const VolumePlan& plan, bool truncate_late,
               const std::string& label) {
  std::printf("\n== Round %s: late block %s ==\n", label.c_str(),
              truncate_late ? "TRUNCATED" : "complete");

  const std::string alpha = plan.big_files[0].path;
  const std::string beta = plan.big_files[1].path;
  const std::string small_before = plan.small_before[0].path;
  const std::string small_after = plan.small_after[0].path;

  // --- batch 1: manifest + small-before block ------------------------------
  std::string b1;
  b1.reserve(1 << 20);
  emit_manifest(&b1, plan);
  emit_block(&b1, plan, plan.small_before[0].refs[0].block, UINT64_MAX);
  // A padding record proves filler between records is harmless.
  emit_pad(&b1, 8192);
  std::string resp, err;
  if (!put_batch(svc, b1, &resp, &err)) {
    std::printf("  !! batch1 failed: %s\n", err.c_str());
    return false;
  }
  {
    FileStates fs = fetch_files(svc);
    check(fs.manifest, "manifest visible after batch 1");
    check(state_of(fs, small_before) == "readable",
          small_before + " readable before any large data");
    check(state_of(fs, alpha) == "waiting", alpha + " waiting");
    check(state_of(fs, beta) == "waiting", beta + " waiting");
    check(state_of(fs, small_after) == "waiting", small_after + " waiting");
    DownloadResult d = download(svc, small_before, &plan.small_before[0]);
    check(d.status == 200 && d.bytes == plan.small_before[0].size &&
              d.sha_hex == plan.small_before[0].sha_hex,
          "download " + small_before + " matches expected bytes");
    // A waiting file must not hand out any body bytes.
    DownloadResult w = download(svc, alpha, nullptr);
    check(w.status == 425 && !w.body_nonempty,
          "download " + alpha + " while waiting: 425, empty body");
  }

  // --- batch 2: the bulk, >=128 MiB of distinct blocks, exactly once ------
  {
    std::string batch;
    batch.reserve(8 << 20);
    uint64_t bulk_bytes = 0;
    std::vector<uint32_t> bulk_ids;
    for (uint32_t id : plan.ship_before) {
      if (id == plan.small_before[0].refs[0].block) continue;
      bulk_ids.push_back(id);
    }
    for (uint32_t id : bulk_ids) {
      emit_block(&batch, plan, id, UINT64_MAX);
      bulk_bytes += plan.late_block_size;  // all bulk blocks are 1 MiB
      if (batch.size() >= (4 << 20)) {
        if (!put_batch(svc, batch, &resp, &err)) {
          std::printf("  !! bulk batch failed: %s\n", err.c_str());
          return false;
        }
        batch.clear();
      }
    }
    if (!batch.empty() && !put_batch(svc, batch, &resp, &err)) {
      std::printf("  !! bulk batch failed: %s\n", err.c_str());
      return false;
    }
    std::printf("  sent %zu distinct bulk blocks (%llu MiB), each exactly once\n",
                bulk_ids.size(), (unsigned long long)(bulk_bytes >> 20));
    check(bulk_bytes >= (128ull << 20), "bulk payload >= 128 MiB");
  }

  // --- input paused: big files must still be waiting ----------------------
  {
    FileStates fs = fetch_files(svc);
    check(state_of(fs, alpha) == "waiting",
          alpha + " still waiting while input is paused (late block missing)");
    check(state_of(fs, beta) == "waiting", beta + " still waiting");
    check(state_of(fs, small_before) == "readable", small_before + " stays readable");
    DownloadResult a = download(svc, alpha, nullptr);
    check(a.status == 425 && !a.body_nonempty,
          "download " + alpha + " paused: 425, empty body");
  }

  // --- batch 3: the late block (+ trailing small file in truncate case) ---
  std::string b3;
  uint64_t late_ship = truncate_late ? (plan.late_block_size * 3 / 5) : plan.late_block_size;
  emit_block(&b3, plan, plan.late_block, late_ship);
  // The trailing small file ships *after* the late block, so it must open
  // whether the late block was good or bad.
  emit_block(&b3, plan, plan.small_after[0].refs[0].block, UINT64_MAX);
  emit_pad(&b3, 4096);
  if (!put_batch(svc, b3, &resp, &err)) {
    std::printf("  !! final batch failed: %s\n", err.c_str());
    return false;
  }

  {
    FileStates fs = fetch_files(svc);
    check(state_of(fs, small_before) == "readable",
          small_before + " remains readable after the late block");
    check(state_of(fs, small_after) == "readable",
          small_after + " readable after the late block");
    if (!truncate_late) {
      check(state_of(fs, alpha) == "readable", alpha + " readable once late block lands");
      check(state_of(fs, beta) == "readable", beta + " readable once late block lands");
      DownloadResult a = download(svc, alpha, &plan.big_files[0]);
      check(a.status == 200 && a.bytes == plan.big_files[0].size &&
                a.sha_hex == plan.big_files[0].sha_hex,
            "download " + alpha + ": " + std::to_string(a.bytes) +
                " bytes, sha256 matches");
      DownloadResult b = download(svc, beta, &plan.big_files[1]);
      check(b.status == 200 && b.bytes == plan.big_files[1].size &&
                b.sha_hex == plan.big_files[1].sha_hex,
            "download " + beta + ": sha256 matches (reverse block order)");
    } else {
      check(state_of(fs, alpha) == "failed", alpha + " failed (bad late block)");
      check(state_of(fs, beta) == "failed", beta + " failed (bad late block)");
      DownloadResult a = download(svc, alpha, nullptr);
      check(a.status == 409 && !a.body_nonempty,
            "download " + alpha + " failed: 409, empty body (no prefix bytes)");
      DownloadResult b = download(svc, beta, nullptr);
      check(b.status == 409 && !b.body_nonempty, "download " + beta + ": 409, empty body");
      // The bad-block report names the block and both affected files.
      std::string bb = svc.get("/v1/badblocks");
      JsonValue v;
      std::string perr;
      bool named = false;
      if (json_parse(bb, &v, &perr)) {
        const JsonValue* arr = v.A("badBlocks");
        if (arr) {
          for (const auto& e : arr->arr) {
            if ((uint32_t)e.N("id") != plan.late_block) continue;
            bool has_alpha = false, has_beta = false;
            const JsonValue* fl = e.A("files");
            if (fl)
              for (const auto& fn : fl->arr) {
                if (fn.str == alpha) has_alpha = true;
                if (fn.str == beta) has_beta = true;
              }
            if (has_alpha && has_beta) named = true;
          }
        }
      }
      check(named, "bad-blocks report names block " + std::to_string(plan.late_block) +
                       " and both affected files");
      check(state_of(fs, small_after) == "readable",
            small_after + " opened after the bad block (valid block later in volume)");
      DownloadResult s = download(svc, small_after, &plan.small_after[0]);
      check(s.status == 200 && s.sha_hex == plan.small_after[0].sha_hex,
            "download " + small_after + " matches expected bytes");
    }
  }

  // Close the volume explicitly, then confirm states are stable.
  {
    std::string body, err2;
    if (!post_close(svc, &body, &err2)) {
      std::printf("  !! volume close failed: %s\n", err2.c_str());
      return false;
    }
    FileStates fs = fetch_files(svc);
    check(fs.volume_ended, "volume marked ended");
    check(state_of(fs, small_before) == "readable",
          small_before + " readable after volume end");
    DownloadResult a = download(svc, alpha, truncate_late ? nullptr : &plan.big_files[0]);
    if (truncate_late) {
      check(a.status == 409 && !a.body_nonempty, alpha + " still 409/empty after end");
    } else {
      check(a.status == 200 && a.sha_hex == plan.big_files[0].sha_hex,
            alpha + " still downloadable after end");
    }
  }

  std::string stats_body = svc.get("/v1/stats");
  JsonValue sv;
  std::string serr;
  if (json_parse(stats_body, &sv, &serr)) {
    uint64_t peak = parse_json_u64(sv, "peakRssKiB");
    std::printf("  service peak RSS: %llu KiB (%.1f MiB)\n",
                (unsigned long long)peak, peak / 1024.0);
    check(peak > 0 && peak <= 64 * 1024, "peak RSS <= 64 MiB");
    check((uint64_t)sv.N("filesFailed") == (truncate_late ? 2u : 0u),
          std::string("failed file count == ") + (truncate_late ? "2" : "0"));
  } else {
    check(false, "stats JSON parse");
  }
  (void)now_ms;
  return g_failures == 0;
}

}  // namespace

int main(int argc, char** argv) {
  signal(SIGPIPE, SIG_IGN);
  std::string self_dir = ".";
  std::string bin = "./bin/arsvcd";
  std::string workdir = "demo-run";
  bool keep = false;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--bin" && i + 1 < argc) bin = argv[++i];
    else if (a == "--workdir" && i + 1 < argc) workdir = argv[++i];
    else if (a == "--keep") keep = true;
    else if (a == "--help" || a == "-h") {
      std::printf("usage: %s [--bin PATH] [--workdir DIR] [--keep]\n", argv[0]);
      return 0;
    }
  }
  (void)self_dir;

  std::printf("== generating demo workload description ==\n");
  double t0 = now_ms();
  VolumePlan plan = make_demo_plan();
  std::printf("  %zu blocks, %zu files; bulk sent once, one late block\n",
              plan.blocks.size(), plan.to_manifest().files.size());
  std::printf("  plan prepared in %.0f ms\n", now_ms() - t0);

  bool all_ok = true;
  auto run = [&](bool truncate_late, const std::string& label,
                 const std::string& dirname) -> bool {
    Service svc;
    svc.bin = bin;
    svc.data_dir = workdir + "/" + dirname;
    std::string err;
    if (!mkdir_p(svc.data_dir, &err)) {
      std::printf("cannot create %s: %s\n", svc.data_dir.c_str(), err.c_str());
      return false;
    }
    if (!svc.start(&err)) {
      std::printf("cannot start service: %s\n", err.c_str());
      return false;
    }
    if (!svc.wait_healthy()) {
      std::printf("service did not become healthy\n");
      svc.stop();
      return false;
    }
    int before = g_failures;
    run_round(svc, plan, truncate_late, label);
    svc.stop();
    return g_failures == before;
  };

  // Each round gets a fresh service process so the RSS bound is measured from
  // process start to exit for exactly one run.
  all_ok &= run(false, "A", "round-a-complete");
  all_ok &= run(true, "B", "round-b-truncated");

  if (!keep) {
    std::string cmd = "rm -rf " + workdir;
    if (std::system(cmd.c_str()) != 0) { /* best effort */ }
  }
  std::printf("\n== %s ==\n", all_ok ? "DEMO PASSED" : "DEMO FAILED");
  return all_ok ? 0 : 1;
}
