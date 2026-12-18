// Running the log workers, saving their state, and passing results on.
// A port of the Python library's ctwarden.monitor.
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

#include "ctwarden/caa.h"
#include "ctwarden/dname.h"
#include "ctwarden/log_reader.h"
#include "ctwarden/loglist.h"
#include "ctwarden/merkle.h"
#include "ctwarden/watch.h"
#include "ctwarden/x509.h"

namespace ctwarden {

// Entries read from a log do not add up to its signed root.
class VerificationError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Something notable about a certificate: wildcard, ca, caa or dname.
struct Flag {
  std::string kind;
  std::optional<std::string> name;
  nlohmann::json detail = nlohmann::json::object();
};

// A certificate worth reporting: it matched a watch or is a CA certificate.
struct Result {
  const LogInfo* log = nullptr;
  LogEntry entry;
  CertInfo cert;
  Bytes dedup_key;
  std::vector<Match> matches;
  std::vector<Flag> flags;
  std::vector<CaaResult> caa;
  std::vector<DnameResult> dname;
  TimeUs seen_at = 0;  // when ctwarden processed it
};

// One result as the JSON object both libraries print for comparison (the
// Python recording.result_record()).
nlohmann::json result_record(const Result& r);

// Receives results; called from the log worker threads, so thread-safe.
class ResultSink {
 public:
  virtual ~ResultSink() = default;
  virtual void on_batch(const LogInfo& log, std::vector<Result>& results) { (void)log, (void)results; }
};

// Counts by name (entries, certs, wildcard, ca, matched, ...).
using Counts = std::map<std::string, int64_t>;

// Turns log entries into results: parse, dedup, match, flag.
class EntryProcessor {
 public:
  EntryProcessor(const Watchlist& watchlist, CaaChecker* caa = nullptr, DnameChecker* dname = nullptr,
                 size_t cache_size = 100000, size_t check_threads = 16);

  std::vector<Result> process(const LogInfo& log, std::vector<LogEntry>& entries);
  Counts counts() const;

 private:
  struct Prepared {
    LogEntry* entry;
    CertInfo cert;
    Bytes key;
    std::vector<Match> matches;
    std::vector<std::string> direct;
  };
  using Checks = std::pair<std::vector<CaaResult>, std::vector<DnameResult>>;
  std::optional<Prepared> prepare(LogEntry& entry, Counts& counts);
  std::map<Bytes, Checks> run_checks(const std::vector<Prepared*>& items);
  Checks check_one(const Prepared& p);
  std::optional<Result> finish(const LogInfo& log, Prepared& p, const Checks& checks, Counts& counts);

  const Watchlist& watchlist_;
  CaaChecker* caa_;
  DnameChecker* dname_;
  size_t cache_size_, check_threads_;
  mutable std::mutex mu_;
  Counts counts_;
  std::list<Bytes> lru_;
  std::unordered_map<Bytes, std::pair<Checks, std::list<Bytes>::iterator>> cache_;
};

// Saves each log's compact range (one JSON file per log, named by its log
// ID in hex, the same format as the Python StateStore), or keeps it in
// memory if the directory is empty.
class StateStore {
 public:
  explicit StateStore(std::string directory = "");
  std::optional<CompactRange> load(const Bytes& log_id);
  void save(const Bytes& log_id, const CompactRange& cr, const TreeHead* tree_head = nullptr);

 private:
  std::string directory_;
  std::mutex mu_;
  std::map<Bytes, nlohmann::json> memory_;
};

// Progress and timing for one log.
struct LogStats {
  std::string log;
  uint64_t tree_size = 0;
  std::optional<uint64_t> next_index;
  uint64_t verified_size = 0;
  uint64_t entries = 0, results = 0, errors = 0;
  std::optional<std::string> last_error;
  bool failed = false;
  std::optional<TimeUs> last_entry_time;
  double started = 0;
  double delay_sum = 0, delay_max = 0;
  uint64_t delay_count = 0;
  double seconds_reading = 0, seconds_processing = 0, seconds_sink = 0, seconds_saving = 0;
  nlohmann::json to_json() const;
};

struct MonitorOptions {
  double poll_interval = 15.0;
  std::string start_at = "latest";      // or "beginning"
  double snapshot_interval = 3600.0;
  ReaderOptions reader;
  std::vector<std::string> dns_names;   // extra names to snapshot (CAA) and look up (DNAME)
};

// Follows a set of logs, one worker thread per log (see the Python Monitor).
class Monitor {
 public:
  Monitor(const Watchlist& watchlist, ResultSink& sink, StateStore& state, CaaChecker* caa = nullptr,
          DnameChecker* dname = nullptr, MonitorOptions options = {});
  ~Monitor();

  void add_log(const LogInfo& log);
  void start();
  void stop();
  // {"logs": {log ID base64: stats}, "totals": counts}
  nlohmann::json stats();

 private:
  struct Worker {
    LogInfo log;
    LogStats stats;
    std::unique_ptr<LogReader> reader;
    std::optional<CompactRange> compact_range;
    std::thread thread;
  };
  void run_worker(Worker& w);
  void poll(Worker& w);
  void snapshot_loop();
  bool wait(double seconds);  // true if stopping

  const Watchlist& watchlist_;
  ResultSink& sink_;
  StateStore& state_;
  CaaChecker* caa_;
  DnameChecker* dname_;
  MonitorOptions options_;
  EntryProcessor processor_;
  std::vector<std::unique_ptr<Worker>> workers_;
  std::thread snapshot_thread_;
  std::mutex stats_mu_, stop_mu_;
  std::condition_variable stop_cv_;
  std::atomic<bool> stop_{false};
  bool running_ = false;
};

}  // namespace ctwarden
