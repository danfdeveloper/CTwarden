// ctwarden-monitor: follow the CT logs with the C++ library, for the
// performance comparison with the Python service. Writes each result as a
// JSON line (the replay record plus seen_at and the SCT timestamp) and the
// monitor's stats (the same keys as the Python stats) every
// --stats-interval seconds.
//
//   ctwarden-monitor --watches W.json [--logs all|tiled|rfc6962|NAME,...]
//       [--state-dir DIR] [--start-at latest|beginning] [--poll 15]
//       [--parallel 4] [--contact ADDRESS] [--force-ipv4]
//       [--stats-interval 60] [--stats-out stats.jsonl] [--out results.jsonl]
//       [--duration SECONDS] [--dns [--ccadb C.csv] [--dns-names a,b]]
//
// CTWARDEN_CONTACT and CTWARDEN_FORCE_IPV4=1 work as for the Python service.

#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "ctwarden/caa.h"
#include "ctwarden/dname.h"
#include "ctwarden/dns.h"
#include "ctwarden/loglist.h"
#include "ctwarden/monitor.h"
#include "ctwarden/recording.h"

using namespace ctwarden;

static volatile std::sig_atomic_t g_stop = 0;
static void on_signal(int) { g_stop = 1; }

// Appends results to a JSON-lines file.
class FileSink : public ResultSink {
 public:
  explicit FileSink(const std::string& path) : out_(path, std::ios::app) {
    if (!out_) throw std::runtime_error("cannot write " + path);
  }
  void on_batch(const LogInfo& log, std::vector<Result>& results) override {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& r : results) {
      auto rec = result_record(r);
      rec["log_name"] = log.description;
      rec["seen_at"] = iso_time(r.seen_at);
      rec["timestamp"] = r.entry.timestamp;
      out_ << rec.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
    }
    out_.flush();
  }

 private:
  std::mutex mu_;
  std::ofstream out_;
};

static int usage() {
  std::cerr << "usage: ctwarden-monitor --watches W.json [--logs all|tiled|rfc6962|NAME,...] [--state-dir DIR]\n"
               "  [--start-at latest|beginning] [--poll 15] [--parallel 4] [--contact ADDRESS] [--force-ipv4]\n"
               "  [--stats-interval 60] [--stats-out stats.jsonl] [--out results.jsonl] [--duration SECONDS]\n"
               "  [--dns [--ccadb C.csv] [--dns-names a,b]]\n";
  return 2;
}

int main(int argc, char** argv) {
  std::string watches, logs_arg = "all", state_dir, out_path = "ctwarden-cpp-results.jsonl",
                       stats_path = "ctwarden-cpp-stats.jsonl", ccadb, dns_names;
  MonitorOptions opts;
  double stats_interval = 60, duration = 0;
  bool dns = false;
  if (const char* c = std::getenv("CTWARDEN_CONTACT"); c && *c) opts.reader.contact = c;
  if (const char* v = std::getenv("CTWARDEN_FORCE_IPV4"); v && (std::string(v) == "1" || std::string(v) == "true"))
    opts.reader.force_ipv4 = true;
  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    auto next = [&]() -> std::string {
      if (i + 1 >= argc) throw std::invalid_argument(a + " needs a value");
      return argv[++i];
    };
    try {
      if (a == "--watches") watches = next();
      else if (a == "--logs") logs_arg = next();
      else if (a == "--state-dir") state_dir = next();
      else if (a == "--start-at") opts.start_at = next();
      else if (a == "--poll") opts.poll_interval = std::stod(next());
      else if (a == "--parallel") opts.reader.parallel = std::stoi(next());
      else if (a == "--contact") opts.reader.contact = next();
      else if (a == "--force-ipv4") opts.reader.force_ipv4 = true;
      else if (a == "--stats-interval") stats_interval = std::stod(next());
      else if (a == "--stats-out") stats_path = next();
      else if (a == "--out") out_path = next();
      else if (a == "--duration") duration = std::stod(next());
      else if (a == "--dns") dns = true;
      else if (a == "--ccadb") ccadb = next();
      else if (a == "--dns-names") dns_names = next();
      else return usage();
    } catch (const std::exception& exc) {
      std::cerr << exc.what() << "\n";
      return usage();
    }
  }
  if (watches.empty()) return usage();
  try {
    Watchlist wl;
    load_watches(watches, wl);
    for (const auto& n : split(dns_names, ','))
      if (!n.empty()) opts.dns_names.push_back(n);

    LogList list(opts.reader.force_ipv4);
    list.fetch();
    list.parse();
    std::vector<LogInfo> logs;
    std::vector<std::string> wanted = split(logs_arg, ',');
    for (const auto& l : list.logs()) {
      if (logs_arg == "all" || (logs_arg == "tiled" && l.kind == STATIC) || (logs_arg == "rfc6962" && l.kind == RFC6962))
        logs.push_back(l);
      else
        for (const auto& w : wanted)
          if (w == l.description || (l.name && w == *l.name)) logs.push_back(l);
    }
    if (logs.empty()) throw std::runtime_error("no logs selected");

    std::unique_ptr<UnboundResolver> resolver;
    CaaIdentifierDb ids;
    std::unique_ptr<CaaChecker> caa;
    std::unique_ptr<DnameChecker> dname;
    if (dns) {
      resolver = std::make_unique<UnboundResolver>();
      if (!ccadb.empty()) std::cerr << "CCADB: " << ids.load_ccadb_csv(read_file(ccadb)) << " key IDs\n";
      caa = std::make_unique<CaaChecker>(*resolver, ids);
      dname = std::make_unique<DnameChecker>(*resolver, caa.get());
    }
    FileSink sink(out_path);
    StateStore state(state_dir);
    Monitor monitor(wl, sink, state, caa.get(), dname.get(), opts);
    for (const auto& l : logs) monitor.add_log(l);
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    std::ofstream stats_out(stats_path, std::ios::app);
    std::cerr << "following " << logs.size() << " logs with " << wl.watches().size() << " watches; results in "
              << out_path << ", stats in " << stats_path << "\n";
    monitor.start();
    TimeUs started = now_us(), next_stats = started + static_cast<TimeUs>(stats_interval * kSecond);
    auto write_stats = [&] {
      auto s = monitor.stats();
      s["taken_at"] = iso_time(now_us());
      s["library"] = "cpp";
      stats_out << s.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
      stats_out.flush();
      const auto& t = s["totals"];
      std::cerr << iso_time(now_us()) << " entries=" << t.value("entries", 0) << " matched=" << t.value("matched", 0)
                << "\n";
    };
    while (!g_stop) {
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
      TimeUs now = now_us();
      if (duration > 0 && now - started >= static_cast<TimeUs>(duration * kSecond)) break;
      if (stats_interval > 0 && now >= next_stats) {
        write_stats();
        next_stats += static_cast<TimeUs>(stats_interval * kSecond);
      }
    }
    std::cerr << "stopping...\n";
    monitor.stop();
    write_stats();
  } catch (const std::exception& exc) {
    std::cerr << "ctwarden-monitor: " << exc.what() << "\n";
    return 1;
  }
  return 0;
}
