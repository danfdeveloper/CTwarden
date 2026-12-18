#include "ctwarden/recording.h"

#include <chrono>
#include <cmath>
#include <fstream>
#include <memory>

#include "ctwarden/caa.h"
#include "ctwarden/dname.h"
#include "ctwarden/monitor.h"

namespace ctwarden {

static const std::string kMagic = "CTWREC1\n";

// Read exactly n bytes, or throw at a truncated file.
static Bytes read_exact(std::istream& f, size_t n) {
  Bytes b(n, '\0');
  f.read(&b[0], static_cast<std::streamsize>(n));
  if (static_cast<size_t>(f.gcount()) != n) throw std::runtime_error("truncated recording");
  return b;
}

static uint64_t be(const Bytes& b, size_t pos, size_t n) {
  uint64_t v = 0;
  for (size_t i = 0; i < n; i++) v = v << 8 | static_cast<uint8_t>(b[pos + i]);
  return v;
}

void read_recording(const std::string& path,
                    const std::function<void(const Bytes&, std::vector<LogEntry>&)>& on_record) {
  std::ifstream f(path, std::ios::binary);
  if (!f) throw std::runtime_error("cannot open " + path);
  Bytes magic(kMagic.size(), '\0');
  f.read(&magic[0], static_cast<std::streamsize>(magic.size()));
  if (magic != kMagic) throw std::runtime_error(path + " is not a ctwarden recording");
  while (true) {
    Bytes header(45, '\0');
    f.read(&header[0], 45);
    if (f.gcount() == 0) return;
    if (f.gcount() != 45) throw std::runtime_error("truncated recording");
    int kind = static_cast<uint8_t>(header[0]);
    Bytes log_id = header.substr(1, 32);
    uint64_t first = be(header, 33, 8);
    uint32_t count = static_cast<uint32_t>(be(header, 41, 4));
    std::vector<LogEntry> entries;
    if (kind == 1) {
      for (uint32_t i = 0; i < count; i++) {
        Bytes leaf = read_exact(f, be(read_exact(f, 4), 0, 4));
        Bytes extra = read_exact(f, be(read_exact(f, 4), 0, 4));
        try {
          entries.push_back(decode_entry(leaf, extra, first + i));
        } catch (const DecodeError& exc) {
          entries.push_back(error_entry(first + i, leaf, exc.what()));
        }
      }
    } else if (kind == 2) {
      Bytes data = read_exact(f, be(read_exact(f, 4), 0, 4));
      try {
        entries = decode_tile(data, first);
        if (entries.size() > count) entries.resize(count);
      } catch (const DecodeError&) {
        entries.clear();
      }
    } else {
      throw std::runtime_error("unknown record kind " + std::to_string(kind));
    }
    on_record(log_id, entries);
  }
}

void load_watches(const std::string& path, Watchlist& watchlist) {
  nlohmann::json watches = nlohmann::json::parse(read_file(path));
  for (const auto& w : watches)
    watchlist.add(w.at("domain").get<std::string>(), w.value("subdomains", true), w.value("lookalikes", true),
                  w.contains("id") && !w["id"].is_null() ? w["id"].get<int64_t>() : -1);
}

nlohmann::json replay(const std::string& path, const Watchlist& watchlist, Resolver* resolver,
                      const std::string& ccadb_csv_path, std::ostream& out) {
  CaaIdentifierDb ids;
  std::unique_ptr<CaaChecker> caa;
  std::unique_ptr<DnameChecker> dname;
  if (resolver) {
    if (!ccadb_csv_path.empty()) ids.load_ccadb_csv(read_file(ccadb_csv_path));
    caa = std::make_unique<CaaChecker>(*resolver, ids, BR_CAA_WINDOW, 36500 * kDay);
    caa->climb_cache_seconds = 0;
    dname = std::make_unique<DnameChecker>(*resolver, caa.get());
  }
  EntryProcessor proc(watchlist, caa.get(), dname.get(), 100000, 1);
  using clock = std::chrono::steady_clock;
  double seconds = 0;
  int64_t results = 0;
  auto t = clock::now();
  read_recording(path, [&](const Bytes& log_id, std::vector<LogEntry>& entries) {
    LogInfo info;
    info.log_id = log_id;
    std::vector<Result> batch = proc.process(info, entries);
    seconds += std::chrono::duration<double>(clock::now() - t).count();
    for (const auto& r : batch) {
      results++;
      out << result_record(r).dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
    }
    t = clock::now();
  });
  Counts counts = proc.counts();
  nlohmann::json summary = {{"seconds", std::round(seconds * 1000) / 1000}, {"results", results}};
  for (const auto& [k, v] : counts) summary[k] = v;
  summary["entries_per_second"] =
      seconds > 0 ? nlohmann::json(std::round(counts["entries"] / seconds * 10) / 10) : nlohmann::json();
  out << nlohmann::json{{"summary", summary}}.dump() << "\n";
  return summary;
}

}  // namespace ctwarden
