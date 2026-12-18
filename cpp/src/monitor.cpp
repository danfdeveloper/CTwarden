#include "ctwarden/monitor.h"

#include <sys/stat.h>

#include <algorithm>
#include <chrono>
#include <future>
#include <iostream>
#include <set>

namespace ctwarden {

static double monotonic() {
  return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

nlohmann::json result_record(const Result& r) {
  using nlohmann::json;
  std::vector<std::vector<std::string>> matches, flags, caa;
  for (const auto& m : r.matches) matches.push_back({m.domain, m.name, m.kind, m.technique});
  for (const auto& f : r.flags) flags.push_back({f.kind, f.name.value_or("")});
  for (const auto& c : r.caa) caa.push_back({c.name, c.status});
  std::sort(matches.begin(), matches.end());
  std::sort(flags.begin(), flags.end());
  std::sort(caa.begin(), caa.end());
  std::vector<std::tuple<std::string, std::string, std::string, std::vector<int>>> dname;
  for (const auto& d : r.dname) dname.emplace_back(d.name, d.owner, d.target, d.conditions);
  std::sort(dname.begin(), dname.end());
  json jd = json::array();
  for (const auto& [n, o, t, c] : dname) jd.push_back(json::array({n, o, t, c}));
  return json{{"log", base64_encode(r.log->log_id)},
              {"index", r.entry.index},
              {"key", to_hex(r.dedup_key)},
              {"names", r.cert.dns_names},
              {"ca", r.cert.is_ca},
              {"matches", matches},
              {"flags", flags},
              {"caa", caa},
              {"dname", jd}};
}

// ---- EntryProcessor ----------------------------------------------------------

EntryProcessor::EntryProcessor(const Watchlist& watchlist, CaaChecker* caa, DnameChecker* dname, size_t cache_size,
                               size_t check_threads)
    : watchlist_(watchlist), caa_(caa), dname_(dname), cache_size_(cache_size),
      check_threads_(std::max<size_t>(1, check_threads)) {}

Counts EntryProcessor::counts() const {
  std::lock_guard<std::mutex> lock(mu_);
  return counts_;
}

std::vector<Result> EntryProcessor::process(const LogInfo& log, std::vector<LogEntry>& entries) {
  Counts counts;
  std::vector<Prepared> prepared;
  for (auto& e : entries)
    if (auto p = prepare(e, counts)) prepared.push_back(std::move(*p));
  std::vector<Prepared*> need;
  for (auto& p : prepared)
    if (!p.direct.empty()) need.push_back(&p);
  auto checks = run_checks(need);
  std::vector<Result> results;
  static const Checks none;
  for (auto& p : prepared) {
    auto it = checks.find(p.key);
    if (auto r = finish(log, p, it == checks.end() ? none : it->second, counts)) results.push_back(std::move(*r));
  }
  std::lock_guard<std::mutex> lock(mu_);
  for (const auto& [k, v] : counts) counts_[k] += v;
  return results;
}

std::optional<EntryProcessor::Prepared> EntryProcessor::prepare(LogEntry& entry, Counts& counts) {
  counts["entries"] += 1;
  if (entry.error) {
    counts["decode_errors"] += 1;
    return std::nullopt;
  }
  std::optional<std::vector<std::string>> names;
  std::vector<Match> matches;
  bool quick_ca = false;
  try {
    auto [n, ca] = quick_names(entry.cert_der);
    matches = watchlist_.match_names(n);
    names = std::move(n);
    quick_ca = ca;
  } catch (const DecodeError&) {
    names.reset();  // let the full parse decide
  }
  if (names && matches.empty() && !quick_ca) {
    counts["certs"] += 1;
    counts["precerts"] += entry.is_precert();
    bool wild = false;
    for (const auto& n : *names) wild |= starts_with(n, "*.");
    counts["wildcard"] += wild;
    return std::nullopt;
  }
  Prepared p;
  try {
    p.cert = parse_certificate(entry.cert_der);
    p.key = compute_dedup_key(entry);
  } catch (const DecodeError&) {
    counts["parse_errors"] += 1;
    return std::nullopt;
  }
  counts["certs"] += 1;
  counts["precerts"] += entry.is_precert();
  counts["wildcard"] += p.cert.is_wildcard();
  counts["ca"] += p.cert.is_ca;
  if (!names || *names != p.cert.dns_names) matches = watchlist_.match_names(p.cert.dns_names);
  if (matches.empty() && !p.cert.is_ca) return std::nullopt;
  std::set<std::string> direct;
  for (const auto& m : matches)
    if (m.kind != LOOKALIKE) direct.insert(m.name);
  p.entry = &entry;
  p.matches = std::move(matches);
  p.direct.assign(direct.begin(), direct.end());
  return p;
}

EntryProcessor::Checks EntryProcessor::check_one(const Prepared& p) {
  TimeUs issued_at = p.entry->issued_at();
  Checks c;
  if (caa_) c.first = caa_->check(p.cert, issued_at, p.direct);
  if (dname_) c.second = dname_->check(p.cert, issued_at, p.direct);
  return c;
}

std::map<Bytes, EntryProcessor::Checks> EntryProcessor::run_checks(const std::vector<Prepared*>& items) {
  std::map<Bytes, Checks> out;
  if (items.empty() || (!caa_ && !dname_)) return out;
  std::vector<Prepared*> todo;
  {
    std::lock_guard<std::mutex> lock(mu_);
    for (Prepared* p : items) {
      auto it = cache_.find(p->key);
      if (it != cache_.end()) {
        lru_.splice(lru_.end(), lru_, it->second.second);  // most recently used
        out[p->key] = it->second.first;
      } else if (!out.count(p->key)) {
        bool queued = false;
        for (Prepared* q : todo) queued |= q->key == p->key;
        if (!queued) todo.push_back(p);
      }
    }
  }
  // DNS checks wait on the network, so run up to check_threads at once.
  for (size_t start = 0; start < todo.size(); start += check_threads_) {
    size_t end = std::min(todo.size(), start + check_threads_);
    std::vector<std::future<Checks>> futures;
    for (size_t i = start; i < end; i++)
      futures.push_back(std::async(end - start > 1 ? std::launch::async : std::launch::deferred,
                                   [this, p = todo[i]] { return check_one(*p); }));
    for (size_t i = start; i < end; i++) {
      Checks c;
      try {
        c = futures[i - start].get();
      } catch (const std::exception& exc) {  // a DNS failure must not lose the batch
        std::cerr << "checks failed: " << exc.what() << "\n";
        continue;
      }
      const Bytes& key = todo[i]->key;
      out[key] = c;
      std::lock_guard<std::mutex> lock(mu_);
      lru_.push_back(key);
      cache_[key] = {c, std::prev(lru_.end())};
      while (cache_.size() > cache_size_) {
        cache_.erase(lru_.front());
        lru_.pop_front();
      }
    }
  }
  return out;
}

std::optional<Result> EntryProcessor::finish(const LogInfo& log, Prepared& p, const Checks& checks, Counts& counts) {
  if (p.matches.empty() && !p.cert.is_ca) return std::nullopt;
  Result r;
  r.log = &log;
  r.seen_at = now_us();
  if (p.cert.is_ca)
    r.flags.push_back({"ca", std::nullopt,
                       {{"path_length", p.cert.path_length ? nlohmann::json(*p.cert.path_length) : nlohmann::json()}}});
  for (const auto& name : p.direct)
    if (starts_with(name, "*.")) r.flags.push_back({"wildcard", name, nlohmann::json::object()});
  for (const auto& c : checks.first)
    if (c.flagged())
      r.flags.push_back({"caa", c.name,
                         {{"issuer_domains", c.issuer_domains},
                          {"policy_owner", c.policy_owner ? nlohmann::json(*c.policy_owner) : nlohmann::json()},
                          {"records", c.records},
                          {"live", c.live}}});
  for (const auto& d : checks.second)
    if (d.flagged())
      r.flags.push_back({"dname", d.name, {{"owner", d.owner}, {"target", d.target}, {"conditions", d.conditions}}});
  counts["matched"] += !p.matches.empty();
  counts["flagged"] += !r.flags.empty();
  bool direct = false;
  std::set<std::string> techniques;
  for (const auto& m : p.matches) {
    if (m.kind != LOOKALIKE)
      direct = true;
    else
      techniques.insert(m.technique);
  }
  if (direct) counts["matched_direct"] += 1;
  counts["lookalike"] += !techniques.empty();
  for (const auto& t : techniques) counts["lookalike_" + t] += 1;
  r.entry = *p.entry;
  r.cert = std::move(p.cert);
  r.dedup_key = std::move(p.key);
  r.matches = std::move(p.matches);
  r.caa = checks.first;
  r.dname = checks.second;
  return r;
}

// ---- StateStore --------------------------------------------------------------

StateStore::StateStore(std::string directory) : directory_(std::move(directory)) {
  if (!directory_.empty()) mkdir(directory_.c_str(), 0755);
}

std::optional<CompactRange> StateStore::load(const Bytes& log_id) {
  nlohmann::json doc;
  if (directory_.empty()) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = memory_.find(log_id);
    if (it == memory_.end()) return std::nullopt;
    doc = it->second;
  } else {
    std::string path = directory_ + "/" + to_hex(log_id) + ".json";
    struct stat st;
    if (stat(path.c_str(), &st) != 0) return std::nullopt;
    doc = nlohmann::json::parse(read_file(path));
  }
  return CompactRange::from_json(doc.at("compact_range"));
}

void StateStore::save(const Bytes& log_id, const CompactRange& cr, const TreeHead* tree_head) {
  nlohmann::json doc = {{"compact_range", cr.to_json()}, {"saved_at", iso_time(now_us())}};
  if (tree_head) {
    doc["verified_tree_size"] = tree_head->tree_size;
    doc["verified_root"] = to_hex(tree_head->root_hash);
  }
  if (directory_.empty()) {
    std::lock_guard<std::mutex> lock(mu_);
    memory_[log_id] = doc;
    return;
  }
  write_file_atomic(directory_ + "/" + to_hex(log_id) + ".json", doc.dump());
}

// ---- stats -------------------------------------------------------------------

nlohmann::json LogStats::to_json() const {
  using nlohmann::json;
  double elapsed = std::max(monotonic() - started, 1e-9);
  json lag_seconds, lag_entries, next;
  if (last_entry_time) lag_seconds = static_cast<double>(now_us() - *last_entry_time) / kSecond;
  if (next_index) {
    next = *next_index;
    lag_entries = tree_size > *next_index ? tree_size - *next_index : 0;
  }
  auto r3 = [](double v) { return std::round(v * 1000) / 1000; };
  return json{{"log", log},
              {"tree_size", tree_size},
              {"next_index", next},
              {"verified_size", verified_size},
              {"lag_entries", lag_entries},
              {"lag_seconds", lag_seconds},
              {"entries", entries},
              {"entries_per_second", entries / elapsed},
              {"results", results},
              {"errors", errors},
              {"last_error", last_error ? json(*last_error) : json()},
              {"failed", failed},
              {"detection_delay_avg", delay_count ? json(delay_sum / delay_count) : json()},
              {"detection_delay_max", delay_count ? json(delay_max) : json()},
              {"seconds_reading", r3(seconds_reading)},
              {"seconds_processing", r3(seconds_processing)},
              {"seconds_sink", r3(seconds_sink)},
              {"seconds_saving", r3(seconds_saving)}};
}

// ---- Monitor -----------------------------------------------------------------

Monitor::Monitor(const Watchlist& watchlist, ResultSink& sink, StateStore& state, CaaChecker* caa,
                 DnameChecker* dname, MonitorOptions options)
    : watchlist_(watchlist), sink_(sink), state_(state), caa_(caa), dname_(dname), options_(std::move(options)),
      processor_(watchlist, caa, dname) {
  if (options_.start_at != "latest" && options_.start_at != "beginning")
    throw std::invalid_argument("start_at must be 'latest' or 'beginning'");
  options_.reader.sleep = [this](double s) { return wait(s); };
}

Monitor::~Monitor() { stop(); }

bool Monitor::wait(double seconds) {
  std::unique_lock<std::mutex> lock(stop_mu_);
  return stop_cv_.wait_for(lock, std::chrono::duration<double>(seconds), [this] { return stop_.load(); });
}

void Monitor::add_log(const LogInfo& log) {
  for (const auto& w : workers_)
    if (w->log.log_id == log.log_id) return;
  auto w = std::make_unique<Worker>();
  w->log = log;
  w->stats.log = log.description;
  w->stats.started = monotonic();
  Worker* raw = w.get();
  workers_.push_back(std::move(w));
  if (running_) raw->thread = std::thread([this, raw] { run_worker(*raw); });
}

void Monitor::start() {
  if (running_) return;
  stop_ = false;
  running_ = true;
  for (auto& w : workers_) {
    Worker* raw = w.get();
    raw->thread = std::thread([this, raw] { run_worker(*raw); });
  }
  if (caa_ || dname_) snapshot_thread_ = std::thread([this] { snapshot_loop(); });
}

void Monitor::stop() {
  if (!running_) return;
  {
    std::lock_guard<std::mutex> lock(stop_mu_);
    stop_ = true;
  }
  stop_cv_.notify_all();
  for (auto& w : workers_)
    if (w->thread.joinable()) w->thread.join();
  if (snapshot_thread_.joinable()) snapshot_thread_.join();
  for (auto& w : workers_) w->reader.reset();
  running_ = false;
}

nlohmann::json Monitor::stats() {
  nlohmann::json logs = nlohmann::json::object();
  {
    std::lock_guard<std::mutex> lock(stats_mu_);
    for (const auto& w : workers_) logs[w->log.log_id_b64()] = w->stats.to_json();
  }
  return {{"logs", logs}, {"totals", processor_.counts()}};
}

void Monitor::run_worker(Worker& w) {
  while (!stop_) {
    {
      std::lock_guard<std::mutex> lock(stats_mu_);
      if (w.stats.failed) return;
    }
    try {
      poll(w);
    } catch (const VerificationError& exc) {
      std::lock_guard<std::mutex> lock(stats_mu_);
      w.stats.failed = true;
      w.stats.errors++;
      w.stats.last_error = exc.what();
      std::cerr << w.log.description << ": " << exc.what() << "; stopping this log\n";
      return;
    } catch (const std::exception& exc) {  // network trouble, bad responses: try again next poll
      std::lock_guard<std::mutex> lock(stats_mu_);
      w.stats.errors++;
      w.stats.last_error = exc.what();
    }
    if (wait(options_.poll_interval)) return;
  }
}

void Monitor::poll(Worker& w) {
  if (!w.reader) w.reader = make_reader(w.log, options_.reader);
  LogReader& reader = *w.reader;
  TreeHead th = reader.latest_tree_head();
  {
    std::lock_guard<std::mutex> lock(stats_mu_);
    w.stats.tree_size = std::max(w.stats.tree_size, th.tree_size);
  }
  if (!w.compact_range) {
    auto cr = state_.load(w.log.log_id);
    if (!cr) {
      if (options_.start_at == "latest") {
        cr = reader.compact_range(th);
        state_.save(w.log.log_id, *cr, &th);
        std::lock_guard<std::mutex> lock(stats_mu_);
        w.stats.verified_size = th.tree_size;
      } else {
        cr = CompactRange();
      }
    }
    w.compact_range = cr;
    std::lock_guard<std::mutex> lock(stats_mu_);
    w.stats.next_index = cr->size();
  }
  CompactRange& cr = *w.compact_range;
  if (th.tree_size < cr.size()) return;  // an older tree head from a lagging server
  double t = monotonic();
  reader.read(cr.size(), th.tree_size, [&](std::vector<LogEntry>& batch) {
    double t1 = monotonic();
    for (const auto& e : batch) cr.append(e.leaf_hash());
    std::vector<Result> results = processor_.process(w.log, batch);
    double t2 = monotonic();
    sink_.on_batch(w.log, results);
    double t3 = monotonic();
    state_.save(w.log.log_id, cr);
    double t4 = monotonic();
    TimeUs now = now_us();
    std::lock_guard<std::mutex> lock(stats_mu_);
    LogStats& s = w.stats;
    s.seconds_reading += t1 - t;
    s.seconds_processing += t2 - t1;
    s.seconds_sink += t3 - t2;
    s.seconds_saving += t4 - t3;
    t = t4;
    s.entries += batch.size();
    s.next_index = cr.size();
    s.results += results.size();
    if (!batch.empty() && !batch.back().error) s.last_entry_time = batch.back().issued_at();
    for (const auto& r : results) {
      double delay = static_cast<double>(now - r.entry.issued_at()) / kSecond;
      s.delay_sum += delay;
      s.delay_count++;
      s.delay_max = std::max(s.delay_max, delay);
    }
    return !stop_.load();
  });
  if (cr.size() == th.tree_size) {
    if (cr.root() != th.root_hash)
      throw VerificationError("entries up to " + std::to_string(th.tree_size) + " do not match the signed root");
    state_.save(w.log.log_id, cr, &th);
    std::lock_guard<std::mutex> lock(stats_mu_);
    w.stats.verified_size = th.tree_size;
  }
}

void Monitor::snapshot_loop() {
  while (!stop_) {
    try {
      std::vector<std::string> domains;
      for (const auto& w : watchlist_.watches()) domains.push_back(w.domain);
      domains.insert(domains.end(), options_.dns_names.begin(), options_.dns_names.end());
      if (caa_) {
        std::set<std::string> names(domains.begin(), domains.end());
        for (const auto& t : caa_->tracked()) names.insert(t);
        for (const auto& name : names) {
          if (stop_) return;
          caa_->snapshot(name);
        }
      }
      if (dname_) dname_->refresh(domains);
    } catch (const std::exception& exc) {
      std::cerr << "DNS snapshot failed: " << exc.what() << "\n";
    }
    if (wait(options_.snapshot_interval)) return;
  }
}

}  // namespace ctwarden
