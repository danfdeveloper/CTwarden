// Reading tree heads and entries from RFC 6962 and Static CT API (tiled) logs.
#pragma once

#include <condition_variable>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "ctwarden/http.h"
#include "ctwarden/loglist.h"
#include "ctwarden/merkle.h"
#include "ctwarden/x509.h"

namespace ctwarden {

constexpr uint64_t TILE_WIDTH = 256;
constexpr size_t HASH_SIZE = 32;

// A log returned something wrong, or could not be reached.
class LogError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// The log answered 404.
class NotFound : public LogError {
 public:
  using LogError::LogError;
};

// A signed tree head (RFC 6962 STH, or a static-ct-api checkpoint).
struct TreeHead {
  uint64_t tree_size = 0;
  uint64_t timestamp = 0;  // ms since the epoch
  Bytes root_hash;
  Bytes signature;         // DigitallySigned over the TreeHeadSignature
};

struct ReaderOptions {
  std::optional<std::string> contact;
  double timeout = 30.0;
  int retries = 5;
  bool force_ipv4 = false;
  int parallel = 4;
  // Waits between retries; returns true if the caller is stopping (the
  // monitor passes one that returns early on stop).
  std::function<bool(double)> sleep;
};

// Call fetch(key) for each key, up to `parallel` at once, and pass the
// results to consume() in key order; consume() returning false stops early.
// An exception from fetch() is rethrown when its turn to be consumed comes.
template <class K, class T>
void prefetch(const std::vector<K>& keys, int parallel, const std::function<T(const K&)>& fetch,
              const std::function<bool(T&)>& consume) {
  size_t n = keys.size();
  if (n == 0) return;
  size_t workers = std::max<size_t>(1, std::min<size_t>(static_cast<size_t>(std::max(parallel, 1)), n));
  size_t window = workers * 2;  // how far ahead of the consumer to fetch
  std::mutex mu;
  std::condition_variable cv;
  std::vector<std::optional<T>> results(n);
  std::vector<std::exception_ptr> errors(n);
  std::vector<bool> done(n, false);
  size_t next = 0, consumed = 0;
  bool stop = false;
  std::vector<std::thread> threads;
  for (size_t w = 0; w < workers; w++) {
    threads.emplace_back([&] {
      while (true) {
        size_t i;
        {
          std::unique_lock<std::mutex> lock(mu);
          cv.wait(lock, [&] { return stop || next >= n || next < consumed + window; });
          if (stop || next >= n) return;
          i = next++;
        }
        std::optional<T> r;
        std::exception_ptr err;
        try {
          r = fetch(keys[i]);
        } catch (...) {
          err = std::current_exception();
        }
        std::lock_guard<std::mutex> lock(mu);
        results[i] = std::move(r);
        errors[i] = err;
        done[i] = true;
        cv.notify_all();
      }
    });
  }
  std::exception_ptr failure;
  for (size_t i = 0; i < n; i++) {
    std::optional<T> item;
    {
      std::unique_lock<std::mutex> lock(mu);
      cv.wait(lock, [&] { return done[i]; });
      if (errors[i]) {
        failure = errors[i];
        break;
      }
      item = std::move(results[i]);
      results[i].reset();
      consumed = i + 1;
      cv.notify_all();
    }
    bool more;
    try {
      more = consume(*item);
    } catch (...) {
      failure = std::current_exception();
      break;
    }
    if (!more) break;
  }
  {
    std::lock_guard<std::mutex> lock(mu);
    stop = true;
    cv.notify_all();
  }
  for (auto& t : threads) t.join();
  if (failure) std::rethrow_exception(failure);
}

// Common parts of reading one log: HTTP with retries, and verification.
class LogReader {
 public:
  LogReader(const LogInfo& log, ReaderOptions options);
  virtual ~LogReader() = default;

  // Fetch the latest tree head, check its signature, remember its size.
  TreeHead latest_tree_head();

  // Check a tree head's signature; throws SignatureError.
  void verify(const TreeHead& th) const;

  // Read entries [start, end) in order, in batches (one per request or
  // tile); on_batch returning false stops.
  virtual void read(uint64_t start, uint64_t end,
                    const std::function<bool(std::vector<LogEntry>&)>& on_batch) = 0;

  // The compact range for [0, tree_size), checked against the root.
  CompactRange compact_range(const TreeHead& th);

  const LogInfo& log() const { return log_; }
  int parallel() const { return options_.parallel; }

  std::optional<uint64_t> tree_size;  // size of the last verified tree head

  // GET a path under the log URL, with retries on network errors, 429 and
  // 5xx (honouring Retry-After); NotFound on 404, LogError otherwise.
  Bytes get(const std::string& path);
  nlohmann::json get_json(const std::string& path);

 protected:
  virtual TreeHead fetch_tree_head() = 0;
  virtual CompactRange compact_range_impl(const TreeHead& th) = 0;
  bool sleep(double seconds) const;

  LogInfo log_;
  ReaderOptions options_;
  HttpClient client_;
};

// RFC 6962 JSON API (section 4).
class Rfc6962Reader : public LogReader {
 public:
  using LogReader::LogReader;
  static constexpr int EMPTY_RETRIES = 3;

  nlohmann::json get_sth();
  // get-entries for start..end (inclusive); may return fewer.
  std::vector<std::pair<Bytes, Bytes>> get_entries(uint64_t start, uint64_t end);
  void read(uint64_t start, uint64_t end, const std::function<bool(std::vector<LogEntry>&)>& on_batch) override;

 protected:
  TreeHead fetch_tree_head() override;
  CompactRange compact_range_impl(const TreeHead& th) override;

 private:
  std::vector<LogEntry> fetch_chunk(std::pair<uint64_t, uint64_t> chunk);
};

// "x001/x234/067" for 1234067.
std::string tile_index_path(uint64_t n);
// "tile/<L>/<N>" or "tile/data/<N>", plus ".p/<W>" for partial tiles.
std::string tile_path(const std::string& level, uint64_t n, uint64_t width = TILE_WIDTH);
// The log's own RFC6962NoteSignature from a checkpoint.
TreeHead parse_checkpoint(const std::string& text, const std::string& origin, const Bytes& log_id);

// Static CT API: a checkpoint plus tiles.
class StaticCtReader : public LogReader {
 public:
  StaticCtReader(const LogInfo& log, ReaderOptions options);

  std::string get_checkpoint();
  Bytes get_data_tile(uint64_t n, uint64_t width = TILE_WIDTH);
  Bytes get_hash_tile(int level, uint64_t n, uint64_t width = TILE_WIDTH);
  void read(uint64_t start, uint64_t end, const std::function<bool(std::vector<LogEntry>&)>& on_batch) override;

 protected:
  TreeHead fetch_tree_head() override;
  CompactRange compact_range_impl(const TreeHead& th) override;

 private:
  Bytes get_tile(const std::string& level, uint64_t n, uint64_t width);
  std::vector<LogEntry> fetch_entries(uint64_t tile_n, uint64_t tree_size);
};

// The right reader for a log.
std::unique_ptr<LogReader> make_reader(const LogInfo& log, ReaderOptions options = {});

}  // namespace ctwarden
