#include "ctwarden/log_reader.h"

#include <chrono>
#include <map>
#include <thread>

namespace ctwarden {

LogReader::LogReader(const LogInfo& log, ReaderOptions options)
    : log_(log), options_(std::move(options)), client_(options_.timeout, options_.force_ipv4, options_.contact) {}

bool LogReader::sleep(double seconds) const {
  if (options_.sleep) return options_.sleep(seconds);
  std::this_thread::sleep_for(std::chrono::duration<double>(seconds));
  return false;
}

Bytes LogReader::get(const std::string& path) {
  std::string url = log_.url + path;
  double delay = 1.0;
  std::string last;
  for (int attempt = 0; attempt <= options_.retries; attempt++) {
    try {
      HttpResponse r = client_.get(url);
      if (r.status == 200) return r.body;
      if (r.status == 404) throw NotFound(url + ": 404");
      last = url + ": HTTP " + std::to_string(r.status);
      if (r.status != 429 && r.status != 500 && r.status != 502 && r.status != 503 && r.status != 504)
        throw LogError(last);
      bool digits = !r.retry_after.empty() && r.retry_after.find_first_not_of("0123456789") == std::string::npos;
      if (digits) delay = std::max(delay, std::stod(r.retry_after));
    } catch (const TransportError& exc) {
      last = exc.what();
    }
    if (attempt < options_.retries) {
      if (sleep(std::min(delay, 60.0))) break;
      delay *= 2;
    }
  }
  throw LogError(last.empty() ? url + ": failed" : last);
}

nlohmann::json LogReader::get_json(const std::string& path) {
  Bytes body = get(path);
  try {
    return nlohmann::json::parse(body);
  } catch (const std::exception&) {
    throw LogError(log_.url + path + ": bad JSON");
  }
}

TreeHead LogReader::latest_tree_head() {
  TreeHead th = fetch_tree_head();
  verify(th);
  tree_size = th.tree_size;
  return th;
}

void LogReader::verify(const TreeHead& th) const {
  verify_tree_head_signature(log_.key, th.timestamp, th.tree_size, th.root_hash, th.signature);
}

CompactRange LogReader::compact_range(const TreeHead& th) {
  CompactRange cr = th.tree_size == 0 ? CompactRange() : compact_range_impl(th);
  if (cr.root() != th.root_hash) throw LogError(log_.description + ": compact range does not match tree head root");
  return cr;
}

// ---- RFC 6962 --------------------------------------------------------------

nlohmann::json Rfc6962Reader::get_sth() { return get_json("ct/v1/get-sth"); }

// base64 field of a JSON object, or LogError.
static Bytes b64_field(const nlohmann::json& doc, const char* key, const std::string& what) {
  if (!doc.is_object() || !doc.contains(key) || !doc[key].is_string()) throw LogError(what);
  auto b = base64_decode(doc[key].get<std::string>());
  if (!b) throw LogError(what);
  return *b;
}

std::vector<std::pair<Bytes, Bytes>> Rfc6962Reader::get_entries(uint64_t start, uint64_t end) {
  nlohmann::json doc =
      get_json("ct/v1/get-entries?start=" + std::to_string(start) + "&end=" + std::to_string(end));
  std::string what = log_.description + ": bad get-entries response";
  if (!doc.is_object() || !doc.contains("entries") || !doc["entries"].is_array()) throw LogError(what);
  std::vector<std::pair<Bytes, Bytes>> out;
  for (const auto& e : doc["entries"]) out.emplace_back(b64_field(e, "leaf_input", what), b64_field(e, "extra_data", what));
  return out;
}

TreeHead Rfc6962Reader::fetch_tree_head() {
  nlohmann::json doc = get_sth();
  std::string what = log_.description + ": bad get-sth response";
  try {
    TreeHead th;
    th.tree_size = doc.at("tree_size").get<uint64_t>();
    th.timestamp = doc.at("timestamp").get<uint64_t>();
    th.root_hash = b64_field(doc, "sha256_root_hash", what);
    th.signature = b64_field(doc, "tree_head_signature", what);
    return th;
  } catch (const nlohmann::json::exception&) {
    throw LogError(what);
  }
}

CompactRange Rfc6962Reader::compact_range_impl(const TreeHead& th) {
  uint64_t n = th.tree_size;
  nlohmann::json doc = get_json("ct/v1/get-entry-and-proof?leaf_index=" + std::to_string(n - 1) +
                                "&tree_size=" + std::to_string(n));
  std::string what = log_.description + ": bad get-entry-and-proof response";
  Bytes leaf = b64_field(doc, "leaf_input", what);
  std::vector<Bytes> path;
  if (!doc.contains("audit_path") || !doc["audit_path"].is_array()) throw LogError(what);
  for (const auto& h : doc["audit_path"]) {
    auto b = h.is_string() ? base64_decode(h.get<std::string>()) : std::nullopt;
    if (!b) throw LogError(what);
    path.push_back(*b);
  }
  return CompactRange::from_inclusion_proof(n, leaf_hash(leaf), path);
}

std::vector<LogEntry> Rfc6962Reader::fetch_chunk(std::pair<uint64_t, uint64_t> chunk) {
  auto [lo, hi] = chunk;
  std::vector<LogEntry> batch;
  int empty = 0;
  while (lo + batch.size() < hi) {
    uint64_t i = lo + batch.size();
    auto raw = get_entries(i, hi - 1);
    if (raw.empty()) {
      if (++empty > EMPTY_RETRIES)
        throw LogError(log_.description + ": get-entries returned nothing at " + std::to_string(i));
      if (sleep(static_cast<double>(1 << empty))) throw LogError(log_.description + ": stopping");
      continue;
    }
    empty = 0;
    for (size_t k = 0; k < raw.size() && lo + batch.size() < hi; k++) {
      uint64_t index = lo + batch.size();
      try {
        batch.push_back(decode_entry(raw[k].first, raw[k].second, index));
      } catch (const DecodeError& exc) {
        batch.push_back(error_entry(index, raw[k].first, exc.what()));
      }
    }
  }
  return batch;
}

void Rfc6962Reader::read(uint64_t start, uint64_t end,
                         const std::function<bool(std::vector<LogEntry>&)>& on_batch) {
  std::vector<std::pair<uint64_t, uint64_t>> chunks;
  for (uint64_t i = start; i < end; i += TILE_WIDTH) chunks.emplace_back(i, std::min(i + TILE_WIDTH, end));
  prefetch<std::pair<uint64_t, uint64_t>, std::vector<LogEntry>>(
      chunks, options_.parallel, [this](const auto& c) { return fetch_chunk(c); }, on_batch);
}

// ---- static-ct-api ---------------------------------------------------------

std::string tile_index_path(uint64_t n) {
  std::vector<std::string> parts;
  while (true) {
    char buf[8];
    snprintf(buf, sizeof buf, "%03u", static_cast<unsigned>(n % 1000));
    parts.insert(parts.begin(), buf);
    n /= 1000;
    if (n == 0) break;
  }
  for (size_t i = 0; i + 1 < parts.size(); i++) parts[i] = "x" + parts[i];
  return join(parts, "/");
}

std::string tile_path(const std::string& level, uint64_t n, uint64_t width) {
  std::string path = "tile/" + level + "/" + tile_index_path(n);
  return width == TILE_WIDTH ? path : path + ".p/" + std::to_string(width);
}

TreeHead parse_checkpoint(const std::string& text, const std::string& origin, const Bytes& log_id) {
  size_t sep = text.rfind("\n\n");
  if (sep == std::string::npos) throw LogError("checkpoint has no signature block");
  std::vector<std::string> lines = split(text.substr(0, sep), '\n');
  std::string sigs = text.substr(sep + 2);
  if (lines.size() < 3) throw LogError("checkpoint note text too short");
  if (lines[0] != origin) throw LogError("checkpoint origin " + lines[0] + " is not " + origin);
  TreeHead th;
  try {
    size_t used = 0;
    th.tree_size = std::stoull(lines[1], &used);
    if (used != lines[1].size() || lines[1].empty() || lines[1][0] == '-') throw std::invalid_argument("size");
  } catch (const std::exception&) {
    throw LogError("bad checkpoint size or root hash");
  }
  auto root = base64_decode(lines[2], true);
  if (!root) throw LogError("bad checkpoint size or root hash");
  th.root_hash = *root;
  Bytes key_id = sha256(origin + "\n\x05" + log_id).substr(0, 4);
  const std::string dash = "\xE2\x80\x94 ";  // "— "
  for (const std::string& line : split(sigs, '\n')) {
    if (!starts_with(line, dash)) continue;
    std::string rest = line.substr(dash.size());
    size_t sp = rest.rfind(' ');
    std::string name = sp == std::string::npos ? "" : rest.substr(0, sp);
    std::string sig_b64 = sp == std::string::npos ? rest : rest.substr(sp + 1);
    if (name != origin) continue;
    auto raw = base64_decode(sig_b64, true);
    if (!raw) continue;
    if (raw->substr(0, 4) == key_id && raw->size() > 12) {
      uint64_t ts = 0;
      for (int i = 4; i < 12; i++) ts = ts << 8 | static_cast<uint8_t>((*raw)[i]);
      th.timestamp = ts;
      th.signature = raw->substr(12);
      return th;
    }
  }
  throw LogError("checkpoint has no signature from the log's key");
}

StaticCtReader::StaticCtReader(const LogInfo& log, ReaderOptions options) : LogReader(log, std::move(options)) {
  if (!log.origin()) throw LogError(log.description + ": static log without a submission URL");
}

std::string StaticCtReader::get_checkpoint() { return get("checkpoint"); }

Bytes StaticCtReader::get_tile(const std::string& level, uint64_t n, uint64_t width) {
  try {
    return get(tile_path(level, n, width));
  } catch (const NotFound&) {
    if (width == TILE_WIDTH) throw;
    return get(tile_path(level, n));
  }
}

Bytes StaticCtReader::get_data_tile(uint64_t n, uint64_t width) { return get_tile("data", n, width); }

Bytes StaticCtReader::get_hash_tile(int level, uint64_t n, uint64_t width) {
  return get_tile(std::to_string(level), n, width).substr(0, width * HASH_SIZE);
}

TreeHead StaticCtReader::fetch_tree_head() { return parse_checkpoint(get_checkpoint(), *log_.origin(), log_.log_id); }

CompactRange StaticCtReader::compact_range_impl(const TreeHead& th) {
  uint64_t n = th.tree_size;
  std::map<std::pair<int, uint64_t>, Bytes> tiles;
  std::vector<Bytes> roots;
  uint64_t start = 0;
  for (int height = 63 - __builtin_clzll(n); height >= 0; height--) {
    if (!((n >> height) & 1)) continue;
    int level = height / 8, rest = height % 8;
    uint64_t first = start >> (8 * level);
    uint64_t tile_n = first / TILE_WIDTH, offset = first % TILE_WIDTH;
    auto key = std::make_pair(level, tile_n);
    if (!tiles.count(key)) {
      uint64_t width = std::min<uint64_t>(TILE_WIDTH, (n >> (8 * level)) - tile_n * TILE_WIDTH);
      tiles[key] = get_hash_tile(level, tile_n, width);
    }
    const Bytes& data = tiles[key];
    uint64_t count = uint64_t{1} << rest;
    std::vector<Bytes> hashes;
    for (uint64_t i = 0; i < count; i++) {
      size_t at = (offset + i) * HASH_SIZE;
      if (at + HASH_SIZE > data.size())
        throw LogError(log_.description + ": hash tile " + std::to_string(level) + "/" + std::to_string(tile_n) +
                       " too short");
      hashes.push_back(data.substr(at, HASH_SIZE));
    }
    roots.push_back(merkle_root(hashes));
    start += uint64_t{1} << height;
  }
  return CompactRange(n, roots);
}

std::vector<LogEntry> StaticCtReader::fetch_entries(uint64_t tile_n, uint64_t tree_size) {
  uint64_t first = tile_n * TILE_WIDTH;
  uint64_t width = std::min<uint64_t>(TILE_WIDTH, tree_size - first);
  std::vector<LogEntry> entries;
  try {
    entries = decode_tile(get_data_tile(tile_n, width), first);
  } catch (const DecodeError& exc) {
    throw LogError(log_.description + ": data tile " + std::to_string(tile_n) + ": " + exc.what());
  }
  if (entries.size() < width)
    throw LogError(log_.description + ": data tile " + std::to_string(tile_n) + " has " +
                   std::to_string(entries.size()) + " entries, need " + std::to_string(width));
  entries.resize(width);
  return entries;
}

void StaticCtReader::read(uint64_t start, uint64_t end,
                          const std::function<bool(std::vector<LogEntry>&)>& on_batch) {
  if (start >= end) return;
  uint64_t size = std::max<uint64_t>(tree_size.value_or(0), end);
  std::vector<uint64_t> tiles;
  for (uint64_t t = start / TILE_WIDTH; t <= (end - 1) / TILE_WIDTH; t++) tiles.push_back(t);
  prefetch<uint64_t, std::vector<LogEntry>>(
      tiles, options_.parallel, [this, size](const uint64_t& t) { return fetch_entries(t, size); },
      [&](std::vector<LogEntry>& entries) {
        std::vector<LogEntry> wanted;
        for (auto& e : entries)
          if (e.index >= start && e.index < end) wanted.push_back(std::move(e));
        return on_batch(wanted);
      });
}

std::unique_ptr<LogReader> make_reader(const LogInfo& log, ReaderOptions options) {
  if (log.kind == RFC6962) return std::make_unique<Rfc6962Reader>(log, std::move(options));
  if (log.kind == STATIC) return std::make_unique<StaticCtReader>(log, std::move(options));
  throw std::invalid_argument("unknown log kind " + log.kind);
}

}  // namespace ctwarden
