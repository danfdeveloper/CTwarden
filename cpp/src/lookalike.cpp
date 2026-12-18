#include "ctwarden/lookalike.h"

#include <algorithm>
#include <unordered_set>

#include "ctwarden/names.h"
#include "ctwarden/util.h"

namespace ctwarden {

const char* const HOMOGLYPH = "homoglyph";
const char* const TYPO = "typo";
const char* const TLD_SWAP = "tld_swap";
const char* const WORD_ADDED = "word_added";
const char* const SUBDOMAIN_EMBED = "subdomain_embed";

// How many registrable domains the index remembers results for.
static const size_t kCacheSize = 200000;

size_t damerau_levenshtein(const std::u32string& a, const std::u32string& b) {
  // Lowrance-Wagner: H has an extra row and column holding maxdist.
  size_t n = a.size(), m = b.size(), maxdist = n + m;
  std::vector<std::vector<size_t>> H(n + 2, std::vector<size_t>(m + 2, 0));
  H[0][0] = maxdist;
  for (size_t i = 0; i <= n; i++) {
    H[i + 1][0] = maxdist;
    H[i + 1][1] = i;
  }
  for (size_t j = 0; j <= m; j++) {
    H[0][j + 1] = maxdist;
    H[1][j + 1] = j;
  }
  std::unordered_map<char32_t, size_t> da;
  for (size_t i = 1; i <= n; i++) {
    size_t db = 0;
    for (size_t j = 1; j <= m; j++) {
      auto it = da.find(b[j - 1]);
      size_t i1 = it == da.end() ? 0 : it->second, j1 = db;
      size_t cost = 1;
      if (a[i - 1] == b[j - 1]) {
        cost = 0;
        db = j;
      }
      H[i + 1][j + 1] = std::min({H[i][j] + cost, H[i + 1][j] + 1, H[i][j + 1] + 1,
                                  H[i1][j1] + (i - i1 - 1) + 1 + (j - j1 - 1)});
    }
    da[a[i - 1]] = i;
  }
  return H[n + 1][m + 1];
}

// Every string made by deleting up to depth code points, including s.
static std::unordered_set<std::u32string> deletes(const std::u32string& s, size_t depth) {
  std::unordered_set<std::u32string> out = {s}, frontier = {s};
  for (size_t d = 0; d < depth; d++) {
    std::unordered_set<std::u32string> next;
    for (const auto& w : frontier)
      for (size_t i = 0; i < w.size(); i++) next.insert(w.substr(0, i) + w.substr(i + 1));
    out.insert(next.begin(), next.end());
    frontier = std::move(next);
  }
  return out;
}

// The label of a registrable domain: the part before the first dot.
static std::string first_label(const std::string& rd) { return rd.substr(0, rd.find('.')); }

void LookalikeIndex::build(const std::vector<std::string>& domains, const std::vector<std::string>& exclude) {
  targets_.clear();
  exclude_ = std::set<std::string>(exclude.begin(), exclude.end());
  by_label_.clear();
  by_skeleton_.clear();
  deletes_.clear();
  lengths_.clear();
  {
    std::lock_guard<std::mutex> lock(cache_mu_);
    cache_.clear();
  }
  for (const auto& domain : domains) {
    std::string rd = registrable_domain(domain).value_or(domain);
    if (targets_.count(rd)) continue;
    std::u32string label = utf8_decode(to_unicode(first_label(rd)));
    targets_[rd] = label;
    by_label_[label].insert(rd);
    by_skeleton_[skeleton(label)].insert(rd);
    for (const auto& d : deletes(label, max_typo_distance(label, short_len_))) deletes_[d].insert(label);
    lengths_.insert(label.size());
  }
  for (const auto& t : targets_) exclude_.insert(t.first);
}

std::vector<LookalikeHit> LookalikeIndex::query(const std::string& name) const {
  std::string base = starts_with(name, "*.") ? name.substr(2) : name;
  auto rd = registrable_domain(base);
  if (!rd || exclude_.count(*rd) || targets_.empty()) return {};
  std::vector<LookalikeHit> hits;
  std::set<std::pair<std::string, std::string>> keys;
  for (const auto& h : label_hits(*rd))
    if (keys.insert({h.target, h.technique}).second) hits.push_back({h.target, name, h.technique, h.detail});
  if (base != *rd) {
    std::vector<std::string> sub = split(base.substr(0, base.size() - rd->size() - 1), '.');
    for (size_t i = 0; i < sub.size(); i++)
      for (size_t j = i + 2; j <= sub.size(); j++) {
        std::string embedded = join(std::vector<std::string>(sub.begin() + i, sub.begin() + j), ".");
        if (targets_.count(embedded) && keys.insert({embedded, SUBDOMAIN_EMBED}).second)
          hits.push_back({embedded, name, SUBDOMAIN_EMBED, ""});
      }
  }
  return hits;
}

std::vector<LookalikeIndex::LabelHit> LookalikeIndex::label_hits(const std::string& rd) const {
  {
    std::lock_guard<std::mutex> lock(cache_mu_);
    auto it = cache_.find(rd);
    if (it != cache_.end()) return it->second;
  }
  std::u32string label = utf8_decode(to_unicode(first_label(rd)));
  std::vector<LabelHit> out;
  std::set<std::pair<std::string, std::string>> keys;
  auto add = [&](const std::string& target, const char* technique, const std::string& detail = "") {
    if (keys.insert({target, technique}).second) out.push_back({target, technique, detail});
  };

  auto bl = by_label_.find(label);
  if (bl != by_label_.end())
    for (const auto& target : bl->second) add(target, TLD_SWAP);

  auto bs = by_skeleton_.find(skeleton(label));
  if (bs != by_skeleton_.end())
    for (const auto& target : bs->second)
      if (targets_.at(target) != label) add(target, HOMOGLYPH);

  bool near = false;
  for (size_t n : lengths_)
    if ((label.size() > n ? label.size() - n : n - label.size()) <= 2) near = true;
  if (near) {
    std::set<std::u32string> candidates;
    for (const auto& d : deletes(label, 2)) {
      auto it = deletes_.find(d);
      if (it != deletes_.end()) candidates.insert(it->second.begin(), it->second.end());
    }
    for (const auto& watched : candidates) {
      size_t limit = max_typo_distance(watched, short_len_);
      size_t dist = damerau_levenshtein(label, watched);
      if (dist > 0 && dist <= limit)
        for (const auto& target : by_label_.at(watched)) add(target, TYPO, "distance=" + std::to_string(dist));
    }
  }

  std::vector<std::u32string> words;
  {
    size_t start = 0;
    while (true) {
      size_t pos = label.find(U'-', start);
      words.push_back(label.substr(start, pos == std::u32string::npos ? std::u32string::npos : pos - start));
      if (pos == std::u32string::npos) break;
      start = pos + 1;
    }
  }
  for (const auto& [watched, targets] : by_label_) {
    if (watched == label) continue;
    bool found = watched.size() >= min_word_len_ ? label.find(watched) != std::u32string::npos
                                                 : std::find(words.begin(), words.end(), watched) != words.end();
    if (found)
      for (const auto& target : targets) add(target, WORD_ADDED);
  }

  std::lock_guard<std::mutex> lock(cache_mu_);
  if (cache_.size() >= kCacheSize) cache_.clear();
  cache_[rd] = out;
  return out;
}

}  // namespace ctwarden
