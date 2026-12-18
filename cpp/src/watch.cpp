#include "ctwarden/watch.h"

#include <set>
#include <stdexcept>
#include <tuple>

#include "ctwarden/names.h"
#include "ctwarden/util.h"

namespace ctwarden {

const char* const EXACT = "exact";
const char* const SUBDOMAIN = "subdomain";
const char* const WILDCARD = "wildcard";
const char* const LOOKALIKE = "lookalike";

void LabelTrie::insert(const std::string& domain, const Watch& value) {
  Node* node = &root_;
  for (const auto& label : reverse_labels(domain)) {
    auto& child = node->children[label];
    if (!child) child = std::make_unique<Node>();
    node = child.get();
  }
  node->values.push_back(value);
}

std::vector<std::pair<const Watch*, Relation>> LabelTrie::find_all(const std::string& name) const {
  bool wildcard = starts_with(name, "*.");
  std::vector<std::string> labels = reverse_labels(wildcard ? name.substr(2) : name);
  std::vector<std::pair<const Watch*, Relation>> out;
  const Node* node = &root_;
  for (size_t depth = 0; depth < labels.size(); depth++) {
    auto it = node->children.find(labels[depth]);
    if (it == node->children.end()) return out;
    node = it->second.get();
    bool last = depth == labels.size() - 1;
    Relation rel = wildcard ? Relation::WildBelow : last ? Relation::Exact : Relation::Below;
    for (const auto& v : node->values) out.emplace_back(&v, rel);
  }
  if (wildcard)
    for (const auto& child : node->children)
      for (const auto& v : child.second->values) out.emplace_back(&v, Relation::WildCovers);
  return out;
}

Watchlist::Watchlist(size_t short_len, size_t min_word_len) : short_len_(short_len), min_word_len_(min_word_len) {
  std::lock_guard<std::mutex> lock(mu_);
  rebuild();
}

Watch Watchlist::add(const std::string& domain, bool subdomains, bool lookalikes, int64_t watch_id) {
  auto norm = normalize_dns_name(domain);
  if (!norm || starts_with(*norm, "*.")) throw std::invalid_argument("not a domain name: " + domain);
  std::lock_guard<std::mutex> lock(mu_);
  int64_t id = watch_id >= 0 ? watch_id : next_id_++;
  if (watches_.count(id)) throw std::invalid_argument("watch id " + std::to_string(id) + " already used");
  Watch w{id, *norm, subdomains, lookalikes};
  watches_[id] = w;
  rebuild();
  return w;
}

bool Watchlist::remove(int64_t watch_id) {
  std::lock_guard<std::mutex> lock(mu_);
  if (!watches_.erase(watch_id)) return false;
  rebuild();
  return true;
}

void Watchlist::replace(const std::vector<Watch>& watches) {
  std::lock_guard<std::mutex> lock(mu_);
  watches_.clear();
  for (const auto& w : watches) watches_[w.id] = w;
  rebuild();
}

std::vector<Watch> Watchlist::watches() const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<Watch> out;
  for (const auto& kv : watches_) out.push_back(kv.second);
  return out;
}

void Watchlist::subscribe(std::function<void(const std::vector<Watch>&)> callback) {
  std::lock_guard<std::mutex> lock(mu_);
  listeners_.push_back(std::move(callback));
}

void Watchlist::rebuild() {
  auto index = std::make_shared<Index>(short_len_, min_word_len_);
  std::vector<std::string> targets, exclude;
  for (const auto& [id, w] : watches_) {
    index->trie.insert(w.domain, w);
    std::string rd = registrable_domain(w.domain).value_or(w.domain);
    exclude.push_back(rd);
    if (w.lookalikes) {
      targets.push_back(w.domain);
      index->lookalike_watches[rd].push_back(w);
    }
  }
  index->lookalike.build(targets, exclude);
  index_ = index;
  std::vector<Watch> current;
  for (const auto& kv : watches_) current.push_back(kv.second);
  for (const auto& cb : listeners_) cb(current);
}

std::vector<Match> Watchlist::match_names(const std::vector<std::string>& names) const {
  std::shared_ptr<const Index> index;
  {
    std::lock_guard<std::mutex> lock(mu_);
    index = index_;
  }
  std::vector<Match> out;
  std::set<std::tuple<int64_t, std::string, std::string, std::string>> seen;
  auto add = [&](const Watch& w, const std::string& name, const char* kind, const std::string& technique) {
    if (seen.insert({w.id, name, kind, technique}).second) out.push_back({w.id, w.domain, name, kind, technique});
  };
  for (const auto& name : names) {
    for (const auto& [w, rel] : index->trie.find_all(name)) {
      const char* kind;
      if (rel == Relation::Exact)
        kind = EXACT;
      else if (rel == Relation::WildCovers)
        kind = WILDCARD;
      else if (!w->subdomains)
        continue;
      else
        kind = rel == Relation::WildBelow ? WILDCARD : SUBDOMAIN;
      add(*w, name, kind, "");
    }
    for (const auto& hit : index->lookalike.query(name)) {
      auto it = index->lookalike_watches.find(hit.target);
      if (it == index->lookalike_watches.end()) continue;
      for (const auto& w : it->second) add(w, name, LOOKALIKE, hit.technique);
    }
  }
  return out;
}

}  // namespace ctwarden
