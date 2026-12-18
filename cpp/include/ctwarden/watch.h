// Watched domains: exact, subdomain, wildcard and lookalike matches.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "ctwarden/lookalike.h"

namespace ctwarden {

extern const char* const EXACT;
extern const char* const SUBDOMAIN;
extern const char* const WILDCARD;
extern const char* const LOOKALIKE;

// A watched domain and what to report for it.
struct Watch {
  int64_t id = 0;
  std::string domain;
  bool subdomains = true;   // report names below the domain
  bool lookalikes = true;   // report lookalike domains
};

// One certificate name that matched a watch.
struct Match {
  int64_t watch_id;
  std::string domain;       // the watched domain
  std::string name;         // the certificate name
  std::string kind;         // exact, subdomain, wildcard or lookalike
  std::string technique;    // lookalike technique ("" for other kinds)
};

// How a certificate name relates to a watched domain.
enum class Relation { Exact, Below, WildBelow, WildCovers };

// A trie of domain names keyed by reversed labels (com -> example -> www).
class LabelTrie {
 public:
  void insert(const std::string& domain, const Watch& value);

  // Every (watch, relation) a certificate name touches (see the Python
  // LabelTrie.find_all).
  std::vector<std::pair<const Watch*, Relation>> find_all(const std::string& name) const;

 private:
  struct Node {
    std::unordered_map<std::string, std::unique_ptr<Node>> children;
    std::vector<Watch> values;
  };
  Node root_;
};

// The set of watched domains, and matching certificate names against it.
// Changes build new indexes and swap them in, so matching from other
// threads always sees a consistent set.
class Watchlist {
 public:
  explicit Watchlist(size_t short_len = 6, size_t min_word_len = 4);

  // Watch a domain; throws std::invalid_argument for a name that is not a
  // domain or an ID already used. watch_id < 0 picks the next free ID.
  Watch add(const std::string& domain, bool subdomains = true, bool lookalikes = true, int64_t watch_id = -1);

  // Stop watching; returns false if there was no such watch.
  bool remove(int64_t watch_id);

  // Replace all watches (keeping their IDs).
  void replace(const std::vector<Watch>& watches);

  std::vector<Watch> watches() const;

  // Called with the full list after every change.
  void subscribe(std::function<void(const std::vector<Watch>&)> callback);

  // Match normalized DNS names; one Match per (watch, name, kind, technique).
  std::vector<Match> match_names(const std::vector<std::string>& names) const;

 private:
  struct Index {
    LabelTrie trie;
    LookalikeIndex lookalike;
    std::map<std::string, std::vector<Watch>> lookalike_watches;
    Index(size_t s, size_t w) : lookalike(s, w) {}
  };
  void rebuild();  // with mu_ held

  size_t short_len_, min_word_len_;
  mutable std::mutex mu_;
  std::map<int64_t, Watch> watches_;
  int64_t next_id_ = 1;
  std::shared_ptr<const Index> index_;
  std::vector<std::function<void(const std::vector<Watch>&)>> listeners_;
};

}  // namespace ctwarden
