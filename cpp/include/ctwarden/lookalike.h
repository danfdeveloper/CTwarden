// Lookalike domains of the watched domains: homoglyph, typo, tld_swap,
// word_added and subdomain_embed, exactly as the Python library's
// ctwarden.lookalike defines them.
#pragma once

#include <map>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace ctwarden {

extern const char* const HOMOGLYPH;
extern const char* const TYPO;
extern const char* const TLD_SWAP;
extern const char* const WORD_ADDED;
extern const char* const SUBDOMAIN_EMBED;

// One lookalike match: `name` looks like the watched `target`.
struct LookalikeHit {
  std::string target;     // watched registrable domain
  std::string name;       // the name from the certificate
  std::string technique;
  std::string detail;
};

// Unrestricted Damerau-Levenshtein distance (as rapidfuzz computes it).
size_t damerau_levenshtein(const std::u32string& a, const std::u32string& b);

// The typo distance limit for a watched label: 1 up to short_len code
// points, else 2.
inline size_t max_typo_distance(const std::u32string& label, size_t short_len = 6) {
  return label.size() <= short_len ? 1 : 2;
}

// Index of watched domains for finding lookalikes of a name. Build it once;
// query() is safe from several threads.
class LookalikeIndex {
 public:
  explicit LookalikeIndex(size_t short_len = 6, size_t min_word_len = 4)
      : short_len_(short_len), min_word_len_(min_word_len) {}

  // (Re)build from watched domains (reduced to registrable domains). Names
  // under an excluded registrable domain, or a target, are never reported.
  void build(const std::vector<std::string>& domains, const std::vector<std::string>& exclude = {});

  // The watched domains `name` looks like; one hit per (target, technique).
  std::vector<LookalikeHit> query(const std::string& name) const;

  // Registrable domain -> label (Unicode).
  const std::map<std::string, std::u32string>& targets() const { return targets_; }

 private:
  struct LabelHit {
    std::string target, technique, detail;
  };
  std::vector<LabelHit> label_hits(const std::string& rd) const;

  size_t short_len_, min_word_len_;
  std::map<std::string, std::u32string> targets_;
  std::set<std::string> exclude_;
  std::map<std::u32string, std::set<std::string>> by_label_;
  std::unordered_map<std::u32string, std::set<std::string>> by_skeleton_;
  std::unordered_map<std::u32string, std::set<std::u32string>> deletes_;
  std::set<size_t> lengths_;
  mutable std::mutex cache_mu_;
  mutable std::unordered_map<std::string, std::vector<LabelHit>> cache_;
};

}  // namespace ctwarden
