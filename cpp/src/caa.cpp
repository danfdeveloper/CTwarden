#include "ctwarden/caa.h"

#include <algorithm>
#include <chrono>
#include <regex>

namespace ctwarden {

const char* const CAA_ALLOWED = "allowed";
const char* const CAA_NO_POLICY = "no_policy";
const char* const CAA_VIOLATION = "violation";
const char* const CAA_UNKNOWN_ISSUER = "unknown_issuer";
const char* const CAA_LOOKUP_FAILED = "lookup_failed";

// Property tags a CA understands (RFC 8659 section 4.1 and registry).
static const std::set<std::string> kKnownTags = {"issue",        "issuewild",    "iodef",        "issuemail",
                                                 "issuevmc",     "contactemail", "contactphone"};

std::optional<std::string> parse_issuer_domain(const std::string& value) {
  static const std::string label = "[A-Za-z0-9](?:-*[A-Za-z0-9])*";
  static const std::string param = "[A-Za-z0-9](?:-*[A-Za-z0-9])*[ \\t]*=[ \\t]*[\\x21-\\x3A\\x3C-\\x7E]*";
  static const std::regex re("[ \\t]*(?:(" + label + "(?:\\." + label + ")*)[ \\t]*)?" + "(?:;[ \\t]*(?:" + param +
                             "(?:[ \\t]*;[ \\t]*" + param + ")*[ \\t]*)?)?");
  std::smatch m;
  if (!std::regex_match(value, m, re) || !m[1].matched || m[1].length() == 0) return std::nullopt;
  return ascii_lower(m[1].str());
}

// ---- CCADB -----------------------------------------------------------------

// Parse CSV text (RFC 4180: quoted fields, "" escapes, newlines in quotes).
static std::vector<std::vector<std::string>> parse_csv(const std::string& text) {
  std::vector<std::vector<std::string>> rows;
  std::vector<std::string> row;
  std::string field;
  bool quoted = false, any = false;
  for (size_t i = 0; i < text.size(); i++) {
    char c = text[i];
    if (quoted) {
      if (c == '"') {
        if (i + 1 < text.size() && text[i + 1] == '"') {
          field += '"';
          i++;
        } else {
          quoted = false;
        }
      } else {
        field += c;
      }
      continue;
    }
    if (c == '"') {
      quoted = true;
      any = true;
    } else if (c == ',') {
      row.push_back(field);
      field.clear();
      any = true;
    } else if (c == '\n' || c == '\r') {
      if (c == '\r' && i + 1 < text.size() && text[i + 1] == '\n') i++;
      if (any || !field.empty()) {
        row.push_back(field);
        rows.push_back(row);
      }
      row.clear();
      field.clear();
      any = false;
    } else {
      field += c;
      any = true;
    }
  }
  if (any || !field.empty()) {
    row.push_back(field);
    rows.push_back(row);
  }
  return rows;
}

static std::string strip_ws(const std::string& s) {
  size_t a = s.find_first_not_of(" \t\r\n\f\v"), b = s.find_last_not_of(" \t\r\n\f\v");
  return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

size_t CaaIdentifierDb::load_ccadb_csv(const std::string& raw) {
  std::string text = starts_with(raw, "\xEF\xBB\xBF") ? raw.substr(3) : raw;
  auto rows = parse_csv(text);
  if (rows.empty()) return 0;
  int ski_col = -1, dom_col = -1;
  for (size_t i = 0; i < rows[0].size(); i++) {
    if (rows[0][i] == "Subject Key Identifier (Hex)") ski_col = static_cast<int>(i);
    if (rows[0][i] == "Recognized CAA Domains") dom_col = static_cast<int>(i);
  }
  size_t count = 0;
  for (size_t r = 1; r < rows.size(); r++) {
    const auto& row = rows[r];
    std::string ski = ski_col >= 0 && ski_col < (int)row.size() ? row[ski_col] : "";
    std::string doms = dom_col >= 0 && dom_col < (int)row.size() ? row[dom_col] : "";
    ski = strip_ws(ski);
    ski.erase(std::remove(ski.begin(), ski.end(), ':'), ski.end());
    ski = ascii_lower(ski);
    std::set<std::string> domains;
    std::string cur;
    auto flush = [&] {
      std::string d = ascii_lower(strip_ws(cur));
      while (!d.empty() && d.back() == '.') d.pop_back();
      if (!d.empty()) domains.insert(d);
      cur.clear();
    };
    for (char c : doms) {
      if (c == ',' || c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v')
        flush();
      else
        cur += c;
    }
    flush();
    if (!ski.empty() && !domains.empty()) {
      by_ski_[ski].insert(domains.begin(), domains.end());
      count++;
    }
  }
  return count;
}

std::set<std::string> CaaIdentifierDb::ids_for(const std::optional<std::string>& aki) const {
  if (!aki || aki->empty()) return {};
  std::string key = *aki;
  key.erase(std::remove(key.begin(), key.end(), ':'), key.end());
  auto it = by_ski_.find(ascii_lower(key));
  return it == by_ski_.end() ? std::set<std::string>() : it->second;
}

// ---- policies --------------------------------------------------------------

std::optional<std::vector<CaaRecord>> CaaPolicy::properties(bool wildcard) const {
  std::vector<CaaRecord> issue, issuewild;
  for (const auto& r : records) {
    std::string tag = ascii_lower(r.tag);
    if ((r.flags & 128) && !kKnownTags.count(tag)) return std::nullopt;
    if (tag == "issue") issue.push_back(r);
    if (tag == "issuewild") issuewild.push_back(r);
  }
  if (wildcard && !issuewild.empty()) return issuewild;
  return issue;
}

bool CaaPolicy::restricts(bool wildcard) const {
  auto props = properties(wildcard);
  return !props || !props->empty();
}

std::set<std::string> CaaPolicy::granted(bool wildcard) const {
  std::set<std::string> out;
  auto props = properties(wildcard);
  if (!props) return out;
  for (const auto& r : *props)
    if (auto d = parse_issuer_domain(r.value)) out.insert(*d);
  return out;
}

bool CaaPolicy::allows(const std::set<std::string>& issuer_domains, bool wildcard) const {
  auto props = properties(wildcard);
  if (!props) return false;
  if (props->empty()) return true;
  for (const auto& d : granted(wildcard))
    if (issuer_domains.count(d)) return true;
  return false;
}

// ---- snapshots -------------------------------------------------------------

void SnapshotStore::record(const std::string& name, const CaaSnapshot& snapshot) {
  std::lock_guard<std::mutex> lock(mu_);
  auto& items = data_[name];
  items.push_back(snapshot);
  std::stable_sort(items.begin(), items.end(), [](const CaaSnapshot& a, const CaaSnapshot& b) { return a.time < b.time; });
  TimeUs cutoff = snapshot.time - keep;
  size_t drop = 0;
  while (drop < items.size() && items[drop].time < cutoff) drop++;
  items.erase(items.begin(), items.begin() + drop);
}

std::vector<CaaSnapshot> SnapshotStore::between(const std::string& name, TimeUs start, TimeUs end) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<CaaSnapshot> out;
  auto it = data_.find(name);
  if (it == data_.end()) return out;
  for (const auto& s : it->second)
    if (s.time >= start && s.time <= end) out.push_back(s);
  return out;
}

// ---- checker ---------------------------------------------------------------

CaaChecker::CaaChecker(Resolver& resolver, const CaaIdentifierDb& ids, TimeUs window, TimeUs live_grace)
    : ids(ids), resolver_(resolver), window_(window), live_grace_(live_grace) {}

static double monotonic() {
  return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

static std::string strip_wildcard(const std::string& name) { return starts_with(name, "*.") ? name.substr(2) : name; }

std::optional<CaaPolicy> CaaChecker::relevant_policy(const std::string& name, bool use_cache) {
  std::string fqdn = strip_wildcard(name);
  std::vector<std::string> labels = split(fqdn, '.');
  double now = monotonic();
  std::vector<std::string> visited;
  std::optional<CaaPolicy> result;
  for (size_t i = 0; i < labels.size(); i++) {
    std::string domain = join(std::vector<std::string>(labels.begin() + i, labels.end()), ".");
    if (use_cache) {
      std::lock_guard<std::mutex> lock(mu_);
      auto it = climbs_.find(domain);
      if (it != climbs_.end() && now - it->second.first < climb_cache_seconds) {
        result = it->second.second;
        break;
      }
    }
    DnsAnswer answer = resolver_.query(domain, "CAA");
    if (answer.rcode != NOERROR && answer.rcode != NXDOMAIN) return std::nullopt;
    visited.push_back(domain);
    if (!answer.caa.empty()) {
      result = CaaPolicy{domain, domain, answer.caa, answer.ttl.value_or(0)};
      break;
    }
  }
  if (!result) result = CaaPolicy{fqdn, std::nullopt, {}, 0};
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (climbs_.size() > 200000) climbs_.clear();
    for (const auto& d : visited) climbs_[d] = {now, *result};
  }
  return CaaPolicy{fqdn, result->owner, result->records, result->ttl};
}

CaaSnapshot CaaChecker::snapshot(const std::string& name, std::optional<TimeUs> now, bool use_cache) {
  std::string fqdn = strip_wildcard(name);
  CaaSnapshot snap{now.value_or(now_us()), relevant_policy(fqdn, use_cache)};
  store.record(fqdn, snap);
  return snap;
}

std::set<std::string> CaaChecker::tracked() const {
  std::lock_guard<std::mutex> lock(mu_);
  return tracked_;
}

std::vector<CaaSnapshot> CaaChecker::in_window(const std::string& fqdn, TimeUs issued_at) const {
  std::vector<CaaSnapshot> out;
  for (const auto& snap : store.between(fqdn, issued_at - store.keep, issued_at)) {
    TimeUs ttl = snap.policy ? snap.policy->ttl * kSecond : 0;
    if (snap.time >= issued_at - std::max(window_, ttl)) out.push_back(snap);
  }
  return out;
}

std::optional<CaaSnapshot> CaaChecker::after(const std::string& fqdn, TimeUs issued_at) {
  auto stored = store.between(fqdn, issued_at, issued_at + live_grace_);
  if (!stored.empty()) return stored.back();
  if (now_us() <= issued_at + live_grace_) return snapshot(fqdn, std::nullopt, true);
  return std::nullopt;
}

std::vector<CaaSnapshot> CaaChecker::ancestor_snapshots(const std::string& fqdn,
                                                        const std::optional<std::string>& owner,
                                                        TimeUs issued_at) const {
  std::vector<std::string> labels = split(fqdn, '.');
  for (size_t i = 1; i < labels.size(); i++) {
    std::string ancestor = join(std::vector<std::string>(labels.begin() + i, labels.end()), ".");
    if (owner && ancestor != *owner && !ends_with(ancestor, "." + *owner)) break;
    auto snaps = in_window(ancestor, issued_at);
    if (!snaps.empty()) return snaps;
  }
  return {};
}

CaaResult CaaChecker::verdict(const std::string& name, bool wildcard, const std::set<std::string>& issuer_domains,
                              const std::vector<CaaSnapshot>& snaps, bool live) {
  std::vector<const CaaPolicy*> policies;
  for (const auto& s : snaps)
    if (s.policy) policies.push_back(&*s.policy);
  CaaResult r;
  r.name = name;
  r.issuer_domains.assign(issuer_domains.begin(), issuer_domains.end());
  r.snapshots = snaps.size();
  r.live = live;
  if (!policies.empty()) {
    r.policy_owner = policies.back()->owner;
    for (const auto& rec : policies.back()->records) r.records.push_back(rec.str());
  }
  bool any_allowing = false, allowing_restricts = false, any_granted = false;
  for (const auto* p : policies) {
    if (p->allows(issuer_domains, wildcard)) {
      any_allowing = true;
      if (p->restricts(wildcard)) allowing_restricts = true;
    }
    if (!p->granted(wildcard).empty()) any_granted = true;
  }
  if (policies.empty())
    r.status = CAA_LOOKUP_FAILED;
  else if (any_allowing)
    r.status = allowing_restricts ? CAA_ALLOWED : CAA_NO_POLICY;
  else if (issuer_domains.empty() && any_granted)
    r.status = CAA_UNKNOWN_ISSUER;
  else
    r.status = CAA_VIOLATION;
  return r;
}

std::vector<CaaResult> CaaChecker::check(const CertInfo& cert, TimeUs issued_at,
                                         const std::vector<std::string>& names) {
  std::set<std::string> issuer_domains = ids.ids_for(cert.authority_key_id);
  std::vector<CaaResult> results;
  for (const auto& name : names) {
    bool wildcard = starts_with(name, "*.");
    std::string fqdn = strip_wildcard(name);
    std::vector<CaaSnapshot> before = in_window(fqdn, issued_at);
    std::optional<CaaSnapshot> ref;
    if (before.empty()) {
      ref = after(fqdn, issued_at);
      if (!ref) ref = snapshot(fqdn, std::nullopt, true);
      std::optional<std::string> owner = ref->policy ? ref->policy->owner : std::nullopt;
      if (owner) {
        std::lock_guard<std::mutex> lock(mu_);
        tracked_.insert(*owner);
      }
      before = ancestor_snapshots(fqdn, owner, issued_at);
    }
    std::optional<CaaResult> result;
    if (!before.empty()) result = verdict(name, wildcard, issuer_domains, before, false);
    if (!result || (result->status != CAA_ALLOWED && result->status != CAA_NO_POLICY)) {
      std::optional<CaaSnapshot> aft =
          ref && ref->time <= issued_at + live_grace_ ? ref : after(fqdn, issued_at);
      std::vector<CaaSnapshot> snaps;
      if (aft) {
        snaps = before;
        snaps.push_back(*aft);
      } else if (!before.empty()) {
        snaps = before;
      } else if (ref) {
        snaps = {*ref};
      }
      result = verdict(name, wildcard, issuer_domains, snaps, before.empty());
    }
    results.push_back(*result);
  }
  return results;
}

}  // namespace ctwarden
