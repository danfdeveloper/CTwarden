#include "ctwarden/dname.h"

#include <algorithm>
#include <set>

namespace ctwarden {

std::string DnameInfo::rewrite(const std::string& name) const {
  if (name == owner) return target;
  return name.substr(0, name.size() - owner.size()) + target;
}

void DnameHistory::record(const std::string& owner, TimeUs time, const std::optional<std::string>& target) {
  std::lock_guard<std::mutex> lock(mu_);
  auto& items = data_[owner];
  items.emplace_back(time, target);
  std::stable_sort(items.begin(), items.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
}

std::vector<std::optional<std::string>> DnameHistory::targets(const std::string& owner, TimeUs start,
                                                              TimeUs end) const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<std::optional<std::string>> out;
  auto it = data_.find(owner);
  if (it == data_.end()) return out;
  std::optional<std::optional<std::string>> before;
  for (const auto& [when, t] : it->second) {
    if (when < start) before = t;
  }
  if (before) out.push_back(*before);
  for (const auto& [when, t] : it->second)
    if (when >= start && when <= end) out.push_back(t);
  return out;
}

std::vector<std::string> DnameHistory::owners() const {
  std::lock_guard<std::mutex> lock(mu_);
  std::vector<std::string> out;
  for (const auto& kv : data_) out.push_back(kv.first);
  return out;
}

std::optional<DnameInfo> DnameChecker::find_dname(const std::string& name, std::optional<TimeUs> now) {
  TimeUs t = now.value_or(now_us());
  bool wildcard = starts_with(name, "*.");
  std::string base = wildcard ? name.substr(2) : name;
  if (wildcard) {
    DnsAnswer answer = resolver_.query(base, "DNAME");
    if (!answer.records.empty()) {
      history.record(base, t, answer.records[0]);
      return DnameInfo{base, answer.records[0], answer.ttl};
    }
  }
  DnsAnswer answer = resolver_.query(base, "CAA");
  if (!answer.dnames.empty()) {
    const auto& [owner, target] = answer.dnames[0];
    if (base == owner || ends_with(base, "." + owner)) {
      history.record(owner, t, target);
      return DnameInfo{owner, target, std::nullopt};
    }
  }
  return std::nullopt;
}

void DnameChecker::refresh(const std::vector<std::string>& extra_names, std::optional<TimeUs> now) {
  TimeUs t = now.value_or(now_us());
  std::set<std::string> names(extra_names.begin(), extra_names.end());
  for (const auto& o : history.owners()) names.insert(o);
  for (const auto& owner : names) {
    DnsAnswer answer = resolver_.query(owner, "DNAME");
    if (answer.ok())
      history.record(owner, t,
                     answer.records.empty() ? std::nullopt : std::optional<std::string>(answer.records[0]));
  }
}

std::vector<DnameResult> DnameChecker::check(const CertInfo& cert, TimeUs issued_at,
                                             const std::vector<std::string>& names) {
  std::vector<DnameResult> results;
  for (const auto& name : names) {
    auto info = find_dname(name);
    if (!info) continue;
    bool wildcard = starts_with(name, "*.");
    std::string base = wildcard ? name.substr(2) : name;
    DnameResult r{name, info->owner, info->target, info->rewrite(base), {}};
    if (caa_) {
      auto issuer = caa_->ids.ids_for(cert.authority_key_id);
      auto owner_policy = caa_->relevant_policy(info->owner);
      auto target_policy = caa_->relevant_policy(r.rewritten);
      if (!issuer.empty() && owner_policy && target_policy && target_policy->allows(issuer, wildcard) &&
          !owner_policy->allows(issuer, wildcard))
        r.conditions.push_back(1);
    }
    if (wildcard) r.conditions.push_back(2);
    auto seen = history.targets(info->owner, issued_at - change_window_, issued_at);
    std::set<std::optional<std::string>> distinct(seen.begin(), seen.end());
    if (distinct.size() > 1) r.conditions.push_back(3);
    if (resolver_.query(info->target, "A").rcode == NXDOMAIN) r.conditions.push_back(4);
    results.push_back(r);
  }
  return results;
}

}  // namespace ctwarden
