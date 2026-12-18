// DNAME checks: does a certificate conflict with a DNAME above its name?
// A port of the Python library's ctwarden.dname. Conditions:
//   1. the issuer is allowed by the target's CAA policy but not the owner's;
//   2. a wildcard over the redirected subtree;
//   3. the DNAME target changed in the 7 days before issuance;
//   4. the target domain does not exist (NXDOMAIN).
#pragma once

#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "ctwarden/caa.h"
#include "ctwarden/dns.h"

namespace ctwarden {

constexpr TimeUs DNAME_CHANGE_WINDOW = 7 * kDay;

// A DNAME record: names below `owner` are redirected below `target`.
struct DnameInfo {
  std::string owner, target;
  std::optional<int> ttl;
  std::string rewrite(const std::string& name) const;
};

// Which target each DNAME owner had, and when (nullopt: no DNAME).
class DnameHistory {
 public:
  void record(const std::string& owner, TimeUs time, const std::optional<std::string>& target);
  // The targets from the last observation before start up to end.
  std::vector<std::optional<std::string>> targets(const std::string& owner, TimeUs start, TimeUs end) const;
  std::vector<std::string> owners() const;

 private:
  mutable std::mutex mu_;
  std::unordered_map<std::string, std::vector<std::pair<TimeUs, std::optional<std::string>>>> data_;
};

// The DNAME verdict for one name in one certificate.
struct DnameResult {
  std::string name, owner, target, rewritten;
  std::vector<int> conditions;
  bool flagged() const { return !conditions.empty(); }
};

class DnameChecker {
 public:
  explicit DnameChecker(Resolver& resolver, CaaChecker* caa = nullptr, TimeUs change_window = DNAME_CHANGE_WINDOW)
      : resolver_(resolver), caa_(caa), change_window_(change_window) {}

  // The DNAME that redirects `name`, if any (recorded in the history).
  std::optional<DnameInfo> find_dname(const std::string& name, std::optional<TimeUs> now = std::nullopt);

  // Look up the DNAME owners seen so far, plus extra names, again.
  void refresh(const std::vector<std::string>& extra_names = {}, std::optional<TimeUs> now = std::nullopt);

  // One result per name below a DNAME.
  std::vector<DnameResult> check(const CertInfo& cert, TimeUs issued_at, const std::vector<std::string>& names);

  DnameHistory history;

 private:
  Resolver& resolver_;
  CaaChecker* caa_;
  TimeUs change_window_;
};

}  // namespace ctwarden
