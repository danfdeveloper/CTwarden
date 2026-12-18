// CAA checks: was the issuing CA allowed by the domain's CAA records?
// A port of the Python library's ctwarden.caa (see there for the rules).
#pragma once

#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "ctwarden/dns.h"
#include "ctwarden/util.h"
#include "ctwarden/x509.h"

namespace ctwarden {

extern const char* const CAA_ALLOWED;
extern const char* const CAA_NO_POLICY;
extern const char* const CAA_VIOLATION;
extern const char* const CAA_UNKNOWN_ISSUER;
extern const char* const CAA_LOOKUP_FAILED;

constexpr TimeUs BR_CAA_WINDOW = 8 * kHour;

// The issuer domain an issue/issuewild value grants, lowercased, or
// nullopt if it grants no one (RFC 8659 section 4.2).
std::optional<std::string> parse_issuer_domain(const std::string& value);

// Maps an issuing CA's key identifier to its CAA domains (CCADB's
// "CAA Identifiers" report).
class CaaIdentifierDb {
 public:
  // Load the CCADB CSV text; returns the rows with a key ID and domains.
  size_t load_ccadb_csv(const std::string& text);
  // The CAA domains for an Authority Key Identifier (hex); empty if unknown.
  std::set<std::string> ids_for(const std::optional<std::string>& authority_key_id) const;
  size_t size() const { return by_ski_.size(); }

 private:
  std::unordered_map<std::string, std::set<std::string>> by_ski_;
};

// The Relevant RRset for a name (RFC 8659 section 3).
struct CaaPolicy {
  std::string name;                   // the FQDN looked up
  std::optional<std::string> owner;   // where the RRset was found
  std::vector<CaaRecord> records;
  int ttl = 0;

  bool restricts(bool wildcard) const;
  std::set<std::string> granted(bool wildcard) const;
  bool allows(const std::set<std::string>& issuer_domains, bool wildcard) const;

 private:
  // nullopt: an unknown critical property forbids everyone.
  std::optional<std::vector<CaaRecord>> properties(bool wildcard) const;
};

// The relevant policy at one moment (no policy: the lookup failed).
struct CaaSnapshot {
  TimeUs time;
  std::optional<CaaPolicy> policy;
};

// CAA snapshots per FQDN, in time order.
class SnapshotStore {
 public:
  explicit SnapshotStore(TimeUs keep = 8 * kDay) : keep(keep) {}
  void record(const std::string& name, const CaaSnapshot& snapshot);
  std::vector<CaaSnapshot> between(const std::string& name, TimeUs start, TimeUs end) const;
  TimeUs keep;

 private:
  mutable std::mutex mu_;
  std::unordered_map<std::string, std::vector<CaaSnapshot>> data_;
};

// The CAA verdict for one name in one certificate.
struct CaaResult {
  std::string name;
  std::string status;
  std::vector<std::string> issuer_domains;
  std::optional<std::string> policy_owner;
  std::vector<std::string> records;
  size_t snapshots = 0;
  bool live = false;
  bool flagged() const { return status == CAA_VIOLATION; }
};

// Checks certificates against their names' CAA records.
class CaaChecker {
 public:
  CaaChecker(Resolver& resolver, const CaaIdentifierDb& ids, TimeUs window = BR_CAA_WINDOW,
             TimeUs live_grace = kHour);

  // The Relevant RRset now, climbing to parents; nullopt if a lookup failed.
  std::optional<CaaPolicy> relevant_policy(const std::string& name, bool use_cache = true);

  // Look up a name's policy now and save it as a snapshot.
  CaaSnapshot snapshot(const std::string& name, std::optional<TimeUs> now = std::nullopt, bool use_cache = false);

  // Check names of a certificate against CAA at issuance time.
  std::vector<CaaResult> check(const CertInfo& cert, TimeUs issued_at, const std::vector<std::string>& names);

  // Owners of CAA RRsets seen, to snapshot on a timer.
  std::set<std::string> tracked() const;

  const CaaIdentifierDb& ids;
  SnapshotStore store;
  double climb_cache_seconds = 300.0;

 private:
  std::vector<CaaSnapshot> in_window(const std::string& fqdn, TimeUs issued_at) const;
  std::optional<CaaSnapshot> after(const std::string& fqdn, TimeUs issued_at);
  std::vector<CaaSnapshot> ancestor_snapshots(const std::string& fqdn, const std::optional<std::string>& owner,
                                              TimeUs issued_at) const;
  static CaaResult verdict(const std::string& name, bool wildcard, const std::set<std::string>& issuer_domains,
                           const std::vector<CaaSnapshot>& snaps, bool live);

  Resolver& resolver_;
  TimeUs window_, live_grace_;
  mutable std::mutex mu_;
  std::set<std::string> tracked_;
  std::unordered_map<std::string, std::pair<double, CaaPolicy>> climbs_;
};

}  // namespace ctwarden
