// DNS lookups for the CAA and DNAME checks: a resolver using libunbound, and
// a fake resolver (for tests and replays) that follows CNAME and DNAME the
// way a real one does.
#pragma once

#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

struct ub_ctx;  // libunbound's context

namespace ctwarden {

extern const char* const NOERROR;
extern const char* const NXDOMAIN;
extern const char* const SERVFAIL;

// One CAA resource record (RFC 8659 section 4.1).
struct CaaRecord {
  int flags = 0;
  std::string tag;    // lowercased
  std::string value;

  // Presentation form, e.g. 0 issue "letsencrypt.org".
  std::string str() const { return std::to_string(flags) + " " + tag + " \"" + value + "\""; }
  bool operator==(const CaaRecord& o) const { return flags == o.flags && tag == o.tag && value == o.value; }
};

// The result of one query. For CAA, `caa` holds the records; for DNAME and
// CNAME, `records` holds target names; for other types, presentation text.
// dnames lists the (owner, target) DNAME records followed to answer.
struct DnsAnswer {
  std::string name, type;
  std::string rcode;
  std::vector<std::string> records;
  std::vector<CaaRecord> caa;
  std::optional<int> ttl;
  std::vector<std::pair<std::string, std::string>> dnames;

  bool ok() const { return rcode == NOERROR || rcode == NXDOMAIN; }
  bool has_records() const { return !records.empty() || !caa.empty(); }
};

// Anything that answers DNS queries. query() never throws for DNS
// failures: they come back as rcode SERVFAIL. Must be thread-safe.
class Resolver {
 public:
  virtual ~Resolver() = default;
  virtual DnsAnswer query(const std::string& name, const std::string& type) = 0;
};

// Real DNS through libunbound, forwarding to the system's resolvers
// (/etc/resolv.conf) or the given ones. libunbound caches answers for
// their TTL.
class UnboundResolver : public Resolver {
 public:
  explicit UnboundResolver(const std::vector<std::string>& nameservers = {});
  ~UnboundResolver() override;
  UnboundResolver(const UnboundResolver&) = delete;
  UnboundResolver& operator=(const UnboundResolver&) = delete;
  DnsAnswer query(const std::string& name, const std::string& type) override;

 private:
  ::ub_ctx* ctx_;
};

// Answers from records set by a test or replay (see the Python FakeResolver):
// follows CNAME at the name and DNAME at the topmost ancestor that has one;
// names never set answer NOERROR with no records, unless set_nxdomain()
// covers them.
class FakeResolver : public Resolver {
 public:
  void set(const std::string& name, const std::string& type, const std::vector<std::string>& records, int ttl = 300);
  void set_caa(const std::string& name, const std::vector<CaaRecord>& records, int ttl = 300);
  void clear(const std::string& name, const std::string& type);
  void set_nxdomain(const std::string& name);
  DnsAnswer query(const std::string& name, const std::string& type) override;

 private:
  struct Entry {
    std::vector<std::string> records;
    std::vector<CaaRecord> caa;
    int ttl;
  };
  DnsAnswer query_locked(const std::string& name, const std::string& type, int depth);
  std::mutex mu_;
  std::map<std::pair<std::string, std::string>, Entry> data_;
  std::set<std::string> nxdomain_;
};

// A FakeResolver from a zone JSON file (the format the Python load_zone reads).
void load_zone(const std::string& path, FakeResolver& resolver);

}  // namespace ctwarden
