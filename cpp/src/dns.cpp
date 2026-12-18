#include "ctwarden/dns.h"

#include <arpa/inet.h>
#include <unbound.h>

#include <nlohmann/json.hpp>
#include <stdexcept>

#include "ctwarden/util.h"

namespace ctwarden {

const char* const NOERROR = "NOERROR";
const char* const NXDOMAIN = "NXDOMAIN";
const char* const SERVFAIL = "SERVFAIL";

// Strip trailing dots and lowercase, so names compare equal.
static std::string clean(std::string name) {
  while (!name.empty() && name.back() == '.') name.pop_back();
  return ascii_lower(name);
}

// ---- libunbound ------------------------------------------------------------

UnboundResolver::UnboundResolver(const std::vector<std::string>& nameservers) {
  ctx_ = ub_ctx_create();
  if (!ctx_) throw std::runtime_error("cannot create libunbound context");
  int rc = 0;
  if (nameservers.empty()) {
    rc = ub_ctx_resolvconf(ctx_, nullptr);
  } else {
    for (const auto& ns : nameservers)
      if ((rc = ub_ctx_set_fwd(ctx_, ns.c_str())) != 0) break;
  }
  if (rc != 0) {
    std::string err = ub_strerror(rc);
    ub_ctx_delete(ctx_);
    throw std::runtime_error("libunbound setup failed: " + err);
  }
}

UnboundResolver::~UnboundResolver() { ub_ctx_delete(ctx_); }

static int rr_type(const std::string& type) {
  if (type == "A") return 1;
  if (type == "CNAME") return 5;
  if (type == "TXT") return 16;
  if (type == "AAAA") return 28;
  if (type == "DNAME") return 39;
  if (type == "CAA") return 257;
  throw std::invalid_argument("unsupported query type " + type);
}

// Read a (possibly compressed) domain name from a DNS message at pos;
// moves pos past it. Throws std::out_of_range on malformed data.
static std::string read_name(const unsigned char* msg, size_t len, size_t& pos) {
  std::string out;
  size_t p = pos;
  bool jumped = false;
  int hops = 0;
  while (true) {
    if (p >= len) throw std::out_of_range("name past end");
    unsigned c = msg[p];
    if (c == 0) {
      if (!jumped) pos = p + 1;
      break;
    }
    if ((c & 0xC0) == 0xC0) {
      if (p + 1 >= len || ++hops > 32) throw std::out_of_range("bad pointer");
      if (!jumped) pos = p + 2;
      jumped = true;
      p = (c & 0x3F) << 8 | msg[p + 1];
      continue;
    }
    if (p + 1 + c > len) throw std::out_of_range("label past end");
    if (!out.empty()) out += '.';
    out.append(reinterpret_cast<const char*>(msg + p + 1), c);
    p += 1 + c;
  }
  return clean(out);
}

// The DNAME records in a response's answer section.
static std::vector<std::pair<std::string, std::string>> dnames_in(const void* packet, int length) {
  std::vector<std::pair<std::string, std::string>> out;
  if (!packet || length < 12) return out;
  const unsigned char* msg = static_cast<const unsigned char*>(packet);
  size_t len = static_cast<size_t>(length);
  try {
    unsigned qd = msg[4] << 8 | msg[5], an = msg[6] << 8 | msg[7];
    size_t pos = 12;
    for (unsigned i = 0; i < qd; i++) {
      read_name(msg, len, pos);
      pos += 4;
    }
    for (unsigned i = 0; i < an; i++) {
      std::string owner = read_name(msg, len, pos);
      if (pos + 10 > len) break;
      unsigned type = msg[pos] << 8 | msg[pos + 1];
      unsigned rdlen = msg[pos + 8] << 8 | msg[pos + 9];
      size_t rd = pos + 10;
      if (type == 39) {
        size_t tp = rd;
        out.emplace_back(owner, read_name(msg, len, tp));
      }
      pos = rd + rdlen;
    }
  } catch (const std::out_of_range&) {
  }
  return out;
}

DnsAnswer UnboundResolver::query(const std::string& raw_name, const std::string& type) {
  DnsAnswer a;
  a.name = clean(raw_name);
  a.type = type;
  struct ub_result* result = nullptr;
  int rc = ub_resolve(ctx_, a.name.c_str(), rr_type(type), 1, &result);
  if (rc != 0 || !result) {
    a.rcode = SERVFAIL;
    if (result) ub_resolve_free(result);
    return a;
  }
  a.dnames = dnames_in(result->answer_packet, result->answer_len);
  if (result->rcode == 0) {
    a.rcode = NOERROR;
  } else if (result->rcode == 3) {
    a.rcode = NXDOMAIN;
  } else {
    a.rcode = SERVFAIL;
    ub_resolve_free(result);
    return a;
  }
  if (result->havedata) {
    a.ttl = result->ttl;
    for (int i = 0; result->data[i]; i++) {
      const unsigned char* d = reinterpret_cast<const unsigned char*>(result->data[i]);
      size_t n = static_cast<size_t>(result->len[i]);
      if (type == "CAA") {
        if (n < 2 || 2 + static_cast<size_t>(d[1]) > n) continue;
        CaaRecord r;
        r.flags = d[0];
        r.tag = ascii_lower(std::string(reinterpret_cast<const char*>(d + 2), d[1]));
        r.value = utf8_encode(utf8_decode(std::string(reinterpret_cast<const char*>(d + 2 + d[1]), n - 2 - d[1])));
        a.caa.push_back(r);
      } else if (type == "CNAME" || type == "DNAME") {
        size_t pos = 0;
        try {
          a.records.push_back(read_name(d, n, pos));
        } catch (const std::out_of_range&) {
        }
      } else if (type == "A" && n == 4) {
        char buf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, d, buf, sizeof buf);
        a.records.push_back(buf);
      } else if (type == "AAAA" && n == 16) {
        char buf[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, d, buf, sizeof buf);
        a.records.push_back(buf);
      } else {
        a.records.push_back(to_hex(std::string(reinterpret_cast<const char*>(d), n)));
      }
    }
  }
  ub_resolve_free(result);
  return a;
}

// ---- fake ------------------------------------------------------------------

void FakeResolver::set(const std::string& name, const std::string& type, const std::vector<std::string>& records,
                       int ttl) {
  Entry e{{}, {}, ttl};
  for (const auto& r : records) e.records.push_back(type == "DNAME" || type == "CNAME" ? clean(r) : r);
  std::lock_guard<std::mutex> lock(mu_);
  data_[{clean(name), type}] = e;
}

void FakeResolver::set_caa(const std::string& name, const std::vector<CaaRecord>& records, int ttl) {
  std::lock_guard<std::mutex> lock(mu_);
  data_[{clean(name), "CAA"}] = Entry{{}, records, ttl};
}

void FakeResolver::clear(const std::string& name, const std::string& type) {
  std::lock_guard<std::mutex> lock(mu_);
  data_.erase({clean(name), type});
}

void FakeResolver::set_nxdomain(const std::string& name) {
  std::lock_guard<std::mutex> lock(mu_);
  nxdomain_.insert(clean(name));
}

DnsAnswer FakeResolver::query(const std::string& name, const std::string& type) {
  std::lock_guard<std::mutex> lock(mu_);
  return query_locked(clean(name), type, 0);
}

DnsAnswer FakeResolver::query_locked(const std::string& name, const std::string& type, int depth) {
  DnsAnswer a;
  a.name = name;
  a.type = type;
  a.rcode = NOERROR;
  if (depth > 8) {
    a.rcode = SERVFAIL;
    return a;
  }
  std::vector<std::string> labels = split(name, '.');
  std::string next;
  bool redirected = false;
  std::vector<std::pair<std::string, std::string>> followed;
  // A DNAME at a proper ancestor rewrites the name; the topmost one applies.
  for (size_t i = labels.size() - 1; i >= 1; i--) {
    std::string owner = join(std::vector<std::string>(labels.begin() + i, labels.end()), ".");
    if (nxdomain_.count(owner)) {
      a.rcode = NXDOMAIN;
      return a;
    }
    auto it = data_.find({owner, "DNAME"});
    if (it != data_.end() && !it->second.records.empty()) {
      std::vector<std::string> head(labels.begin(), labels.begin() + i);
      head.push_back(it->second.records[0]);
      next = join(head, ".");
      followed.emplace_back(owner, it->second.records[0]);
      redirected = true;
      break;
    }
  }
  if (!redirected) {
    if (nxdomain_.count(name)) {
      a.rcode = NXDOMAIN;
      return a;
    }
    auto it = data_.find({name, type});
    if (it != data_.end()) {
      a.records = it->second.records;
      a.caa = it->second.caa;
      a.ttl = it->second.ttl;
      return a;
    }
    auto cn = data_.find({name, "CNAME"});
    if (cn != data_.end() && type != "CNAME" && !cn->second.records.empty()) {
      next = cn->second.records[0];
    } else {
      return a;
    }
  }
  DnsAnswer sub = query_locked(next, type, depth + 1);
  a.rcode = sub.rcode;
  a.records = sub.records;
  a.caa = sub.caa;
  a.ttl = sub.ttl;
  a.dnames = followed;
  a.dnames.insert(a.dnames.end(), sub.dnames.begin(), sub.dnames.end());
  return a;
}

void load_zone(const std::string& path, FakeResolver& resolver) {
  nlohmann::json doc = nlohmann::json::parse(read_file(path));
  int ttl = doc.value("ttl", 300);
  nlohmann::json all = doc.value("records", nlohmann::json::object());  // kept alive for items()
  for (const auto& [name, types] : all.items()) {
    for (const auto& [type, records] : types.items()) {
      if (type == "CAA") {
        std::vector<CaaRecord> caa;
        for (const auto& r : records) caa.push_back({r.at(0).get<int>(), r.at(1).get<std::string>(), r.at(2).get<std::string>()});
        resolver.set_caa(name, caa, ttl);
      } else {
        resolver.set(name, type, records.get<std::vector<std::string>>(), ttl);
      }
    }
  }
  for (const auto& name : doc.value("nxdomain", nlohmann::json::array())) resolver.set_nxdomain(name.get<std::string>());
}

}  // namespace ctwarden
