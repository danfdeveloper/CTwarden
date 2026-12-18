#include "ctwarden/x509.h"

#include <ctime>
#include <set>
#include <string_view>

#include "ctwarden/merkle.h"
#include "ctwarden/names.h"

namespace ctwarden {

using View = std::string_view;

// DER-encoded OIDs (tag, length, value), compared against whole TLVs.
static const View kSctListOid("\x06\x0a\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x02", 12);
static const View kPoisonOid("\x06\x0a\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x03", 12);
static const View kCnOid("\x06\x03\x55\x04\x03", 5);
static const View kOrgOid("\x06\x03\x55\x04\x0a", 5);
static const View kSanOid("\x06\x03\x55\x1d\x11", 5);
static const View kBasicConstraintsOid("\x06\x03\x55\x1d\x13", 5);
static const View kAkiOid("\x06\x03\x55\x1d\x23", 5);
static const View kSkiOid("\x06\x03\x55\x1d\x0e", 5);
static const View kNameConstraintsOid("\x06\x03\x55\x1d\x1e", 5);

Bytes LogEntry::leaf_hash() const { return ctwarden::leaf_hash(leaf_input); }

LogEntry error_entry(uint64_t index, const Bytes& leaf_input, const std::string& error) {
  LogEntry e;
  e.index = index;
  e.leaf_input = leaf_input;
  e.error = error;
  return e;
}

// ---- log entries ---------------------------------------------------------

struct Timestamped {
  uint64_t timestamp;
  int entry_type;
  Bytes cert;
  std::optional<Bytes> ikh;
  Bytes extensions;
};

// A TimestampedEntry (RFC 6962 section 3.4).
static Timestamped read_timestamped_entry(TlsReader& r) {
  Timestamped t;
  t.timestamp = r.uint(8);
  t.entry_type = static_cast<int>(r.uint(2));
  if (t.entry_type == X509_ENTRY) {
    t.cert = r.vector(3);
  } else if (t.entry_type == PRECERT_ENTRY) {
    t.ikh = r.bytes(32);
    t.cert = r.vector(3);
  } else {
    throw DecodeError("unknown entry type " + std::to_string(t.entry_type));
  }
  t.extensions = r.vector(2);
  return t;
}

// A vector of 3-byte-length certificates.
static std::vector<Bytes> read_cert_list(const Bytes& data) {
  TlsReader r(data);
  std::vector<Bytes> certs;
  while (!r.done()) certs.push_back(r.vector(3));
  return certs;
}

LogEntry decode_entry(const Bytes& leaf_input, const Bytes& extra_data, uint64_t index) {
  TlsReader r(leaf_input);
  uint64_t version = r.uint(1), leaf_type = r.uint(1);
  if (version != 0 || leaf_type != 0)
    throw DecodeError("unsupported leaf version " + std::to_string(version) + " or type " + std::to_string(leaf_type));
  Timestamped t = read_timestamped_entry(r);
  if (!r.done()) throw DecodeError("trailing bytes after MerkleTreeLeaf");
  LogEntry e;
  e.index = index;
  e.timestamp = t.timestamp;
  e.entry_type = t.entry_type;
  e.leaf_input = leaf_input;
  TlsReader x(extra_data);
  if (t.entry_type == X509_ENTRY) {
    e.cert_der = std::move(t.cert);
    e.chain = read_cert_list(x.vector(3));
  } else {
    e.cert_der = x.vector(3);
    e.chain = read_cert_list(x.vector(3));
    e.tbs_der = std::move(t.cert);
    e.issuer_key_hash = std::move(t.ikh);
  }
  return e;
}

// The leaf_index extension of a static-ct-api entry, if present.
static std::optional<uint64_t> leaf_index_extension(const Bytes& extensions) {
  TlsReader r(extensions);
  while (!r.done()) {
    uint64_t type = r.uint(1);
    Bytes data = r.vector(2);
    if (type == 0 && data.size() == 5) {
      uint64_t v = 0;
      for (unsigned char c : data) v = v << 8 | c;
      return v;
    }
  }
  return std::nullopt;
}

std::vector<LogEntry> decode_tile(const Bytes& data, uint64_t first_index) {
  TlsReader r(data);
  std::vector<LogEntry> entries;
  while (!r.done()) {
    uint64_t index = first_index + entries.size();
    size_t start = r.pos();
    Timestamped t = read_timestamped_entry(r);
    LogEntry e;
    e.index = index;
    e.timestamp = t.timestamp;
    e.entry_type = t.entry_type;
    e.leaf_input = Bytes("\x00\x00", 2) + data.substr(start, r.pos() - start);
    std::optional<Bytes> pre_cert;
    if (t.entry_type == PRECERT_ENTRY) pre_cert = r.vector(3);
    Bytes fingerprints = r.vector(2);
    if (fingerprints.size() % 32) throw DecodeError("bad certificate_chain length in tile");
    for (size_t i = 0; i < fingerprints.size(); i += 32) e.chain.push_back(fingerprints.substr(i, 32));
    auto leaf_index = leaf_index_extension(t.extensions);
    if (leaf_index && *leaf_index != index)
      throw DecodeError("tile entry " + std::to_string(index) + " has leaf_index " + std::to_string(*leaf_index));
    if (t.entry_type == X509_ENTRY) {
      e.cert_der = std::move(t.cert);
    } else {
      e.cert_der = std::move(*pre_cert);
      e.tbs_der = std::move(t.cert);
      e.issuer_key_hash = std::move(t.ikh);
    }
    entries.push_back(std::move(e));
  }
  return entries;
}

// ---- DER walking, with Python's slicing semantics --------------------------
// The Python library walks DER with slices, which clamp at the end of the
// data instead of failing; these helpers do the same, so both libraries
// accept and reject the same malformed certificates.

struct Tlv {
  uint8_t tag;
  size_t hl, cl;  // header and content length
};

static Tlv der_tlv(View data, size_t pos) {
  if (pos + 2 > data.size()) throw DecodeError("truncated DER");
  uint8_t tag = data[pos], first = data[pos + 1];
  if (first < 0x80) return {tag, 2, first};
  size_t n = first & 0x7F;
  if (n == 0 || n > 4 || pos + 2 + n > data.size()) throw DecodeError("bad DER length");
  size_t len = 0;
  for (size_t i = 0; i < n; i++) len = len << 8 | static_cast<uint8_t>(data[pos + 2 + i]);
  return {tag, 2 + n, len};
}

// Python's d[a:b].
static View slice(View d, size_t a, size_t b) {
  if (a > d.size()) a = d.size();
  if (b > d.size()) b = d.size();
  if (b < a) b = a;
  return d.substr(a, b - a);
}

static std::vector<View> children(View content) {
  std::vector<View> out;
  size_t pos = 0;
  while (pos < content.size()) {
    Tlv t = der_tlv(content, pos);
    out.push_back(slice(content, pos, pos + t.hl + t.cl));
    pos += t.hl + t.cl;
  }
  return out;
}

static View content(View tlv) {
  Tlv t = der_tlv(tlv, 0);
  return slice(tlv, t.hl, t.hl + t.cl);
}

// A DER length.
static Bytes der_len(size_t n) {
  if (n < 0x80) return Bytes(1, static_cast<char>(n));
  Bytes body;
  while (n) {
    body.insert(body.begin(), static_cast<char>(n & 0xFF));
    n >>= 8;
  }
  return Bytes(1, static_cast<char>(0x80 | body.size())) + body;
}

Bytes tbs_of(const Bytes& cert_der) {
  auto kids = children(content(cert_der));
  if (kids.empty()) throw DecodeError("empty certificate");
  return Bytes(kids[0]);
}

Bytes strip_ct_extensions(const Bytes& tbs_der) {
  Bytes body;
  for (View f : children(content(tbs_der))) {
    if (static_cast<uint8_t>(f[0]) == 0xA3) {
      Bytes seq_body;
      bool any = false;
      for (View e : children(content(content(f)))) {
        View c = content(e);
        if (c.substr(0, kSctListOid.size()) == kSctListOid || c.substr(0, kPoisonOid.size()) == kPoisonOid) continue;
        seq_body += e;
        any = true;
      }
      if (!any) continue;
      Bytes seq = "\x30" + der_len(seq_body.size()) + seq_body;
      body += "\xa3" + der_len(seq.size()) + seq;
      continue;
    }
    body += f;
  }
  return "\x30" + der_len(body.size()) + body;
}

Bytes compute_dedup_key(const LogEntry& entry) {
  if (entry.is_precert() && entry.tbs_der) return sha256(strip_ct_extensions(*entry.tbs_der));
  return sha256(strip_ct_extensions(tbs_of(entry.cert_der)));
}

// ---- strings -----------------------------------------------------------

static std::string latin1(View data) {
  std::u32string u;
  for (unsigned char c : data) u.push_back(c);
  return utf8_encode(u);
}

// Decode UTF-16BE (or UTF-32BE with four); strict fails on errors, else
// errors become U+FFFD. nullopt only when strict.
static std::optional<std::string> decode_wide(View data, int width, bool strict) {
  std::u32string out;
  size_t i = 0;
  for (; i + width <= data.size(); i += width) {
    uint32_t v = 0;
    for (int k = 0; k < width; k++) v = v << 8 | static_cast<uint8_t>(data[i + k]);
    if (width == 2 && v >= 0xD800 && v <= 0xDBFF) {
      if (i + 4 <= data.size()) {
        uint32_t lo = static_cast<uint8_t>(data[i + 2]) << 8 | static_cast<uint8_t>(data[i + 3]);
        if (lo >= 0xDC00 && lo <= 0xDFFF) {
          out.push_back(0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00));
          i += 2;
          continue;
        }
      }
      if (strict) return std::nullopt;
      out.push_back(0xFFFD);
      continue;
    }
    if ((v >= 0xD800 && v <= 0xDFFF) || v > 0x10FFFF) {
      if (strict) return std::nullopt;
      out.push_back(0xFFFD);
      continue;
    }
    out.push_back(v);
  }
  if (i < data.size()) {
    if (strict) return std::nullopt;
    out.push_back(0xFFFD);
  }
  return utf8_encode(out);
}

static bool valid_utf8(View data) {
  std::u32string u = utf8_decode(std::string(data));
  return utf8_encode(u) == data;
}

// Python's _der_string: decode by tag, invalid bytes become U+FFFD.
static std::string der_string_lenient(View tlv) {
  uint8_t tag = tlv[0];
  View c = content(tlv);
  switch (tag) {
    case 0x13:
    case 0x16: {
      std::u32string u;
      for (unsigned char ch : c) u.push_back(ch < 0x80 ? ch : 0xFFFD);
      return utf8_encode(u);
    }
    case 0x14:
      return latin1(c);
    case 0x1E:
      return *decode_wide(c, 2, false);
    case 0x1C:
      return *decode_wide(c, 4, false);
    default:
      return utf8_encode(utf8_decode(std::string(c)));
  }
}

// How cryptography decodes a name attribute value; throws DecodeError
// where it raises (unknown string type, undecodable text).
static std::string der_string_strict(View tlv) {
  static const std::set<uint8_t> known = {3, 4, 12, 18, 19, 20, 22, 23, 24, 26, 28, 30};
  uint8_t tag = tlv[0];
  if (!known.count(tag)) throw DecodeError("unknown name attribute type");
  View c = content(tlv);
  if (tag == 3) return utf8_encode(utf8_decode(std::string(c)));  // bytes, decoded with "replace"
  if (tag == 19)  // PrintableString: only the X.680 characters
    for (char ch : c)
      if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
            std::string(" '()+,-./:=?").find(ch) != std::string::npos))
        throw DecodeError("character not allowed in PrintableString");
  std::optional<std::string> s;
  if (tag == 30)
    s = decode_wide(c, 2, true);
  else if (tag == 28)
    s = decode_wide(c, 4, true);
  else if (valid_utf8(c))
    s = std::string(c);
  if (!s) throw DecodeError("cannot decode name attribute");
  return *s;
}

// ---- names ---------------------------------------------------------------

// Normalize raw names into the dns_names list: SANs first, then CNs that
// are DNS names, no duplicates.
static std::vector<std::string> dns_names_from(const std::vector<std::string>& san,
                                               const std::vector<std::string>& cns,
                                               std::vector<std::string>* san_out = nullptr) {
  std::vector<std::string> names;
  auto has = [&](const std::string& n) {
    for (const auto& x : names)
      if (x == n) return true;
    return false;
  };
  for (const auto& raw : san) {
    auto n = normalize_dns_name(raw);
    if (n && !has(*n)) names.push_back(*n);
  }
  if (san_out) *san_out = names;
  for (const auto& cn : cns) {
    auto n = normalize_dns_name(cn);
    if (n && n->find('.') != std::string::npos && !has(*n)) names.push_back(*n);
  }
  return names;
}

std::pair<std::vector<std::string>, bool> quick_names(const Bytes& der) {
  std::vector<std::string> cns, san;
  bool is_ca = false;
  try {
    Bytes tbs = tbs_of(der);
    auto fields = children(content(tbs));
    size_t i = !fields.empty() && static_cast<uint8_t>(fields[0][0]) == 0xA0 ? 1 : 0;
    if (fields.size() <= i + 4) throw DecodeError("no subject");
    for (View rdn : children(content(fields[i + 4])))
      for (View atv : children(content(rdn))) {
        auto parts = children(content(atv));
        if (parts.size() == 2 && parts[0] == kCnOid) cns.push_back(der_string_lenient(parts[1]));
      }
    for (size_t k = i + 6; k < fields.size(); k++) {
      if (static_cast<uint8_t>(fields[k][0]) != 0xA3) continue;
      for (View ext : children(content(content(fields[k])))) {
        auto parts = children(content(ext));
        if (parts.empty()) throw DecodeError("empty extension");
        if (parts[0] == kSanOid) {
          for (View gn : children(content(content(parts.back()))))
            if (static_cast<uint8_t>(gn[0]) == 0x82) san.push_back(latin1(content(gn)));
        } else if (parts[0] == kBasicConstraintsOid) {
          auto kids = children(content(content(parts.back())));
          is_ca = false;
          if (!kids.empty() && static_cast<uint8_t>(kids[0][0]) == 0x01) {
            View c = content(kids[0]);
            is_ca = !(c.empty() || c == View("\x00", 1));
          }
        }
      }
    }
  } catch (const DecodeError& exc) {
    throw DecodeError(std::string("cannot read names from certificate: ") + exc.what());
  }
  return {dns_names_from(san, cns), is_ca};
}

bool CertInfo::is_wildcard() const {
  for (const auto& n : dns_names)
    if (starts_with(n, "*.")) return true;
  return false;
}

// Parse a UTCTime or GeneralizedTime into microseconds since the epoch.
static TimeUs parse_time(View tlv) {
  uint8_t tag = tlv[0];
  std::string s(content(tlv));
  auto digits = [&](size_t a, size_t n) {
    int v = 0;
    for (size_t k = a; k < a + n; k++) {
      if (k >= s.size() || s[k] < '0' || s[k] > '9') throw DecodeError("bad time");
      v = v * 10 + (s[k] - '0');
    }
    return v;
  };
  struct tm tm = {};
  size_t p;
  if (tag == 0x17) {
    if (s.size() != 13 || s.back() != 'Z') throw DecodeError("bad UTCTime");
    int yy = digits(0, 2);
    tm.tm_year = (yy < 50 ? 2000 + yy : 1900 + yy) - 1900;
    p = 2;
  } else if (tag == 0x18) {
    if (s.size() < 15 || s.back() != 'Z') throw DecodeError("bad GeneralizedTime");
    tm.tm_year = digits(0, 4) - 1900;
    p = 4;
  } else {
    throw DecodeError("bad time type");
  }
  tm.tm_mon = digits(p, 2) - 1;
  tm.tm_mday = digits(p + 2, 2);
  tm.tm_hour = digits(p + 4, 2);
  tm.tm_min = digits(p + 6, 2);
  tm.tm_sec = digits(p + 8, 2);
  if (tm.tm_mon < 0 || tm.tm_mon > 11 || tm.tm_mday < 1 || tm.tm_mday > 31 || tm.tm_hour > 23 || tm.tm_min > 59 ||
      tm.tm_sec > 59)
    throw DecodeError("bad time");
  return static_cast<TimeUs>(timegm(&tm)) * kSecond;
}

// The hex of a DER INTEGER, as Python's format(n, "x") (negative: "-...").
static std::string integer_hex(View c) {
  if (c.empty()) throw DecodeError("empty integer");
  bool negative = static_cast<uint8_t>(c[0]) & 0x80;
  Bytes mag(c);
  if (negative) {  // two's complement magnitude
    for (char& ch : mag) ch = static_cast<char>(~ch);
    for (size_t k = mag.size(); k-- > 0;) {
      if (++reinterpret_cast<unsigned char&>(mag[k]) != 0) break;
    }
  }
  std::string hex = to_hex(mag);
  size_t nz = hex.find_first_not_of('0');
  hex = nz == std::string::npos ? "0" : hex.substr(nz);
  return negative ? "-" + hex : hex;
}

// The values of one attribute type in a Name. Every attribute is decoded
// as cryptography would; if it would refuse one (a PrintableString with
// "&", say), the whole name is read leniently instead, as the Python
// library falls back to doing.
static std::vector<std::string> name_values(View name, View oid) {
  std::vector<std::string> out;
  try {
    if (static_cast<uint8_t>(name[0]) != 0x30) throw DecodeError("name is not a SEQUENCE");
    for (View rdn : children(content(name))) {
      if (static_cast<uint8_t>(rdn[0]) != 0x31) throw DecodeError("RDN is not a SET");
      for (View atv : children(content(rdn))) {
        auto parts = children(content(atv));
        if (parts.size() != 2 || static_cast<uint8_t>(parts[0][0]) != 0x06) throw DecodeError("bad attribute");
        std::string value = der_string_strict(parts[1]);
        if (parts[0] == oid) out.push_back(value);
      }
    }
    return out;
  } catch (const DecodeError&) {
    out.clear();
  }
  for (View rdn : children(content(name)))
    for (View atv : children(content(rdn))) {
      auto parts = children(content(atv));
      if (parts.size() == 2 && parts[0] == oid) out.push_back(der_string_lenient(parts[1]));
    }
  return out;
}

// Raised inside extension parsing: the extension counts as absent.
struct BadExtension {};

static View need(const std::vector<View>& v, size_t i) {
  if (i >= v.size()) throw BadExtension{};
  return v[i];
}

CertInfo parse_certificate(const Bytes& der) {
  CertInfo info;
  View subject, issuer;
  std::vector<std::pair<View, View>> exts;  // (OID TLV, extnValue content)
  try {
    Tlv top = der_tlv(der, 0);
    if (top.tag != 0x30 || top.hl + top.cl != der.size()) throw DecodeError("not one DER SEQUENCE");
    auto cert = children(content(der));
    if (cert.size() != 3) throw DecodeError("certificate needs three parts");
    auto f = children(content(cert[0]));
    size_t i = !f.empty() && static_cast<uint8_t>(f[0][0]) == 0xA0 ? 1 : 0;
    if (f.size() < i + 6) throw DecodeError("TBSCertificate too short");
    if (static_cast<uint8_t>(f[i][0]) != 0x02) throw DecodeError("no serial number");
    info.serial = integer_hex(content(f[i]));
    issuer = f[i + 2];
    subject = f[i + 4];
    auto validity = children(content(f[i + 3]));
    if (validity.size() != 2) throw DecodeError("bad validity");
    info.not_before = parse_time(validity[0]);
    info.not_after = parse_time(validity[1]);
    info.subject_cn = name_values(subject, kCnOid);
    auto icn = name_values(issuer, kCnOid);
    auto iorg = name_values(issuer, kOrgOid);
    if (!icn.empty()) info.issuer_cn = icn[0];
    if (!iorg.empty()) info.issuer_org = iorg[0];
    for (size_t k = i + 6; k < f.size(); k++) {
      if (static_cast<uint8_t>(f[k][0]) != 0xA3) continue;
      for (View ext : children(content(content(f[k])))) {
        auto parts = children(content(ext));
        if (parts.size() < 2 || static_cast<uint8_t>(parts[0][0]) != 0x06 ||
            static_cast<uint8_t>(parts.back()[0]) != 0x04)
          throw DecodeError("bad extension");
        exts.emplace_back(parts[0], content(parts.back()));
      }
    }
  } catch (const DecodeError& exc) {
    throw DecodeError(std::string("cannot parse certificate: ") + exc.what());
  }
  info.sha256 = to_hex(sha256(der));

  // cryptography refuses every extension if one is duplicated, or if one
  // it knows cannot be parsed; then all of them count as absent.
  std::set<View> seen;
  bool usable = true;
  for (const auto& e : exts)
    if (!seen.insert(e.first).second) usable = false;
  std::vector<std::string> san_raw;
  bool poison = false;
  if (usable) {
    try {
      for (const auto& [oid, value] : exts) {
        if (oid == kPoisonOid) {
          poison = true;
        } else if (oid == kSanOid) {
          if (value.empty() || static_cast<uint8_t>(value[0]) != 0x30) throw BadExtension{};
          for (View gn : children(content(value))) {
            uint8_t tag = gn[0];
            View c = content(gn);
            if ((tag == 0x82 || tag == 0x81 || tag == 0x86) && !valid_utf8(c)) throw BadExtension{};
            if (tag == 0x87 && c.size() != 4 && c.size() != 16) throw BadExtension{};
            if (tag == 0x82) san_raw.emplace_back(c);
          }
        } else if (oid == kAkiOid) {
          for (View part : children(content(value)))
            if (static_cast<uint8_t>(part[0]) == 0x80 && !content(part).empty())
              info.authority_key_id = to_hex(Bytes(content(part)));
        } else if (oid == kSkiOid) {
          if (value.empty() || static_cast<uint8_t>(value[0]) != 0x04) throw BadExtension{};
          info.subject_key_id = to_hex(Bytes(content(value)));
        } else if (oid == kBasicConstraintsOid) {
          auto kids = children(content(value));
          size_t k = 0;
          bool ca = false;
          if (k < kids.size() && static_cast<uint8_t>(kids[k][0]) == 0x01) {
            View c = content(kids[k]);
            if (c == View("\xff", 1))
              ca = true;
            else
              throw BadExtension{};  // not DER TRUE (FALSE must be left out)
            k++;
          }
          if (k < kids.size()) {
            if (static_cast<uint8_t>(kids[k][0]) != 0x02) throw BadExtension{};
            View c = content(kids[k]);
            if (c.empty() || c.size() > 8 || (static_cast<uint8_t>(c[0]) & 0x80)) throw BadExtension{};
            int64_t v = 0;
            for (unsigned char ch : c) v = v << 8 | ch;
            info.path_length = v;
          }
          info.is_ca = ca;
        } else if (oid == kNameConstraintsOid) {
          for (View subtrees : children(content(value))) {
            uint8_t tag = subtrees[0];
            for (View st : children(content(subtrees))) {
              View base = need(children(content(st)), 0);
              if (static_cast<uint8_t>(base[0]) != 0x82) continue;
              std::string v = ascii_lower(std::string(content(base)));
              (tag == 0xA0 ? info.permitted_dns : info.excluded_dns).push_back(v);
            }
          }
        }
      }
    } catch (const BadExtension&) {
      usable = false;
    } catch (const DecodeError&) {
      usable = false;
    }
  }
  if (!usable) {  // as if the certificate had no extensions
    san_raw.clear();
    poison = false;
    info.authority_key_id.reset();
    info.subject_key_id.reset();
    info.is_ca = false;
    info.path_length.reset();
    info.permitted_dns.clear();
    info.excluded_dns.clear();
  }
  info.is_precert = poison;
  info.dns_names = dns_names_from(san_raw, info.subject_cn, &info.san_dns);
  return info;
}

}  // namespace ctwarden
