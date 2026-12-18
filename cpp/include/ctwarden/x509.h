// Decoding log entries and parsing certificates and precertificates.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "ctwarden/util.h"

namespace ctwarden {

// LogEntryType values (RFC 6962 section 3.1).
constexpr int X509_ENTRY = 0;
constexpr int PRECERT_ENTRY = 1;

// One entry from a CT log, in the same form for RFC 6962 and tiled logs.
struct LogEntry {
  uint64_t index = 0;
  uint64_t timestamp = 0;              // ms since the epoch: the SCT timestamp
  int entry_type = -1;                 // X509_ENTRY, PRECERT_ENTRY, or -1 if undecodable
  Bytes leaf_input;                    // the MerkleTreeLeaf the tree hashes
  Bytes cert_der;                      // the certificate, or the precertificate
  std::optional<Bytes> tbs_der;        // precert entries: the TBSCertificate from the leaf
  std::optional<Bytes> issuer_key_hash;
  std::vector<Bytes> chain;            // RFC 6962: issuer DER; tiled: issuer SHA-256s
  std::optional<std::string> error;    // set if the entry could not be decoded

  bool is_precert() const { return entry_type == PRECERT_ENTRY; }
  Bytes leaf_hash() const;
  TimeUs issued_at() const { return static_cast<TimeUs>(timestamp) * 1000; }
};

// An entry that could not be decoded: kept so its leaf hash still counts.
LogEntry error_entry(uint64_t index, const Bytes& leaf_input, const std::string& error);

// Decode one RFC 6962 get-entries entry. Throws DecodeError.
LogEntry decode_entry(const Bytes& leaf_input, const Bytes& extra_data, uint64_t index);

// Decode a static-ct-api data tile whose first entry is first_index.
// Throws DecodeError.
std::vector<LogEntry> decode_tile(const Bytes& data, uint64_t first_index);

// The fields ctwarden uses from one certificate or precertificate.
struct CertInfo {
  std::string sha256;                  // hex SHA-256 of the DER
  bool is_precert = false;             // has the CT poison extension
  std::string serial;                  // hex, as Python's format(n, "x")
  std::vector<std::string> subject_cn;
  std::optional<std::string> issuer_cn;
  std::optional<std::string> issuer_org;
  std::vector<std::string> san_dns;    // normalized dNSName SANs
  std::vector<std::string> dns_names;  // SANs plus CNs that are DNS names, normalized, no duplicates
  std::optional<std::string> authority_key_id;  // lowercase hex keyIdentifier
  std::optional<std::string> subject_key_id;
  bool is_ca = false;
  std::optional<int64_t> path_length;
  std::vector<std::string> permitted_dns;
  std::vector<std::string> excluded_dns;
  TimeUs not_before = 0;
  TimeUs not_after = 0;

  bool is_wildcard() const;
};

// Parse a DER certificate or precertificate. Throws DecodeError. Follows
// what the Python library gets from the cryptography package: a malformed
// or duplicated extension counts as absent, and names whose strings
// cryptography cannot decode make the whole parse fail.
CertInfo parse_certificate(const Bytes& der);

// Just what matching needs: the DNS names (same list as
// CertInfo::dns_names) and whether basicConstraints says CA. Mirrors the
// Python quick_names(), including its leniency. Throws DecodeError.
std::pair<std::vector<std::string>, bool> quick_names(const Bytes& der);

// The TBSCertificate of a DER certificate.
Bytes tbs_of(const Bytes& cert_der);

// The TBSCertificate without the CT poison and SCT list extensions.
Bytes strip_ct_extensions(const Bytes& tbs_der);

// SHA-256 of the stripped TBSCertificate: the same for a precertificate
// and its final certificate.
Bytes compute_dedup_key(const LogEntry& entry);

}  // namespace ctwarden
