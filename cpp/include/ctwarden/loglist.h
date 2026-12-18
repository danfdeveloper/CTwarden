// Chrome's CT log list: the usable and qualified logs to monitor.
#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "ctwarden/util.h"

namespace ctwarden {

extern const char* const LOG_LIST_URL;
extern const char* const LOG_LIST_SIG_URL;
extern const char* const RFC6962;
extern const char* const STATIC;

// The log list could not be fetched, verified or parsed.
class LogListError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// One log from the list.
struct LogInfo {
  std::string description;
  std::string operator_name;
  Bytes log_id;                               // SHA-256 of the key
  Bytes key;                                  // DER SubjectPublicKeyInfo
  std::string kind;                           // RFC6962 or STATIC
  std::string state;                          // usable, qualified, readonly, retired, ...
  std::string url;                            // RFC 6962 URL, or the static monitoring prefix (ends in "/")
  std::optional<std::string> submission_url;  // static logs only
  int64_t mmd = 86400;
  std::optional<std::string> name;
  std::optional<TimeUs> interval_start, interval_end;

  std::string log_id_b64() const { return base64_encode(log_id); }

  // The static-ct-api checkpoint origin: the submission prefix without
  // scheme or trailing slash.
  std::optional<std::string> origin() const;
};

// Chrome's v3 log list, fetched, verified with Google's pinned key, and parsed.
class LogList {
 public:
  explicit LogList(bool force_ipv4 = false) : force_ipv4_(force_ipv4) {}

  // Download the list and its signature and check it (retried once, since
  // the two files can change between downloads). Throws LogListError.
  Bytes fetch(bool verify = true);

  // Check the list's RSA signature with the pinned key.
  static bool verify_signature(const Bytes& data, const Bytes& signature);

  // Parse the list JSON (by default what fetch() got) into LogInfo, both
  // "logs" and "tiled_logs"; checks each log ID is SHA-256 of its key.
  std::vector<LogInfo> parse(const std::optional<Bytes>& data = std::nullopt);

  // The parsed logs in one of these states (empty: every log).
  std::vector<LogInfo> logs(const std::vector<std::string>& states = {"usable", "qualified"}) const;

 private:
  bool force_ipv4_;
  Bytes raw_;
  std::vector<LogInfo> logs_;
};

// Parse an RFC 3339 time ("2026-07-01T00:00:00Z").
std::optional<TimeUs> parse_rfc3339(const std::string& value);

}  // namespace ctwarden
