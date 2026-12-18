#include "ctwarden/loglist.h"

#include <ctime>

#include "ctwarden/http.h"
#include "ctwarden/merkle.h"

namespace ctwarden {

const char* const LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json";
const char* const LOG_LIST_SIG_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.sig";
const char* const RFC6962 = "rfc6962";
const char* const STATIC = "static";

// Google's key for the log list (log_list_pubkey.pem), pinned.
static const char* kGoogleLogListKeyPem = R"(-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAsu0BHGnQ++W2CTdyZyxv
HHRALOZPlnu/VMVgo2m+JZ8MNbAOH2cgXb8mvOj8flsX/qPMuKIaauO+PwROMjiq
fUpcFm80Kl7i97ZQyBDYKm3MkEYYpGN+skAR2OebX9G2DfDqFY8+jUpOOWtBNr3L
rmVcwx+FcFdMjGDlrZ5JRmoJ/SeGKiORkbbu9eY1Wd0uVhz/xI5bQb0OgII7hEj+
i/IPbJqOHgB8xQ5zWAJJ0DmG+FM6o7gk403v6W3S8qRYiR84c50KppGwe4YqSMkF
bLDleGQWLoaDSpEWtESisb4JiLaY4H+Kk0EyAhPSb+49JfUozYl+lf7iFN3qRq/S
IXXTh6z0S7Qa8EYDhKGCrpI03/+qprwy+my6fpWHi6aUIk4holUCmWvFxZDfixox
K0RlqbFDl2JXMBquwlQpm8u5wrsic1ksIv9z8x9zh4PJqNpCah0ciemI3YGRQqSe
/mRRXBiSn9YQBUPcaeqCYan+snGADFwHuXCd9xIAdFBolw9R9HTedHGUfVXPJDiF
4VusfX6BRR/qaadB+bqEArF/TzuDUr6FvOR4o8lUUxgLuZ/7HO+bHnaPFKYHHSm+
+z1lVDhhYuSZ8ax3T0C3FZpb7HMjZtpEorSV5ElKJEJwrhrBCMOD8L01EoSPrGlS
1w22i9uGHMn/uGQKo28u7AsCAwEAAQ==
-----END PUBLIC KEY-----
)";

std::optional<std::string> LogInfo::origin() const {
  if (!submission_url || submission_url->empty()) return std::nullopt;
  std::string s = *submission_url;
  size_t p = s.find("://");
  if (p != std::string::npos) s = s.substr(p + 3);
  while (!s.empty() && s.back() == '/') s.pop_back();
  return s;
}

std::optional<TimeUs> parse_rfc3339(const std::string& value) {
  if (value.empty()) return std::nullopt;
  struct tm tm = {};
  const char* rest = strptime(value.c_str(), "%Y-%m-%dT%H:%M:%S", &tm);
  if (!rest) return std::nullopt;
  TimeUs t = static_cast<TimeUs>(timegm(&tm)) * kSecond;
  if (*rest == '.') {  // fractional seconds
    rest++;
    TimeUs scale = kSecond / 10, frac = 0;
    while (*rest >= '0' && *rest <= '9') {
      frac += (*rest - '0') * scale;
      scale /= 10;
      rest++;
    }
    t += frac;
  }
  if (*rest == '+' || *rest == '-') {
    int hh = 0, mm = 0;
    if (sscanf(rest + 1, "%d:%d", &hh, &mm) == 2) t -= (*rest == '+' ? 1 : -1) * (hh * 3600 + mm * 60) * kSecond;
  }
  return t;
}

Bytes LogList::fetch(bool verify) {
  HttpClient client(30.0, force_ipv4_);
  Bytes data;
  for (int attempt = 0; attempt < 2; attempt++) {
    HttpResponse r;
    try {
      r = client.get(LOG_LIST_URL);
    } catch (const TransportError& exc) {
      throw LogListError(std::string("cannot fetch log list: ") + exc.what());
    }
    if (r.status != 200) throw LogListError("cannot fetch log list: HTTP " + std::to_string(r.status));
    data = r.body;
    if (!verify) break;
    HttpResponse sig;
    try {
      sig = client.get(LOG_LIST_SIG_URL);
    } catch (const TransportError& exc) {
      throw LogListError(std::string("cannot fetch log list signature: ") + exc.what());
    }
    if (sig.status != 200) throw LogListError("cannot fetch log list signature: HTTP " + std::to_string(sig.status));
    if (verify_signature(data, sig.body)) break;
    if (attempt == 1) throw LogListError("log list signature does not verify");
  }
  raw_ = data;
  return data;
}

bool LogList::verify_signature(const Bytes& data, const Bytes& signature) {
  return verify_sha256_signature(kGoogleLogListKeyPem, true, data, signature);
}

// One LogInfo from a log's JSON object.
static LogInfo parse_log(const nlohmann::json& entry, const std::string& op, const std::string& kind) {
  LogInfo info;
  auto key = base64_decode(entry.at("key").get<std::string>());
  auto log_id = base64_decode(entry.at("log_id").get<std::string>());
  info.description = entry.value("description", "");
  if (!key || !log_id || sha256(*key) != *log_id)
    throw LogListError("log " + info.description + ": log_id is not SHA-256 of key");
  info.key = *key;
  info.log_id = *log_id;
  info.operator_name = op;
  info.kind = kind;
  info.state = "pending";
  if (entry.contains("state") && entry["state"].is_object() && !entry["state"].empty())
    info.state = entry["state"].begin().key();
  if (entry.contains("temporal_interval") && entry["temporal_interval"].is_object()) {
    const auto& iv = entry["temporal_interval"];
    info.interval_start = parse_rfc3339(iv.value("start_inclusive", ""));
    info.interval_end = parse_rfc3339(iv.value("end_exclusive", ""));
  }
  std::string url;
  if (kind == RFC6962) {
    url = entry.at("url").get<std::string>();
  } else {
    url = entry.at("monitoring_url").get<std::string>();
    info.submission_url = entry.at("submission_url").get<std::string>();
  }
  info.url = ends_with(url, "/") ? url : url + "/";
  info.mmd = entry.value("mmd", 86400);
  if (entry.contains("name") && entry["name"].is_string()) info.name = entry["name"].get<std::string>();
  return info;
}

std::vector<LogInfo> LogList::parse(const std::optional<Bytes>& data) {
  const Bytes& raw = data ? *data : raw_;
  if (raw.empty()) throw LogListError("nothing to parse: call fetch() first or pass data");
  nlohmann::json doc;
  try {
    doc = nlohmann::json::parse(raw);
  } catch (const std::exception& exc) {
    throw LogListError(std::string("bad log list JSON: ") + exc.what());
  }
  std::vector<LogInfo> logs;
  for (const auto& op : doc.value("operators", nlohmann::json::array())) {
    std::string name = op.value("name", "");
    for (const auto& e : op.value("logs", nlohmann::json::array())) logs.push_back(parse_log(e, name, RFC6962));
    for (const auto& e : op.value("tiled_logs", nlohmann::json::array())) logs.push_back(parse_log(e, name, STATIC));
  }
  logs_ = logs;
  return logs;
}

std::vector<LogInfo> LogList::logs(const std::vector<std::string>& states) const {
  if (states.empty()) return logs_;
  std::vector<LogInfo> out;
  for (const auto& l : logs_)
    for (const auto& s : states)
      if (l.state == s) {
        out.push_back(l);
        break;
      }
  return out;
}

}  // namespace ctwarden
