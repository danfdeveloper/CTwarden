#include "ctwarden/http.h"

#include <curl/curl.h>

#include <algorithm>

namespace ctwarden {

static const long kConnectTimeoutMs = 5000;

std::string make_user_agent(const std::optional<std::string>& contact) {
  return contact && !contact->empty() ? std::string(DEFAULT_USER_AGENT) + " (+" + *contact + ")" : DEFAULT_USER_AGENT;
}

// curl_global_init must run once before any thread uses curl.
static void global_init() {
  static std::once_flag once;
  std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

HttpClient::HttpClient(double timeout, bool force_ipv4, const std::optional<std::string>& contact)
    : timeout_(timeout), force_ipv4_(force_ipv4), user_agent_(make_user_agent(contact)) {
  global_init();
}

HttpClient::~HttpClient() {
  for (CURL* h : idle_) curl_easy_cleanup(h);
}

CURL* HttpClient::acquire() {
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!idle_.empty()) {
      CURL* h = idle_.back();
      idle_.pop_back();
      return h;
    }
  }
  CURL* h = curl_easy_init();
  if (!h) throw TransportError("curl_easy_init failed");
  return h;
}

void HttpClient::release(CURL* h) {
  std::lock_guard<std::mutex> lock(mu_);
  idle_.push_back(h);
}

static size_t on_body(char* data, size_t size, size_t n, void* user) {
  static_cast<Bytes*>(user)->append(data, size * n);
  return size * n;
}

static size_t on_header(char* data, size_t size, size_t n, void* user) {
  std::string line(data, size * n);
  if (line.size() > 12 && ascii_lower(line.substr(0, 12)) == "retry-after:") {
    std::string v = line.substr(12);
    size_t a = v.find_first_not_of(" \t"), b = v.find_last_not_of(" \t\r\n");
    *static_cast<std::string*>(user) = a == std::string::npos ? "" : v.substr(a, b - a + 1);
  }
  return size * n;
}

HttpResponse HttpClient::get(const std::string& url) {
  CURL* h = acquire();
  HttpResponse resp;
  curl_easy_reset(h);  // keeps the handle's open connections
  curl_easy_setopt(h, CURLOPT_URL, url.c_str());
  curl_easy_setopt(h, CURLOPT_USERAGENT, user_agent_.c_str());
  curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(h, CURLOPT_ACCEPT_ENCODING, "");  // gzip and friends
  curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, std::min(kConnectTimeoutMs, static_cast<long>(timeout_ * 1000)));
  curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout_ * 1000));
  curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(h, CURLOPT_TCP_KEEPALIVE, 1L);
  if (force_ipv4_) curl_easy_setopt(h, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V4);
  curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, on_body);
  curl_easy_setopt(h, CURLOPT_WRITEDATA, &resp.body);
  curl_easy_setopt(h, CURLOPT_HEADERFUNCTION, on_header);
  curl_easy_setopt(h, CURLOPT_HEADERDATA, &resp.retry_after);
  CURLcode rc = curl_easy_perform(h);
  if (rc != CURLE_OK) {
    std::string err = curl_easy_strerror(rc);
    curl_easy_cleanup(h);  // a broken handle is not reused
    throw TransportError(url + ": " + err);
  }
  curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &resp.status);
  release(h);
  return resp;
}

}  // namespace ctwarden
