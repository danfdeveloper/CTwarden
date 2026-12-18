// HTTP GET with libcurl, for the log list, the logs and CCADB.
//
// Some machines have broken IPv6 (connections hang until a timeout before
// falling back to IPv4), so connects time out after 5 seconds and
// force_ipv4 resolves names to IPv4 addresses only.
#pragma once

#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "ctwarden/util.h"

typedef void CURL;

namespace ctwarden {

constexpr const char* DEFAULT_USER_AGENT = "ctwarden-cpp/0.1";

// Could not get any HTTP answer (DNS, connect, TLS, timeout).
class TransportError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

struct HttpResponse {
  long status = 0;
  Bytes body;
  std::string retry_after;  // the Retry-After header, if any
};

// The User-Agent: some logs answer 429 to clients with no contact address.
std::string make_user_agent(const std::optional<std::string>& contact);

// An HTTP client that keeps connections open between requests. get() is
// safe from several threads: each request takes a curl handle from a pool,
// and each handle keeps its own connections alive.
class HttpClient {
 public:
  explicit HttpClient(double timeout = 30.0, bool force_ipv4 = false,
                      const std::optional<std::string>& contact = std::nullopt);
  ~HttpClient();
  HttpClient(const HttpClient&) = delete;
  HttpClient& operator=(const HttpClient&) = delete;

  // GET a URL. Throws TransportError if no HTTP answer came back.
  HttpResponse get(const std::string& url);

 private:
  CURL* acquire();
  void release(CURL* h);
  double timeout_;
  bool force_ipv4_;
  std::string user_agent_;
  std::mutex mu_;
  std::vector<CURL*> idle_;
};

}  // namespace ctwarden
