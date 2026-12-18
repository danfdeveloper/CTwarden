// Small helpers shared by every module: byte strings, hex and base64,
// SHA-256, UTF-8, times, and reading TLS-encoded structs.
#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace ctwarden {

// Raw bytes. std::string is used as the byte container: it compares,
// hashes and slices cheaply, and it is what libcurl and OpenSSL hand back.
using Bytes = std::string;

// Microseconds since the Unix epoch, UTC. Python's datetime has the same
// precision, so times compare the same way in both libraries.
using TimeUs = int64_t;

constexpr TimeUs kSecond = 1000000;
constexpr TimeUs kHour = 3600 * kSecond;
constexpr TimeUs kDay = 24 * kHour;

// A log entry or certificate could not be decoded.
class DecodeError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Lowercase hex of bytes.
std::string to_hex(const Bytes& data);

// Bytes from hex (either case); nullopt if not valid hex.
std::optional<Bytes> from_hex(const std::string& hex);

// Standard base64 with padding.
std::string base64_encode(const Bytes& data);

// Decode base64. With strict, any character outside the alphabet or bad
// padding fails (like Python's b64decode(validate=True)); otherwise
// characters outside the alphabet are skipped (like b64decode()).
std::optional<Bytes> base64_decode(const std::string& text, bool strict = false);

// SHA-256 of data.
Bytes sha256(const Bytes& data);

// Decode UTF-8 into code points. Each invalid sequence becomes U+FFFD, as
// Python's decode("utf-8", "replace") does.
std::u32string utf8_decode(const std::string& text);

// Encode code points as UTF-8.
std::string utf8_encode(const std::u32string& text);

// The current time.
TimeUs now_us();

// A time as an ISO 8601 string, "2026-12-06T18:00:00.123456+00:00", the
// form Python's datetime.isoformat() gives for UTC times.
std::string iso_time(TimeUs t);

// Read a whole file; throws std::runtime_error if it cannot.
Bytes read_file(const std::string& path);

// Write a file atomically (to a temporary file, then renamed over it).
void write_file_atomic(const std::string& path, const Bytes& data);

// Where the data files (confusables.txt, public_suffix_list.dat) are: the
// CTWARDEN_DATA_DIR environment variable, else the directory compiled in.
std::string data_dir();

// Split on one character (empty fields kept, like Python's str.split(sep)).
std::vector<std::string> split(const std::string& s, char sep);

// Join with a separator.
std::string join(const std::vector<std::string>& parts, const std::string& sep);

// Lowercase ASCII letters only.
std::string ascii_lower(std::string s);

// True if s starts or ends with the given text.
bool starts_with(const std::string& s, const std::string& prefix);
bool ends_with(const std::string& s, const std::string& suffix);

// Reads the big-endian integers and length-prefixed vectors of TLS structs
// (RFC 5246 section 4). Every read throws DecodeError past the end.
class TlsReader {
 public:
  explicit TlsReader(const Bytes& data, size_t pos = 0) : data_(data), pos_(pos) {}

  // An unsigned big-endian integer of n bytes (n <= 8).
  uint64_t uint(size_t n);

  // n raw bytes.
  Bytes bytes(size_t n);

  // A vector whose length is given in a prefix of n bytes.
  Bytes vector(size_t n) { return bytes(static_cast<size_t>(uint(n))); }

  // True when every byte has been read.
  bool done() const { return pos_ == data_.size(); }

  size_t pos() const { return pos_; }

 private:
  const Bytes& data_;
  size_t pos_;
};

}  // namespace ctwarden
