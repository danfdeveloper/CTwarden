#include "ctwarden/names.h"

#include <idn2.h>
#include <libpsl.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <mutex>
#include <stdexcept>
#include <unordered_map>

#include "ctwarden/util.h"
#include "unicode_tables.inc"

namespace ctwarden {

const char* unicode_version() { return CTWARDEN_UNICODE_VERSION; }

// ---- Unicode tables ------------------------------------------------------

// Find cp in a table sorted by its first column; returns the row or nullptr.
template <size_t W, size_t N>
static const uint32_t* find_row(const uint32_t (&table)[N][W], uint32_t cp) {
  size_t lo = 0, hi = N;
  while (lo < hi) {
    size_t mid = (lo + hi) / 2;
    if (table[mid][0] < cp)
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo < N && table[lo][0] == cp ? table[lo] : nullptr;
}

static int combining_class(char32_t cp) {
  const uint32_t* row = find_row(kCombiningClass, cp);
  return row ? static_cast<int>(row[1]) : 0;
}

std::u32string nfd(const std::u32string& text) {
  std::u32string out;
  out.reserve(text.size());
  for (char32_t cp : text) {
    if (cp >= 0xAC00 && cp <= 0xD7A3) {  // Hangul syllable: decomposed by formula
      uint32_t s = cp - 0xAC00;
      out.push_back(0x1100 + s / 588);
      out.push_back(0x1161 + (s % 588) / 28);
      if (s % 28) out.push_back(0x11A7 + s % 28);
      continue;
    }
    const uint32_t* row = find_row(kDecompIndex, cp);
    if (!row) {
      out.push_back(cp);
      continue;
    }
    for (uint32_t i = 0; i < row[2]; i++) out.push_back(kDecompData[row[1] + i]);
  }
  // Canonical ordering: sort each run of non-starters by combining class
  // (stable, so equal classes keep their order).
  size_t i = 0;
  while (i < out.size()) {
    if (combining_class(out[i]) == 0) {
      i++;
      continue;
    }
    size_t j = i;
    while (j < out.size() && combining_class(out[j]) != 0) j++;
    std::stable_sort(out.begin() + i, out.begin() + j,
                     [](char32_t a, char32_t b) { return combining_class(a) < combining_class(b); });
    i = j;
  }
  return out;
}

std::u32string py_lower(const std::u32string& text) {
  std::u32string out;
  out.reserve(text.size());
  for (char32_t cp : text) {
    if (cp < 0x80) {
      out.push_back(cp >= 'A' && cp <= 'Z' ? cp + 32 : cp);
      continue;
    }
    const uint32_t* row = find_row(kLowerIndex, cp);
    if (!row) {
      out.push_back(cp);
      continue;
    }
    for (uint32_t i = 0; i < row[2]; i++) out.push_back(kLowerData[row[1] + i]);
  }
  return out;
}

static bool is_space(char32_t cp) { return std::binary_search(std::begin(kSpace), std::end(kSpace), (uint32_t)cp); }

std::u32string py_strip(const std::u32string& text) {
  size_t a = 0, b = text.size();
  while (a < b && is_space(text[a])) a++;
  while (b > a && is_space(text[b - 1])) b--;
  return text.substr(a, b - a);
}

// ---- normalization -------------------------------------------------------

// ^[a-z0-9_-]{1,63}$
static bool valid_ascii_label(const std::string& label) {
  if (label.empty() || label.size() > 63) return false;
  for (char c : label)
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false;
  return true;
}

static bool is_ascii(const std::string& s) {
  for (char c : s)
    if (static_cast<unsigned char>(c) >= 0x80) return false;
  return true;
}

std::optional<std::string> normalize_dns_name(const std::string& raw) {
  std::string name = is_ascii(raw) ? raw : utf8_encode(py_lower(py_strip(utf8_decode(raw))));
  if (is_ascii(raw)) {
    // The ASCII fast path of strip() and lower().
    size_t a = 0, b = name.size();
    auto sp = [](char c) { return c == ' ' || (c >= '\t' && c <= '\r') || (c >= 0x1c && c <= 0x1f); };
    while (a < b && sp(name[a])) a++;
    while (b > a && sp(name[b - 1])) b--;
    name = ascii_lower(name.substr(a, b - a));
  }
  if (!name.empty() && name.back() == '.') name.pop_back();
  if (name.empty()) return std::nullopt;
  std::vector<std::string> labels = split(name, '.');
  std::vector<std::string> out;
  out.reserve(labels.size());
  for (size_t i = 0; i < labels.size(); i++) {
    std::string label = labels[i];
    if (label == "*" && i == 0) {
      out.push_back(label);
      continue;
    }
    if (!is_ascii(label)) {
      if (label.find('\0') != std::string::npos) return std::nullopt;
      char* encoded = nullptr;
      int rc = idn2_to_ascii_8z(label.c_str(), &encoded, IDN2_NONTRANSITIONAL);
      if (rc != IDN2_OK) {
        idn2_free(encoded);
        return std::nullopt;
      }
      label = encoded;
      idn2_free(encoded);
    }
    if (!valid_ascii_label(label)) return std::nullopt;
    out.push_back(label);
  }
  if (out.size() == 1 && out[0] == "*") return std::nullopt;
  std::string result = join(out, ".");
  if (result.size() > 253) return std::nullopt;
  return result;
}

std::vector<std::string> reverse_labels(const std::string& name) {
  std::vector<std::string> labels = split(name, '.');
  std::reverse(labels.begin(), labels.end());
  return labels;
}

// ---- Public Suffix List --------------------------------------------------

// The PSL, loaded once from the data directory (the same file the Python
// library's publicsuffixlist package ships).
static const psl_ctx_t* psl() {
  static const psl_ctx_t* ctx = [] {
    std::string path = data_dir() + "/public_suffix_list.dat";
    psl_ctx_t* p = psl_load_file(path.c_str());
    if (!p) throw std::runtime_error("cannot load " + path);
    return p;
  }();
  return ctx;
}

std::optional<std::string> registrable_domain(const std::string& name) {
  std::string n = starts_with(name, "*.") ? name.substr(2) : name;
  const char* rd = psl_registrable_domain(psl(), n.c_str());
  if (!rd) return std::nullopt;
  return std::string(rd);
}

// ---- IDNA decoding (to_unicode) ------------------------------------------

// Decode Punycode (RFC 3492) the way Python's "punycode" codec does.
static std::optional<std::u32string> punycode_decode(const std::string& text) {
  size_t pos = text.rfind('-');
  std::u32string base;
  std::string extended;
  if (pos == std::string::npos) {
    extended = text;
  } else {
    for (size_t i = 0; i < pos; i++) base.push_back(static_cast<unsigned char>(text[i]));
    extended = text.substr(pos + 1);
  }
  for (char& c : extended)
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 32);
  auto T = [](int64_t j, int64_t bias) {
    int64_t res = 36 * (j + 1) - bias;
    return res < 1 ? 1 : res > 26 ? 26 : res;
  };
  auto adapt = [](int64_t delta, bool first, int64_t numchars) {
    delta = first ? delta / 700 : delta / 2;
    delta += delta / numchars;
    int64_t divisions = 0;
    while (delta > 455) {
      delta /= 35;
      divisions += 36;
    }
    return divisions + (36 * delta / (delta + 38));
  };
  int64_t ch = 0x80, p = -1, bias = 72;
  size_t extpos = 0;
  while (extpos < extended.size()) {
    bool first = extpos == 0;
    int64_t result = 0, w = 1, j = 0;
    while (true) {
      if (extpos >= extended.size()) return std::nullopt;  // incomplete
      char c = extended[extpos++];
      int64_t digit;
      if (c >= 'A' && c <= 'Z')
        digit = c - 'A';
      else if (c >= '0' && c <= '9')
        digit = c - 22;
      else
        return std::nullopt;
      int64_t t = T(j, bias);
      result += digit * w;
      if (result > (int64_t{1} << 40)) return std::nullopt;  // would give a code point over U+10FFFF
      if (digit < t) break;
      w *= 36 - t;
      j++;
    }
    p += result + 1;
    ch += p / static_cast<int64_t>(base.size() + 1);
    if (ch > 0x10FFFF || (ch >= 0xD800 && ch <= 0xDFFF)) return std::nullopt;
    p %= static_cast<int64_t>(base.size() + 1);
    base.insert(base.begin() + p, static_cast<char32_t>(ch));
    bias = adapt(result, first, static_cast<int64_t>(base.size()));
  }
  return base;
}

// One label decoded and checked as Python's idna.ulabel() does.
static std::optional<std::string> ulabel(std::string label) {
  label = ascii_lower(label);
  if (!starts_with(label, "xn--")) {
    // check_label on an ASCII label: hyphen rules, and only PVALID ASCII.
    if (label.empty()) return std::nullopt;
    if (label.size() >= 4 && label.compare(2, 2, "--") == 0) return std::nullopt;
    if (label.front() == '-' || label.back() == '-') return std::nullopt;
    for (char c : label)
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return std::nullopt;
    return label;
  }
  std::string rest = label.substr(4);
  if (rest.empty() || rest.back() == '-') return std::nullopt;
  auto decoded = punycode_decode(rest);
  if (!decoded || decoded->empty()) return std::nullopt;
  if (decoded->size() >= 4 && (*decoded)[2] == '-' && (*decoded)[3] == '-') return std::nullopt;
  std::string u = utf8_encode(*decoded);
  // IDNA2008 label checks (NFC, hyphens, leading combiner, code point
  // classes, CONTEXTJ/CONTEXTO, bidi) by a lookup without TR46 mapping.
  char* check = nullptr;
  int rc = idn2_lookup_u8(reinterpret_cast<const uint8_t*>(u.c_str()), reinterpret_cast<uint8_t**>(&check),
                          IDN2_NO_TR46);
  idn2_free(check);
  if (rc != IDN2_OK) return std::nullopt;
  return u;
}

std::string to_unicode(const std::string& name) {
  if (name.find("xn--") == std::string::npos) return name;
  std::vector<std::string> labels = split(name, '.');
  bool trailing_dot = false;
  if (labels.size() > 1 && labels.back().empty()) {
    labels.pop_back();
    trailing_dot = true;
  }
  std::vector<std::string> out;
  for (const auto& label : labels) {
    auto u = ulabel(label);
    if (!u) return name;
    out.push_back(*u);
  }
  std::string result = join(out, ".");
  return trailing_dot ? result + "." : result;
}

// ---- skeleton ------------------------------------------------------------

// Default_Ignorable_Code_Point ranges, as in the Python library.
static const uint32_t kIgnorable[][2] = {
    {0x00AD, 0x00AD}, {0x034F, 0x034F}, {0x061C, 0x061C}, {0x115F, 0x1160},   {0x17B4, 0x17B5},
    {0x180B, 0x180F}, {0x200B, 0x200F}, {0x202A, 0x202E}, {0x2060, 0x206F},   {0x3164, 0x3164},
    {0xFE00, 0xFE0F}, {0xFEFF, 0xFEFF}, {0xFFA0, 0xFFA0}, {0xFFF0, 0xFFF8},   {0x1BCA0, 0x1BCA3},
    {0x1D173, 0x1D17A}, {0xE0000, 0xE0FFF},
};

static bool is_ignorable(char32_t cp) {
  for (const auto& r : kIgnorable)
    if (cp >= r[0] && cp <= r[1]) return true;
  return false;
}

// The confusables table (data/confusables.txt): character -> prototype.
static const std::unordered_map<char32_t, std::u32string>& confusables() {
  static const std::unordered_map<char32_t, std::u32string> table = [] {
    std::unordered_map<char32_t, std::u32string> t;
    std::string text = read_file(data_dir() + "/confusables.txt");
    for (const std::string& raw : split(text, '\n')) {
      std::string line = raw.substr(0, raw.find('#'));
      std::vector<std::string> fields = split(line, ';');
      if (fields.size() < 2) continue;
      auto trim = [](std::string s) {
        size_t a = s.find_first_not_of(" \t\r\n\xEF\xBB\xBF"), b = s.find_last_not_of(" \t\r\n");
        return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
      };
      std::string src = trim(fields[0]);
      if (src.empty()) continue;
      std::u32string proto;
      for (const std::string& cp : split(trim(fields[1]), ' '))
        if (!cp.empty()) proto.push_back(static_cast<char32_t>(std::strtoul(cp.c_str(), nullptr, 16)));
      t[static_cast<char32_t>(std::strtoul(src.c_str(), nullptr, 16))] = proto;
    }
    return t;
  }();
  return table;
}

std::u32string skeleton(const std::u32string& text) {
  const auto& table = confusables();
  std::u32string mapped;
  for (char32_t cp : nfd(text)) {
    if (is_ignorable(cp)) continue;
    auto it = table.find(cp);
    if (it == table.end())
      mapped.push_back(cp);
    else
      mapped += it->second;
  }
  return py_lower(nfd(mapped));
}

}  // namespace ctwarden
