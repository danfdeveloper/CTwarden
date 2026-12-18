// DNS name helpers: normalization, label order, registrable domain, skeleton.
// Each function gives the same answer as its namesake in the Python
// library's ctwarden.names (the library agreement test checks this).
#pragma once

#include <optional>
#include <string>
#include <vector>

namespace ctwarden {

// The one spelling ctwarden compares: lowercase, no trailing dot, Unicode
// labels in their ASCII "xn--" form, a leading "*." kept. Input is UTF-8.
// nullopt if the name cannot be a DNS name.
std::optional<std::string> normalize_dns_name(const std::string& name);

// Labels rightmost first: "www.example.com" -> {"com", "example", "www"}.
std::vector<std::string> reverse_labels(const std::string& name);

// The registrable domain (eTLD+1) by the Public Suffix List, ignoring a
// leading "*."; nullopt if the name is itself a public suffix.
std::optional<std::string> registrable_domain(const std::string& name);

// Convert "xn--" labels back to Unicode (UTF-8). A name that is not valid
// IDNA comes back unchanged.
std::string to_unicode(const std::string& name);

// The UTS #39 confusables skeleton, lowercased (see the Python skeleton()).
std::u32string skeleton(const std::u32string& text);

// Unicode helpers matching Python 3.12 (unicodedata 15.0): NFD, str.lower()
// (without the final-sigma rule) and str.strip().
std::u32string nfd(const std::u32string& text);
std::u32string py_lower(const std::u32string& text);
std::u32string py_strip(const std::u32string& text);

// The Unicode version the tables come from.
const char* unicode_version();

}  // namespace ctwarden
