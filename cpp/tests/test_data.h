// Helpers for tests: the Python library's test data (real log responses).
#pragma once

#include <string>

#include <nlohmann/json.hpp>

#include "ctwarden/loglist.h"
#include "ctwarden/util.h"

inline std::string test_data(const std::string& name) { return ctwarden::read_file(std::string(CTWARDEN_TEST_DATA) + "/" + name); }

inline ctwarden::LogInfo test_log(const std::string& description) {
  ctwarden::LogList list;
  for (const auto& l : list.parse(test_data("log_list.json")))
    if (l.description == description) return l;
  throw std::runtime_error("no log " + description);
}

inline ctwarden::Bytes b64(const std::string& s) { return *ctwarden::base64_decode(s); }
