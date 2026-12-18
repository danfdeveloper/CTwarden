// Recorded log entries (the Python library's "CTWREC1" files), replayed
// through matching and checks for the library agreement test.
#pragma once

#include <functional>
#include <ostream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "ctwarden/dns.h"
#include "ctwarden/watch.h"
#include "ctwarden/x509.h"

namespace ctwarden {

// Read a recording: calls on_record(log ID, entries) per record, entries
// decoded the same way the readers decode them. Throws std::runtime_error
// for a file that is not a recording or is truncated.
void read_recording(const std::string& path,
                    const std::function<void(const Bytes& log_id, std::vector<LogEntry>& entries)>& on_record);

// Add the watches in a JSON list ({"id", "domain", "subdomains", "lookalikes"}).
void load_watches(const std::string& path, Watchlist& watchlist);

// Replay a recording: writes one JSON line per result (result_record) to
// out, then {"summary": {...}}, and returns the summary. With a resolver,
// CAA and DNAME checks run as in the Python replay (every check uses one
// lookup made at replay time, so results depend only on the zone).
nlohmann::json replay(const std::string& path, const Watchlist& watchlist, Resolver* resolver,
                      const std::string& ccadb_csv_path, std::ostream& out);

}  // namespace ctwarden
