// ctwarden-replay: run a recording (from `python -m ctwarden record`)
// through the C++ library and print one JSON line per result, then a
// summary line, in the same form as `python -m ctwarden replay`, so the two
// outputs can be compared with `python -m ctwarden compare`.
//
//   ctwarden-replay RECORDING --watches W.json [--zone Z.json] [--ccadb C.csv] [--out FILE]

#include <fstream>
#include <iostream>
#include <memory>
#include <string>

#include "ctwarden/dns.h"
#include "ctwarden/recording.h"
#include "ctwarden/watch.h"

using namespace ctwarden;

static int usage() {
  std::cerr << "usage: ctwarden-replay RECORDING --watches W.json [--zone Z.json] [--ccadb C.csv] [--out FILE]\n";
  return 2;
}

int main(int argc, char** argv) {
  std::string recording, watches, zone, ccadb, out_path;
  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    auto next = [&]() -> std::string {
      if (i + 1 >= argc) throw std::invalid_argument(a + " needs a value");
      return argv[++i];
    };
    try {
      if (a == "--watches")
        watches = next();
      else if (a == "--zone")
        zone = next();
      else if (a == "--ccadb")
        ccadb = next();
      else if (a == "--out")
        out_path = next();
      else if (a == "-h" || a == "--help")
        return usage();
      else if (recording.empty() && a[0] != '-')
        recording = a;
      else
        return usage();
    } catch (const std::exception& exc) {
      std::cerr << exc.what() << "\n";
      return usage();
    }
  }
  if (recording.empty() || watches.empty()) return usage();
  try {
    Watchlist wl;
    load_watches(watches, wl);
    std::unique_ptr<FakeResolver> resolver;
    if (!zone.empty()) {
      resolver = std::make_unique<FakeResolver>();
      load_zone(zone, *resolver);
    }
    std::ofstream file;
    if (!out_path.empty()) {
      file.open(out_path);
      if (!file) throw std::runtime_error("cannot write " + out_path);
    }
    std::ostream& out = out_path.empty() ? std::cout : file;
    auto summary = replay(recording, wl, resolver.get(), ccadb, out);
    std::cerr << summary.dump() << "\n";
  } catch (const std::exception& exc) {
    std::cerr << "ctwarden-replay: " << exc.what() << "\n";
    return 1;
  }
  return 0;
}
