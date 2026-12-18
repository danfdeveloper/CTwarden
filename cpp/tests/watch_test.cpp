#include <gtest/gtest.h>

#include <set>
#include <tuple>

#include "ctwarden/watch.h"

using namespace ctwarden;

using Key = std::tuple<std::string, std::string, std::string, std::string>;

static std::set<Key> kinds(const Watchlist& wl, std::vector<std::string> names) {
  std::set<Key> out;
  for (const auto& m : wl.match_names(names)) out.insert({m.domain, m.name, m.kind, m.technique});
  return out;
}

TEST(Watch, Matches) {
  Watchlist wl;
  Watch w = wl.add("Example.COM");
  EXPECT_EQ(w.domain, "example.com");
  EXPECT_EQ(kinds(wl, {"example.com", "a.example.com", "*.example.com", "*.a.example.com"}),
            (std::set<Key>{{"example.com", "example.com", EXACT, ""},
                           {"example.com", "a.example.com", SUBDOMAIN, ""},
                           {"example.com", "*.example.com", WILDCARD, ""},
                           {"example.com", "*.a.example.com", WILDCARD, ""}}));
  EXPECT_TRUE(kinds(wl, {"examp1e.com"}).count({"example.com", "examp1e.com", LOOKALIKE, "typo"}));
}

TEST(Watch, NoSubdomains) {
  Watchlist wl;
  wl.add("www.example.com", false, false);
  std::set<std::string> k;
  for (const auto& m : kinds(wl, {"www.example.com", "*.example.com"})) k.insert(std::get<2>(m));
  EXPECT_EQ(k, (std::set<std::string>{EXACT, WILDCARD}));
  EXPECT_TRUE(kinds(wl, {"a.www.example.com", "*.www.example.com", "examp1e.com"}).empty());
}

TEST(Watch, RemoveAndIds) {
  Watchlist wl;
  Watch a = wl.add("a.example", true, true, 10);
  EXPECT_THROW(wl.add("b.example", true, true, 10), std::invalid_argument);
  EXPECT_THROW(wl.add("*.example.com"), std::invalid_argument);
  EXPECT_TRUE(wl.remove(a.id));
  EXPECT_TRUE(wl.match_names({"a.example"}).empty());
  EXPECT_FALSE(wl.remove(999));
}

TEST(Watch, WatchedDomainsNeverLookalikes) {
  Watchlist wl;
  wl.add("google.com");
  wl.add("google.de", true, false);
  EXPECT_EQ(kinds(wl, {"mail.google.de"}), (std::set<Key>{{"google.de", "mail.google.de", SUBDOMAIN, ""}}));
}
