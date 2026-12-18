#include <gtest/gtest.h>

#include "ctwarden/caa.h"
#include "ctwarden/dname.h"
#include "test_data.h"

using namespace ctwarden;

static CaaPolicy policy(std::vector<CaaRecord> records) { return CaaPolicy{"example.com", "example.com", records, 300}; }

TEST(Caa, IssuerValueGrammar) {
  EXPECT_EQ(*parse_issuer_domain("letsencrypt.org"), "letsencrypt.org");
  EXPECT_EQ(*parse_issuer_domain(" ca1.example.net ; account=230123"), "ca1.example.net");
  EXPECT_FALSE(parse_issuer_domain(";"));
  EXPECT_FALSE(parse_issuer_domain("%%%%%"));
  EXPECT_EQ(*parse_issuer_domain("Example.NET"), "example.net");
}

TEST(Caa, Rfc8659Examples) {
  auto wild = policy({{0, "issue", "ca1.example.net"}, {0, "issuewild", "ca2.example.org"}});
  EXPECT_TRUE(wild.allows({"ca1.example.net"}, false) && !wild.allows({"ca2.example.org"}, false));
  EXPECT_TRUE(wild.allows({"ca2.example.org"}, true) && !wild.allows({"ca1.example.net"}, true));
  auto wild3 = policy({{0, "issuewild", "ca2.example.org"}, {0, "issue", ";"}});
  EXPECT_TRUE(!wild3.allows({"ca2.example.org"}, false) && wild3.allows({"ca2.example.org"}, true));
  auto wild3b = policy({{0, "issuewild", "ca2.example.org"}});
  EXPECT_TRUE(wild3b.allows({"anyone"}, false) && !wild3b.restricts(false));
  EXPECT_FALSE(policy({{128, "futuretag", "x"}, {0, "issue", "ca.example"}}).allows({"ca.example"}, false));
  EXPECT_TRUE(policy({{0, "iodef", "mailto:x@example.com"}}).allows({"anyone"}, false));
}

TEST(Caa, CcadbCsv) {
  CaaIdentifierDb db;
  EXPECT_EQ(db.load_ccadb_csv(test_data("ccadb_sample.csv")), 3u);
  EXPECT_EQ(db.ids_for("40152d2679ed32209edf9a721dd6321f810c810c"), (std::set<std::string>{"letsencrypt.org"}));
  EXPECT_EQ(db.ids_for("40152D2679ED32209EDF9A721DD6321F810C810C"), (std::set<std::string>{"letsencrypt.org"}));
  EXPECT_TRUE(db.ids_for("C4A81AD447220E89DA30AC768FF9335C1591B9CC").count("digicert.com"));
  EXPECT_TRUE(db.ids_for("16451C7F35E91B60613AA994F7232EBD9007C4F2").empty());
  EXPECT_TRUE(db.ids_for(std::nullopt).empty());
}

// A certificate issued by the CA whose key ID maps to goodca.example.
static CertInfo cert_from_good_ca(std::vector<std::string> names) {
  CertInfo c;
  c.dns_names = names;
  c.authority_key_id = "aabb";
  return c;
}

static CaaIdentifierDb good_ids() {
  CaaIdentifierDb db;
  db.load_ccadb_csv("\"Subject Key Identifier (Hex)\",\"Recognized CAA Domains\"\n\"AABB\",\"goodca.example\"\n");
  return db;
}

TEST(Caa, CheckClimbsAndFlags) {
  FakeResolver r;
  r.set_caa("example.com", {{0, "issue", "otherca.example"}});
  r.set_caa("ok.example.com", {{0, "issue", "goodca.example"}});
  CaaIdentifierDb ids = good_ids();
  CaaChecker caa(r, ids);
  TimeUs now = now_us();
  auto res = caa.check(cert_from_good_ca({}), now, {"www.example.com", "a.ok.example.com", "*.ok.example.com"});
  ASSERT_EQ(res.size(), 3u);
  EXPECT_EQ(res[0].status, CAA_VIOLATION);
  EXPECT_EQ(*res[0].policy_owner, "example.com");
  EXPECT_EQ(res[1].status, CAA_ALLOWED);
  EXPECT_EQ(res[2].status, CAA_ALLOWED);
  EXPECT_EQ(caa.check(cert_from_good_ca({}), now, {"www.other.org"})[0].status, CAA_NO_POLICY);
  CaaIdentifierDb none;
  CaaChecker unknown(r, none);
  EXPECT_EQ(unknown.check(cert_from_good_ca({}), now, {"www.example.com"})[0].status, CAA_UNKNOWN_ISSUER);
}

TEST(Dname, Conditions) {
  FakeResolver r;
  r.set("legacy.example.com", "DNAME", {"example.net"});
  CaaIdentifierDb ids = good_ids();
  CaaChecker caa(r, ids);
  caa.climb_cache_seconds = 0;  // the zone changes during the test
  DnameChecker checker(r, &caa);
  auto info = checker.find_dname("www.legacy.example.com");
  ASSERT_TRUE(info);
  EXPECT_EQ(info->owner, "legacy.example.com");
  EXPECT_EQ(info->rewrite("a.b.legacy.example.com"), "a.b.example.net");
  EXPECT_FALSE(checker.find_dname("legacy.example.com"));
  EXPECT_EQ(checker.find_dname("*.legacy.example.com")->ttl, 300);
  EXPECT_FALSE(checker.find_dname("www.example.com"));

  TimeUs now = now_us();
  auto res = checker.check(cert_from_good_ca({}), now, {"www.legacy.example.com"});
  ASSERT_EQ(res.size(), 1u);
  EXPECT_EQ(res[0].rewritten, "www.example.net");
  EXPECT_TRUE(res[0].conditions.empty());

  r.set_caa("legacy.example.com", {{0, "issue", "otherca.example"}});
  r.set_caa("example.net", {{0, "issue", "goodca.example"}});
  EXPECT_EQ(checker.check(cert_from_good_ca({}), now, {"www.legacy.example.com"})[0].conditions,
            (std::vector<int>{1}));
  EXPECT_EQ(checker.check(cert_from_good_ca({}), now, {"*.legacy.example.com"})[0].conditions,
            (std::vector<int>{1, 2}));

  DnameChecker fresh(r);
  fresh.history.record("legacy.example.com", now - 10 * kDay, "example.org");
  fresh.history.record("legacy.example.com", now - 2 * kDay, "example.net");
  EXPECT_EQ(fresh.check(cert_from_good_ca({}), now, {"www.legacy.example.com"})[0].conditions, (std::vector<int>{3}));

  r.set_nxdomain("example.net");
  DnameChecker missing(r);
  EXPECT_EQ(missing.check(cert_from_good_ca({}), now, {"www.legacy.example.com"})[0].conditions,
            (std::vector<int>{4}));
}

TEST(Dns, LoadZone) {
  std::string path = ::testing::TempDir() + "zone.json";
  write_file_atomic(path, R"({"records": {"example.com": {"CAA": [[0, "issue", "ca.example"]]},
                                          "old.example.com": {"DNAME": ["new.example.net."]}},
                              "nxdomain": ["gone.example"], "ttl": 60})");
  FakeResolver r;
  load_zone(path, r);
  auto caa = r.query("example.com", "CAA");
  ASSERT_EQ(caa.caa.size(), 1u);
  EXPECT_EQ(caa.caa[0].str(), "0 issue \"ca.example\"");
  EXPECT_EQ(*caa.ttl, 60);
  auto below = r.query("www.old.example.com", "CAA");
  ASSERT_EQ(below.dnames.size(), 1u);
  EXPECT_EQ(below.dnames[0].second, "new.example.net");
  EXPECT_EQ(r.query("a.gone.example", "A").rcode, NXDOMAIN);
}
