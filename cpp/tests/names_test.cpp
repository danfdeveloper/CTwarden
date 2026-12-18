#include <gtest/gtest.h>

#include "ctwarden/lookalike.h"
#include "ctwarden/names.h"
#include "ctwarden/util.h"

#include <set>

using namespace ctwarden;

TEST(Names, Normalize) {
  EXPECT_EQ(*normalize_dns_name("WWW.Example.COM."), "www.example.com");
  EXPECT_EQ(*normalize_dns_name("*.example.com"), "*.example.com");
  EXPECT_EQ(*normalize_dns_name("b\xc3\xbc" "cher.example"), "xn--bcher-kva.example");
  EXPECT_EQ(*normalize_dns_name("_dmarc.example.com"), "_dmarc.example.com");
  EXPECT_EQ(*normalize_dns_name(" B\xc3\x9c" "CHER.example "), "xn--bcher-kva.example");
  for (std::string bad : std::vector<std::string>{"a..b", "a.*.b", "*", "", "exa mple.com", std::string(64, 'x') + ".com"})
    EXPECT_FALSE(normalize_dns_name(bad)) << bad;
}

TEST(Names, LabelsAndSuffixes) {
  EXPECT_EQ(reverse_labels("www.example.com"), (std::vector<std::string>{"com", "example", "www"}));
  EXPECT_EQ(*registrable_domain("a.b.example.co.uk"), "example.co.uk");
  EXPECT_EQ(*registrable_domain("*.example.com"), "example.com");
  EXPECT_FALSE(registrable_domain("co.uk"));
  EXPECT_EQ(*registrable_domain("user.github.io"), "user.github.io");
  EXPECT_EQ(*registrable_domain("foo.unknowntld"), "foo.unknowntld");
  EXPECT_EQ(to_unicode("xn--bcher-kva"), "b\xc3\xbc" "cher");
  EXPECT_EQ(to_unicode("xn--bcher-kva.example"), "b\xc3\xbc" "cher.example");
  EXPECT_EQ(to_unicode("xn--zz.example"), "xn--zz.example");  // invalid: unchanged
  EXPECT_EQ(to_unicode("a_b.xn--bcher-kva"), "a_b.xn--bcher-kva");
}

TEST(Names, Skeleton) {
  auto sk = [](const char* s) { return skeleton(utf8_decode(s)); };
  EXPECT_EQ(sk("p\xd0\xb0ypal"), sk("paypal"));  // Cyrillic a
  EXPECT_EQ(sk("rnicrosoft"), sk("microsoft"));
  EXPECT_EQ(sk("g00gle"), sk("google"));
  EXPECT_EQ(sk("paypa1"), sk("paypal"));
  EXPECT_EQ(sk("pay\xe2\x80\x8bpal"), sk("paypal"));  // zero-width space
  EXPECT_NE(sk("paypal"), sk("paypa"));
  EXPECT_EQ(nfd(U"é"), (std::u32string{U'e', 0x301}));
  EXPECT_EQ(nfd(U"가"), (std::u32string{0x1100, 0x1161}));
  EXPECT_EQ(py_lower(U"İ"), (std::u32string{U'i', 0x307}));
}

static std::set<std::pair<std::string, std::string>> techniques(const LookalikeIndex& idx, const std::string& name) {
  std::set<std::pair<std::string, std::string>> out;
  for (const auto& h : idx.query(name)) out.insert({h.target, h.technique});
  return out;
}

TEST(Lookalike, EachTechnique) {
  LookalikeIndex idx;
  idx.build({"paypal.com", "uconn.edu", "x.com", "mail.google.com"});
  auto has = [&](const std::string& name, const std::string& target, const char* t) {
    return techniques(idx, name).count({target, t}) > 0;
  };
  EXPECT_EQ(techniques(idx, "paypal.net"), (std::set<std::pair<std::string, std::string>>{{"paypal.com", TLD_SWAP}}));
  EXPECT_TRUE(has("xn--pypal-4ve.com", "paypal.com", HOMOGLYPH));
  EXPECT_TRUE(has("paypa1.com", "paypal.com", TYPO) && has("paypa1.com", "paypal.com", HOMOGLYPH));
  EXPECT_TRUE(has("papyal.com", "paypal.com", TYPO));
  EXPECT_TRUE(has("paypall.org", "paypal.com", TYPO));
  EXPECT_TRUE(has("ucon.edu", "uconn.edu", TYPO));
  EXPECT_TRUE(has("paypal-login.com", "paypal.com", WORD_ADDED));
  EXPECT_TRUE(has("securepaypal.net", "paypal.com", WORD_ADDED));
  EXPECT_TRUE(has("x-login.net", "x.com", WORD_ADDED));
  EXPECT_FALSE(has("xbox.net", "x.com", WORD_ADDED));
  EXPECT_TRUE(has("paypal.com.account-check.net", "paypal.com", SUBDOMAIN_EMBED));
  EXPECT_TRUE(has("www.google.de", "google.com", TLD_SWAP));
  EXPECT_TRUE(idx.query("www.paypal.com").empty());
  EXPECT_TRUE(idx.query("*.paypal.com").empty());
  EXPECT_TRUE(idx.query("example.org").empty());
  EXPECT_FALSE(has("unicorn.edu", "uconn.edu", TYPO));
  EXPECT_FALSE(has("paxyzl.com", "paypal.com", TYPO));
}

TEST(Lookalike, DistanceRule) {
  EXPECT_EQ(damerau_levenshtein(U"ca", U"abc"), 2u);  // unrestricted: not 3
  EXPECT_EQ(damerau_levenshtein(U"paypal", U"papyal"), 1u);
  LookalikeIndex idx;
  idx.build({"facebook.com"});
  EXPECT_TRUE(techniques(idx, "faceb00k.com").count({"facebook.com", TYPO}));
  EXPECT_FALSE(techniques(idx, "fxcexoox.com").count({"facebook.com", TYPO}));
  LookalikeIndex ex;
  ex.build({"paypal.com"}, {"paypal.net"});
  EXPECT_TRUE(ex.query("www.paypal.net").empty());
}
