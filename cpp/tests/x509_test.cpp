#include <gtest/gtest.h>

#include "ctwarden/x509.h"
#include "test_data.h"

using namespace ctwarden;

static std::vector<LogEntry> real_entries() {
  auto doc = nlohmann::json::parse(test_data("nimbus2026_entries.json"));
  std::vector<LogEntry> out;
  uint64_t i = 100;
  for (const auto& e : doc["entries"]) out.push_back(decode_entry(b64(e["leaf_input"]), b64(e["extra_data"]), i++));
  return out;
}

TEST(X509, DecodeRealRfc6962Entries) {
  auto entries = real_entries();
  ASSERT_EQ(entries.size(), 6u);
  std::vector<int> types;
  for (const auto& e : entries) types.push_back(e.entry_type);
  EXPECT_EQ(types, (std::vector<int>{0, 0, 1, 1, 1, 1}));
  for (const auto& e : entries) {
    EXPECT_GT(e.timestamp, 1700000000000u);
    EXPECT_FALSE(e.chain.empty());
    CertInfo c = parse_certificate(e.cert_der);
    EXPECT_EQ(c.is_precert, e.is_precert());
    EXPECT_TRUE(c.authority_key_id);
    auto [names, ca] = quick_names(e.cert_der);
    EXPECT_EQ(names, c.dns_names);
    EXPECT_EQ(ca, c.is_ca);
  }
  EXPECT_EQ(*entries[2].tbs_der, strip_ct_extensions(tbs_of(entries[2].cert_der)));
  CertInfo info = parse_certificate(entries[3].cert_der);
  EXPECT_NE(std::find(info.dns_names.begin(), info.dns_names.end(), "canary.ap-south-1.ops.prod.aura.acm.aws.dev"),
            info.dns_names.end());
  EXPECT_EQ(*info.issuer_cn, "Amazon ECDSA 384 S28");
  // A precertificate and its log-leaf TBS give the same dedup key.
  LogEntry as_cert = entries[2];
  as_cert.entry_type = X509_ENTRY;
  EXPECT_EQ(compute_dedup_key(as_cert), compute_dedup_key(entries[2]));
}

TEST(X509, DecodeRealTile) {
  Bytes data = test_data("sycamore2026h2_data_000_first3.bin");
  Bytes hashes = test_data("sycamore2026h2_hash_0_000_first3.bin");
  auto entries = decode_tile(data, 0);
  ASSERT_EQ(entries.size(), 3u);
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(entries[i].index, i);
    EXPECT_EQ(entries[i].leaf_hash(), hashes.substr(i * 32, 32));
    parse_certificate(entries[i].cert_der);
  }
  EXPECT_THROW(decode_tile(data, 5), DecodeError);
}

TEST(X509, Truncated) {
  auto e = real_entries()[0];
  EXPECT_THROW(decode_entry(e.leaf_input.substr(0, e.leaf_input.size() - 3), "", 0), DecodeError);
  EXPECT_THROW(quick_names("\x30\x00"), DecodeError);
  EXPECT_THROW(parse_certificate("junk"), DecodeError);
}
