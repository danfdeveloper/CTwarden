#include <gtest/gtest.h>

#include "ctwarden/merkle.h"
#include "test_data.h"

using namespace ctwarden;

TEST(Merkle, CompactRangeMatchesDirectRoot) {
  std::vector<Bytes> leaves;
  CompactRange cr;
  EXPECT_EQ(cr.root(), empty_root());
  for (int i = 0; i < 300; i++) {
    leaves.push_back(leaf_hash(std::to_string(i)));
    cr.append(leaves.back());
    ASSERT_EQ(cr.root(), merkle_root(leaves)) << i;
  }
  EXPECT_EQ(CompactRange::from_json(cr.to_json()), cr);
  EXPECT_THROW(CompactRange(3, {}), std::invalid_argument);
}

TEST(Merkle, RealSthSignatureAndProof) {
  LogInfo log = test_log("Cloudflare Nimbus2026");
  auto sth = nlohmann::json::parse(test_data("nimbus2026_sth.json"));
  Bytes root = b64(sth["sha256_root_hash"]), sig = b64(sth["tree_head_signature"]);
  uint64_t ts = sth["timestamp"], size = sth["tree_size"];
  verify_tree_head_signature(log.key, ts, size, root, sig);
  EXPECT_THROW(verify_tree_head_signature(log.key, ts, size + 1, root, sig), SignatureError);
  auto eap = nlohmann::json::parse(test_data("nimbus2026_entry_and_proof.json"));
  std::vector<Bytes> path;
  for (const auto& h : eap["audit_path"]) path.push_back(b64(h));
  auto cr = CompactRange::from_inclusion_proof(size, leaf_hash(b64(eap["leaf_input"])), path);
  EXPECT_EQ(cr.root(), root);
}

TEST(LogList, RealListAndSignature) {
  Bytes data = test_data("log_list.json"), sig = test_data("log_list.sig");
  EXPECT_TRUE(LogList::verify_signature(data, sig));
  EXPECT_FALSE(LogList::verify_signature(data + " ", sig));
  LogInfo syc = test_log("Let's Encrypt Sycamore2026h2");
  EXPECT_EQ(syc.kind, STATIC);
  EXPECT_EQ(syc.url, "https://mon.sycamore.ct.letsencrypt.org/2026h2/");
  EXPECT_EQ(*syc.origin(), "log.sycamore.ct.letsencrypt.org/2026h2");
  LogList list;
  list.parse(data);
  EXPECT_GT(list.logs().size(), 10u);
}
