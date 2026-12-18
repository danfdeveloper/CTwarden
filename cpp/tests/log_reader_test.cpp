#include <gtest/gtest.h>

#include <atomic>

#include "ctwarden/log_reader.h"
#include "test_data.h"

using namespace ctwarden;

TEST(LogReader, TilePaths) {
  EXPECT_EQ(tile_index_path(1234067), "x001/x234/067");
  EXPECT_EQ(tile_path("0", 1234067), "tile/0/x001/x234/067");
  EXPECT_EQ(tile_path("data", 3, 17), "tile/data/003.p/17");
}

TEST(LogReader, RealCheckpoint) {
  LogInfo syc = test_log("Let's Encrypt Sycamore2026h2");
  std::string text = test_data("sycamore2026h2_checkpoint.txt");
  TreeHead th = parse_checkpoint(text, *syc.origin(), syc.log_id);
  EXPECT_EQ(th.tree_size, 1138622016u);
  verify_tree_head_signature(syc.key, th.timestamp, th.tree_size, th.root_hash, th.signature);
  EXPECT_THROW(parse_checkpoint(text, "other.example/log", syc.log_id), LogError);
  EXPECT_THROW(parse_checkpoint(text, *syc.origin(), Bytes(32, '\0')), LogError);
}

TEST(LogReader, PrefetchKeepsOrderAndStops) {
  std::vector<int> keys;
  for (int i = 0; i < 50; i++) keys.push_back(i);
  std::vector<int> seen;
  prefetch<int, int>(keys, 4, [](const int& k) { return k * 2; },
                     [&](int& v) {
                       seen.push_back(v);
                       return seen.size() < 20;
                     });
  ASSERT_EQ(seen.size(), 20u);
  for (int i = 0; i < 20; i++) EXPECT_EQ(seen[i], i * 2);
  EXPECT_THROW((prefetch<int, int>(keys, 4,
                                   [](const int& k) -> int {
                                     if (k == 7) throw LogError("boom");
                                     return k;
                                   },
                                   [](int&) { return true; })),
               LogError);
}
