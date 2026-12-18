#include <gtest/gtest.h>

#include "ctwarden/util.h"

using namespace ctwarden;

TEST(Util, HexAndBase64) {
  EXPECT_EQ(to_hex("\x01\xab"), "01ab");
  EXPECT_EQ(*from_hex("01AB"), "\x01\xab");
  EXPECT_FALSE(from_hex("0g"));
  for (std::string s : {"", "a", "ab", "abc", "abcd"}) EXPECT_EQ(*base64_decode(base64_encode(s), true), s);
  EXPECT_EQ(base64_encode("abc"), "YWJj");
  EXPECT_FALSE(base64_decode("YW J j", true));
  EXPECT_EQ(*base64_decode("YW J j"), "abc");
}

TEST(Util, Utf8) {
  EXPECT_EQ(utf8_encode(utf8_decode("b\xc3\xbc" "cher")), "b\xc3\xbc" "cher");
  EXPECT_EQ(utf8_decode("a\xff" "b"), (std::u32string{U'a', 0xFFFD, U'b'}));
  EXPECT_EQ(utf8_decode("\xe2\x82"), (std::u32string{0xFFFD}));
}

TEST(Util, Times) {
  EXPECT_EQ(iso_time(0), "1970-01-01T00:00:00+00:00");
  EXPECT_EQ(iso_time(1500000), "1970-01-01T00:00:01.500000+00:00");
}

TEST(Util, TlsReader) {
  Bytes d("\x00\x02hi\x01", 5);
  TlsReader r(d);
  EXPECT_EQ(r.vector(2), "hi");
  EXPECT_EQ(r.uint(1), 1u);
  EXPECT_TRUE(r.done());
  EXPECT_THROW(r.uint(1), DecodeError);
}
