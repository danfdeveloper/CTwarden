// Merkle tree hashes, the compact range, and tree head signatures (RFC 6962).
#pragma once

#include <cstdint>
#include <stdexcept>
#include <vector>

#include <nlohmann/json.hpp>

#include "ctwarden/util.h"

namespace ctwarden {

// A tree head or checkpoint signature did not verify.
class SignatureError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Hash of one leaf: SHA-256(0x00 || leaf).
Bytes leaf_hash(const Bytes& leaf);

// Hash of an interior node: SHA-256(0x01 || left || right).
Bytes node_hash(const Bytes& left, const Bytes& right);

// The Merkle Tree Hash of a list of leaf hashes (RFC 6962 section 2.1).
Bytes merkle_root(const std::vector<Bytes>& leaf_hashes);

// SHA-256 of nothing: the root of an empty tree.
const Bytes& empty_root();

// The roots of the perfect subtrees that make up the tree [0, size): enough
// to append leaves and compute the whole tree's root without the tree.
class CompactRange {
 public:
  CompactRange() = default;

  // From its subtree roots, largest first; throws std::invalid_argument if
  // the number of hashes is not the number of set bits of size.
  CompactRange(uint64_t size, std::vector<Bytes> hashes);

  // From the inclusion proof of the tree's last leaf (its audit path lists
  // the subtree roots of [0, n-1), smallest first).
  static CompactRange from_inclusion_proof(uint64_t tree_size, const Bytes& last_leaf_hash,
                                           const std::vector<Bytes>& audit_path);

  // Add one leaf hash at index size().
  void append(const Bytes& leaf);

  // The Merkle Tree Hash of [0, size).
  Bytes root() const;

  uint64_t size() const { return size_; }
  const std::vector<Bytes>& hashes() const { return hashes_; }

  // {"size": n, "hashes": [hex, ...]}: the same form the Python library saves.
  nlohmann::json to_json() const;
  static CompactRange from_json(const nlohmann::json& j);

  bool operator==(const CompactRange& o) const { return size_ == o.size_ && hashes_ == o.hashes_; }

 private:
  uint64_t size_ = 0;
  std::vector<Bytes> hashes_;
};

// The TreeHeadSignature struct a log signs (RFC 6962 section 3.5).
Bytes tree_head_signed_data(uint64_t timestamp, uint64_t tree_size, const Bytes& root_hash);

// Check a log's DigitallySigned signature over a tree head with its DER
// SubjectPublicKeyInfo. Throws SignatureError if it does not verify.
void verify_tree_head_signature(const Bytes& public_key_der, uint64_t timestamp, uint64_t tree_size,
                                const Bytes& root_hash, const Bytes& signature);

// Verify an RSA PKCS #1 v1.5 or ECDSA signature with SHA-256 over data,
// with a PEM or DER public key. Returns false if it does not verify.
bool verify_sha256_signature(const Bytes& public_key, bool pem, const Bytes& data, const Bytes& signature);

}  // namespace ctwarden
