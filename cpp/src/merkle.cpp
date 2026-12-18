#include "ctwarden/merkle.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <memory>

namespace ctwarden {

Bytes leaf_hash(const Bytes& leaf) { return sha256(Bytes(1, '\0') + leaf); }

Bytes node_hash(const Bytes& left, const Bytes& right) { return sha256("\x01" + left + right); }

const Bytes& empty_root() {
  static const Bytes root = sha256("");
  return root;
}

// Recursive helper over [lo, hi).
static Bytes root_of(const std::vector<Bytes>& h, size_t lo, size_t hi) {
  size_t n = hi - lo;
  if (n == 1) return h[lo];
  size_t k = 1;
  while (k * 2 < n) k *= 2;  // largest power of two below n
  return node_hash(root_of(h, lo, lo + k), root_of(h, lo + k, hi));
}

Bytes merkle_root(const std::vector<Bytes>& leaf_hashes) {
  if (leaf_hashes.empty()) return empty_root();
  return root_of(leaf_hashes, 0, leaf_hashes.size());
}

CompactRange::CompactRange(uint64_t size, std::vector<Bytes> hashes) : size_(size), hashes_(std::move(hashes)) {
  if (hashes_.size() != static_cast<size_t>(__builtin_popcountll(size)))
    throw std::invalid_argument("compact range of size " + std::to_string(size) + " needs " +
                                std::to_string(__builtin_popcountll(size)) + " hashes");
}

CompactRange CompactRange::from_inclusion_proof(uint64_t tree_size, const Bytes& last_leaf_hash,
                                                const std::vector<Bytes>& audit_path) {
  if (tree_size < 1) throw std::invalid_argument("tree must have at least one leaf");
  CompactRange cr(tree_size - 1, std::vector<Bytes>(audit_path.rbegin(), audit_path.rend()));
  cr.append(last_leaf_hash);
  return cr;
}

void CompactRange::append(const Bytes& leaf) {
  Bytes h = leaf;
  uint64_t size = size_;
  while (size & 1) {
    h = node_hash(hashes_.back(), h);
    hashes_.pop_back();
    size >>= 1;
  }
  hashes_.push_back(std::move(h));
  size_++;
}

Bytes CompactRange::root() const {
  if (hashes_.empty()) return empty_root();
  Bytes h = hashes_.back();
  for (size_t i = hashes_.size() - 1; i-- > 0;) h = node_hash(hashes_[i], h);
  return h;
}

nlohmann::json CompactRange::to_json() const {
  nlohmann::json hashes = nlohmann::json::array();
  for (const auto& h : hashes_) hashes.push_back(to_hex(h));
  return {{"size", size_}, {"hashes", hashes}};
}

CompactRange CompactRange::from_json(const nlohmann::json& j) {
  std::vector<Bytes> hashes;
  for (const auto& h : j.at("hashes")) {
    auto b = from_hex(h.get<std::string>());
    if (!b) throw std::invalid_argument("bad hash in compact range");
    hashes.push_back(*b);
  }
  return CompactRange(j.at("size").get<uint64_t>(), std::move(hashes));
}

Bytes tree_head_signed_data(uint64_t timestamp, uint64_t tree_size, const Bytes& root_hash) {
  Bytes out;
  out.push_back(0);  // version v1
  out.push_back(1);  // signature_type tree_hash
  for (int i = 7; i >= 0; i--) out.push_back(static_cast<char>(timestamp >> (8 * i)));
  for (int i = 7; i >= 0; i--) out.push_back(static_cast<char>(tree_size >> (8 * i)));
  return out + root_hash;
}

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

// Load a public key from DER (SubjectPublicKeyInfo) or PEM.
static PkeyPtr load_key(const Bytes& key, bool pem) {
  if (pem) {
    BIO* bio = BIO_new_mem_buf(key.data(), static_cast<int>(key.size()));
    EVP_PKEY* k = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    return PkeyPtr(k, EVP_PKEY_free);
  }
  const unsigned char* p = reinterpret_cast<const unsigned char*>(key.data());
  return PkeyPtr(d2i_PUBKEY(nullptr, &p, static_cast<long>(key.size())), EVP_PKEY_free);
}

// Verify with a loaded key (RSA keys use PKCS #1 v1.5, the default).
static bool verify_with(EVP_PKEY* key, const Bytes& data, const Bytes& sig) {
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  bool ok = EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, key) == 1 &&
            EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char*>(sig.data()), sig.size(),
                             reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
  EVP_MD_CTX_free(ctx);
  return ok;
}

bool verify_sha256_signature(const Bytes& public_key, bool pem, const Bytes& data, const Bytes& signature) {
  PkeyPtr key = load_key(public_key, pem);
  return key && verify_with(key.get(), data, signature);
}

void verify_tree_head_signature(const Bytes& public_key_der, uint64_t timestamp, uint64_t tree_size,
                                const Bytes& root_hash, const Bytes& signature) {
  if (signature.size() < 4) throw SignatureError("digitally-signed struct too short");
  int hash_alg = static_cast<uint8_t>(signature[0]), sig_alg = static_cast<uint8_t>(signature[1]);
  size_t length = static_cast<uint8_t>(signature[2]) << 8 | static_cast<uint8_t>(signature[3]);
  Bytes sig = signature.substr(4);
  if (sig.size() != length) throw SignatureError("digitally-signed length does not match");
  if (hash_alg != 4) throw SignatureError("unsupported hash algorithm " + std::to_string(hash_alg));
  PkeyPtr key = load_key(public_key_der, false);
  if (!key) throw SignatureError("cannot load log key");
  int type = EVP_PKEY_base_id(key.get());
  if (!((sig_alg == 3 && type == EVP_PKEY_EC) || (sig_alg == 1 && type == EVP_PKEY_RSA)))
    throw SignatureError("signature algorithm " + std::to_string(sig_alg) + " does not match key type");
  if (!verify_with(key.get(), tree_head_signed_data(timestamp, tree_size, root_hash), sig))
    throw SignatureError("tree head signature does not verify");
}

}  // namespace ctwarden
