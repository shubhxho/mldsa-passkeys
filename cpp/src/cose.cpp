#include "mldsa_passkeys/cose.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include <cstdlib>
#include <memory>

#include "mldsa_passkeys/hash.hpp"

namespace mldsa_pk {

std::int64_t cose_id(Alg a) noexcept {
  switch (a) {
    case Alg::Es256: return -7;
    case Alg::MlDsa44: return -48;
    case Alg::MlDsa65: return -49;
    case Alg::MlDsa87: return -50;
  }
  return 0;
}

std::optional<Alg> alg_from_cose_id(std::int64_t id) noexcept {
  for (Alg a : kAllAlgs)
    if (cose_id(a) == id) return a;
  return std::nullopt;
}

const char* alg_name(Alg a) noexcept {
  switch (a) {
    case Alg::Es256: return "ES256";
    case Alg::MlDsa44: return "ML-DSA-44";
    case Alg::MlDsa65: return "ML-DSA-65";
    case Alg::MlDsa87: return "ML-DSA-87";
  }
  return "";
}

std::optional<Alg> alg_from_name(std::string_view name) noexcept {
  for (Alg a : kAllAlgs)
    if (name == alg_name(a)) return a;
  return std::nullopt;
}

const mldsa::Params* ml_dsa_params(Alg a) noexcept {
  switch (a) {
    case Alg::MlDsa44: return &mldsa::kMlDsa44;
    case Alg::MlDsa65: return &mldsa::kMlDsa65;
    case Alg::MlDsa87: return &mldsa::kMlDsa87;
    case Alg::Es256: return nullptr;
  }
  return nullptr;
}

namespace {
constexpr std::int64_t kKtyEc2 = 2, kKtyAkp = 7, kCrvP256 = 1;

// ---- OpenSSL plumbing for ES256 -------------------------------------------------------

struct PkeyFree { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct CtxFree { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };
struct MdCtxFree { void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); } };
struct BldFree { void operator()(OSSL_PARAM_BLD* p) const { OSSL_PARAM_BLD_free(p); } };
struct ParamFree { void operator()(OSSL_PARAM* p) const { OSSL_PARAM_free(p); } };
struct BnFree { void operator()(BIGNUM* p) const { BN_clear_free(p); } };
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;

// Build an EC P-256 EVP_PKEY from an uncompressed point and optionally a private scalar.
// OpenSSL checks that the point is on the curve.
Pkey p256_key(ByteView pub, const std::uint8_t* priv) {
  if (pub.size() != 65 || pub[0] != 4) return nullptr;
  std::unique_ptr<OSSL_PARAM_BLD, BldFree> bld(OSSL_PARAM_BLD_new());
  std::unique_ptr<BIGNUM, BnFree> d(priv ? BN_bin2bn(priv, 32, nullptr) : nullptr);
  if (!bld || !OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) ||
      !OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size()) ||
      (d && !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, d.get())))
    return nullptr;
  std::unique_ptr<OSSL_PARAM, ParamFree> params(OSSL_PARAM_BLD_to_param(bld.get()));
  std::unique_ptr<EVP_PKEY_CTX, CtxFree> ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  EVP_PKEY* raw = nullptr;
  if (!params || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
      EVP_PKEY_fromdata(ctx.get(), &raw, d ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params.get()) != 1)
    return nullptr;
  Pkey key(raw);
  std::unique_ptr<EVP_PKEY_CTX, CtxFree> check(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr));
  if (!check || EVP_PKEY_public_check(check.get()) != 1) return nullptr;
  return key;
}

bool es256_verify(ByteView pub, ByteView msg, ByteView sig) {
  Pkey key = p256_key(pub, nullptr);
  std::unique_ptr<EVP_MD_CTX, MdCtxFree> md(EVP_MD_CTX_new());
  if (!key || !md || EVP_DigestVerifyInit(md.get(), nullptr, EVP_sha256(), nullptr, key.get()) != 1) return false;
  return EVP_DigestVerify(md.get(), sig.data(), sig.size(), msg.data(), msg.size()) == 1;
}

// Derive the uncompressed public point d·G, or nullopt if d is not in [1, n-1].
// (OpenSSL does not fill in the public key when a private-only EC key is imported.)
std::optional<Bytes> es256_public(const std::array<std::uint8_t, 32>& secret) {
  struct GroupFree { void operator()(EC_GROUP* g) const { EC_GROUP_free(g); } };
  struct PointFree { void operator()(EC_POINT* q) const { EC_POINT_free(q); } };
  struct BnCtxFree { void operator()(BN_CTX* c) const { BN_CTX_free(c); } };
  std::unique_ptr<BIGNUM, BnFree> d(BN_secure_new());
  std::unique_ptr<EC_GROUP, GroupFree> group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
  std::unique_ptr<BN_CTX, BnCtxFree> bn_ctx(BN_CTX_secure_new());
  if (!d || !group || !bn_ctx || !BN_bin2bn(secret.data(), 32, d.get())) return std::nullopt;
  if (BN_is_zero(d.get()) || BN_cmp(d.get(), EC_GROUP_get0_order(group.get())) >= 0) return std::nullopt;
  BN_set_flags(d.get(), BN_FLG_CONSTTIME);
  std::unique_ptr<EC_POINT, PointFree> q(EC_POINT_new(group.get()));
  if (!q || EC_POINT_mul(group.get(), q.get(), d.get(), nullptr, nullptr, bn_ctx.get()) != 1) return std::nullopt;
  Bytes pub(65);
  if (EC_POINT_point2oct(group.get(), q.get(), POINT_CONVERSION_UNCOMPRESSED, pub.data(), pub.size(), bn_ctx.get()) != 65)
    return std::nullopt;
  return pub;
}
}  // namespace

Bytes CredentialPublicKey::to_cose() const {
  cbor::Map m;
  m.emplace_back(1, alg == Alg::Es256 ? kKtyEc2 : kKtyAkp);
  m.emplace_back(3, cose_id(alg));
  if (alg == Alg::Es256) {
    m.emplace_back(-1, kCrvP256);
    m.emplace_back(-2, Bytes(public_key.begin() + 1, public_key.begin() + 33));
    m.emplace_back(-3, Bytes(public_key.begin() + 33, public_key.end()));
  } else {
    m.emplace_back(-1, public_key);
  }
  return cbor::encode(cbor::Value(std::move(m)));
}

std::variant<CredentialPublicKey, CoseKeyError> CredentialPublicKey::from_cose(const cbor::Value& v) {
  if (!v.as_map()) return CoseKeyError::NotAMap;
  const cbor::Value* a = v.get(3);
  if (!a || !a->as_int()) return CoseKeyError::UnsupportedAlg;
  auto alg = alg_from_cose_id(*a->as_int());
  if (!alg) return CoseKeyError::UnsupportedAlg;
  const cbor::Value* kty = v.get(1);
  auto bytes = [&](int label) -> const Bytes* {
    const cbor::Value* b = v.get(label);
    return b ? b->as_bytes() : nullptr;
  };
  if (const mldsa::Params* p = ml_dsa_params(*alg)) {
    if (!kty || *kty != cbor::Value(kKtyAkp)) return CoseKeyError::WrongKeyType;
    if (v.get(-2)) return CoseKeyError::PrivateKeyMaterial;
    const Bytes* pub = bytes(-1);
    if (!pub) return CoseKeyError::MissingParameter;
    if (pub->size() != p->public_key_bytes()) return CoseKeyError::BadKeyLength;
    return CredentialPublicKey{*alg, *pub};
  }
  const cbor::Value* crv = v.get(-1);
  if (!kty || *kty != cbor::Value(kKtyEc2) || !crv || *crv != cbor::Value(kCrvP256)) return CoseKeyError::WrongKeyType;
  if (v.get(-4)) return CoseKeyError::PrivateKeyMaterial;
  const Bytes *x = bytes(-2), *y = bytes(-3);
  if (!x || !y) return CoseKeyError::MissingParameter;
  if (x->size() != 32 || y->size() != 32) return CoseKeyError::BadKeyLength;
  Bytes pub{4};
  pub.insert(pub.end(), x->begin(), x->end());
  pub.insert(pub.end(), y->begin(), y->end());
  if (!p256_key(pub, nullptr)) return CoseKeyError::InvalidPoint;
  return CredentialPublicKey{*alg, std::move(pub)};
}

std::array<std::uint8_t, 32> CredentialPublicKey::thumbprint() const {
  if (alg != Alg::Es256) return sha256(to_cose());
  cbor::Map m;
  m.emplace_back(1, kKtyEc2);
  m.emplace_back(-1, kCrvP256);
  m.emplace_back(-2, Bytes(public_key.begin() + 1, public_key.begin() + 33));
  m.emplace_back(-3, Bytes(public_key.begin() + 33, public_key.end()));
  return sha256(cbor::encode(cbor::Value(std::move(m))));
}

bool verify_signature(Alg alg, ByteView public_key, ByteView msg, ByteView sig) {
  if (const mldsa::Params* p = ml_dsa_params(alg)) return mldsa::verify(*p, public_key, msg, {}, sig);
  return es256_verify(public_key, msg, sig);
}

std::optional<PrivateKey> PrivateKey::from_secret(Alg alg, const std::array<std::uint8_t, 32>& secret) {
  if (const mldsa::Params* p = ml_dsa_params(alg)) return PrivateKey(alg, secret, mldsa::keygen(*p, secret).second);
  auto pub = es256_public(secret);
  if (!pub) return std::nullopt;
  return PrivateKey(alg, secret, std::move(*pub));
}

PrivateKey PrivateKey::generate(Alg alg) {
  // A random 32-byte string is a valid P-256 scalar except with probability ~2^-32.
  for (int attempt = 0; attempt < 64; ++attempt) {
    std::array<std::uint8_t, 32> s;
    random_bytes(s);
    auto k = from_secret(alg, s);
    secure_zero(s.data(), s.size());
    if (k) return std::move(*k);
  }
  std::abort();  // the RNG or OpenSSL is broken
}

Bytes PrivateKey::sign(ByteView msg) const {
  if (const mldsa::Params* p = ml_dsa_params(alg_)) {
    std::array<std::uint8_t, 32> rnd;
    random_bytes(rnd);
    return *mldsa::keygen(*p, secret_).first.sign(msg, {}, rnd);
  }
  Pkey key = p256_key(public_key_, secret_.data());
  std::unique_ptr<EVP_MD_CTX, MdCtxFree> md(EVP_MD_CTX_new());
  std::size_t len = 0;
  if (!key || !md || EVP_DigestSignInit(md.get(), nullptr, EVP_sha256(), nullptr, key.get()) != 1 ||
      EVP_DigestSign(md.get(), nullptr, &len, msg.data(), msg.size()) != 1)
    return {};
  Bytes sig(len);
  if (EVP_DigestSign(md.get(), sig.data(), &len, msg.data(), msg.size()) != 1) return {};
  sig.resize(len);
  return sig;
}

}  // namespace mldsa_pk
