#include <algorithm>

#include "mldsa_passkeys/cose.hpp"
#include "mldsa_passkeys/mldsa.hpp"
#include "test.hpp"

using namespace mldsa_pk;

static const mldsa::Params& params(const std::string& alg) {
  return alg == "ML-DSA-44" ? mldsa::kMlDsa44 : alg == "ML-DSA-65" ? mldsa::kMlDsa65 : mldsa::kMlDsa87;
}
static Bytes hx(const json::Value& v, const char* k) { return *hex_decode(test::str(v, k)); }
static std::array<std::uint8_t, 32> seed32(const Bytes& b) {
  std::array<std::uint8_t, 32> s;
  std::copy_n(b.begin(), 32, s.begin());
  return s;
}

TEST(sizes_match_fips_204) {
  CHECK(mldsa::kMlDsa44.public_key_bytes() == 1312 && mldsa::kMlDsa44.signature_bytes() == 2420 && mldsa::kMlDsa44.secret_key_bytes() == 2560);
  CHECK(mldsa::kMlDsa65.public_key_bytes() == 1952 && mldsa::kMlDsa65.signature_bytes() == 3309 && mldsa::kMlDsa65.secret_key_bytes() == 4032);
  CHECK(mldsa::kMlDsa87.public_key_bytes() == 2592 && mldsa::kMlDsa87.signature_bytes() == 4627 && mldsa::kMlDsa87.secret_key_bytes() == 4896);
}

TEST(rfc9964_zero_seed_keygen_and_signatures) {
  auto v = test::load("rfc9964.json");
  int n = 0;
  for (const char* kind : {"jose", "cose"}) {
    for (const auto& vec : *v.get(kind)->as_array()) {
      const auto& p = params(test::str(vec, "alg"));
      auto [sk, pk] = mldsa::keygen(p, seed32(hx(vec, "seed")));
      CHECK(pk == hx(vec, "publicKey"));
      Bytes msg = hx(vec, "toBeSigned"), sig = hx(vec, "signature");
      CHECK(mldsa::verify(p, pk, msg, {}, sig));
      Bytes bad = sig;
      bad[100] ^= 1;
      CHECK(!mldsa::verify(p, pk, msg, {}, bad));
      bad = sig;
      bad.back() ^= 1;  // hint section
      CHECK(!mldsa::verify(p, pk, msg, {}, bad));
      Bytes bad_msg = msg;
      bad_msg[0] ^= 1;
      CHECK(!mldsa::verify(p, pk, bad_msg, {}, sig));
      ++n;
    }
  }
  CHECK(n == 6);
}

TEST(rfc9964_cose_keys_and_thumbprints) {
  auto v = test::load("rfc9964.json");
  for (const auto& vec : *v.get("cose")->as_array()) {
    Alg alg = *alg_from_name(test::str(vec, "alg"));
    auto d = cbor::decode(hx(vec, "coseKey"));
    auto* key = std::get_if<cbor::Value>(&d);
    CHECK(key != nullptr);
    if (!key) continue;
    auto parsed = CredentialPublicKey::from_cose(*key);
    CHECK(std::get_if<CoseKeyError>(&parsed) && *std::get_if<CoseKeyError>(&parsed) == CoseKeyError::PrivateKeyMaterial);
    CredentialPublicKey pub{alg, hx(vec, "publicKey")};
    auto tp = pub.thumbprint();
    CHECK(key->get(2) && *key->get(2) == cbor::Value(Bytes(tp.begin(), tp.end())));
  }
}

TEST(deterministic_signatures_match_every_generator) {
  int n = 0;
  for (const auto& file : test::list_dir("interop")) {
    auto f = test::load("interop/" + file);
    for (const auto& vec : *f.get("deterministic")->as_array()) {
      const auto& p = params(test::str(vec, "alg"));
      auto [sk, pk] = mldsa::keygen(p, seed32(hx(vec, "seed")));
      CHECK(pk == hx(vec, "publicKey"));
      auto sig = sk.sign(hx(vec, "message"), {}, {});
      CHECK(sig && *sig == hx(vec, "signature"));
      ++n;
    }
  }
  CHECK(n >= 6);
}

TEST(round_trip_with_context) {
  for (const auto* p : {&mldsa::kMlDsa44, &mldsa::kMlDsa65, &mldsa::kMlDsa87}) {
    std::array<std::uint8_t, 32> seed{};
    seed.fill(7);
    auto [sk, pk] = mldsa::keygen(*p, seed);
    std::array<std::uint8_t, 32> rnd{};
    rnd.fill(1);
    auto sig = sk.sign(view("hello"), view("ctx"), rnd);
    CHECK(sig && mldsa::verify(*p, pk, view("hello"), view("ctx"), *sig));
    CHECK(sig && !mldsa::verify(*p, pk, view("hello"), {}, *sig));
    CHECK(!sk.sign(view("m"), Bytes(256), rnd));
  }
}

TEST_MAIN
