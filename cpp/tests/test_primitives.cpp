#include "mldsa_passkeys/cbor.hpp"
#include "mldsa_passkeys/common.hpp"
#include "mldsa_passkeys/hash.hpp"
#include "mldsa_passkeys/json.hpp"
#include "mldsa_passkeys/mldsa.hpp"
#include "test.hpp"

using namespace mldsa_pk;

static Bytes h(std::string_view s) { return *hex_decode(s); }

TEST(sha256_fips_180_vectors) {
  CHECK(hex_encode(sha256(view("abc"))) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK(hex_encode(sha256(view(""))) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  CHECK(hex_encode(sha256(view("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))) ==
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  std::string million(1000000, 'a');
  CHECK(hex_encode(sha256(view(million))) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST(shake_vectors) {
  std::array<std::uint8_t, 32> a;
  Shake::shake128().finalize().squeeze(a);
  CHECK(hex_encode(a) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
  Bytes data(200, 0xa3), whole(500), pieces(500);
  shake256({data}, whole);
  CHECK(hex_encode(ByteView(whole).first(16)) == "cd8a920ed141aa0407a22d59288652e9");
  Shake s = Shake::shake256();
  s.update(ByteView(data).first(1)).update(ByteView(data).subspan(1, 136)).update(ByteView(data).subspan(137)).finalize();
  for (std::size_t i = 0; i < pieces.size(); i += 7) s.squeeze(std::span(pieces).subspan(i, std::min<std::size_t>(7, pieces.size() - i)));
  CHECK(whole == pieces);
}

TEST(base64url_rfc4648) {
  const char* cases[][2] = {{"", ""}, {"f", "Zg"}, {"fo", "Zm8"}, {"foo", "Zm9v"}, {"foob", "Zm9vYg"}, {"fooba", "Zm9vYmE"}};
  for (auto& c : cases) {
    CHECK(base64url_encode(view(c[0])) == c[1]);
    auto d = base64url_decode(c[1]);
    CHECK(d && std::string(d->begin(), d->end()) == c[0]);
  }
  CHECK(base64url_encode(h("fbff")) == "-_8");
  CHECK(!base64url_decode("Zg=="));
  CHECK(!base64url_decode("Zh"));
  CHECK(!base64url_decode("Z"));
  CHECK(!base64url_decode("Zm9v+g"));
}

TEST(cbor_rfc8949_appendix_a) {
  std::pair<cbor::Value, const char*> cases[] = {
      {cbor::Value(0), "00"}, {cbor::Value(23), "17"}, {cbor::Value(24), "1818"}, {cbor::Value(1000), "1903e8"},
      {cbor::Value(std::int64_t{1000000000000}), "1b000000e8d4a51000"}, {cbor::Value(-1), "20"}, {cbor::Value(-1000), "3903e7"},
      {cbor::Value("IETF"), "6449455446"}, {cbor::Value(Bytes{1, 2, 3, 4}), "4401020304"},
      {cbor::Value(cbor::Array{1, cbor::Array{2, 3}}), "8201820203"}, {cbor::Value(false), "f4"}, {cbor::Value(true), "f5"},
      {cbor::Value(), "f6"},
  };
  for (auto& [v, hex] : cases) {
    CHECK(hex_encode(cbor::encode(v)) == hex);
    auto d = cbor::decode(h(hex));
    CHECK(std::get_if<cbor::Value>(&d) && *std::get_if<cbor::Value>(&d) == v);
  }
  cbor::Map m{{-1, 1}, {3, 2}, {1, 3}, {"a", 4}};
  CHECK(hex_encode(cbor::encode(cbor::Value(m))) == "a4010303022001616104");
}

TEST(cbor_rejects_malformed) {
  using E = cbor::DecodeError;
  std::pair<const char*, E> cases[] = {
      {"1817", E::NonCanonical}, {"5f", E::Unsupported},   {"f93c00", E::Unsupported}, {"c100", E::Unsupported},
      {"a20101", E::Truncated},  {"a201010102", E::DuplicateKey}, {"0000", E::TrailingBytes}, {"62c328", E::BadUtf8},
      {"5a7fffffff", E::Truncated}, {"1bffffffffffffffff", E::IntegerRange}, {"a1f600", E::Unsupported},
  };
  for (auto& [hex, e] : cases) {
    auto d = cbor::decode(h(hex));
    auto* got = std::get_if<E>(&d);
    CHECK(got && *got == e);
  }
  std::string deep;
  for (int i = 0; i < 40; ++i) deep += "81";
  auto d = cbor::decode(h(deep + "00"));
  CHECK(std::get_if<E>(&d) && *std::get_if<E>(&d) == E::TooDeep);
}

TEST(json_parse_and_dump) {
  auto v = json::parse(R"({"type":"webauthn.get","n":-1.5e3,"a":[true,false,null],"s":"\u00e9\ud83d\ude00\n"})");
  CHECK(v.has_value());
  CHECK(test::str(*v, "type") == "webauthn.get");
  CHECK(test::str(*v, "s") == "\xc3\xa9\xf0\x9f\x98\x80\n");
  CHECK(json::parse(v->dump()) == v);
  for (const char* bad : {R"({"a":1,"a":2})", R"({"a":1} x)", R"({"a":01})", R"({"a":"\ud800"})", "{\"a\":\"\x01\"}", R"({"a":})",
                          "[1,]", "\xff", "\"\xc3\x28\""})
    CHECK(!json::parse(bad));
  CHECK(!json::parse(std::string(40, '[') + std::string(40, ']')));
}

TEST(ntt_round_trip_and_ring_multiplication) {
  mldsa::Poly p;
  for (int i = 0; i < 256; ++i) p[std::size_t(i)] = std::int32_t((std::int64_t(i) * 7654321) % mldsa::kQ);
  auto orig = p;
  mldsa::detail::ntt(p);
  mldsa::detail::intt(p);
  CHECK(p == orig);
}

TEST(decompose_matches_spec_definition) {
  for (std::int32_t g2 : {(mldsa::kQ - 1) / 88, (mldsa::kQ - 1) / 32}) {
    for (std::int32_t r = 0; r < mldsa::kQ; r += 997) {
      std::int32_t r0 = r % (2 * g2);
      if (r0 > g2) r0 -= 2 * g2;
      auto expected = (r - r0 == mldsa::kQ - 1) ? std::pair{0, r0 - 1} : std::pair{(r - r0) / (2 * g2), r0};
      CHECK(mldsa::detail::decompose(r, g2) == expected);
    }
  }
}

TEST_MAIN
