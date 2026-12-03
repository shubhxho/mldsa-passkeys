#include "mldsa_passkeys/hash.hpp"
#include "mldsa_passkeys/webauthn.hpp"
#include "test.hpp"

using namespace mldsa_pk;

namespace {
const std::string kRp = "example.com", kOrigin = "https://example.com";
const Bytes kUser{'u', 's', 'e', 'r'};
const Bytes kChallenge(32, 7);

Expectations exp(ByteView challenge = kChallenge) { return Expectations{challenge, {kOrigin}, kRp, true}; }

RegistrationResponse reg(SoftwareAuthenticator& a, Alg alg, bool uv_required = true) {
  return std::get<RegistrationResponse>(a.create(CreationOptions{kRp, kUser, kChallenge, {alg}, {}, uv_required}, kOrigin));
}

StoredCredential enrol(SoftwareAuthenticator& a, Alg alg) {
  Alg allowed[] = {alg};
  return verify_registration(reg(a, alg), exp(), allowed).value().credential;
}

AuthenticationResponse assertion(SoftwareAuthenticator& a, std::vector<Bytes> allow = {}) {
  return std::get<AuthenticationResponse>(a.get(RequestOptions{kRp, kChallenge, std::move(allow), true}, kOrigin));
}

cbor::Value dec(ByteView b) { return std::get<cbor::Value>(cbor::decode(b)); }

template <class T>
std::optional<ErrorCode> code(const Result<T>& r) {
  return r ? std::nullopt : std::optional(r.error().code);
}

Bytes rewrite(const Bytes& cdj, const std::string& key, json::Value val) {
  auto v = *json::parse(std::string(cdj.begin(), cdj.end()));
  auto o = *v.as_object();
  bool found = false;
  for (auto& [k, x] : o)
    if (k == key) x = val, found = true;
  if (!found) o.emplace_back(key, val);
  std::string s = json::Value(o).dump();
  return Bytes(s.begin(), s.end());
}
}  // namespace

TEST(every_algorithm_registers_and_signs_in) {
  for (Alg alg : kAllAlgs) {
    SoftwareAuthenticator a;
    auto cred = enrol(a, alg);
    CHECK(cred.alg == alg);
    auto r = assertion(a);
    if (auto* p = ml_dsa_params(alg)) CHECK(r.signature.size() == p->signature_bytes());
    auto v = verify_authentication(r, cred, exp(), ByteView(kUser));
    CHECK(v && v.value().new_sign_count == 1 && v.value().user_verified);
  }
}

TEST(es256_key_derivation_rfc6979_a25) {
  std::array<std::uint8_t, 32> d;
  auto raw = *hex_decode("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
  std::copy(raw.begin(), raw.end(), d.begin());
  auto k = PrivateKey::from_secret(Alg::Es256, d);
  CHECK(k && hex_encode(k->public_key()) ==
                 "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
                 "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
  CHECK(k && verify_signature(Alg::Es256, k->public_key(), view("sample"), k->sign(view("sample"))));
  std::array<std::uint8_t, 32> zero{}, big;
  big.fill(0xff);
  CHECK(!PrivateKey::from_secret(Alg::Es256, zero));
  CHECK(!PrivateKey::from_secret(Alg::Es256, big));
}

TEST(packed_self_attestation) {
  SoftwareAuthenticator a;
  a.attestation = AttestationFormat::PackedSelf;
  Alg allowed[] = {Alg::MlDsa87};
  auto v = verify_registration(reg(a, Alg::MlDsa87), exp(), allowed);
  CHECK(v && v.value().attestation == AttestationFormat::PackedSelf);
}

TEST(json_round_trip) {
  SoftwareAuthenticator a;
  auto r = reg(a, Alg::MlDsa44);
  auto r2 = RegistrationResponse::from_json(*json::parse(r.to_json().dump()));
  CHECK(r2 && r2.value().attestation_object == r.attestation_object && r2.value().id == r.id);
  auto s = assertion(a);
  auto s2 = AuthenticationResponse::from_json(*json::parse(s.to_json().dump()));
  CHECK(s2 && s2.value().signature == s.signature && s2.value().user_handle == s.user_handle);
}

TEST(registration_rejections) {
  SoftwareAuthenticator a;
  auto r = reg(a, Alg::MlDsa44);
  Alg allowed[] = {Alg::MlDsa44}, other[] = {Alg::MlDsa87};
  CHECK(verify_registration(r, exp(), allowed));
  Bytes zero(32, 0);
  CHECK(code(verify_registration(r, exp(zero), allowed)) == ErrorCode::Challenge);
  CHECK(code(verify_registration(r, exp(), other)) == ErrorCode::Algorithm);
  auto e = exp();
  e.rp_id = "other.com";
  CHECK(code(verify_registration(r, e, allowed)) == ErrorCode::RpId);

  auto with = [&](const char* k, json::Value v) {
    RegistrationResponse x = r;
    x.client_data_json = rewrite(r.client_data_json, k, std::move(v));
    return verify_registration(x, exp(), allowed);
  };
  CHECK(code(with("origin", "https://evil.example")) == ErrorCode::Origin);
  CHECK(code(with("type", "webauthn.get")) == ErrorCode::ClientData);
  CHECK(code(with("crossOrigin", true)) == ErrorCode::CrossOrigin);

  RegistrationResponse wrong_id = r;
  wrong_id.raw_id = Bytes(16, 1);
  wrong_id.id = base64url_encode(wrong_id.raw_id);
  CHECK(code(verify_registration(wrong_id, exp(), allowed)) == ErrorCode::CredentialId);

  // Edit the attestation object.
  auto att = dec(r.attestation_object);
  auto edited = [&](const char* key, cbor::Value val) {
    cbor::Map m = *att.as_map();
    for (auto& [k, x] : m)
      if (k == cbor::Value(key)) x = val;
    RegistrationResponse x = r;
    x.attestation_object = cbor::encode(cbor::Value(m));
    return verify_registration(x, exp(), allowed);
  };
  CHECK(code(edited("fmt", "tpm")) == ErrorCode::Attestation);
  CHECK(code(edited("attStmt", cbor::Map{{"sig", Bytes(4)}})) == ErrorCode::Attestation);
  Bytes auth_data = *att.get("authData")->as_bytes();
  Bytes trailing = auth_data;
  trailing.push_back(0);
  CHECK(code(edited("authData", trailing)) == ErrorCode::BadEncoding);

  auto parsed = AuthenticatorData::parse(auth_data);
  const Bytes& key_bytes = parsed.value().attested->public_key_bytes;
  Bytes prefix(auth_data.begin(), auth_data.end() - std::ptrdiff_t(key_bytes.size()));
  std::pair<int, cbor::Value> edits[] = {{-2, Bytes(32)}, {1, 2}, {-1, Bytes(1311)}};
  for (auto& [label, val] : edits) {
    cbor::Map k = *dec(key_bytes).as_map();
    bool found = false;
    for (auto& [l, x] : k)
      if (l == cbor::Value(label)) x = val, found = true;
    if (!found) k.emplace_back(label, val);
    Bytes ad = prefix;
    Bytes kb = cbor::encode(cbor::Value(k));
    ad.insert(ad.end(), kb.begin(), kb.end());
    CHECK(code(edited("authData", ad)) == ErrorCode::Algorithm);
  }

  SoftwareAuthenticator no_uv;
  no_uv.user_verification = false;
  auto r2 = reg(no_uv, Alg::MlDsa44, false);
  CHECK(code(verify_registration(r2, exp(), allowed)) == ErrorCode::UserVerification);
  auto relaxed = exp();
  relaxed.require_user_verification = false;
  CHECK(verify_registration(r2, relaxed, allowed));
}

TEST(authentication_rejections) {
  SoftwareAuthenticator a;
  auto cred = enrol(a, Alg::MlDsa65);
  auto r = assertion(a);
  auto v = [&](const AuthenticationResponse& x) { return verify_authentication(x, cred, exp(), ByteView(kUser)); };
  CHECK(v(r));

  auto bad = r;
  bad.signature[10] ^= 0x80;
  CHECK(code(v(bad)) == ErrorCode::Signature);
  bad = r;
  bad.signature.pop_back();
  CHECK(code(v(bad)) == ErrorCode::Signature);
  bad = r;
  bad.authenticator_data[36]++;
  CHECK(code(v(bad)) == ErrorCode::Signature);

  Bytes other_challenge(32, 1);
  CHECK(code(verify_authentication(r, cred, exp(other_challenge))) == ErrorCode::Challenge);
  auto e = exp();
  e.rp_id = "example.org";
  CHECK(code(verify_authentication(r, cred, e)) == ErrorCode::RpId);
  Bytes someone{'x'};
  CHECK(code(verify_authentication(r, cred, exp(), ByteView(someone))) == ErrorCode::UserHandle);

  auto with = [&](const char* k, json::Value val) {
    auto x = r;
    x.client_data_json = rewrite(r.client_data_json, k, std::move(val));
    return v(x);
  };
  CHECK(code(with("origin", "https://evil.example")) == ErrorCode::Origin);
  CHECK(code(with("type", "webauthn.create")) == ErrorCode::ClientData);

  auto seen = cred;
  seen.sign_count = 1;
  CHECK(code(verify_authentication(r, seen, exp())) == ErrorCode::SignCount);

  SoftwareAuthenticator b;
  enrol(b, Alg::MlDsa65);
  auto forged = assertion(b);
  forged.id = r.id;
  forged.raw_id = r.raw_id;
  CHECK(code(v(forged)) == ErrorCode::Signature);

  // UP cleared but correctly signed.
  auto no_up = r;
  no_up.authenticator_data[32] &= std::uint8_t(~kFlagUP);
  Bytes msg = no_up.authenticator_data;
  auto hsh = sha256(no_up.client_data_json);
  msg.insert(msg.end(), hsh.begin(), hsh.end());
  no_up.signature = a.credentials[0].key.sign(msg);
  CHECK(code(v(no_up)) == ErrorCode::UserPresence);
}

TEST(zero_counter_is_allowed) {
  SoftwareAuthenticator a;
  a.counter = false;
  auto cred = enrol(a, Alg::MlDsa44);
  auto v = verify_authentication(assertion(a), cred, exp());
  CHECK(v && v.value().new_sign_count == 0);
}

TEST(hybrid_needs_both) {
  SoftwareAuthenticator a;
  auto c1 = enrol(a, Alg::Es256);
  auto c2 = enrol(a, Alg::MlDsa65);
  auto a1 = assertion(a, {c1.id});
  auto a2 = assertion(a, {c2.id});
  CHECK(verify_hybrid(a1, c1, a2, c2, exp()));
  CHECK(code(verify_hybrid(a1, c1, a1, c1, exp())) == ErrorCode::Hybrid);
  a2.signature[0] ^= 1;
  CHECK(code(verify_hybrid(a1, c1, a2, c2, exp())) == ErrorCode::Signature);
}

TEST(authenticator_acts_like_a_browser) {
  CHECK(rp_id_valid_for("example.com", "https://example.com"));
  CHECK(rp_id_valid_for("example.com", "https://login.example.com:8443"));
  CHECK(rp_id_valid_for("localhost", "http://localhost:3000"));
  CHECK(!rp_id_valid_for("example.com", "http://example.com"));
  CHECK(!rp_id_valid_for("example.com", "https://badexample.com"));
  CHECK(!rp_id_valid_for("example.com", "https://example.com.evil.net"));

  SoftwareAuthenticator a;
  a.supported = {Alg::MlDsa87, Alg::Es256};
  CreationOptions o{"bank.com", kUser, kChallenge, {Alg::MlDsa65, Alg::MlDsa87}, {}, true};
  auto wrong_rp = a.create(o, kOrigin);
  CHECK(std::get_if<AuthenticatorError>(&wrong_rp) && *std::get_if<AuthenticatorError>(&wrong_rp) == AuthenticatorError::Security);
  o.rp_id = kRp;
  auto r = std::get<RegistrationResponse>(a.create(o, kOrigin));
  Alg allowed[] = {Alg::MlDsa65, Alg::MlDsa87};
  auto v = verify_registration(r, exp(), allowed);
  CHECK(v && v.value().credential.alg == Alg::MlDsa87);
  o.exclude_credentials = {r.raw_id};
  auto again = a.create(o, kOrigin);
  CHECK(std::get_if<AuthenticatorError>(&again) && *std::get_if<AuthenticatorError>(&again) == AuthenticatorError::InvalidState);
}

TEST_MAIN
