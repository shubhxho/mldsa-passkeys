#include "mldsa_passkeys/webauthn.hpp"

#include <algorithm>

#include "mldsa_passkeys/hash.hpp"

namespace mldsa_pk {

namespace {
Error err(ErrorCode c, const char* d) { return Error{c, d}; }

Bytes signed_data(ByteView auth_data, ByteView client_data_json) {
  Bytes m(auth_data.begin(), auth_data.end());
  auto h = sha256(client_data_json);
  m.insert(m.end(), h.begin(), h.end());
  return m;
}
}  // namespace

// ---- authenticator data ---------------------------------------------------------------

Result<AuthenticatorData> AuthenticatorData::parse(ByteView buf) {
  const Error bad = err(ErrorCode::BadEncoding, "malformed authenticator data");
  if (buf.size() < 37) return bad;
  AuthenticatorData a;
  std::copy_n(buf.begin(), 32, a.rp_id_hash.begin());
  a.flags = buf[32];
  a.sign_count = std::uint32_t(buf[33]) << 24 | std::uint32_t(buf[34]) << 16 | std::uint32_t(buf[35]) << 8 | buf[36];
  if (a.has(kFlagBS) && !a.has(kFlagBE)) return bad;
  std::size_t pos = 37;
  if (a.has(kFlagAT)) {
    if (buf.size() < pos + 18) return bad;
    AttestedCredential ac;
    std::copy_n(buf.begin() + std::ptrdiff_t(pos), 16, ac.aaguid.begin());
    std::size_t id_len = std::size_t(buf[pos + 16]) << 8 | buf[pos + 17];
    pos += 18;
    if (id_len > 1023 || buf.size() < pos + id_len) return bad;
    ac.credential_id.assign(buf.begin() + std::ptrdiff_t(pos), buf.begin() + std::ptrdiff_t(pos + id_len));
    pos += id_len;
    auto d = cbor::decode_first(buf.subspan(pos));
    auto* ok = std::get_if<cbor::Decoded>(&d);
    if (!ok) return bad;
    auto key = CredentialPublicKey::from_cose(ok->value);
    if (auto* e = std::get_if<CoseKeyError>(&key))
      return err(ErrorCode::Algorithm, *e == CoseKeyError::UnsupportedAlg ? "unsupported COSE alg" : "invalid credential public key");
    ac.public_key = std::move(*std::get_if<CredentialPublicKey>(&key));
    ac.public_key_bytes.assign(buf.begin() + std::ptrdiff_t(pos), buf.begin() + std::ptrdiff_t(pos + ok->length));
    pos += ok->length;
    a.attested = std::move(ac);
  }
  if (a.has(kFlagED)) {
    auto d = cbor::decode_first(buf.subspan(pos));
    auto* ok = std::get_if<cbor::Decoded>(&d);
    if (!ok || !ok->value.as_map()) return bad;
    a.extensions = std::move(ok->value);
    pos += ok->length;
  }
  if (pos != buf.size()) return bad;
  return a;
}

Bytes AuthenticatorData::serialize() const {
  Bytes out(rp_id_hash.begin(), rp_id_hash.end());
  std::uint8_t f = flags & std::uint8_t(~(kFlagAT | kFlagED));
  if (attested) f |= kFlagAT;
  if (extensions) f |= kFlagED;
  out.push_back(f);
  for (int i = 3; i >= 0; --i) out.push_back(std::uint8_t(sign_count >> (8 * i)));
  if (attested) {
    out.insert(out.end(), attested->aaguid.begin(), attested->aaguid.end());
    out.push_back(std::uint8_t(attested->credential_id.size() >> 8));
    out.push_back(std::uint8_t(attested->credential_id.size()));
    out.insert(out.end(), attested->credential_id.begin(), attested->credential_id.end());
    Bytes k = attested->public_key.to_cose();
    out.insert(out.end(), k.begin(), k.end());
  }
  if (extensions) {
    Bytes e = cbor::encode(*extensions);
    out.insert(out.end(), e.begin(), e.end());
  }
  return out;
}

// ---- responses ------------------------------------------------------------------------

namespace {
const Error kBadJson{ErrorCode::BadEncoding, "malformed response JSON"};

std::optional<Bytes> b64_field(const json::Value& o, std::string_view key) {
  const json::Value* v = o.get(key);
  const std::string* s = v ? v->as_string() : nullptr;
  if (!s) return std::nullopt;
  return base64url_decode(*s);
}

// Checks type/id/rawId/response and returns the response object.
const json::Value* header(const json::Value& v, std::string& id, Bytes& raw_id) {
  const json::Value* t = v.get("type");
  const json::Value* i = v.get("id");
  const json::Value* r = v.get("response");
  auto raw = b64_field(v, "rawId");
  if (!t || !t->as_string() || *t->as_string() != "public-key" || !i || !i->as_string() || !raw || !r || !r->as_object())
    return nullptr;
  id = *i->as_string();
  raw_id = std::move(*raw);
  return r;
}

json::Value wrap(const std::string& id, const Bytes& raw_id, json::Object response) {
  return json::Object{
      {"id", id},
      {"rawId", base64url_encode(raw_id)},
      {"type", "public-key"},
      {"response", std::move(response)},
      {"authenticatorAttachment", "platform"},
      {"clientExtensionResults", json::Object{}},
  };
}
}  // namespace

Result<RegistrationResponse> RegistrationResponse::from_json(const json::Value& v) {
  RegistrationResponse out;
  const json::Value* r = header(v, out.id, out.raw_id);
  if (!r) return kBadJson;
  auto cdj = b64_field(*r, "clientDataJSON");
  auto att = b64_field(*r, "attestationObject");
  if (!cdj || !att) return kBadJson;
  out.client_data_json = std::move(*cdj);
  out.attestation_object = std::move(*att);
  if (const json::Value* t = r->get("transports"); t && t->as_array())
    for (const auto& x : *t->as_array())
      if (x.as_string()) out.transports.push_back(*x.as_string());
  return out;
}

json::Value RegistrationResponse::to_json() const {
  json::Array t;
  for (const auto& x : transports) t.emplace_back(x);
  return wrap(id, raw_id,
              json::Object{{"clientDataJSON", base64url_encode(client_data_json)},
                           {"attestationObject", base64url_encode(attestation_object)},
                           {"transports", std::move(t)}});
}

Result<AuthenticationResponse> AuthenticationResponse::from_json(const json::Value& v) {
  AuthenticationResponse out;
  const json::Value* r = header(v, out.id, out.raw_id);
  if (!r) return kBadJson;
  auto cdj = b64_field(*r, "clientDataJSON");
  auto ad = b64_field(*r, "authenticatorData");
  auto sig = b64_field(*r, "signature");
  if (!cdj || !ad || !sig) return kBadJson;
  out.client_data_json = std::move(*cdj);
  out.authenticator_data = std::move(*ad);
  out.signature = std::move(*sig);
  if (const json::Value* u = r->get("userHandle"); u && !std::holds_alternative<json::Null>(u->v)) {
    auto uh = u->as_string() ? base64url_decode(*u->as_string()) : std::nullopt;
    if (!uh) return kBadJson;
    out.user_handle = std::move(*uh);
  }
  return out;
}

json::Value AuthenticationResponse::to_json() const {
  json::Object r{{"clientDataJSON", base64url_encode(client_data_json)},
                 {"authenticatorData", base64url_encode(authenticator_data)},
                 {"signature", base64url_encode(signature)}};
  if (user_handle) r.emplace_back("userHandle", base64url_encode(*user_handle));
  return wrap(id, raw_id, std::move(r));
}

// ---- client data ----------------------------------------------------------------------

Bytes build_client_data(std::string_view type, ByteView challenge, std::string_view origin) {
  std::string s = json::Value(json::Object{{"type", std::string(type)},
                                           {"challenge", base64url_encode(challenge)},
                                           {"origin", std::string(origin)},
                                           {"crossOrigin", false}})
                      .dump();
  return Bytes(s.begin(), s.end());
}

namespace {
std::optional<Error> check_client_data(ByteView cdj, std::string_view type, const Expectations& e) {
  auto c = json::parse(std::string_view(reinterpret_cast<const char*>(cdj.data()), cdj.size()));
  if (!c || !c->as_object()) return err(ErrorCode::ClientData, "clientDataJSON is not a JSON object");
  auto str = [&](const char* k) -> const std::string* {
    const json::Value* v = c->get(k);
    return v ? v->as_string() : nullptr;
  };
  const std::string *t = str("type"), *ch = str("challenge"), *origin = str("origin");
  if (!t || !ch || !origin) return err(ErrorCode::ClientData, "missing type, challenge or origin");
  if (*t != type) return err(ErrorCode::ClientData, "wrong ceremony type");
  auto got = base64url_decode(*ch);
  if (!got) return err(ErrorCode::Challenge, "challenge is not base64url");
  if (!ct_eq(*got, e.challenge)) return err(ErrorCode::Challenge, "challenge does not match");
  if (std::find(e.origins.begin(), e.origins.end(), *origin) == e.origins.end()) return err(ErrorCode::Origin, "unexpected origin");
  if (const json::Value* co = c->get("crossOrigin")) {
    const bool* b = co->as_bool();
    if (!b) return err(ErrorCode::ClientData, "crossOrigin must be a boolean");
    if (*b) return err(ErrorCode::CrossOrigin, "cross-origin ceremonies are not accepted");
  }
  return std::nullopt;
}

std::optional<Error> check_auth_data(const AuthenticatorData& a, const Expectations& e) {
  if (!ct_eq(a.rp_id_hash, sha256(view(e.rp_id)))) return err(ErrorCode::RpId, "rpIdHash does not match");
  if (!a.has(kFlagUP)) return err(ErrorCode::UserPresence, "UP flag not set");
  if (e.require_user_verification && !a.has(kFlagUV)) return err(ErrorCode::UserVerification, "UV flag not set");
  return std::nullopt;
}
}  // namespace

// ---- verification ---------------------------------------------------------------------

Result<Registration> verify_registration(const RegistrationResponse& r, const Expectations& e, std::span<const Alg> allowed) {
  if (r.id != base64url_encode(r.raw_id)) return err(ErrorCode::CredentialId, "id and rawId differ");
  if (auto x = check_client_data(r.client_data_json, "webauthn.create", e)) return *x;

  const Error bad = err(ErrorCode::BadEncoding, "malformed attestation object");
  auto decoded = cbor::decode(r.attestation_object);
  auto* att = std::get_if<cbor::Value>(&decoded);
  if (!att) return bad;
  const cbor::Value *fmt = att->get("fmt"), *stmt = att->get("attStmt"), *ad = att->get("authData");
  if (!fmt || !fmt->as_text() || !stmt || !stmt->as_map() || !ad || !ad->as_bytes()) return bad;

  auto auth = AuthenticatorData::parse(*ad->as_bytes());
  if (!auth) return auth.error();
  if (auto x = check_auth_data(auth.value(), e)) return *x;
  const auto& acd = auth.value().attested;
  if (!acd) return err(ErrorCode::BadEncoding, "no attested credential data");
  if (acd->credential_id != r.raw_id) return err(ErrorCode::CredentialId, "credential id does not match rawId");
  if (std::find(allowed.begin(), allowed.end(), acd->public_key.alg) == allowed.end())
    return err(ErrorCode::Algorithm, "algorithm was not requested");

  AttestationFormat format;
  if (*fmt->as_text() == "none") {
    if (!stmt->as_map()->empty()) return err(ErrorCode::Attestation, "\"none\" attStmt must be empty");
    format = AttestationFormat::None;
  } else if (*fmt->as_text() == "packed") {
    if (stmt->get("x5c")) return err(ErrorCode::Attestation, "packed attestation with x5c is not supported");
    const cbor::Value *a = stmt->get("alg"), *sig = stmt->get("sig");
    if (!a || !a->as_int() || !sig || !sig->as_bytes()) return err(ErrorCode::Attestation, "packed attStmt needs alg and sig");
    if (*a->as_int() != cose_id(acd->public_key.alg)) return err(ErrorCode::Attestation, "attStmt alg does not match the credential");
    if (!verify_signature(acd->public_key.alg, acd->public_key.public_key, signed_data(*ad->as_bytes(), r.client_data_json), *sig->as_bytes()))
      return err(ErrorCode::Attestation, "self attestation signature is invalid");
    format = AttestationFormat::PackedSelf;
  } else {
    return err(ErrorCode::Attestation, "unsupported attestation format");
  }

  const AuthenticatorData& a = auth.value();
  return Registration{
      StoredCredential{acd->credential_id, acd->public_key.alg, acd->public_key_bytes, a.sign_count, a.has(kFlagBE), a.has(kFlagBS)},
      a.has(kFlagUV), acd->aaguid, format};
}

Result<Authentication> verify_authentication(const AuthenticationResponse& r, const StoredCredential& c, const Expectations& e,
                                             std::optional<ByteView> expected_user_handle) {
  if (r.id != base64url_encode(r.raw_id) || r.raw_id != c.id) return err(ErrorCode::CredentialId, "response is for a different credential");
  if (auto x = check_client_data(r.client_data_json, "webauthn.get", e)) return *x;
  auto auth = AuthenticatorData::parse(r.authenticator_data);
  if (!auth) return auth.error();
  const AuthenticatorData& a = auth.value();
  if (auto x = check_auth_data(a, e)) return *x;
  if (a.attested) return err(ErrorCode::BadEncoding, "assertion carries attested credential data");
  if (expected_user_handle && r.user_handle && !std::ranges::equal(*expected_user_handle, *r.user_handle))
    return err(ErrorCode::UserHandle, "userHandle does not match");

  auto decoded = cbor::decode(c.cose_key);
  auto* kv = std::get_if<cbor::Value>(&decoded);
  if (!kv) return err(ErrorCode::Algorithm, "stored public key is unusable");
  auto key = CredentialPublicKey::from_cose(*kv);
  auto* k = std::get_if<CredentialPublicKey>(&key);
  if (!k || k->alg != c.alg) return err(ErrorCode::Algorithm, "stored public key is unusable");
  if (!verify_signature(k->alg, k->public_key, signed_data(r.authenticator_data, r.client_data_json), r.signature))
    return err(ErrorCode::Signature, "signature is invalid");
  // §7.2 step 22: a counter that doesn't move forward suggests a cloned authenticator.
  if ((a.sign_count != 0 || c.sign_count != 0) && a.sign_count <= c.sign_count)
    return err(ErrorCode::SignCount, "signCount did not increase; possible clone");
  return Authentication{a.sign_count, a.has(kFlagUV), a.has(kFlagBS)};
}

Result<std::pair<Authentication, Authentication>> verify_hybrid(const AuthenticationResponse& r1, const StoredCredential& c1,
                                                                const AuthenticationResponse& r2, const StoredCredential& c2,
                                                                const Expectations& e) {
  if (c1.id == c2.id) return err(ErrorCode::Hybrid, "hybrid needs two distinct credentials");
  if ((ml_dsa_params(c1.alg) != nullptr) == (ml_dsa_params(c2.alg) != nullptr))
    return err(ErrorCode::Hybrid, "hybrid needs one ML-DSA and one ES256 credential");
  auto a1 = verify_authentication(r1, c1, e);
  if (!a1) return a1.error();
  auto a2 = verify_authentication(r2, c2, e);
  if (!a2) return a2.error();
  return std::pair{a1.value(), a2.value()};
}

// ---- software authenticator -----------------------------------------------------------

bool rp_id_valid_for(std::string_view rp_id, std::string_view origin) {
  auto sep = origin.find("://");
  if (sep == std::string_view::npos) return false;
  std::string_view scheme = origin.substr(0, sep), rest = origin.substr(sep + 3);
  std::string_view host = rest.substr(0, rest.find_first_of(":/"));
  bool secure = scheme == "https" || (scheme == "http" && host == "localhost");
  if (!secure || host.empty() || rp_id.empty()) return false;
  if (host == rp_id) return true;
  return host.size() > rp_id.size() && host.ends_with(rp_id) && host[host.size() - rp_id.size() - 1] == '.';
}

std::variant<RegistrationResponse, AuthenticatorError> SoftwareAuthenticator::create(const CreationOptions& o, std::string_view origin) {
  if (!rp_id_valid_for(o.rp_id, origin)) return AuthenticatorError::Security;
  auto it = std::find_if(o.algorithms.begin(), o.algorithms.end(),
                         [&](Alg a) { return std::find(supported.begin(), supported.end(), a) != supported.end(); });
  if (it == o.algorithms.end()) return AuthenticatorError::NotSupported;
  if (o.user_verification_required && !user_verification) return AuthenticatorError::NotAllowed;
  for (const auto& c : credentials)
    if (c.rp_id == o.rp_id && std::find(o.exclude_credentials.begin(), o.exclude_credentials.end(), c.id) != o.exclude_credentials.end())
      return AuthenticatorError::InvalidState;

  PrivateKey key = PrivateKey::generate(*it);
  Bytes id(16);
  random_bytes(id);
  Bytes cdj = build_client_data("webauthn.create", o.challenge, origin);
  AuthenticatorData ad;
  ad.rp_id_hash = sha256(view(o.rp_id));
  ad.flags = kFlagUP | (user_verification ? kFlagUV : 0);
  ad.attested = AttestedCredential{{}, id, CredentialPublicKey{*it, key.public_key()}, {}};
  Bytes auth_data = ad.serialize();

  cbor::Map stmt;
  if (attestation == AttestationFormat::PackedSelf) {
    stmt.emplace_back("alg", cose_id(*it));
    stmt.emplace_back("sig", key.sign(signed_data(auth_data, cdj)));
  }
  cbor::Map att;
  att.emplace_back("fmt", attestation == AttestationFormat::None ? "none" : "packed");
  att.emplace_back("attStmt", std::move(stmt));
  att.emplace_back("authData", auth_data);

  credentials.push_back(SoftwareCredential{id, o.rp_id, o.user_id, std::move(key), 0});
  return RegistrationResponse{base64url_encode(id), id, std::move(cdj), cbor::encode(cbor::Value(std::move(att))), {"internal"}};
}

std::variant<AuthenticationResponse, AuthenticatorError> SoftwareAuthenticator::get(const RequestOptions& o, std::string_view origin) {
  if (!rp_id_valid_for(o.rp_id, origin)) return AuthenticatorError::Security;
  if (o.user_verification_required && !user_verification) return AuthenticatorError::NotAllowed;
  SoftwareCredential* cred = nullptr;
  for (auto it = credentials.rbegin(); it != credentials.rend(); ++it) {
    bool allowed = o.allow_credentials.empty() ||
                   std::find(o.allow_credentials.begin(), o.allow_credentials.end(), it->id) != o.allow_credentials.end();
    if (it->rp_id == o.rp_id && allowed) {
      cred = &*it;
      break;
    }
  }
  if (!cred) return AuthenticatorError::NotAllowed;
  if (counter) ++cred->sign_count;
  Bytes cdj = build_client_data("webauthn.get", o.challenge, origin);
  AuthenticatorData ad;
  ad.rp_id_hash = sha256(view(o.rp_id));
  ad.flags = kFlagUP | (user_verification ? kFlagUV : 0);
  ad.sign_count = counter ? cred->sign_count : 0;
  Bytes auth_data = ad.serialize();
  Bytes sig = cred->key.sign(signed_data(auth_data, cdj));
  return AuthenticationResponse{base64url_encode(cred->id), cred->id, std::move(cdj), std::move(auth_data), std::move(sig), cred->user_handle};
}

}  // namespace mldsa_pk
