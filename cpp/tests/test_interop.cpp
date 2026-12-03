// Responses produced elsewhere (Chrome, TypeScript, Rust) must verify here, and fail when
// a signature bit is flipped.
#include "mldsa_passkeys/webauthn.hpp"
#include "test.hpp"

using namespace mldsa_pk;

namespace {
std::optional<ErrorCode> run(const std::string& origin, const std::string& rp_id, const json::Value& v, bool flip) {
  Alg alg = *alg_from_name(test::str(v, "alg"));
  const json::Value& reg_j = *v.get("registration");
  const json::Value& auth_j = *v.get("authentication");
  auto reg = RegistrationResponse::from_json(*reg_j.get("response"));
  if (!reg) return reg.error().code;
  Bytes c1 = *base64url_decode(test::str(reg_j, "challenge"));
  Expectations e{c1, {origin}, rp_id, true};
  Alg allowed[] = {alg};
  auto registered = verify_registration(reg.value(), e, allowed);
  if (!registered) return registered.error().code;

  auto auth = AuthenticationResponse::from_json(*auth_j.get("response"));
  if (!auth) return auth.error().code;
  if (flip) auth.value().signature[auth.value().signature.size() / 2] ^= 1;
  Bytes c2 = *base64url_decode(test::str(auth_j, "challenge"));
  e.challenge = c2;
  std::optional<Bytes> uh;
  if (v.get("userHandle")) uh = base64url_decode(test::str(v, "userHandle"));
  auto r = verify_authentication(auth.value(), registered.value().credential, e,
                                 uh ? std::optional<ByteView>(*uh) : std::nullopt);
  if (!r) return r.error().code;
  CHECK(r.value().new_sign_count > registered.value().credential.sign_count);
  return std::nullopt;
}

std::size_t check_file(const std::string& name, const char* list) {
  auto f = test::load(name);
  const auto& items = *f.get(list)->as_array();
  for (const auto& v : items) {
    auto ok = run(test::str(f, "origin"), test::str(f, "rpId"), v, false);
    if (ok) std::fprintf(stderr, "  %s %s: %s\n", name.c_str(), test::str(v, "alg").c_str(), to_string(*ok));
    CHECK(!ok);
    CHECK(run(test::str(f, "origin"), test::str(f, "rpId"), v, true) == ErrorCode::Signature);
  }
  return items.size();
}
}  // namespace

TEST(chrome_virtual_authenticator) { CHECK(check_file("chrome-virtual-authenticator.json", "vectors") == 3); }

TEST(other_implementations) {
  bool saw_ts = false, saw_rust = false;
  for (const auto& name : test::list_dir("interop")) {
    if (name == "cpp.json") continue;  // our own output
    CHECK(check_file("interop/" + name, "ceremonies") == 4);
    saw_ts |= name == "typescript.json";
    saw_rust |= name == "rust.json";
  }
  CHECK(saw_ts && saw_rust);
}

TEST_MAIN
