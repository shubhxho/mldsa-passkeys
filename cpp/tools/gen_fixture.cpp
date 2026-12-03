// Writes test/vectors/interop/cpp.json: ceremonies from the C++ software authenticator plus
// deterministic ML-DSA signatures, for the TypeScript and Rust versions to check.
#include <cstdio>
#include <fstream>

#include "mldsa_passkeys/webauthn.hpp"

using namespace mldsa_pk;
using json::Object;
using json::Value;

int main() {
  const std::string rp = "example.com", origin = "https://example.com";
  json::Array ceremonies, deterministic;
  for (Alg alg : kAllAlgs) {
    SoftwareAuthenticator a;
    a.supported = {alg};
    std::string u = std::string("cpp-user-") + alg_name(alg);
    Bytes user(u.begin(), u.end()), c1(32), c2(32);
    random_bytes(c1);
    random_bytes(c2);
    auto reg = a.create(CreationOptions{rp, user, c1, {alg}, {}, true}, origin);
    auto login = a.get(RequestOptions{rp, c2, {}, true}, origin);
    if (!std::get_if<RegistrationResponse>(&reg) || !std::get_if<AuthenticationResponse>(&login)) return 1;
    ceremonies.push_back(Object{
        {"alg", alg_name(alg)},
        {"userHandle", base64url_encode(user)},
        {"registration", Object{{"challenge", base64url_encode(c1)}, {"response", std::get<RegistrationResponse>(reg).to_json()}}},
        {"authentication", Object{{"challenge", base64url_encode(c2)}, {"response", std::get<AuthenticationResponse>(login).to_json()}}},
    });
  }
  int j = 0;
  for (Alg alg : {Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87}) {
    std::array<std::uint8_t, 32> seed;
    for (int i = 0; i < 32; ++i) seed[std::size_t(i)] = std::uint8_t((j * 7 + i + 101) & 0xff);
    ++j;
    auto [sk, pk] = mldsa::keygen(*ml_dsa_params(alg), seed);
    std::string m = std::string("cpp interop message for ") + alg_name(alg);
    auto sig = sk.sign(view(m), {}, {});
    deterministic.push_back(Object{{"alg", alg_name(alg)}, {"seed", hex_encode(seed)}, {"message", hex_encode(view(m))},
                                   {"publicKey", hex_encode(pk)}, {"signature", hex_encode(*sig)}});
  }
  Value out = Object{{"generator", "mldsa-passkeys C++ (cpp/tools/gen_fixture.cpp)"}, {"rpId", rp}, {"origin", origin},
                     {"ceremonies", ceremonies}, {"deterministic", deterministic}};
  std::string path = std::string(VECTORS_DIR) + "/interop/cpp.json";
  std::ofstream(path) << out.dump() << "\n";
  std::printf("wrote %s\n", path.c_str());
  return 0;
}
