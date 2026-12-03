// COSE algorithms and credential public keys.
//   ML-DSA: RFC 9964. kty AKP (7), alg -48/-49/-50, {1: 7, 3: alg, -1: pub}.
//   ES256:  RFC 9053. kty EC2 (2), alg -7, {1: 2, 3: -7, -1: 1, -2: x, -3: y}.
#pragma once

#include <array>
#include <optional>
#include <string_view>

#include "mldsa_passkeys/cbor.hpp"
#include "mldsa_passkeys/common.hpp"
#include "mldsa_passkeys/mldsa.hpp"

namespace mldsa_pk {

enum class Alg { Es256, MlDsa44, MlDsa65, MlDsa87 };

inline constexpr std::array<Alg, 4> kAllAlgs = {Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87, Alg::Es256};

std::int64_t cose_id(Alg a) noexcept;
std::optional<Alg> alg_from_cose_id(std::int64_t id) noexcept;
const char* alg_name(Alg a) noexcept;
std::optional<Alg> alg_from_name(std::string_view name) noexcept;
const mldsa::Params* ml_dsa_params(Alg a) noexcept;  // nullptr for ES256

enum class CoseKeyError { NotAMap, UnsupportedAlg, WrongKeyType, BadKeyLength, PrivateKeyMaterial, InvalidPoint, MissingParameter };

struct CredentialPublicKey {
  Alg alg;
  Bytes public_key;  // raw ML-DSA key, or 65-byte uncompressed P-256 point
  bool operator==(const CredentialPublicKey&) const = default;

  Bytes to_cose() const;
  // Validates kty/alg agreement, key length, absence of private parameters, curve membership.
  static std::variant<CredentialPublicKey, CoseKeyError> from_cose(const cbor::Value& v);
  // RFC 9679 thumbprint (SHA-256): AKP {kty, alg, pub}; EC2 {kty, crv, x, y}.
  std::array<std::uint8_t, 32> thumbprint() const;
};

// ML-DSA: pure, empty context. ES256: DER signature over SHA-256(msg), via OpenSSL.
bool verify_signature(Alg alg, ByteView public_key, ByteView msg, ByteView sig);

// Private key held by the software authenticator: a 32-byte ML-DSA seed (RFC 9964 §4)
// or a 32-byte P-256 scalar. Wiped on destruction.
class PrivateKey {
 public:
  static PrivateKey generate(Alg alg);
  static std::optional<PrivateKey> from_secret(Alg alg, const std::array<std::uint8_t, 32>& secret);
  PrivateKey(const PrivateKey&) = delete;
  PrivateKey& operator=(const PrivateKey&) = delete;
  PrivateKey(PrivateKey&&) = default;
  PrivateKey& operator=(PrivateKey&&) = default;
  ~PrivateKey() { secure_zero(secret_.data(), secret_.size()); }

  Alg alg() const { return alg_; }
  const Bytes& public_key() const { return public_key_; }
  Bytes sign(ByteView msg) const;  // hedged for ML-DSA, random-k ECDSA for ES256

 private:
  PrivateKey(Alg alg, const std::array<std::uint8_t, 32>& s, Bytes pub) : alg_(alg), secret_(s), public_key_(std::move(pub)) {}
  Alg alg_;
  std::array<std::uint8_t, 32> secret_;
  Bytes public_key_;
};

}  // namespace mldsa_pk
