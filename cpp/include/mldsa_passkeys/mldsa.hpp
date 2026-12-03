// ML-DSA (FIPS 204), implemented from the spec: key generation from a 32-byte seed (the
// RFC 9964 private key format), and pure ML-DSA sign/verify with a context string.
//
// Secret-dependent arithmetic is branch-free. The rejection loop in signing reveals the
// number of attempts, as in every ML-DSA implementation. Not checked with a constant-time
// verification tool.
#pragma once

#include <array>
#include <cstdint>
#include <vector>

#include "mldsa_passkeys/common.hpp"

namespace mldsa_pk::mldsa {

inline constexpr int kN = 256;
inline constexpr std::int32_t kQ = 8380417;
inline constexpr int kD = 13;

struct Params {
  const char* name;
  int k, l, eta, tau, beta;
  std::int32_t gamma1, gamma2;
  int omega, lambda;

  constexpr std::size_t c_tilde_bytes() const { return std::size_t(lambda) / 4; }
  constexpr int z_bits() const { return gamma1 == (1 << 17) ? 18 : 20; }
  constexpr int w1_bits() const { return gamma2 == (kQ - 1) / 88 ? 6 : 4; }
  constexpr int eta_bits() const { return eta == 2 ? 3 : 4; }
  constexpr std::size_t public_key_bytes() const { return 32 + 320 * std::size_t(k); }
  constexpr std::size_t signature_bytes() const {
    return c_tilde_bytes() + std::size_t(l) * 32 * std::size_t(z_bits()) + std::size_t(omega + k);
  }
  constexpr std::size_t secret_key_bytes() const {
    return 128 + 32 * (std::size_t(k + l) * std::size_t(eta_bits()) + std::size_t(k) * kD);
  }
};

// FIPS 204 Table 1.
inline constexpr Params kMlDsa44{"ML-DSA-44", 4, 4, 2, 39, 78, 1 << 17, (kQ - 1) / 88, 80, 128};
inline constexpr Params kMlDsa65{"ML-DSA-65", 6, 5, 4, 49, 196, 1 << 19, (kQ - 1) / 32, 55, 192};
inline constexpr Params kMlDsa87{"ML-DSA-87", 8, 7, 2, 60, 120, 1 << 19, (kQ - 1) / 32, 75, 256};

using Poly = std::array<std::int32_t, kN>;

// Expanded signing key; wiped on destruction.
class SigningKey {
 public:
  SigningKey(const SigningKey&) = delete;
  SigningKey& operator=(const SigningKey&) = delete;
  SigningKey(SigningKey&&) = default;
  SigningKey& operator=(SigningKey&&) = default;
  ~SigningKey();

  const Params& params() const { return *p_; }

  // ML-DSA.Sign with `rnd` = 32 random bytes (hedged) or all zeros (deterministic).
  // Fails only if ctx is longer than 255 bytes.
  std::optional<Bytes> sign(ByteView msg, ByteView ctx, const std::array<std::uint8_t, 32>& rnd) const;

 private:
  friend std::pair<SigningKey, Bytes> keygen(const Params&, const std::array<std::uint8_t, 32>&);
  SigningKey() = default;
  const Params* p_ = nullptr;
  std::array<std::uint8_t, 32> key_{};
  std::array<std::uint8_t, 64> tr_{};
  std::vector<std::vector<Poly>> a_hat_;
  std::vector<Poly> s1_hat_, s2_hat_, t0_hat_;
};

// ML-DSA.KeyGen_internal: returns the signing key and the encoded public key.
std::pair<SigningKey, Bytes> keygen(const Params& p, const std::array<std::uint8_t, 32>& seed);

// ML-DSA.Verify. Malformed inputs return false.
bool verify(const Params& p, ByteView pk, ByteView msg, ByteView ctx, ByteView sig);

// Exposed for tests.
namespace detail {
void ntt(Poly& w) noexcept;
void intt(Poly& w) noexcept;
std::pair<std::int32_t, std::int32_t> decompose(std::int32_t r, std::int32_t gamma2) noexcept;
}  // namespace detail

}  // namespace mldsa_pk::mldsa
