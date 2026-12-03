// Keccak-f[1600] / SHAKE (FIPS 202) and SHA-256 (FIPS 180-4), written from the specs.
#pragma once

#include <array>
#include <cstdint>
#include <initializer_list>

#include "mldsa_passkeys/common.hpp"

namespace mldsa_pk {

void keccak_f1600(std::uint64_t a[25]) noexcept;

class Shake {
 public:
  static Shake shake128() noexcept { return Shake(168); }
  static Shake shake256() noexcept { return Shake(136); }

  Shake& update(ByteView data) noexcept;
  Shake& finalize() noexcept;
  void squeeze(std::span<std::uint8_t> out) noexcept;
  ~Shake() { secure_zero(state_, sizeof state_); }

 private:
  explicit Shake(std::size_t rate) noexcept : rate_(rate) {}
  std::uint64_t state_[25] = {};
  std::size_t rate_;
  std::size_t pos_ = 0;
};

// SHAKE256 over the concatenation of `parts`.
void shake256(std::initializer_list<ByteView> parts, std::span<std::uint8_t> out) noexcept;

using Sha256Digest = std::array<std::uint8_t, 32>;
Sha256Digest sha256(ByteView data) noexcept;

}  // namespace mldsa_pk
