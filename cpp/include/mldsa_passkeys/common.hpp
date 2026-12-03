// Shared types: byte buffers, the error type, and Result<T>.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace mldsa_pk {

using Bytes = std::vector<std::uint8_t>;
using ByteView = std::span<const std::uint8_t>;

// Why a response was rejected. Same codes as the TypeScript and Rust versions.
enum class ErrorCode {
  BadEncoding,
  ClientData,
  Challenge,
  Origin,
  CrossOrigin,
  RpId,
  UserPresence,
  UserVerification,
  Algorithm,
  Attestation,
  CredentialId,
  UserHandle,
  Signature,
  SignCount,
  Hybrid,
};

const char* to_string(ErrorCode c) noexcept;

struct Error {
  ErrorCode code;
  const char* detail;
};

// A value or an Error. No exceptions anywhere in the library.
template <class T>
class [[nodiscard]] Result {
 public:
  Result(T v) : v_(std::move(v)) {}  // NOLINT(google-explicit-constructor)
  Result(Error e) : v_(e) {}         // NOLINT(google-explicit-constructor)

  bool ok() const noexcept { return std::holds_alternative<T>(v_); }
  explicit operator bool() const noexcept { return ok(); }
  T& value() & { return *std::get_if<T>(&v_); }
  const T& value() const& { return *std::get_if<T>(&v_); }
  T&& value() && { return std::move(*std::get_if<T>(&v_)); }
  const Error& error() const { return *std::get_if<Error>(&v_); }

 private:
  std::variant<T, Error> v_;
};

struct Ok {};

inline ByteView view(std::string_view s) noexcept {
  return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

// Compare without an early exit. Lengths are treated as public.
bool ct_eq(ByteView a, ByteView b) noexcept;

// Overwrite memory in a way the optimizer won't remove.
void secure_zero(void* p, std::size_t n) noexcept;

// Unpadded base64url. Decoding is strict: no padding, unused bits must be zero.
std::string base64url_encode(ByteView data);
std::optional<Bytes> base64url_decode(std::string_view s);

std::string hex_encode(ByteView data);
std::optional<Bytes> hex_decode(std::string_view s);

// Fill with bytes from the OS CSPRNG (via OpenSSL RAND_bytes). Aborts if unavailable.
void random_bytes(std::span<std::uint8_t> out) noexcept;

}  // namespace mldsa_pk
