#include "mldsa_passkeys/common.hpp"

#include <openssl/rand.h>

#include <cstdlib>

namespace mldsa_pk {

const char* to_string(ErrorCode c) noexcept {
  switch (c) {
    case ErrorCode::BadEncoding: return "bad-encoding";
    case ErrorCode::ClientData: return "client-data";
    case ErrorCode::Challenge: return "challenge";
    case ErrorCode::Origin: return "origin";
    case ErrorCode::CrossOrigin: return "cross-origin";
    case ErrorCode::RpId: return "rp-id";
    case ErrorCode::UserPresence: return "user-presence";
    case ErrorCode::UserVerification: return "user-verification";
    case ErrorCode::Algorithm: return "algorithm";
    case ErrorCode::Attestation: return "attestation";
    case ErrorCode::CredentialId: return "credential-id";
    case ErrorCode::UserHandle: return "user-handle";
    case ErrorCode::Signature: return "signature";
    case ErrorCode::SignCount: return "sign-count";
    case ErrorCode::Hybrid: return "hybrid";
  }
  return "unknown";
}

bool ct_eq(ByteView a, ByteView b) noexcept {
  if (a.size() != b.size()) return false;
  volatile std::uint8_t diff = 0;
  for (std::size_t i = 0; i < a.size(); ++i) diff = diff | (a[i] ^ b[i]);
  return diff == 0;
}

void secure_zero(void* p, std::size_t n) noexcept {
  auto* v = static_cast<volatile std::uint8_t*>(p);
  while (n--) *v++ = 0;
}

namespace {
constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

int b64_value(char c) noexcept {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}
}  // namespace

std::string base64url_encode(ByteView data) {
  std::string out;
  out.reserve((data.size() + 2) / 3 * 4);
  for (std::size_t i = 0; i < data.size(); i += 3) {
    std::size_t n = std::min<std::size_t>(3, data.size() - i);
    std::uint32_t v = std::uint32_t{data[i]} << 16;
    if (n > 1) v |= std::uint32_t{data[i + 1]} << 8;
    if (n > 2) v |= data[i + 2];
    for (std::size_t j = 0; j <= n; ++j) out.push_back(kAlphabet[(v >> (18 - 6 * j)) & 63]);
  }
  return out;
}

std::optional<Bytes> base64url_decode(std::string_view s) {
  if (s.size() % 4 == 1) return std::nullopt;
  Bytes out;
  out.reserve(s.size() * 3 / 4);
  for (std::size_t i = 0; i < s.size(); i += 4) {
    std::size_t n = std::min<std::size_t>(4, s.size() - i);
    std::uint32_t v = 0;
    for (std::size_t j = 0; j < n; ++j) {
      int x = b64_value(s[i + j]);
      if (x < 0) return std::nullopt;
      v |= std::uint32_t(x) << (18 - 6 * j);
    }
    std::uint8_t b[3] = {std::uint8_t(v >> 16), std::uint8_t(v >> 8), std::uint8_t(v)};
    std::size_t keep = n - 1;
    for (std::size_t j = keep; j < 3; ++j)
      if (b[j] != 0) return std::nullopt;  // non-zero padding bits
    out.insert(out.end(), b, b + keep);
  }
  return out;
}

std::string hex_encode(ByteView data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (auto b : data) {
    out.push_back(kHex[b >> 4]);
    out.push_back(kHex[b & 15]);
  }
  return out;
}

std::optional<Bytes> hex_decode(std::string_view s) {
  if (s.size() % 2) return std::nullopt;
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  Bytes out(s.size() / 2);
  for (std::size_t i = 0; i < out.size(); ++i) {
    int hi = nib(s[2 * i]), lo = nib(s[2 * i + 1]);
    if (hi < 0 || lo < 0) return std::nullopt;
    out[i] = std::uint8_t(hi << 4 | lo);
  }
  return out;
}

void random_bytes(std::span<std::uint8_t> out) noexcept {
  if (out.empty()) return;
  if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) std::abort();
}

}  // namespace mldsa_pk
