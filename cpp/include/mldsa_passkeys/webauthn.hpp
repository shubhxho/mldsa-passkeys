// WebAuthn L3: authenticator data, clientDataJSON, response objects, relying party
// verification (§7.1, §7.2) and a software authenticator.
#pragma once

#include <optional>
#include <string>
#include <vector>

#include "mldsa_passkeys/common.hpp"
#include "mldsa_passkeys/cose.hpp"
#include "mldsa_passkeys/json.hpp"

namespace mldsa_pk {

// ---- authenticator data ---------------------------------------------------------------

inline constexpr std::uint8_t kFlagUP = 0x01, kFlagUV = 0x04, kFlagBE = 0x08, kFlagBS = 0x10, kFlagAT = 0x40, kFlagED = 0x80;

struct AttestedCredential {
  std::array<std::uint8_t, 16> aaguid{};
  Bytes credential_id;
  CredentialPublicKey public_key;
  Bytes public_key_bytes;  // COSE_Key exactly as sent (set by parse)
};

struct AuthenticatorData {
  std::array<std::uint8_t, 32> rp_id_hash{};
  std::uint8_t flags = 0;
  std::uint32_t sign_count = 0;
  std::optional<AttestedCredential> attested;
  std::optional<cbor::Value> extensions;

  bool has(std::uint8_t f) const { return (flags & f) != 0; }
  // Strict: BS needs BE, credential id ≤ 1023 bytes, valid COSE key, no trailing bytes.
  static Result<AuthenticatorData> parse(ByteView buf);
  Bytes serialize() const;  // AT/ED flags follow the optional fields
};

// ---- responses (credential.toJSON() shapes, decoded) ---------------------------------

struct RegistrationResponse {
  std::string id;
  Bytes raw_id, client_data_json, attestation_object;
  std::vector<std::string> transports;

  static Result<RegistrationResponse> from_json(const json::Value& v);
  json::Value to_json() const;
};

struct AuthenticationResponse {
  std::string id;
  Bytes raw_id, client_data_json, authenticator_data, signature;
  std::optional<Bytes> user_handle;

  static Result<AuthenticationResponse> from_json(const json::Value& v);
  json::Value to_json() const;
};

// ---- relying party --------------------------------------------------------------------

struct Expectations {
  ByteView challenge;  // raw challenge bytes you issued
  std::vector<std::string> origins;
  std::string rp_id;
  bool require_user_verification = true;
};

struct StoredCredential {
  Bytes id;
  Alg alg;
  Bytes cose_key;  // as registered
  std::uint32_t sign_count = 0;
  bool backup_eligible = false, backed_up = false;
};

enum class AttestationFormat { None, PackedSelf };

struct Registration {
  StoredCredential credential;
  bool user_verified;
  std::array<std::uint8_t, 16> aaguid;
  AttestationFormat attestation;
};

struct Authentication {
  std::uint32_t new_sign_count;
  bool user_verified, backed_up;
};

Result<Registration> verify_registration(const RegistrationResponse& r, const Expectations& e, std::span<const Alg> allowed);
Result<Authentication> verify_authentication(const AuthenticationResponse& r, const StoredCredential& c,
                                             const Expectations& e, std::optional<ByteView> expected_user_handle = {});
// One ES256 and one ML-DSA credential must both sign the same challenge. A policy over two
// ordinary passkeys, not a composite COSE algorithm.
Result<std::pair<Authentication, Authentication>> verify_hybrid(const AuthenticationResponse& r1, const StoredCredential& c1,
                                                                const AuthenticationResponse& r2, const StoredCredential& c2,
                                                                const Expectations& e);

// clientDataJSON as a browser would write it.
Bytes build_client_data(std::string_view type, ByteView challenge, std::string_view origin);

// ---- software authenticator -----------------------------------------------------------

enum class AuthenticatorError { NotAllowed, NotSupported, InvalidState, Security };

struct CreationOptions {
  std::string rp_id;
  Bytes user_id;
  Bytes challenge;
  std::vector<Alg> algorithms;  // preference order
  std::vector<Bytes> exclude_credentials;
  bool user_verification_required = true;
};

struct RequestOptions {
  std::string rp_id;
  Bytes challenge;
  std::vector<Bytes> allow_credentials;
  bool user_verification_required = true;
};

struct SoftwareCredential {
  Bytes id;
  std::string rp_id;
  Bytes user_handle;
  PrivateKey key;
  std::uint32_t sign_count = 0;
};

// Emits real WebAuthn bytes. For tests and demos: keys live in memory.
class SoftwareAuthenticator {
 public:
  std::vector<SoftwareCredential> credentials;
  std::vector<Alg> supported{kAllAlgs.begin(), kAllAlgs.end()};
  bool user_verification = true;
  bool counter = true;
  AttestationFormat attestation = AttestationFormat::None;

  std::variant<RegistrationResponse, AuthenticatorError> create(const CreationOptions& o, std::string_view origin);
  std::variant<AuthenticationResponse, AuthenticatorError> get(const RequestOptions& o, std::string_view origin);
};

// Browser-style check: https (or http://localhost) and host equal to or under rp_id.
bool rp_id_valid_for(std::string_view rp_id, std::string_view origin);

}  // namespace mldsa_pk
