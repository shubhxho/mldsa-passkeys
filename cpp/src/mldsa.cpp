#include "mldsa_passkeys/mldsa.hpp"

#include <algorithm>

#include "mldsa_passkeys/hash.hpp"

namespace mldsa_pk::mldsa {

namespace {

using PolyVec = std::vector<Poly>;
using PolyMat = std::vector<PolyVec>;

// ---- arithmetic mod q, coefficients kept in [0, q) ------------------------------------

inline std::int32_t add(std::int32_t a, std::int32_t b) noexcept {
  std::int32_t s = a + b - kQ;
  return s + (kQ & (s >> 31));
}
inline std::int32_t sub(std::int32_t a, std::int32_t b) noexcept {
  std::int32_t s = a - b;
  return s + (kQ & (s >> 31));
}
inline std::int32_t mul(std::int32_t a, std::int32_t b) noexcept {
  return static_cast<std::int32_t>(std::uint64_t(std::uint32_t(a)) * std::uint32_t(b) % std::uint32_t(kQ));
}
inline std::int32_t reduce_signed(std::int32_t a) noexcept { return a + (kQ & (a >> 31)); }
inline std::int32_t centered(std::int32_t a) noexcept { return a - (kQ & (((kQ - 1) / 2 - a) >> 31)); }

constexpr std::uint64_t pow_mod(std::uint64_t b, unsigned e) {
  std::uint64_t r = 1;
  while (e) {
    if (e & 1) r = r * b % kQ;
    b = b * b % kQ;
    e >>= 1;
  }
  return r;
}

constexpr unsigned brv8(unsigned x) {
  unsigned r = 0;
  for (int i = 0; i < 8; ++i) r |= ((x >> i) & 1) << (7 - i);
  return r;
}

// ζ^brv(i) mod q with ζ = 1753 (FIPS 204 Appendix B).
constexpr std::array<std::int32_t, kN> kZetas = [] {
  std::array<std::int32_t, kN> z{};
  for (unsigned i = 0; i < kN; ++i) z[i] = static_cast<std::int32_t>(pow_mod(1753, brv8(i)));
  return z;
}();

constexpr std::int32_t kNInv = 8347681;  // 256^-1 mod q

Poly pointwise(const Poly& a, const Poly& b) noexcept {
  Poly r;
  for (int i = 0; i < kN; ++i) r[i] = mul(a[i], b[i]);
  return r;
}
Poly poly_add(const Poly& a, const Poly& b) noexcept {
  Poly r;
  for (int i = 0; i < kN; ++i) r[i] = add(a[i], b[i]);
  return r;
}
Poly poly_sub(const Poly& a, const Poly& b) noexcept {
  Poly r;
  for (int i = 0; i < kN; ++i) r[i] = sub(a[i], b[i]);
  return r;
}

// True if any centered coefficient has |x| >= bound. Always scans all coefficients.
bool exceeds(const Poly& p, std::int32_t bound) noexcept {
  std::int32_t bad = 0;
  for (std::int32_t x : p) {
    std::int32_t c = centered(x);
    std::int32_t abs = c - ((c >> 31) & (2 * c));
    bad |= (bound - 1 - abs) >> 31;
  }
  return bad != 0;
}

std::pair<std::int32_t, std::int32_t> power2round(std::int32_t r) noexcept {
  std::int32_t r1 = (r + (1 << (kD - 1)) - 1) >> kD;
  return {r1, r - (r1 << kD)};
}

bool make_hint(std::int32_t z, std::int32_t r, std::int32_t gamma2) noexcept {
  return detail::decompose(r, gamma2).first != detail::decompose(add(r, z), gamma2).first;
}

std::int32_t use_hint(bool h, std::int32_t r, std::int32_t gamma2) noexcept {
  std::int32_t m = (kQ - 1) / (2 * gamma2);
  auto [r1, r0] = detail::decompose(r, gamma2);
  if (!h) return r1;
  return r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
}

// ---- bit packing ----------------------------------------------------------------------

template <class F>
void pack(Bytes& out, int bits, F value_at) {
  std::uint64_t acc = 0;
  int n = 0;
  for (int i = 0; i < kN; ++i) {
    acc |= std::uint64_t(value_at(i)) << n;
    n += bits;
    while (n >= 8) {
      out.push_back(static_cast<std::uint8_t>(acc));
      acc >>= 8;
      n -= 8;
    }
  }
}

std::array<std::uint32_t, kN> unpack(ByteView bytes, int bits) noexcept {
  std::array<std::uint32_t, kN> out{};
  std::uint64_t acc = 0, mask = (std::uint64_t{1} << bits) - 1;
  int n = 0;
  std::size_t pos = 0;
  for (auto& o : out) {
    while (n < bits) {
      acc |= std::uint64_t(bytes[pos++]) << n;
      n += 8;
    }
    o = static_cast<std::uint32_t>(acc & mask);
    acc >>= bits;
    n -= bits;
  }
  return out;
}

void pack_hint(Bytes& out, const std::vector<std::array<bool, kN>>& h, int omega) {
  std::size_t base = out.size();
  out.resize(base + std::size_t(omega) + h.size(), 0);
  std::size_t index = 0;
  for (std::size_t i = 0; i < h.size(); ++i) {
    for (int j = 0; j < kN; ++j)
      if (h[i][j]) out[base + index++] = static_cast<std::uint8_t>(j);
    out[base + std::size_t(omega) + i] = static_cast<std::uint8_t>(index);
  }
}

// HintBitUnpack (Algorithm 21), rejecting every malformed encoding.
bool unpack_hint(ByteView y, int k, int omega, std::vector<std::array<bool, kN>>& h) {
  h.assign(std::size_t(k), {});
  std::size_t index = 0;
  for (int i = 0; i < k; ++i) {
    std::size_t end = y[std::size_t(omega + i)];
    if (end < index || end > std::size_t(omega)) return false;
    std::size_t first = index;
    for (; index < end; ++index) {
      if (index > first && y[index - 1] >= y[index]) return false;
      h[std::size_t(i)][y[index]] = true;
    }
  }
  for (std::size_t i = index; i < std::size_t(omega); ++i)
    if (y[i] != 0) return false;
  return true;
}

// ---- sampling -------------------------------------------------------------------------

Poly rej_ntt_poly(const std::array<std::uint8_t, 32>& rho, std::uint8_t s, std::uint8_t r) {
  Shake g = Shake::shake128();
  const std::uint8_t idx[2] = {s, r};
  g.update(rho).update(idx).finalize();
  Poly a{};
  int j = 0;
  std::uint8_t buf[168];
  while (j < kN) {
    g.squeeze(buf);
    for (int i = 0; i + 2 < 168 && j < kN; i += 3) {
      std::int32_t z = buf[i] | buf[i + 1] << 8 | (buf[i + 2] & 0x7f) << 16;
      if (z < kQ) a[std::size_t(j++)] = z;
    }
  }
  return a;
}

PolyMat expand_a(const Params& p, const std::array<std::uint8_t, 32>& rho) {
  PolyMat a(std::size_t(p.k), PolyVec(std::size_t(p.l)));
  for (int r = 0; r < p.k; ++r)
    for (int s = 0; s < p.l; ++s) a[std::size_t(r)][std::size_t(s)] = rej_ntt_poly(rho, std::uint8_t(s), std::uint8_t(r));
  return a;
}

Poly rej_bounded_poly(const Params& p, const std::array<std::uint8_t, 64>& rho_prime, std::uint16_t r) {
  Shake h = Shake::shake256();
  const std::uint8_t idx[2] = {std::uint8_t(r), std::uint8_t(r >> 8)};
  h.update(rho_prime).update(idx).finalize();
  Poly a{};
  int j = 0;
  std::uint8_t buf[136];
  while (j < kN) {
    h.squeeze(buf);
    for (std::uint8_t b : buf) {
      for (int nib : {b & 15, b >> 4}) {
        if (j == kN) break;
        if (p.eta == 2 && nib < 15) a[std::size_t(j++)] = reduce_signed(2 - nib % 5);
        else if (p.eta == 4 && nib < 9) a[std::size_t(j++)] = reduce_signed(4 - nib);
      }
    }
  }
  return a;
}

PolyVec expand_mask(const Params& p, const std::array<std::uint8_t, 64>& rho2, std::uint16_t kappa) {
  int bits = p.z_bits();
  Bytes buf(32 * std::size_t(bits));
  PolyVec y(std::size_t(p.l));
  for (int r = 0; r < p.l; ++r) {
    std::uint16_t n = static_cast<std::uint16_t>(kappa + r);
    const std::uint8_t idx[2] = {std::uint8_t(n), std::uint8_t(n >> 8)};
    Shake h = Shake::shake256();
    h.update(rho2).update(idx).finalize().squeeze(buf);
    auto v = unpack(buf, bits);
    for (int i = 0; i < kN; ++i) y[std::size_t(r)][std::size_t(i)] = reduce_signed(p.gamma1 - std::int32_t(v[std::size_t(i)]));
  }
  return y;
}

Poly sample_in_ball(const Params& p, ByteView c_tilde) {
  Shake h = Shake::shake256();
  h.update(c_tilde).finalize();
  std::uint8_t s[8];
  h.squeeze(s);
  std::uint64_t signs = 0;
  for (int i = 0; i < 8; ++i) signs |= std::uint64_t(s[i]) << (8 * i);
  Poly c{};
  for (int i = kN - p.tau; i < kN; ++i) {
    std::uint8_t j;
    do h.squeeze({&j, 1});
    while (j > i);
    c[std::size_t(i)] = c[j];
    c[j] = ((signs >> (i + p.tau - kN)) & 1) ? kQ - 1 : 1;
  }
  return c;
}

// ---- vector helpers -------------------------------------------------------------------

PolyVec ntt_vec(PolyVec v) {
  for (auto& x : v) detail::ntt(x);
  return v;
}
PolyVec intt_vec(PolyVec v) {
  for (auto& x : v) detail::intt(x);
  return v;
}
PolyVec mat_vec(const PolyMat& a, const PolyVec& v_hat) {
  PolyVec out(a.size(), Poly{});
  for (std::size_t i = 0; i < a.size(); ++i)
    for (std::size_t j = 0; j < v_hat.size(); ++j) out[i] = poly_add(out[i], pointwise(a[i][j], v_hat[j]));
  return out;
}
PolyVec scale(const Poly& c_hat, const PolyVec& v) {
  PolyVec out;
  out.reserve(v.size());
  for (const auto& x : v) out.push_back(pointwise(c_hat, x));
  return out;
}

Bytes w1_encode(const Params& p, const PolyVec& w1) {
  Bytes out;
  out.reserve(w1.size() * 32 * std::size_t(p.w1_bits()));
  for (const auto& poly : w1) pack(out, p.w1_bits(), [&](int i) { return std::uint32_t(poly[std::size_t(i)]); });
  return out;
}

std::array<std::uint8_t, 64> compute_mu(ByteView tr, ByteView ctx, ByteView msg) {
  std::array<std::uint8_t, 64> mu;
  const std::uint8_t prefix[2] = {0, static_cast<std::uint8_t>(ctx.size())};
  shake256({tr, prefix, ctx, msg}, mu);
  return mu;
}

}  // namespace

namespace detail {

void ntt(Poly& w) noexcept {
  std::size_t m = 0;
  for (int len = 128; len >= 1; len >>= 1) {
    for (int start = 0; start < kN; start += 2 * len) {
      std::int32_t z = kZetas[++m];
      for (int j = start; j < start + len; ++j) {
        std::int32_t t = mul(z, w[std::size_t(j + len)]);
        w[std::size_t(j + len)] = sub(w[std::size_t(j)], t);
        w[std::size_t(j)] = add(w[std::size_t(j)], t);
      }
    }
  }
}

void intt(Poly& w) noexcept {
  std::size_t m = kN;
  for (int len = 1; len < kN; len <<= 1) {
    for (int start = 0; start < kN; start += 2 * len) {
      std::int32_t z = kQ - kZetas[--m];
      for (int j = start; j < start + len; ++j) {
        std::int32_t t = w[std::size_t(j)];
        w[std::size_t(j)] = add(t, w[std::size_t(j + len)]);
        w[std::size_t(j + len)] = mul(z, sub(t, w[std::size_t(j + len)]));
      }
    }
  }
  for (auto& x : w) x = mul(x, kNInv);
}

// FIPS 204 Algorithm 36, branch-free (same arithmetic as the reference implementation).
std::pair<std::int32_t, std::int32_t> decompose(std::int32_t r, std::int32_t gamma2) noexcept {
  std::int32_t r1 = (r + 127) >> 7;
  if (gamma2 == (kQ - 1) / 32) {
    r1 = (r1 * 1025 + (1 << 21)) >> 22;
    r1 &= 15;
  } else {
    r1 = (r1 * 11275 + (1 << 23)) >> 24;
    r1 ^= ((43 - r1) >> 31) & r1;
  }
  std::int32_t r0 = r - r1 * 2 * gamma2;
  r0 -= (((kQ - 1) / 2 - r0) >> 31) & kQ;
  return {r1, r0};
}

}  // namespace detail

SigningKey::~SigningKey() {
  for (auto* v : {&s1_hat_, &s2_hat_, &t0_hat_})
    for (auto& p : *v) secure_zero(p.data(), sizeof(p));
  secure_zero(key_.data(), key_.size());
}

std::pair<SigningKey, Bytes> keygen(const Params& p, const std::array<std::uint8_t, 32>& seed) {
  std::array<std::uint8_t, 128> h;
  const std::uint8_t kl[2] = {std::uint8_t(p.k), std::uint8_t(p.l)};
  shake256({seed, kl}, h);
  std::array<std::uint8_t, 32> rho;
  std::array<std::uint8_t, 64> rho_prime;
  SigningKey sk;
  std::copy_n(h.begin(), 32, rho.begin());
  std::copy_n(h.begin() + 32, 64, rho_prime.begin());
  std::copy_n(h.begin() + 96, 32, sk.key_.begin());
  secure_zero(h.data(), h.size());

  sk.p_ = &p;
  sk.a_hat_ = expand_a(p, rho);
  PolyVec s1, s2;
  for (int r = 0; r < p.l; ++r) s1.push_back(rej_bounded_poly(p, rho_prime, std::uint16_t(r)));
  for (int r = 0; r < p.k; ++r) s2.push_back(rej_bounded_poly(p, rho_prime, std::uint16_t(r + p.l)));
  secure_zero(rho_prime.data(), rho_prime.size());
  sk.s1_hat_ = ntt_vec(s1);
  PolyVec t = intt_vec(mat_vec(sk.a_hat_, sk.s1_hat_));

  Bytes pk(rho.begin(), rho.end());
  pk.reserve(p.public_key_bytes());
  PolyVec t0(std::size_t(p.k));
  for (std::size_t i = 0; i < std::size_t(p.k); ++i) {
    Poly ti = poly_add(t[i], s2[i]);
    Poly t1;
    for (std::size_t j = 0; j < kN; ++j) {
      auto [hi, lo] = power2round(ti[j]);
      t1[j] = hi;
      t0[i][j] = reduce_signed(lo);
    }
    pack(pk, 10, [&](int j) { return std::uint32_t(t1[std::size_t(j)]); });
  }
  shake256({pk}, sk.tr_);
  sk.s2_hat_ = ntt_vec(s2);
  sk.t0_hat_ = ntt_vec(t0);
  for (auto* v : {&s1, &s2, &t0})
    for (auto& x : *v) secure_zero(x.data(), sizeof(x));
  return {std::move(sk), std::move(pk)};
}

std::optional<Bytes> SigningKey::sign(ByteView msg, ByteView ctx, const std::array<std::uint8_t, 32>& rnd) const {
  if (ctx.size() > 255) return std::nullopt;
  const Params& p = *p_;
  auto mu = compute_mu(tr_, ctx, msg);
  std::array<std::uint8_t, 64> rho2;
  shake256({key_, rnd, mu}, rho2);

  std::uint16_t kappa = 0;
  for (;;) {
    PolyVec y = expand_mask(p, rho2, kappa);
    kappa = static_cast<std::uint16_t>(kappa + p.l);
    PolyVec w = intt_vec(mat_vec(a_hat_, ntt_vec(y)));
    PolyVec w1(w.size());
    for (std::size_t i = 0; i < w.size(); ++i)
      for (std::size_t j = 0; j < kN; ++j) w1[i][j] = detail::decompose(w[i][j], p.gamma2).first;

    Bytes c_tilde(p.c_tilde_bytes());
    shake256({mu, w1_encode(p, w1)}, c_tilde);
    Poly c_hat = sample_in_ball(p, c_tilde);
    detail::ntt(c_hat);

    PolyVec cs1 = intt_vec(scale(c_hat, s1_hat_));
    PolyVec z(y.size());
    bool reject = false;
    for (std::size_t i = 0; i < y.size(); ++i) {
      z[i] = poly_add(y[i], cs1[i]);
      reject |= exceeds(z[i], p.gamma1 - p.beta);
    }
    if (reject) continue;

    PolyVec cs2 = intt_vec(scale(c_hat, s2_hat_));
    PolyVec w_cs2(w.size());
    for (std::size_t i = 0; i < w.size(); ++i) {
      w_cs2[i] = poly_sub(w[i], cs2[i]);
      Poly r0;
      for (std::size_t j = 0; j < kN; ++j) r0[j] = reduce_signed(detail::decompose(w_cs2[i][j], p.gamma2).second);
      reject |= exceeds(r0, p.gamma2 - p.beta);
    }
    if (reject) continue;

    PolyVec ct0 = intt_vec(scale(c_hat, t0_hat_));
    for (const auto& c : ct0) reject |= exceeds(c, p.gamma2);
    if (reject) continue;

    std::vector<std::array<bool, kN>> h(std::size_t(p.k));
    int ones = 0;
    for (std::size_t i = 0; i < std::size_t(p.k); ++i)
      for (std::size_t j = 0; j < kN; ++j) {
        // MakeHint(−ct0, w − cs2 + ct0)
        h[i][j] = make_hint(sub(0, ct0[i][j]), add(w_cs2[i][j], ct0[i][j]), p.gamma2);
        ones += h[i][j];
      }
    if (ones > p.omega) continue;

    Bytes sig(c_tilde);
    sig.reserve(p.signature_bytes());
    for (const auto& zi : z)
      pack(sig, p.z_bits(), [&](int j) { return std::uint32_t(p.gamma1 - centered(zi[std::size_t(j)])); });
    pack_hint(sig, h, p.omega);
    return sig;
  }
}

bool verify(const Params& p, ByteView pk, ByteView msg, ByteView ctx, ByteView sig) {
  if (pk.size() != p.public_key_bytes() || sig.size() != p.signature_bytes() || ctx.size() > 255) return false;
  std::array<std::uint8_t, 32> rho;
  std::copy_n(pk.begin(), 32, rho.begin());
  std::size_t ct_len = p.c_tilde_bytes();
  std::size_t zb = 32 * std::size_t(p.z_bits());
  PolyVec z(std::size_t(p.l));
  for (std::size_t i = 0; i < z.size(); ++i) {
    auto v = unpack(sig.subspan(ct_len + i * zb, zb), p.z_bits());
    for (std::size_t j = 0; j < kN; ++j) z[i][j] = reduce_signed(p.gamma1 - std::int32_t(v[j]));
  }
  std::vector<std::array<bool, kN>> h;
  if (!unpack_hint(sig.subspan(ct_len + z.size() * zb), p.k, p.omega, h)) return false;
  for (const auto& zi : z)
    if (exceeds(zi, p.gamma1 - p.beta)) return false;

  PolyMat a_hat = expand_a(p, rho);
  std::array<std::uint8_t, 64> tr;
  shake256({pk}, tr);
  auto mu = compute_mu(tr, ctx, msg);
  Poly c_hat = sample_in_ball(p, sig.first(ct_len));
  detail::ntt(c_hat);

  PolyVec az = mat_vec(a_hat, ntt_vec(z));
  PolyVec w1(std::size_t(p.k));
  for (std::size_t i = 0; i < w1.size(); ++i) {
    auto t1 = unpack(pk.subspan(32 + i * 320, 320), 10);
    Poly t1_hat;
    for (std::size_t j = 0; j < kN; ++j) t1_hat[j] = std::int32_t(t1[j] << kD);
    detail::ntt(t1_hat);
    Poly w = poly_sub(az[i], pointwise(c_hat, t1_hat));
    detail::intt(w);
    for (std::size_t j = 0; j < kN; ++j) w1[i][j] = use_hint(h[i][j], w[j], p.gamma2);
  }
  Bytes c_tilde2(ct_len);
  shake256({mu, w1_encode(p, w1)}, c_tilde2);
  return ct_eq(sig.first(ct_len), c_tilde2);
}

}  // namespace mldsa_pk::mldsa
